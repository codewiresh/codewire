package codewire

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const defaultArtifactUploadChunkBytes = 4 * 1024 * 1024

// ArtifactVisibility controls who can view, download, or hand off an artifact.
type ArtifactVisibility string

const (
	ArtifactVisibilityUnspecified ArtifactVisibility = "unspecified"
	ArtifactVisibilityPrivate     ArtifactVisibility = "private"
	ArtifactVisibilityOrgMembers  ArtifactVisibility = "org_members"
)

// ArtifactRenderKind describes how the dashboard renders an artifact version.
type ArtifactRenderKind string

const (
	ArtifactRenderKindUnspecified ArtifactRenderKind = "unspecified"
	ArtifactRenderKindMarkdown    ArtifactRenderKind = "markdown"
	ArtifactRenderKindImage       ArtifactRenderKind = "image"
	ArtifactRenderKindDownload    ArtifactRenderKind = "download"
)

// ArtifactSummary describes an artifact and its latest committed version.
type ArtifactSummary struct {
	ID                    string             `json:"id"`
	OrgID                 string             `json:"org_id"`
	CreatorUserID         string             `json:"creator_user_id"`
	CreatorDisplayName    string             `json:"creator_display_name"`
	Title                 string             `json:"title"`
	Visibility            ArtifactVisibility `json:"visibility"`
	LatestVersion         int32              `json:"latest_version"`
	LatestFilename        string             `json:"latest_filename"`
	LatestContentType     string             `json:"latest_content_type"`
	LatestRenderKind      ArtifactRenderKind `json:"latest_render_kind"`
	LatestSizeBytes       int64              `json:"latest_size_bytes"`
	LatestPublisherLabel  string             `json:"latest_publisher_label"`
	SourceEnvironmentID   string             `json:"source_environment_id"`
	SourceEnvironmentName string             `json:"source_environment_name"`
	CreatedAt             *string            `json:"created_at,omitempty"`
	UpdatedAt             *string            `json:"updated_at,omitempty"`
}

// ArtifactVersion describes one immutable committed artifact version.
type ArtifactVersion struct {
	ID                    string             `json:"id"`
	ArtifactID            string             `json:"artifact_id"`
	VersionNumber         int32              `json:"version_number"`
	Filename              string             `json:"filename"`
	ContentType           string             `json:"content_type"`
	RenderKind            ArtifactRenderKind `json:"render_kind"`
	SizeBytes             int64              `json:"size_bytes"`
	SHA256                string             `json:"sha256"`
	SourceEnvironmentID   string             `json:"source_environment_id"`
	SourceEnvironmentName string             `json:"source_environment_name"`
	SourceSessionID       string             `json:"source_session_id"`
	PublisherLabel        string             `json:"publisher_label"`
	CreatedByUserID       string             `json:"created_by_user_id"`
	CreatedByDisplayName  string             `json:"created_by_display_name"`
	CreatedAt             *string            `json:"created_at,omitempty"`
	CommittedAt           *string            `json:"committed_at,omitempty"`
	ViewerPath            string             `json:"viewer_path"`
}

// ArtifactVersionDetail is returned by [ArtifactService.Get].
type ArtifactVersionDetail struct {
	Artifact ArtifactSummary   `json:"artifact"`
	Version  ArtifactVersion   `json:"version"`
	Versions []ArtifactVersion `json:"versions"`
	CanShare bool              `json:"can_share"`
	OrgName  string            `json:"org_name"`
	OrgSlug  string            `json:"org_slug"`
}

// ArtifactListOptions configures [ArtifactService.List].
type ArtifactListOptions struct {
	OrgID               string
	SourceEnvironmentID string
	Limit               int32
}

// ArtifactGetOptions configures [ArtifactService.Get].
type ArtifactGetOptions struct {
	// Version selects a specific version number; 0 selects the latest committed version.
	Version int32
}

// ArtifactUploadOptions configures [ArtifactService.Upload] and [ArtifactService.UploadReader].
type ArtifactUploadOptions struct {
	OrgID           string
	ArtifactID      string
	Title           string
	ContentTypeHint string
	PublisherLabel  string
	SessionID       string
}

// ArtifactUploadResult is returned by [ArtifactService.Upload] and [ArtifactService.UploadReader].
type ArtifactUploadResult struct {
	Artifact   ArtifactSummary `json:"artifact"`
	Version    ArtifactVersion `json:"version"`
	ViewerPath string          `json:"viewer_path"`
	ViewerURL  string          `json:"viewer_url"`
}

// ArtifactDownloadOptions configures [ArtifactService.Download] and [ArtifactService.DownloadStream].
type ArtifactDownloadOptions struct {
	// Version selects a specific version number; 0 selects the latest committed version.
	Version int32
}

// ArtifactDownload holds verified artifact version metadata and bytes.
type ArtifactDownload struct {
	Version ArtifactVersion
	Data    []byte
}

// SendArtifactToSandboxOptions configures [ArtifactService.SendToSandbox].
type SendArtifactToSandboxOptions struct {
	// Version selects a specific version number; 0 selects the latest committed version.
	Version         int32
	DestinationPath string
}

// SendArtifactToSandboxResult is returned by [ArtifactService.SendToSandbox].
type SendArtifactToSandboxResult struct {
	TargetEnvironmentID string `json:"target_environment_id"`
	DestinationPath     string `json:"destination_path"`
	BytesWritten        int64  `json:"bytes_written"`
	SHA256              string `json:"sha256"`
}

// ArtifactService manages Codewire Artifacts through codewire.v1.ArtifactService.
type ArtifactService struct {
	client *Client
}

func (s *ArtifactService) resolveOrg(override string) (string, error) {
	if s.client.settingsErr != nil {
		return "", s.client.settingsErr
	}
	if override != "" {
		return override, nil
	}
	return s.client.orgID, nil
}

// List returns artifacts visible to the caller in an enabled organization.
func (s *ArtifactService) List(ctx context.Context, opts *ArtifactListOptions) ([]ArtifactSummary, error) {
	var overrideOrg, sourceEnvID string
	var limit int32
	if opts != nil {
		overrideOrg = opts.OrgID
		sourceEnvID = opts.SourceEnvironmentID
		limit = opts.Limit
	}
	orgID, err := s.resolveOrg(overrideOrg)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.artifacts.ListArtifacts(ctx, connect.NewRequest(&codewirev1.ListArtifactsRequest{
		OrgId:               orgID,
		SourceEnvironmentId: sourceEnvID,
		Limit:               limit,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	out := make([]ArtifactSummary, 0, len(resp.Msg.GetArtifacts()))
	for _, item := range resp.Msg.GetArtifacts() {
		out = append(out, fromProtoArtifactSummary(item))
	}
	return out, nil
}

// Get returns metadata, provenance, and committed version list for one artifact version.
func (s *ArtifactService) Get(ctx context.Context, artifactID string, opts *ArtifactGetOptions) (*ArtifactVersionDetail, error) {
	if s.client.settingsErr != nil {
		return nil, s.client.settingsErr
	}
	var version int32
	if opts != nil {
		version = opts.Version
	}
	resp, err := s.client.artifacts.GetArtifactVersion(ctx, connect.NewRequest(&codewirev1.GetArtifactVersionRequest{
		ArtifactId:    artifactID,
		VersionNumber: version,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetArtifact() == nil || resp.Msg.GetVersion() == nil {
		return nil, errors.New("codewire: get artifact version response omitted artifact or version")
	}
	versions := make([]ArtifactVersion, 0, len(resp.Msg.GetVersions()))
	for _, v := range resp.Msg.GetVersions() {
		versions = append(versions, fromProtoArtifactVersion(v))
	}
	return &ArtifactVersionDetail{
		Artifact: fromProtoArtifactSummary(resp.Msg.GetArtifact()),
		Version:  fromProtoArtifactVersion(resp.Msg.GetVersion()),
		Versions: versions,
		CanShare: resp.Msg.GetCanShare(),
		OrgName:  resp.Msg.GetOrgName(),
		OrgSlug:  resp.Msg.GetOrgSlug(),
	}, nil
}

// Upload publishes an artifact atomically using chunked upload, SHA-256
// verification, and automatic abort-on-failure cleanup.
func (s *ArtifactService) Upload(ctx context.Context, filename string, data []byte, opts *ArtifactUploadOptions) (*ArtifactUploadResult, error) {
	var o ArtifactUploadOptions
	if opts != nil {
		o = *opts
	}
	orgID, err := s.resolveOrg(o.OrgID)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])

	beginResp, err := s.client.artifacts.BeginArtifactUpload(ctx, connect.NewRequest(&codewirev1.BeginArtifactUploadRequest{
		OrgId:             orgID,
		ArtifactId:        o.ArtifactID,
		Filename:          filename,
		Title:             o.Title,
		ExpectedSizeBytes: int64(len(data)),
		ContentTypeHint:   o.ContentTypeHint,
		PublisherLabel:    o.PublisherLabel,
		SessionId:         o.SessionID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}

	uploadID := beginResp.Msg.GetUploadId()
	chunkSize := int(beginResp.Msg.GetMaxChunkBytes())
	if chunkSize <= 0 {
		chunkSize = defaultArtifactUploadChunkBytes
	}

	abortUpload := func() {
		if uploadID == "" {
			return
		}
		abortCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, _ = s.client.artifacts.AbortArtifactUpload(abortCtx, connect.NewRequest(&codewirev1.AbortArtifactUploadRequest{
			UploadId: uploadID,
		}))
	}

	for offset := 0; offset < len(data); offset += chunkSize {
		end := offset + chunkSize
		if end > len(data) {
			end = len(data)
		}
		if _, err := s.client.artifacts.UploadArtifactChunk(ctx, connect.NewRequest(&codewirev1.UploadArtifactChunkRequest{
			UploadId: uploadID,
			Offset:   int64(offset),
			Data:     data[offset:end],
		})); err != nil {
			abortUpload()
			return nil, connectSDKError(err)
		}
	}

	completeResp, err := s.client.artifacts.CompleteArtifactUpload(ctx, connect.NewRequest(&codewirev1.CompleteArtifactUploadRequest{
		UploadId:       uploadID,
		ExpectedSha256: digest,
	}))
	if err != nil {
		abortUpload()
		return nil, connectSDKError(err)
	}
	if completeResp.Msg.GetArtifact() == nil || completeResp.Msg.GetVersion() == nil {
		return nil, errors.New("codewire: complete artifact upload response omitted artifact or version")
	}
	return &ArtifactUploadResult{
		Artifact:   fromProtoArtifactSummary(completeResp.Msg.GetArtifact()),
		Version:    fromProtoArtifactVersion(completeResp.Msg.GetVersion()),
		ViewerPath: completeResp.Msg.GetViewerPath(),
		ViewerURL:  completeResp.Msg.GetViewerUrl(),
	}, nil
}

// UploadReader reads src and uploads it as an artifact.
func (s *ArtifactService) UploadReader(ctx context.Context, filename string, src io.Reader, opts *ArtifactUploadOptions) (*ArtifactUploadResult, error) {
	data, err := io.ReadAll(src)
	if err != nil {
		return nil, fmt.Errorf("codewire: read artifact: %w", err)
	}
	return s.Upload(ctx, filename, data, opts)
}

// DownloadStream streams one committed artifact version, returning its metadata
// upfront and a reader that verifies the SHA-256 digest before returning io.EOF.
func (s *ArtifactService) DownloadStream(ctx context.Context, artifactID string, opts *ArtifactDownloadOptions) (*ArtifactVersion, io.ReadCloser, error) {
	if s.client.settingsErr != nil {
		return nil, nil, s.client.settingsErr
	}
	var versionNum int32
	if opts != nil {
		versionNum = opts.Version
	}

	streamCtx, cancel := context.WithCancel(ctx)
	stream, err := s.client.artifacts.DownloadArtifactVersion(streamCtx, connect.NewRequest(&codewirev1.DownloadArtifactVersionRequest{
		ArtifactId:    artifactID,
		VersionNumber: versionNum,
	}))
	if err != nil {
		cancel()
		return nil, nil, connectSDKError(err)
	}

	var meta *ArtifactVersion
	var firstChunk []byte
	for stream.Receive() {
		msg := stream.Msg()
		if info := msg.GetInfo(); info != nil {
			v := fromProtoArtifactVersion(info)
			meta = &v
			break
		}
		if chunk := msg.GetChunk(); len(chunk) > 0 {
			firstChunk = append([]byte(nil), chunk...)
			break
		}
	}
	if err := stream.Err(); err != nil {
		cancel()
		return nil, nil, connectSDKError(err)
	}
	if meta == nil {
		cancel()
		return nil, nil, errors.New("codewire: artifact download stream omitted metadata header")
	}

	expectedSHA := meta.SHA256
	reader, writer := io.Pipe()
	go func() {
		defer cancel()
		hasher := sha256.New()
		if len(firstChunk) > 0 {
			_, _ = hasher.Write(firstChunk)
			if _, err := writer.Write(firstChunk); err != nil {
				_ = writer.CloseWithError(err)
				return
			}
		}
		for stream.Receive() {
			if chunk := stream.Msg().GetChunk(); len(chunk) > 0 {
				_, _ = hasher.Write(chunk)
				if _, err := writer.Write(chunk); err != nil {
					_ = writer.CloseWithError(err)
					return
				}
			}
		}
		if err := stream.Err(); err != nil {
			_ = writer.CloseWithError(connectSDKError(err))
			return
		}
		if expectedSHA != "" {
			actual := hex.EncodeToString(hasher.Sum(nil))
			if actual != expectedSHA {
				_ = writer.CloseWithError(&Error{
					StatusCode: 500,
					Detail:     fmt.Sprintf("downloaded artifact SHA-256 mismatch: expected %s, got %s", expectedSHA, actual),
				})
				return
			}
		}
		_ = writer.Close()
	}()

	return meta, &downloadReadCloser{reader: reader, cancel: cancel}, nil
}

// Download retrieves one committed artifact version into memory and verifies its SHA-256 digest.
func (s *ArtifactService) Download(ctx context.Context, artifactID string, opts *ArtifactDownloadOptions) (*ArtifactDownload, error) {
	version, rc, err := s.DownloadStream(ctx, artifactID, opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	return &ArtifactDownload{Version: *version, Data: data}, nil
}

// UpdateVisibility changes an artifact's visibility between private and org_members.
func (s *ArtifactService) UpdateVisibility(ctx context.Context, artifactID string, visibility ArtifactVisibility) (*ArtifactSummary, error) {
	if s.client.settingsErr != nil {
		return nil, s.client.settingsErr
	}
	protoVis, err := toProtoArtifactVisibility(visibility)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.artifacts.UpdateArtifactVisibility(ctx, connect.NewRequest(&codewirev1.UpdateArtifactVisibilityRequest{
		ArtifactId: artifactID,
		Visibility: protoVis,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetArtifact() == nil {
		return nil, errors.New("codewire: update artifact visibility response omitted artifact")
	}
	summary := fromProtoArtifactSummary(resp.Msg.GetArtifact())
	return &summary, nil
}

// SendToSandbox streams one committed artifact version into a running Sandbox.
func (s *ArtifactService) SendToSandbox(ctx context.Context, artifactID, targetEnvironmentID string, opts *SendArtifactToSandboxOptions) (*SendArtifactToSandboxResult, error) {
	if s.client.settingsErr != nil {
		return nil, s.client.settingsErr
	}
	var version int32
	var destPath string
	if opts != nil {
		version = opts.Version
		destPath = opts.DestinationPath
	}
	resp, err := s.client.artifacts.SendArtifactToSandbox(ctx, connect.NewRequest(&codewirev1.SendArtifactToSandboxRequest{
		ArtifactId:          artifactID,
		VersionNumber:       version,
		TargetEnvironmentId: targetEnvironmentID,
		DestinationPath:     destPath,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	return &SendArtifactToSandboxResult{
		TargetEnvironmentID: resp.Msg.GetTargetEnvironmentId(),
		DestinationPath:     resp.Msg.GetDestinationPath(),
		BytesWritten:        resp.Msg.GetBytesWritten(),
		SHA256:              resp.Msg.GetSha256(),
	}, nil
}

// Delete permanently deletes an artifact and all of its versions.
func (s *ArtifactService) Delete(ctx context.Context, artifactID string) error {
	if s.client.settingsErr != nil {
		return s.client.settingsErr
	}
	_, err := s.client.artifacts.DeleteArtifact(ctx, connect.NewRequest(&codewirev1.DeleteArtifactRequest{
		ArtifactId: artifactID,
	}))
	return connectSDKError(err)
}

func formatArtifactTimestamp(ts *timestamppb.Timestamp) *string {
	if ts == nil || !ts.IsValid() {
		return nil
	}
	s := ts.AsTime().UTC().Format(time.RFC3339Nano)
	return &s
}

func fromProtoArtifactVisibility(v codewirev1.ArtifactVisibility) ArtifactVisibility {
	switch v {
	case codewirev1.ArtifactVisibility_ARTIFACT_VISIBILITY_PRIVATE:
		return ArtifactVisibilityPrivate
	case codewirev1.ArtifactVisibility_ARTIFACT_VISIBILITY_ORG_MEMBERS:
		return ArtifactVisibilityOrgMembers
	default:
		return ArtifactVisibilityUnspecified
	}
}

func toProtoArtifactVisibility(v ArtifactVisibility) (codewirev1.ArtifactVisibility, error) {
	switch v {
	case ArtifactVisibilityPrivate:
		return codewirev1.ArtifactVisibility_ARTIFACT_VISIBILITY_PRIVATE, nil
	case ArtifactVisibilityOrgMembers:
		return codewirev1.ArtifactVisibility_ARTIFACT_VISIBILITY_ORG_MEMBERS, nil
	default:
		return codewirev1.ArtifactVisibility_ARTIFACT_VISIBILITY_UNSPECIFIED, fmt.Errorf("codewire: invalid artifact visibility %q", v)
	}
}

func fromProtoArtifactRenderKind(v codewirev1.ArtifactRenderKind) ArtifactRenderKind {
	switch v {
	case codewirev1.ArtifactRenderKind_ARTIFACT_RENDER_KIND_MARKDOWN:
		return ArtifactRenderKindMarkdown
	case codewirev1.ArtifactRenderKind_ARTIFACT_RENDER_KIND_IMAGE:
		return ArtifactRenderKindImage
	case codewirev1.ArtifactRenderKind_ARTIFACT_RENDER_KIND_DOWNLOAD:
		return ArtifactRenderKindDownload
	default:
		return ArtifactRenderKindUnspecified
	}
}

func fromProtoArtifactSummary(pb *codewirev1.ArtifactSummary) ArtifactSummary {
	return ArtifactSummary{
		ID:                    pb.GetId(),
		OrgID:                 pb.GetOrgId(),
		CreatorUserID:         pb.GetCreatorUserId(),
		CreatorDisplayName:    pb.GetCreatorDisplayName(),
		Title:                 pb.GetTitle(),
		Visibility:            fromProtoArtifactVisibility(pb.GetVisibility()),
		LatestVersion:         pb.GetLatestVersion(),
		LatestFilename:        pb.GetLatestFilename(),
		LatestContentType:     pb.GetLatestContentType(),
		LatestRenderKind:      fromProtoArtifactRenderKind(pb.GetLatestRenderKind()),
		LatestSizeBytes:       pb.GetLatestSizeBytes(),
		LatestPublisherLabel:  pb.GetLatestPublisherLabel(),
		SourceEnvironmentID:   pb.GetSourceEnvironmentId(),
		SourceEnvironmentName: pb.GetSourceEnvironmentName(),
		CreatedAt:             formatArtifactTimestamp(pb.GetCreatedAt()),
		UpdatedAt:             formatArtifactTimestamp(pb.GetUpdatedAt()),
	}
}

func fromProtoArtifactVersion(pb *codewirev1.ArtifactVersionInfo) ArtifactVersion {
	return ArtifactVersion{
		ID:                    pb.GetId(),
		ArtifactID:            pb.GetArtifactId(),
		VersionNumber:         pb.GetVersionNumber(),
		Filename:              pb.GetFilename(),
		ContentType:           pb.GetContentType(),
		RenderKind:            fromProtoArtifactRenderKind(pb.GetRenderKind()),
		SizeBytes:             pb.GetSizeBytes(),
		SHA256:                pb.GetSha256(),
		SourceEnvironmentID:   pb.GetSourceEnvironmentId(),
		SourceEnvironmentName: pb.GetSourceEnvironmentName(),
		SourceSessionID:       pb.GetSourceSessionId(),
		PublisherLabel:        pb.GetPublisherLabel(),
		CreatedByUserID:       pb.GetCreatedByUserId(),
		CreatedByDisplayName:  pb.GetCreatedByDisplayName(),
		CreatedAt:             formatArtifactTimestamp(pb.GetCreatedAt()),
		CommittedAt:           formatArtifactTimestamp(pb.GetCommittedAt()),
		ViewerPath:            pb.GetViewerPath(),
	}
}
