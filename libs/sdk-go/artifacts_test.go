package codewire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	codewirev1connect "github.com/codewiresh/codewire/libs/gen-go/codewire/v1/codewirev1connect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func testSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func sampleArtifactSummaryPB(vis codewirev1.ArtifactVisibility) *codewirev1.ArtifactSummary {
	return &codewirev1.ArtifactSummary{
		Id:                    "art_1",
		OrgId:                 "org_test",
		CreatorUserId:         "usr_1",
		CreatorDisplayName:    "Ada",
		Title:                 "Report",
		Visibility:            vis,
		LatestVersion:         2,
		LatestFilename:        "report.md",
		LatestContentType:     "text/markdown",
		LatestRenderKind:      codewirev1.ArtifactRenderKind_ARTIFACT_RENDER_KIND_MARKDOWN,
		LatestSizeBytes:       11,
		LatestPublisherLabel:  "sdk-go",
		SourceEnvironmentId:   "env_1",
		SourceEnvironmentName: "dev",
		CreatedAt:             timestamppb.New(time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)),
		UpdatedAt:             timestamppb.New(time.Date(2026, 12, 19, 10, 5, 0, 0, time.UTC)),
	}
}

func sampleArtifactVersionPB(digest string, size int64) *codewirev1.ArtifactVersionInfo {
	return &codewirev1.ArtifactVersionInfo{
		Id:                    "ver_2",
		ArtifactId:            "art_1",
		VersionNumber:         2,
		Filename:              "report.md",
		ContentType:           "text/markdown",
		RenderKind:            codewirev1.ArtifactRenderKind_ARTIFACT_RENDER_KIND_MARKDOWN,
		SizeBytes:             size,
		Sha256:                digest,
		SourceEnvironmentId:   "env_1",
		SourceEnvironmentName: "dev",
		SourceSessionId:       "ses_1",
		PublisherLabel:        "sdk-go",
		CreatedByUserId:       "usr_1",
		CreatedByDisplayName:  "Ada",
		CreatedAt:             timestamppb.New(time.Date(2026, 12, 19, 10, 5, 0, 0, time.UTC)),
		CommittedAt:           timestamppb.New(time.Date(2026, 12, 19, 10, 5, 1, 0, time.UTC)),
		ViewerPath:            "/a/art_1/2",
	}
}

type fakeArtifactHandler struct {
	codewirev1connect.UnimplementedArtifactServiceHandler
	mu            sync.Mutex
	calls         []string
	chunks        [][2]string
	aborted       []string
	failChunk     bool
	downloadSHA   string
	downloadParts [][]byte
}

func (h *fakeArtifactHandler) record(name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, name)
}

func (h *fakeArtifactHandler) ListArtifacts(_ context.Context, req *connect.Request[codewirev1.ListArtifactsRequest]) (*connect.Response[codewirev1.ListArtifactsResponse], error) {
	h.record("list")
	if req.Header().Get("Authorization") != "Bearer test-key" {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing bearer"))
	}
	if req.Msg.GetOrgId() != "org_test" || req.Msg.GetSourceEnvironmentId() != "env_1" || req.Msg.GetLimit() != 20 {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("unexpected list request"))
	}
	return connect.NewResponse(&codewirev1.ListArtifactsResponse{
		Artifacts: []*codewirev1.ArtifactSummary{sampleArtifactSummaryPB(codewirev1.ArtifactVisibility_ARTIFACT_VISIBILITY_PRIVATE)},
	}), nil
}

func (h *fakeArtifactHandler) GetArtifactVersion(_ context.Context, req *connect.Request[codewirev1.GetArtifactVersionRequest]) (*connect.Response[codewirev1.GetArtifactVersionResponse], error) {
	h.record("get")
	ver := sampleArtifactVersionPB(testSHA256([]byte("hello world")), 11)
	return connect.NewResponse(&codewirev1.GetArtifactVersionResponse{
		Artifact: sampleArtifactSummaryPB(codewirev1.ArtifactVisibility_ARTIFACT_VISIBILITY_PRIVATE),
		Version:  ver,
		Versions: []*codewirev1.ArtifactVersionInfo{ver},
		CanShare: true,
		OrgName:  "Acme",
		OrgSlug:  "acme",
	}), nil
}

func (h *fakeArtifactHandler) BeginArtifactUpload(_ context.Context, req *connect.Request[codewirev1.BeginArtifactUploadRequest]) (*connect.Response[codewirev1.BeginArtifactUploadResponse], error) {
	h.record("begin")
	return connect.NewResponse(&codewirev1.BeginArtifactUploadResponse{
		UploadId:      "upl_1",
		ArtifactId:    "art_1",
		VersionNumber: 1,
		MaxChunkBytes: 6,
	}), nil
}

func (h *fakeArtifactHandler) UploadArtifactChunk(_ context.Context, req *connect.Request[codewirev1.UploadArtifactChunkRequest]) (*connect.Response[codewirev1.UploadArtifactChunkResponse], error) {
	h.record("chunk")
	if h.failChunk {
		return nil, connect.NewError(connect.CodeInternal, errors.New("storage unavailable"))
	}
	h.mu.Lock()
	h.chunks = append(h.chunks, [2]string{req.Msg.GetUploadId(), string(req.Msg.GetData())})
	h.mu.Unlock()
	return connect.NewResponse(&codewirev1.UploadArtifactChunkResponse{
		UploadId:      req.Msg.GetUploadId(),
		BytesReceived: req.Msg.GetOffset() + int64(len(req.Msg.GetData())),
	}), nil
}

func (h *fakeArtifactHandler) CompleteArtifactUpload(_ context.Context, req *connect.Request[codewirev1.CompleteArtifactUploadRequest]) (*connect.Response[codewirev1.CompleteArtifactUploadResponse], error) {
	h.record("complete")
	return connect.NewResponse(&codewirev1.CompleteArtifactUploadResponse{
		Artifact:   sampleArtifactSummaryPB(codewirev1.ArtifactVisibility_ARTIFACT_VISIBILITY_PRIVATE),
		Version:    sampleArtifactVersionPB(req.Msg.GetExpectedSha256(), 16),
		ViewerPath: "/a/art_1/1",
		ViewerUrl:  "https://codewire.sh/a/art_1/1",
	}), nil
}

func (h *fakeArtifactHandler) AbortArtifactUpload(_ context.Context, req *connect.Request[codewirev1.AbortArtifactUploadRequest]) (*connect.Response[codewirev1.AbortArtifactUploadResponse], error) {
	h.record("abort")
	h.mu.Lock()
	h.aborted = append(h.aborted, req.Msg.GetUploadId())
	h.mu.Unlock()
	return connect.NewResponse(&codewirev1.AbortArtifactUploadResponse{}), nil
}

func (h *fakeArtifactHandler) DownloadArtifactVersion(_ context.Context, _ *connect.Request[codewirev1.DownloadArtifactVersionRequest], stream *connect.ServerStream[codewirev1.DownloadArtifactVersionResponse]) error {
	h.record("download")
	var total int64
	for _, p := range h.downloadParts {
		total += int64(len(p))
	}
	if err := stream.Send(&codewirev1.DownloadArtifactVersionResponse{
		Payload: &codewirev1.DownloadArtifactVersionResponse_Info{
			Info: sampleArtifactVersionPB(h.downloadSHA, total),
		},
	}); err != nil {
		return err
	}
	for _, p := range h.downloadParts {
		if err := stream.Send(&codewirev1.DownloadArtifactVersionResponse{
			Payload: &codewirev1.DownloadArtifactVersionResponse_Chunk{Chunk: p},
		}); err != nil {
			return err
		}
	}
	return nil
}

func (h *fakeArtifactHandler) UpdateArtifactVisibility(_ context.Context, req *connect.Request[codewirev1.UpdateArtifactVisibilityRequest]) (*connect.Response[codewirev1.UpdateArtifactVisibilityResponse], error) {
	h.record("visibility")
	return connect.NewResponse(&codewirev1.UpdateArtifactVisibilityResponse{
		Artifact: sampleArtifactSummaryPB(req.Msg.GetVisibility()),
	}), nil
}

func (h *fakeArtifactHandler) SendArtifactToSandbox(_ context.Context, req *connect.Request[codewirev1.SendArtifactToSandboxRequest]) (*connect.Response[codewirev1.SendArtifactToSandboxResponse], error) {
	h.record("send")
	return connect.NewResponse(&codewirev1.SendArtifactToSandboxResponse{
		TargetEnvironmentId: req.Msg.GetTargetEnvironmentId(),
		DestinationPath:     req.Msg.GetDestinationPath(),
		BytesWritten:        11,
		Sha256:              testSHA256([]byte("hello world")),
	}), nil
}

func (h *fakeArtifactHandler) DeleteArtifact(_ context.Context, _ *connect.Request[codewirev1.DeleteArtifactRequest]) (*connect.Response[codewirev1.DeleteArtifactResponse], error) {
	h.record("delete")
	return connect.NewResponse(&codewirev1.DeleteArtifactResponse{}), nil
}

func artifactFixture(t *testing.T, handler *fakeArtifactHandler) *Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(codewirev1connect.NewArtifactServiceHandler(handler))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return New("test-key", WithAPIURL(server.URL), WithOrganizationID("org_test"))
}

func TestArtifactsCRUDAndHandOff(t *testing.T) {
	h := &fakeArtifactHandler{}
	client := artifactFixture(t, h)
	ctx := context.Background()

	list, err := client.Artifacts.List(ctx, &ArtifactListOptions{
		SourceEnvironmentID: "env_1",
		Limit:               20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != "art_1" || list[0].Visibility != ArtifactVisibilityPrivate {
		t.Fatalf("unexpected list: %+v", list)
	}

	detail, err := client.Artifacts.Get(ctx, "art_1", &ArtifactGetOptions{Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !detail.CanShare || detail.OrgSlug != "acme" || detail.Version.ViewerPath != "/a/art_1/2" {
		t.Fatalf("unexpected detail: %+v", detail)
	}

	updated, err := client.Artifacts.UpdateVisibility(ctx, "art_1", ArtifactVisibilityOrgMembers)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Visibility != ArtifactVisibilityOrgMembers {
		t.Fatalf("expected org_members, got %q", updated.Visibility)
	}

	sent, err := client.Artifacts.SendToSandbox(ctx, "art_1", "env_dest", &SendArtifactToSandboxOptions{
		Version:         2,
		DestinationPath: "/workspace/out.md",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sent.BytesWritten != 11 || sent.DestinationPath != "/workspace/out.md" {
		t.Fatalf("unexpected send result: %+v", sent)
	}

	if err := client.Artifacts.Delete(ctx, "art_1"); err != nil {
		t.Fatal(err)
	}
}

func TestArtifactsUploadChunkingAndAbort(t *testing.T) {
	h := &fakeArtifactHandler{}
	client := artifactFixture(t, h)
	ctx := context.Background()

	payload := []byte("0123456789abcdef")
	res, err := client.Artifacts.UploadReader(ctx, "data.bin", bytes.NewReader(payload), &ArtifactUploadOptions{
		Title:          "Binary",
		PublisherLabel: "sdk-go",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ViewerPath != "/a/art_1/1" || res.Version.SHA256 != testSHA256(payload) {
		t.Fatalf("unexpected upload result: %+v", res)
	}
	if len(h.chunks) != 3 || h.chunks[0][1] != "012345" || h.chunks[1][1] != "6789ab" || h.chunks[2][1] != "cdef" {
		t.Fatalf("unexpected chunks: %+v", h.chunks)
	}

	hFail := &fakeArtifactHandler{failChunk: true}
	failClient := artifactFixture(t, hFail)
	if _, err := failClient.Artifacts.Upload(ctx, "fail.txt", []byte("abcdef"), nil); err == nil {
		t.Fatal("expected error when chunk upload fails")
	}
	if len(hFail.aborted) != 1 || hFail.aborted[0] != "upl_1" {
		t.Fatalf("expected abort of upl_1, got %+v", hFail.aborted)
	}
}

func TestArtifactsDownloadAndSHA256Verification(t *testing.T) {
	payload := []byte("hello artifact stream")
	h := &fakeArtifactHandler{
		downloadSHA:   testSHA256(payload),
		downloadParts: [][]byte{[]byte("hello "), []byte("artifact stream")},
	}
	client := artifactFixture(t, h)
	ctx := context.Background()

	dl, err := client.Artifacts.Download(ctx, "art_1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if dl.Version.Filename != "report.md" || !bytes.Equal(dl.Data, payload) {
		t.Fatalf("unexpected download: %+v", dl)
	}

	ver, rc, err := client.Artifacts.DownloadStream(ctx, "art_1", &ArtifactDownloadOptions{Version: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	streamed, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if ver.SHA256 != testSHA256(payload) || !bytes.Equal(streamed, payload) {
		t.Fatalf("unexpected stream download: ver=%+v data=%q", ver, streamed)
	}

	hBad := &fakeArtifactHandler{
		downloadSHA:   "0000000000000000",
		downloadParts: [][]byte{[]byte("hello")},
	}
	badClient := artifactFixture(t, hBad)
	_, err = badClient.Artifacts.Download(ctx, "art_1", nil)
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
}
