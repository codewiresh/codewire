package codewire

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
)

const fileUploadChunkSize = 512 * 1024

// UploadPartBytes is the maximum payload sent per UploadFile or UploadFilePart
// request (64 MiB), well below the 100 MiB public edge request body cap.
const UploadPartBytes int64 = 64 * 1024 * 1024

// fileNotFoundReason is the ErrorInfo reason the platform gives a missing
// file, as distinct from a missing organization or environment.
const fileNotFoundReason = "FILE_NOT_FOUND"

// MkdirOptions configures [Files.Mkdir].
type MkdirOptions struct {
	// Parents creates missing parent directories and succeeds if the directory
	// already exists when nil or true (`mkdir -p` semantics).
	Parents *bool
	// Mode sets POSIX permission bits (e.g. 0o755). Defaults to 0o755 when 0.
	Mode uint32
}

// RemoveOptions configures [Files.Remove].
type RemoveOptions struct {
	// Recursive removes directories and their contents without following symlinks.
	Recursive bool
	// Force succeeds when the path does not exist instead of returning 404.
	Force bool
}

// Files provides file operations on an environment through FileService.
type Files struct {
	client    *Client
	orgID     string
	envID     string
	partBytes int64
}

type downloadReadCloser struct {
	reader *io.PipeReader
	cancel context.CancelFunc
}

func (r *downloadReadCloser) Read(buffer []byte) (int, error) {
	return r.reader.Read(buffer)
}

func (r *downloadReadCloser) Close() error {
	r.cancel()
	return r.reader.Close()
}

func newFiles(client *Client, orgID, envID string) *Files {
	return &Files{client: client, orgID: orgID, envID: envID, partBytes: UploadPartBytes}
}

// Upload streams the given reader to the environment at remotePath. Payloads
// larger than 64 MiB (or streams of unknown length) are transparently uploaded
// in 64 MiB UploadFilePart requests without buffering the whole file in memory.
func (f *Files) Upload(ctx context.Context, src io.Reader, remotePath string) error {
	partBytes := f.partBytes
	if partBytes <= 0 {
		partBytes = UploadPartBytes
	}
	if size, ok := remainingReaderSize(src); ok && size <= partBytes {
		return f.uploadSingle(ctx, src, remotePath)
	}
	return f.uploadInParts(ctx, src, remotePath, partBytes)
}

func (f *Files) uploadSingle(ctx context.Context, src io.Reader, remotePath string) error {
	stream := f.client.files.UploadFile(ctx)
	if err := stream.Send(&codewirev1.UploadFileRequest{
		Payload: &codewirev1.UploadFileRequest_Header{Header: &codewirev1.UploadFileHeader{
			OrgId: f.orgID, EnvironmentId: f.envID, Path: remotePath,
		}},
	}); err != nil {
		return connectSDKError(err)
	}
	buffer := make([]byte, fileUploadChunkSize)
	for {
		read, err := src.Read(buffer)
		if read > 0 {
			chunk := append([]byte(nil), buffer[:read]...)
			if sendErr := stream.Send(&codewirev1.UploadFileRequest{
				Payload: &codewirev1.UploadFileRequest_Chunk{Chunk: chunk},
			}); sendErr != nil {
				return connectSDKError(sendErr)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("codewire: read file: %w", err)
		}
	}
	_, err := stream.CloseAndReceive()
	return connectSDKError(err)
}

func (f *Files) uploadInParts(ctx context.Context, src io.Reader, remotePath string, partBytes int64) error {
	uploadID, err := newUploadID()
	if err != nil {
		return fmt.Errorf("codewire: generate upload id: %w", err)
	}
	total, knownSize := remainingReaderSize(src)
	buffer := make([]byte, fileUploadChunkSize)
	var offset int64

	if knownSize {
		for {
			partLen := partBytes
			if remaining := total - offset; remaining < partLen {
				partLen = remaining
			}
			finish := offset+partLen >= total
			sent, sendErr := f.sendUploadPart(ctx, io.LimitReader(src, partLen), buffer, remotePath, uploadID, offset, finish)
			if sendErr != nil {
				return sendErr
			}
			offset += sent
			if finish {
				return nil
			}
		}
	}

	// Unknown-size stream: send non-finishing parts until EOF, then commit with
	// a zero-byte finishing part (which UploadFilePart supports).
	for {
		var peek [1]byte
		n, peekErr := src.Read(peek[:])
		if n == 0 && peekErr == io.EOF {
			_, finishErr := f.sendUploadPart(ctx, io.LimitReader(src, 0), buffer, remotePath, uploadID, offset, true)
			return finishErr
		}
		if peekErr != nil && peekErr != io.EOF {
			return fmt.Errorf("codewire: read file: %w", peekErr)
		}
		partReader := io.MultiReader(
			io.LimitReader(byteReader(peek[:n]), int64(n)),
			io.LimitReader(src, partBytes-int64(n)),
		)
		finish := peekErr == io.EOF
		sent, sendErr := f.sendUploadPart(ctx, partReader, buffer, remotePath, uploadID, offset, finish)
		if sendErr != nil {
			return sendErr
		}
		offset += sent
		if finish {
			return nil
		}
	}
}

type byteSliceReader struct {
	data []byte
}

func byteReader(b []byte) io.Reader {
	cp := append([]byte(nil), b...)
	return &byteSliceReader{data: cp}
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func (f *Files) sendUploadPart(
	ctx context.Context,
	partReader io.Reader,
	buffer []byte,
	remotePath, uploadID string,
	offset int64,
	finish bool,
) (int64, error) {
	stream := f.client.files.UploadFilePart(ctx)
	if err := stream.Send(&codewirev1.UploadFilePartRequest{
		Payload: &codewirev1.UploadFilePartRequest_Header{Header: &codewirev1.UploadFilePartHeader{
			OrgId:         f.orgID,
			EnvironmentId: f.envID,
			Path:          remotePath,
			UploadId:      uploadID,
			Offset:        offset,
			Finish:        finish,
		}},
	}); err != nil {
		return 0, connectSDKError(err)
	}
	var sent int64
	for {
		read, err := partReader.Read(buffer)
		if read > 0 {
			chunk := append([]byte(nil), buffer[:read]...)
			if sendErr := stream.Send(&codewirev1.UploadFilePartRequest{
				Payload: &codewirev1.UploadFilePartRequest_Chunk{Chunk: chunk},
			}); sendErr != nil {
				return 0, connectSDKError(sendErr)
			}
			sent += int64(read)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("codewire: read file: %w", err)
		}
	}
	resp, err := stream.CloseAndReceive()
	if err != nil {
		return 0, connectSDKError(err)
	}
	expected := offset + sent
	if resp.Msg.GetSize() != expected {
		return 0, fmt.Errorf("codewire: upload part ended with %d bytes held; expected %d", resp.Msg.GetSize(), expected)
	}
	if finish && !resp.Msg.GetFinished() {
		return 0, errors.New("codewire: server did not publish file after final upload part")
	}
	return sent, nil
}

func newUploadID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func remainingReaderSize(src io.Reader) (int64, bool) {
	type lenner interface{ Len() int }
	if l, ok := src.(lenner); ok {
		return int64(l.Len()), true
	}
	if seeker, ok := src.(io.Seeker); ok {
		pos, err := seeker.Seek(0, io.SeekCurrent)
		if err == nil {
			end, endErr := seeker.Seek(0, io.SeekEnd)
			if endErr == nil {
				if _, restoreErr := seeker.Seek(pos, io.SeekStart); restoreErr == nil {
					if end >= pos {
						return end - pos, true
					}
					return 0, true
				}
			}
		}
	}
	return 0, false
}

// Mkdir creates a directory at remotePath. When opts is nil or opts.Parents is
// nil/true, missing parent directories are created and an existing directory
// succeeds idempotently.
func (f *Files) Mkdir(ctx context.Context, remotePath string, opts *MkdirOptions) (string, error) {
	parents := true
	var mode uint32
	if opts != nil {
		if opts.Parents != nil {
			parents = *opts.Parents
		}
		mode = opts.Mode
	}
	response, err := f.client.files.Mkdir(ctx, connect.NewRequest(&codewirev1.MkdirRequest{
		OrgId:         f.orgID,
		EnvironmentId: f.envID,
		Path:          remotePath,
		Parents:       parents,
		Mode:          mode,
	}))
	if err != nil {
		return "", connectSDKError(err)
	}
	return response.Msg.GetPath(), nil
}

// Remove deletes a file, symlink, or directory at remotePath.
func (f *Files) Remove(ctx context.Context, remotePath string, opts *RemoveOptions) error {
	var recursive, force bool
	if opts != nil {
		recursive = opts.Recursive
		force = opts.Force
	}
	_, err := f.client.files.Remove(ctx, connect.NewRequest(&codewirev1.RemoveRequest{
		OrgId:         f.orgID,
		EnvironmentId: f.envID,
		Path:          remotePath,
		Recursive:     recursive,
		Force:         force,
	}))
	return connectSDKError(err)
}

// Download retrieves a file from the single FileService DownloadFile RPC.
func (f *Files) Download(ctx context.Context, remotePath string) (io.ReadCloser, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	stream, err := f.client.files.DownloadFile(streamCtx, connect.NewRequest(&codewirev1.DownloadFileRequest{
		OrgId: f.orgID, EnvironmentId: f.envID, Path: remotePath,
	}))
	if err != nil {
		cancel()
		return nil, connectSDKError(err)
	}
	reader, writer := io.Pipe()
	go func() {
		defer cancel()
		for stream.Receive() {
			if _, err := writer.Write(stream.Msg().GetChunk()); err != nil {
				_ = writer.CloseWithError(err)
				return
			}
		}
		if err := stream.Err(); err != nil {
			_ = writer.CloseWithError(connectSDKError(err))
			return
		}
		_ = writer.Close()
	}()
	return &downloadReadCloser{reader: reader, cancel: cancel}, nil
}

// List returns directory entries at dirPath (or the workspace root if nil).
func (f *Files) List(ctx context.Context, dirPath *string) ([]FileEntry, error) {
	req := &codewirev1.ListFilesRequest{
		OrgId: f.orgID, EnvironmentId: f.envID, Path: valueOrEmpty(dirPath),
	}
	var entries []FileEntry
	for {
		response, err := f.client.files.ListFiles(ctx, connect.NewRequest(req))
		if err != nil {
			return nil, connectSDKError(err)
		}
		for _, entry := range response.Msg.GetEntries() {
			converted, err := fromProtoFileEntry(entry)
			if err != nil {
				return nil, err
			}
			entries = append(entries, converted)
		}
		req.PageToken = response.Msg.GetNextPageToken()
		if req.PageToken == "" {
			return entries, nil
		}
	}
}

// Stat returns the entry [Files.List] shows for remotePath, without listing
// its folder; a final symlink is described as itself. A missing path is an
// [*Error] with StatusCode 404.
func (f *Files) Stat(ctx context.Context, remotePath string) (FileEntry, error) {
	response, err := f.client.files.StatFile(ctx, connect.NewRequest(&codewirev1.StatFileRequest{
		OrgId: f.orgID, EnvironmentId: f.envID, Path: remotePath,
	}))
	if err != nil {
		return FileEntry{}, connectSDKError(err)
	}
	return fromProtoFileEntry(response.Msg.GetEntry())
}

// Exists reports whether remotePath exists. Only a missing file (404 with
// reason FILE_NOT_FOUND) is false; any other failure, such as an unknown
// organization, is returned as the error.
func (f *Files) Exists(ctx context.Context, remotePath string) (bool, error) {
	_, err := f.Stat(ctx, remotePath)
	var sdkError *Error
	if errors.As(err, &sdkError) && sdkError.StatusCode == http.StatusNotFound && sdkError.Reason == fileNotFoundReason {
		return false, nil
	}
	return err == nil, err
}

// WriteMany writes every file in one call, at most 1,000 files and 16 MiB in
// all, each as [Files.Upload] writes one: missing parent folders are made,
// the mode is 0644 and an existing file is replaced. No file is put in place
// until every file is staged. It returns each file's path and size in the
// order given. A request that breaks a rule is refused whole, as an [*Error]
// with StatusCode 400; the SDK does not split a larger batch.
func (f *Files) WriteMany(ctx context.Context, files []FileWrite) ([]WrittenFile, error) {
	if err := ensureWriteManyConverterCoverage(); err != nil {
		return nil, err
	}
	request := &codewirev1.WriteFilesRequest{OrgId: f.orgID, EnvironmentId: f.envID}
	for _, file := range files {
		request.Files = append(request.Files, &codewirev1.WriteFile{Path: file.Path, Content: file.Content})
	}
	response, err := f.client.files.WriteFiles(ctx, connect.NewRequest(request))
	if err != nil {
		return nil, connectSDKError(err)
	}
	written := make([]WrittenFile, 0, len(response.Msg.GetFiles()))
	for _, file := range response.Msg.GetFiles() {
		written = append(written, WrittenFile{Path: file.GetPath(), Size: file.GetSize()})
	}
	return written, nil
}
