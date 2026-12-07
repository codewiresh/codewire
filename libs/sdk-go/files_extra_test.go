package codewire

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	"github.com/codewiresh/codewire/libs/gen-go/codewire/v1/codewirev1connect"
)

type partUploadRecord struct {
	path     string
	data     []byte
	parts    int
	finished bool
}

type filesExtraHandler struct {
	codewirev1connect.UnimplementedFileServiceHandler
	mkdirCalls  []*codewirev1.MkdirRequest
	removeCalls []*codewirev1.RemoveRequest
	uploads     map[string]*partUploadRecord
}

func (h *filesExtraHandler) Mkdir(_ context.Context, req *connect.Request[codewirev1.MkdirRequest]) (*connect.Response[codewirev1.MkdirResponse], error) {
	h.mkdirCalls = append(h.mkdirCalls, req.Msg)
	return connect.NewResponse(&codewirev1.MkdirResponse{Path: req.Msg.GetPath()}), nil
}

func (h *filesExtraHandler) Remove(_ context.Context, req *connect.Request[codewirev1.RemoveRequest]) (*connect.Response[codewirev1.RemoveResponse], error) {
	h.removeCalls = append(h.removeCalls, req.Msg)
	return connect.NewResponse(&codewirev1.RemoveResponse{}), nil
}

func (h *filesExtraHandler) UploadFilePart(_ context.Context, stream *connect.ClientStream[codewirev1.UploadFilePartRequest]) (*connect.Response[codewirev1.UploadFilePartResponse], error) {
	var header *codewirev1.UploadFilePartHeader
	var chunkBytes []byte
	for stream.Receive() {
		switch p := stream.Msg().GetPayload().(type) {
		case *codewirev1.UploadFilePartRequest_Header:
			header = p.Header
		case *codewirev1.UploadFilePartRequest_Chunk:
			chunkBytes = append(chunkBytes, p.Chunk...)
		}
	}
	if err := stream.Err(); err != nil {
		return nil, err
	}
	if header == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("missing header"))
	}
	rec, ok := h.uploads[header.GetUploadId()]
	if !ok {
		rec = &partUploadRecord{path: header.GetPath()}
		h.uploads[header.GetUploadId()] = rec
	}
	if int64(len(rec.data)) != header.GetOffset() {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("offset mismatch"))
	}
	rec.data = append(rec.data, chunkBytes...)
	rec.parts++
	rec.finished = header.GetFinish()
	return connect.NewResponse(&codewirev1.UploadFilePartResponse{
		Path:     header.GetPath(),
		UploadId: header.GetUploadId(),
		Size:     int64(len(rec.data)),
		Finished: header.GetFinish(),
	}), nil
}

type opaqueReader struct {
	r io.Reader
}

func (o opaqueReader) Read(p []byte) (int, error) {
	return o.r.Read(p)
}

func TestFilesMkdirRemoveAndMultipartUpload(t *testing.T) {
	if UploadPartBytes != 64*1024*1024 {
		t.Fatalf("UploadPartBytes = %d, want 64 MiB", UploadPartBytes)
	}
	handler := &filesExtraHandler{uploads: make(map[string]*partUploadRecord)}
	mux := http.NewServeMux()
	mux.Handle(codewirev1connect.NewFileServiceHandler(handler))
	server := httptest.NewServer(mux)
	defer server.Close()

	client := New(
		"synthetic-test-key",
		WithBaseURL(server.URL),
		WithOrganizationID("org_test"),
	)
	files := newFiles(client, "org_test", "env_123")
	ctx := context.Background()

	// Mkdir default (parents=true) and explicit parents=false with mode
	created, err := files.Mkdir(ctx, "/tmp/nested/dir", &MkdirOptions{Mode: 0o750})
	if err != nil || created != "/tmp/nested/dir" {
		t.Fatalf("Mkdir default: created=%q err=%v", created, err)
	}
	noParents := false
	if _, err := files.Mkdir(ctx, "/tmp/leaf", &MkdirOptions{Parents: &noParents}); err != nil {
		t.Fatalf("Mkdir parents=false: %v", err)
	}
	if len(handler.mkdirCalls) != 2 || !handler.mkdirCalls[0].GetParents() || handler.mkdirCalls[0].GetMode() != 0o750 || handler.mkdirCalls[1].GetParents() {
		t.Fatalf("unexpected mkdir calls: %#v", handler.mkdirCalls)
	}

	// Remove with recursive+force and defaults
	if err := files.Remove(ctx, "/tmp/nested", &RemoveOptions{Recursive: true, Force: true}); err != nil {
		t.Fatalf("Remove recursive+force: %v", err)
	}
	if err := files.Remove(ctx, "/tmp/leaf", nil); err != nil {
		t.Fatalf("Remove default: %v", err)
	}
	if len(handler.removeCalls) != 2 || !handler.removeCalls[0].GetRecursive() || !handler.removeCalls[0].GetForce() || handler.removeCalls[1].GetRecursive() || handler.removeCalls[1].GetForce() {
		t.Fatalf("unexpected remove calls: %#v", handler.removeCalls)
	}

	// Transparent multi-part upload for known-size reader > partBytes
	files.partBytes = 1024
	payload := make([]byte, 2600)
	for i := range payload {
		payload[i] = byte((i*17 + 11) & 0xff)
	}
	if err := files.Upload(ctx, bytes.NewReader(payload), "/tmp/known-large.bin"); err != nil {
		t.Fatalf("Upload known-size multipart: %v", err)
	}
	if len(handler.uploads) != 1 {
		t.Fatalf("expected 1 upload id, got %d", len(handler.uploads))
	}
	for _, rec := range handler.uploads {
		if rec.path != "/tmp/known-large.bin" || rec.parts != 3 || !rec.finished || !bytes.Equal(rec.data, payload) {
			t.Fatalf("unexpected known-size upload record: path=%q parts=%d finished=%v len=%d", rec.path, rec.parts, rec.finished, len(rec.data))
		}
	}

	// Transparent multi-part upload for unknown-size reader
	handler.uploads = make(map[string]*partUploadRecord)
	if err := files.Upload(ctx, opaqueReader{r: bytes.NewReader(payload)}, "/tmp/stream-large.bin"); err != nil {
		t.Fatalf("Upload unknown-size multipart: %v", err)
	}
	if len(handler.uploads) != 1 {
		t.Fatalf("expected 1 upload id for stream, got %d", len(handler.uploads))
	}
	for _, rec := range handler.uploads {
		if rec.path != "/tmp/stream-large.bin" || !rec.finished || !bytes.Equal(rec.data, payload) {
			t.Fatalf("unexpected unknown-size upload record: path=%q parts=%d finished=%v len=%d", rec.path, rec.parts, rec.finished, len(rec.data))
		}
	}
}
