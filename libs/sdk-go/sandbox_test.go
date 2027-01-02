package codewire_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	codewirev1connect "github.com/codewiresh/codewire/libs/gen-go/codewire/v1/codewirev1connect"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	codewire "codewire.sh/sdk-go"
)

type sandboxEnvHandler struct {
	codewirev1connect.UnimplementedEnvironmentServiceHandler
	create        func(context.Context, *connect.Request[codewirev1.CreateEnvironmentRequest]) (*connect.Response[codewirev1.CreateEnvironmentResponse], error)
	createAndExec func(context.Context, *connect.Request[codewirev1.CreateAndExecRequest]) (*connect.Response[codewirev1.CreateAndExecResponse], error)
	get           func(context.Context, *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error)
	list         func(context.Context, *connect.Request[codewirev1.ListEnvironmentsRequest]) (*connect.Response[codewirev1.ListEnvironmentsResponse], error)
	start        func(context.Context, *connect.Request[codewirev1.StartEnvironmentRequest]) (*connect.Response[codewirev1.StartEnvironmentResponse], error)
	stop         func(context.Context, *connect.Request[codewirev1.StopEnvironmentRequest]) (*connect.Response[codewirev1.StopEnvironmentResponse], error)
	delete       func(context.Context, *connect.Request[codewirev1.DeleteEnvironmentRequest]) (*connect.Response[codewirev1.DeleteEnvironmentResponse], error)
	extendTTL    func(context.Context, *connect.Request[codewirev1.ExtendEnvironmentTtlRequest]) (*connect.Response[codewirev1.ExtendEnvironmentTtlResponse], error)
	updateLabels func(context.Context, *connect.Request[codewirev1.UpdateEnvironmentLabelsRequest]) (*connect.Response[codewirev1.UpdateEnvironmentLabelsResponse], error)
}

func (h sandboxEnvHandler) CreateEnvironment(ctx context.Context, req *connect.Request[codewirev1.CreateEnvironmentRequest]) (*connect.Response[codewirev1.CreateEnvironmentResponse], error) {
	if h.create != nil {
		return h.create(ctx, req)
	}
	return h.UnimplementedEnvironmentServiceHandler.CreateEnvironment(ctx, req)
}
func (h sandboxEnvHandler) CreateAndExec(ctx context.Context, req *connect.Request[codewirev1.CreateAndExecRequest]) (*connect.Response[codewirev1.CreateAndExecResponse], error) {
	if h.createAndExec != nil {
		return h.createAndExec(ctx, req)
	}
	return h.UnimplementedEnvironmentServiceHandler.CreateAndExec(ctx, req)
}
func (h sandboxEnvHandler) GetEnvironment(ctx context.Context, req *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
	if h.get != nil {
		return h.get(ctx, req)
	}
	return h.UnimplementedEnvironmentServiceHandler.GetEnvironment(ctx, req)
}
func (h sandboxEnvHandler) ListEnvironments(ctx context.Context, req *connect.Request[codewirev1.ListEnvironmentsRequest]) (*connect.Response[codewirev1.ListEnvironmentsResponse], error) {
	if h.list != nil {
		return h.list(ctx, req)
	}
	return h.UnimplementedEnvironmentServiceHandler.ListEnvironments(ctx, req)
}
func (h sandboxEnvHandler) StartEnvironment(ctx context.Context, req *connect.Request[codewirev1.StartEnvironmentRequest]) (*connect.Response[codewirev1.StartEnvironmentResponse], error) {
	if h.start != nil {
		return h.start(ctx, req)
	}
	return h.UnimplementedEnvironmentServiceHandler.StartEnvironment(ctx, req)
}
func (h sandboxEnvHandler) StopEnvironment(ctx context.Context, req *connect.Request[codewirev1.StopEnvironmentRequest]) (*connect.Response[codewirev1.StopEnvironmentResponse], error) {
	if h.stop != nil {
		return h.stop(ctx, req)
	}
	return h.UnimplementedEnvironmentServiceHandler.StopEnvironment(ctx, req)
}
func (h sandboxEnvHandler) DeleteEnvironment(ctx context.Context, req *connect.Request[codewirev1.DeleteEnvironmentRequest]) (*connect.Response[codewirev1.DeleteEnvironmentResponse], error) {
	if h.delete != nil {
		return h.delete(ctx, req)
	}
	return h.UnimplementedEnvironmentServiceHandler.DeleteEnvironment(ctx, req)
}
func (h sandboxEnvHandler) ExtendEnvironmentTtl(ctx context.Context, req *connect.Request[codewirev1.ExtendEnvironmentTtlRequest]) (*connect.Response[codewirev1.ExtendEnvironmentTtlResponse], error) {
	if h.extendTTL != nil {
		return h.extendTTL(ctx, req)
	}
	return h.UnimplementedEnvironmentServiceHandler.ExtendEnvironmentTtl(ctx, req)
}
func (h sandboxEnvHandler) UpdateEnvironmentLabels(ctx context.Context, req *connect.Request[codewirev1.UpdateEnvironmentLabelsRequest]) (*connect.Response[codewirev1.UpdateEnvironmentLabelsResponse], error) {
	if h.updateLabels != nil {
		return h.updateLabels(ctx, req)
	}
	return h.UnimplementedEnvironmentServiceHandler.UpdateEnvironmentLabels(ctx, req)
}

type sandboxExecHandler struct {
	codewirev1connect.UnimplementedExecServiceHandler
	exec       func(context.Context, *connect.Request[codewirev1.ExecRequest]) (*connect.Response[codewirev1.ExecResponse], error)
	streamExec func(context.Context, *connect.Request[codewirev1.StreamExecRequest], *connect.ServerStream[codewirev1.StreamExecResponse]) error
	run        func(context.Context, *connect.BidiStream[codewirev1.RunRequest, codewirev1.RunResponse]) error
}

func (h sandboxExecHandler) Exec(ctx context.Context, req *connect.Request[codewirev1.ExecRequest]) (*connect.Response[codewirev1.ExecResponse], error) {
	if h.exec != nil {
		return h.exec(ctx, req)
	}
	return h.UnimplementedExecServiceHandler.Exec(ctx, req)
}
func (h sandboxExecHandler) StreamExec(ctx context.Context, req *connect.Request[codewirev1.StreamExecRequest], stream *connect.ServerStream[codewirev1.StreamExecResponse]) error {
	if h.streamExec != nil {
		return h.streamExec(ctx, req, stream)
	}
	return h.UnimplementedExecServiceHandler.StreamExec(ctx, req, stream)
}
func (h sandboxExecHandler) Run(ctx context.Context, stream *connect.BidiStream[codewirev1.RunRequest, codewirev1.RunResponse]) error {
	if h.run != nil {
		return h.run(ctx, stream)
	}
	return h.UnimplementedExecServiceHandler.Run(ctx, stream)
}

type sandboxSessionHandler struct {
	codewirev1connect.UnimplementedEnvironmentSessionServiceHandler
	launch func(context.Context, *connect.Request[codewirev1.LaunchSessionRequest]) (*connect.Response[codewirev1.LaunchSessionResponse], error)
	list   func(context.Context, *connect.Request[codewirev1.ListSessionsRequest]) (*connect.Response[codewirev1.ListSessionsResponse], error)
	get    func(context.Context, *connect.Request[codewirev1.GetSessionRequest]) (*connect.Response[codewirev1.GetSessionResponse], error)
	stop   func(context.Context, *connect.Request[codewirev1.StopSessionRequest]) (*connect.Response[codewirev1.StopSessionResponse], error)
	input  func(context.Context, *connect.Request[codewirev1.SendSessionInputRequest]) (*connect.Response[codewirev1.SendSessionInputResponse], error)
	output func(context.Context, *connect.Request[codewirev1.ReadSessionOutputRequest]) (*connect.Response[codewirev1.ReadSessionOutputResponse], error)
}

func (h sandboxSessionHandler) LaunchSession(ctx context.Context, req *connect.Request[codewirev1.LaunchSessionRequest]) (*connect.Response[codewirev1.LaunchSessionResponse], error) {
	if h.launch != nil {
		return h.launch(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.LaunchSession(ctx, req)
}
func (h sandboxSessionHandler) ListSessions(ctx context.Context, req *connect.Request[codewirev1.ListSessionsRequest]) (*connect.Response[codewirev1.ListSessionsResponse], error) {
	if h.list != nil {
		return h.list(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.ListSessions(ctx, req)
}
func (h sandboxSessionHandler) GetSession(ctx context.Context, req *connect.Request[codewirev1.GetSessionRequest]) (*connect.Response[codewirev1.GetSessionResponse], error) {
	if h.get != nil {
		return h.get(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.GetSession(ctx, req)
}
func (h sandboxSessionHandler) StopSession(ctx context.Context, req *connect.Request[codewirev1.StopSessionRequest]) (*connect.Response[codewirev1.StopSessionResponse], error) {
	if h.stop != nil {
		return h.stop(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.StopSession(ctx, req)
}
func (h sandboxSessionHandler) SendSessionInput(ctx context.Context, req *connect.Request[codewirev1.SendSessionInputRequest]) (*connect.Response[codewirev1.SendSessionInputResponse], error) {
	if h.input != nil {
		return h.input(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.SendSessionInput(ctx, req)
}
func (h sandboxSessionHandler) ReadSessionOutput(ctx context.Context, req *connect.Request[codewirev1.ReadSessionOutputRequest]) (*connect.Response[codewirev1.ReadSessionOutputResponse], error) {
	if h.output != nil {
		return h.output(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.ReadSessionOutput(ctx, req)
}

type sandboxSnapshotHandler struct {
	codewirev1connect.UnimplementedSnapshotServiceHandler
	create func(context.Context, *connect.Request[codewirev1.CreateSnapshotRequest]) (*connect.Response[codewirev1.CreateSnapshotResponse], error)
}

func (h sandboxSnapshotHandler) CreateSnapshot(ctx context.Context, req *connect.Request[codewirev1.CreateSnapshotRequest]) (*connect.Response[codewirev1.CreateSnapshotResponse], error) {
	if h.create != nil {
		return h.create(ctx, req)
	}
	return h.UnimplementedSnapshotServiceHandler.CreateSnapshot(ctx, req)
}

type sandboxFileHandler struct {
	codewirev1connect.UnimplementedFileServiceHandler
	upload   func(context.Context, *connect.ClientStream[codewirev1.UploadFileRequest]) (*connect.Response[codewirev1.UploadFileResponse], error)
	download func(context.Context, *connect.Request[codewirev1.DownloadFileRequest], *connect.ServerStream[codewirev1.DownloadFileResponse]) error
	list     func(context.Context, *connect.Request[codewirev1.ListFilesRequest]) (*connect.Response[codewirev1.ListFilesResponse], error)
	stat     func(context.Context, *connect.Request[codewirev1.StatFileRequest]) (*connect.Response[codewirev1.StatFileResponse], error)
	write    func(context.Context, *connect.Request[codewirev1.WriteFilesRequest]) (*connect.Response[codewirev1.WriteFilesResponse], error)
	mkdir    func(context.Context, *connect.Request[codewirev1.MkdirRequest]) (*connect.Response[codewirev1.MkdirResponse], error)
	remove   func(context.Context, *connect.Request[codewirev1.RemoveRequest]) (*connect.Response[codewirev1.RemoveResponse], error)
}

func (h sandboxFileHandler) Mkdir(ctx context.Context, req *connect.Request[codewirev1.MkdirRequest]) (*connect.Response[codewirev1.MkdirResponse], error) {
	if h.mkdir != nil {
		return h.mkdir(ctx, req)
	}
	return h.UnimplementedFileServiceHandler.Mkdir(ctx, req)
}
func (h sandboxFileHandler) Remove(ctx context.Context, req *connect.Request[codewirev1.RemoveRequest]) (*connect.Response[codewirev1.RemoveResponse], error) {
	if h.remove != nil {
		return h.remove(ctx, req)
	}
	return h.UnimplementedFileServiceHandler.Remove(ctx, req)
}

func (h sandboxFileHandler) UploadFile(ctx context.Context, stream *connect.ClientStream[codewirev1.UploadFileRequest]) (*connect.Response[codewirev1.UploadFileResponse], error) {
	if h.upload != nil {
		return h.upload(ctx, stream)
	}
	return h.UnimplementedFileServiceHandler.UploadFile(ctx, stream)
}
func (h sandboxFileHandler) DownloadFile(ctx context.Context, req *connect.Request[codewirev1.DownloadFileRequest], stream *connect.ServerStream[codewirev1.DownloadFileResponse]) error {
	if h.download != nil {
		return h.download(ctx, req, stream)
	}
	return h.UnimplementedFileServiceHandler.DownloadFile(ctx, req, stream)
}
func (h sandboxFileHandler) ListFiles(ctx context.Context, req *connect.Request[codewirev1.ListFilesRequest]) (*connect.Response[codewirev1.ListFilesResponse], error) {
	if h.list != nil {
		return h.list(ctx, req)
	}
	return h.UnimplementedFileServiceHandler.ListFiles(ctx, req)
}
func (h sandboxFileHandler) StatFile(ctx context.Context, req *connect.Request[codewirev1.StatFileRequest]) (*connect.Response[codewirev1.StatFileResponse], error) {
	if h.stat != nil {
		return h.stat(ctx, req)
	}
	return h.UnimplementedFileServiceHandler.StatFile(ctx, req)
}
func (h sandboxFileHandler) WriteFiles(ctx context.Context, req *connect.Request[codewirev1.WriteFilesRequest]) (*connect.Response[codewirev1.WriteFilesResponse], error) {
	if h.write != nil {
		return h.write(ctx, req)
	}
	return h.UnimplementedFileServiceHandler.WriteFiles(ctx, req)
}

type sandboxPortHandler struct {
	codewirev1connect.UnimplementedPortServiceHandler
	list   func(context.Context, *connect.Request[codewirev1.ListPortsRequest]) (*connect.Response[codewirev1.ListPortsResponse], error)
	create func(context.Context, *connect.Request[codewirev1.CreatePortRequest]) (*connect.Response[codewirev1.CreatePortResponse], error)
	delete func(context.Context, *connect.Request[codewirev1.DeletePortRequest]) (*connect.Response[codewirev1.DeletePortResponse], error)
}

func (h sandboxPortHandler) ListPorts(ctx context.Context, req *connect.Request[codewirev1.ListPortsRequest]) (*connect.Response[codewirev1.ListPortsResponse], error) {
	if h.list != nil {
		return h.list(ctx, req)
	}
	return h.UnimplementedPortServiceHandler.ListPorts(ctx, req)
}
func (h sandboxPortHandler) CreatePort(ctx context.Context, req *connect.Request[codewirev1.CreatePortRequest]) (*connect.Response[codewirev1.CreatePortResponse], error) {
	if h.create != nil {
		return h.create(ctx, req)
	}
	return h.UnimplementedPortServiceHandler.CreatePort(ctx, req)
}
func (h sandboxPortHandler) DeletePort(ctx context.Context, req *connect.Request[codewirev1.DeletePortRequest]) (*connect.Response[codewirev1.DeletePortResponse], error) {
	if h.delete != nil {
		return h.delete(ctx, req)
	}
	return h.UnimplementedPortServiceHandler.DeletePort(ctx, req)
}

func protoEnv(id string, state codewirev1.EnvironmentState, labels map[string]string) *codewirev1.Environment {
	now := timestamppb.New(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	return &codewirev1.Environment{
		Id:             id,
		OrgId:          "org_test",
		Name:           "sb-demo",
		State:          state,
		DesiredState:   codewirev1.DesiredState_DESIRED_STATE_STARTED,
		Type:           "standard",
		IsolationTier:  codewirev1.IsolationTier_ISOLATION_TIER_STANDARD,
		Visibility:     codewirev1.EnvironmentVisibility_ENVIRONMENT_VISIBILITY_PRIVATE,
		CreatedBy:      "user_1",
		CreatedAt:      now,
		StateChangedAt: now,
		CpuMillicores:  2000,
		MemoryMb:       2048,
		DiskGb:         20,
		Labels:         labels,
	}
}

func newSandboxTestServer(t *testing.T, register func(*http.ServeMux)) (*codewire.Client, *httptest.Server) {
	t.Helper()
	mux := http.NewServeMux()
	register(mux)
	server := httptest.NewUnstartedServer(mux)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	client := codewire.New("cw_test_key",
		codewire.WithAPIURL(server.URL),
		codewire.WithOrganizationID("org_test"),
		codewire.WithHTTPClient(server.Client()),
	)
	return client, server
}

func errorInfoDetail(t *testing.T, reason, requestID string) *connect.ErrorDetail {
	t.Helper()
	var msg []byte
	if reason != "" {
		msg = protowire.AppendTag(msg, 1, protowire.BytesType)
		msg = protowire.AppendString(msg, reason)
	}
	if requestID != "" {
		var entry []byte
		entry = protowire.AppendTag(entry, 1, protowire.BytesType)
		entry = protowire.AppendString(entry, "request_id")
		entry = protowire.AppendTag(entry, 2, protowire.BytesType)
		entry = protowire.AppendString(entry, requestID)
		msg = protowire.AppendTag(msg, 3, protowire.BytesType)
		msg = protowire.AppendBytes(msg, entry)
	}
	detail, err := connect.NewErrorDetail(&anypb.Any{
		TypeUrl: "type.googleapis.com/google.rpc.ErrorInfo",
		Value:   msg,
	})
	if err != nil {
		t.Fatalf("error detail: %v", err)
	}
	return detail
}

func TestSandboxTypedErrors(t *testing.T) {
	client, _ := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, req *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				switch req.Msg.GetEnvironmentId() {
				case "missing":
					err := connect.NewError(connect.CodeNotFound, errors.New("sandbox missing"))
					err.AddDetail(errorInfoDetail(t, "ENVIRONMENT_NOT_FOUND", "req-404"))
					return nil, err
				case "denied":
					err := connect.NewError(connect.CodePermissionDenied, errors.New("forbidden"))
					err.AddDetail(errorInfoDetail(t, "FORBIDDEN", "req-403"))
					return nil, err
				case "slow":
					err := connect.NewError(connect.CodeDeadlineExceeded, errors.New("timed out"))
					err.AddDetail(errorInfoDetail(t, "TIMEOUT", "req-504"))
					return nil, err
				default:
					return nil, connect.NewError(connect.CodeInternal, errors.New("boom"))
				}
			},
		}))
	})

	ctx := context.Background()

	_, err := client.Sandboxes.Get(ctx, "missing")
	var notFound *codewire.NotFoundError
	var apiErr *codewire.Error
	if !errors.As(err, &notFound) || !errors.As(err, &apiErr) {
		t.Fatalf("expected NotFoundError and *Error, got %T (%v)", err, err)
	}
	if notFound.StatusCode != 404 || notFound.RequestID != "req-404" || notFound.Reason != "ENVIRONMENT_NOT_FOUND" {
		t.Fatalf("unexpected NotFoundError fields: %+v", notFound)
	}

	_, err = client.Sandboxes.Get(ctx, "denied")
	var permErr *codewire.PermissionDeniedError
	apiErr = nil
	if !errors.As(err, &permErr) || !errors.As(err, &apiErr) {
		t.Fatalf("expected PermissionDeniedError and *Error, got %T (%v)", err, err)
	}
	if permErr.StatusCode != 403 || permErr.RequestID != "req-403" {
		t.Fatalf("unexpected PermissionDeniedError fields: %+v", permErr)
	}

	_, err = client.Sandboxes.Get(ctx, "slow")
	var timeoutErr *codewire.TimeoutError
	apiErr = nil
	if !errors.As(err, &timeoutErr) || !errors.As(err, &apiErr) {
		t.Fatalf("expected TimeoutError and *Error, got %T (%v)", err, err)
	}
	if timeoutErr.StatusCode != 504 || timeoutErr.RequestID != "req-504" {
		t.Fatalf("unexpected TimeoutError fields: %+v", timeoutErr)
	}
}

func TestSandboxCreateSkipsWaitWhenAlreadyRunning(t *testing.T) {
	var getCalls atomic.Int32
	client, _ := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			create: func(_ context.Context, req *connect.Request[codewirev1.CreateEnvironmentRequest]) (*connect.Response[codewirev1.CreateEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.CreateEnvironmentResponse{
					Environment: protoEnv("sb_instant", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, req.Msg.GetLabels()),
				}), nil
			},
			get: func(_ context.Context, req *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				getCalls.Add(1)
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv(req.Msg.GetEnvironmentId(), codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
	})

	sb, err := client.Sandboxes.Create(context.Background(), codewire.SandboxCreateOptions{
		Image: "workspace",
	})
	if err != nil {
		t.Fatalf("Sandboxes.Create: %v", err)
	}
	if sb.State() != "running" {
		t.Fatalf("state = %q, want running", sb.State())
	}
	if got := getCalls.Load(); got != 0 {
		t.Fatalf("GetEnvironment called %d times for already-running create, want 0", got)
	}
}

func TestSandboxCreateLifecycleAndSnapshot(t *testing.T) {
	var createdReq *codewirev1.CreateEnvironmentRequest
	var getCalls atomic.Int32
	var extendedSeconds atomic.Int32
	var started, stopped, deleted atomic.Bool
	var snapshotName atomic.Value

	client, server := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			create: func(_ context.Context, req *connect.Request[codewirev1.CreateEnvironmentRequest]) (*connect.Response[codewirev1.CreateEnvironmentResponse], error) {
				createdReq = req.Msg
				return connect.NewResponse(&codewirev1.CreateEnvironmentResponse{
					Environment: protoEnv("sb_1", codewirev1.EnvironmentState_ENVIRONMENT_STATE_STARTING, req.Msg.GetLabels()),
				}), nil
			},
			get: func(_ context.Context, req *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				call := getCalls.Add(1)
				state := codewirev1.EnvironmentState_ENVIRONMENT_STATE_STARTING
				if call >= 2 {
					state = codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING
				}
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment:  protoEnv(req.Msg.GetEnvironmentId(), state, map[string]string{"env": "dev"}),
					PollInterval: durationpb.New(5 * time.Millisecond),
				}), nil
			},
			list: func(_ context.Context, req *connect.Request[codewirev1.ListEnvironmentsRequest]) (*connect.Response[codewirev1.ListEnvironmentsResponse], error) {
				if req.Msg.GetLabels()["env"] != "dev" {
					t.Errorf("expected label filter env=dev, got %v", req.Msg.GetLabels())
				}
				return connect.NewResponse(&codewirev1.ListEnvironmentsResponse{
					Environments: []*codewirev1.Environment{
						protoEnv("sb_1", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, map[string]string{"env": "dev"}),
					},
				}), nil
			},
			start: func(_ context.Context, _ *connect.Request[codewirev1.StartEnvironmentRequest]) (*connect.Response[codewirev1.StartEnvironmentResponse], error) {
				started.Store(true)
				return connect.NewResponse(&codewirev1.StartEnvironmentResponse{}), nil
			},
			stop: func(_ context.Context, _ *connect.Request[codewirev1.StopEnvironmentRequest]) (*connect.Response[codewirev1.StopEnvironmentResponse], error) {
				stopped.Store(true)
				return connect.NewResponse(&codewirev1.StopEnvironmentResponse{}), nil
			},
			delete: func(_ context.Context, _ *connect.Request[codewirev1.DeleteEnvironmentRequest]) (*connect.Response[codewirev1.DeleteEnvironmentResponse], error) {
				deleted.Store(true)
				return connect.NewResponse(&codewirev1.DeleteEnvironmentResponse{}), nil
			},
			extendTTL: func(_ context.Context, req *connect.Request[codewirev1.ExtendEnvironmentTtlRequest]) (*connect.Response[codewirev1.ExtendEnvironmentTtlResponse], error) {
				extendedSeconds.Store(req.Msg.GetAdditionalSeconds())
				return connect.NewResponse(&codewirev1.ExtendEnvironmentTtlResponse{}), nil
			},
			updateLabels: func(_ context.Context, req *connect.Request[codewirev1.UpdateEnvironmentLabelsRequest]) (*connect.Response[codewirev1.UpdateEnvironmentLabelsResponse], error) {
				return connect.NewResponse(&codewirev1.UpdateEnvironmentLabelsResponse{
					Labels: map[string]string{"env": "staging"},
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewSnapshotServiceHandler(sandboxSnapshotHandler{
			create: func(_ context.Context, req *connect.Request[codewirev1.CreateSnapshotRequest]) (*connect.Response[codewirev1.CreateSnapshotResponse], error) {
				snapshotName.Store(req.Msg.GetName())
				size := int64(1024 * 1024)
				return connect.NewResponse(&codewirev1.CreateSnapshotResponse{
					Snapshot: &codewirev1.Snapshot{
						Id:                  "snap_1",
						OrgId:               req.Msg.GetOrgId(),
						Name:                req.Msg.GetName(),
						SourceEnvironmentId: req.Msg.GetEnvironmentId(),
						State:               codewirev1.SnapshotState_SNAPSHOT_STATE_READY,
						SizeBytes:           &size,
						HasLiveCheckpoint:   true,
						LiveCheckpoint: &codewirev1.SnapshotLiveCheckpoint{
							MemoryBytes:                  512 * 1024 * 1024,
							VcpuCount:                    2,
							MemoryMib:                    4096,
							DiskGib:                      60,
							RestorableLive:               true,
							LiveRestoreUnavailableReason: "",
						},
					},
				}), nil
			},
		}))
	})

	ctx := context.Background()
	cpu := 1.5
	mem := uint64(4096)
	disk := uint64(30)
	ttl := int64(600)

	sb, err := client.Sandboxes.Create(ctx, codewire.SandboxCreateOptions{
		Image:         "python:3.12-slim",
		Name:          "demo",
		Env:           map[string]string{"FOO": "bar"},
		Timeout:       &ttl,
		Resources:     &codewire.SandboxResources{CPU: &cpu, MemoryMB: &mem, DiskGB: &disk},
		Labels:        map[string]string{"env": "dev"},
		NetworkPolicy: "restricted",
		Snapshot:      "snap_base",
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sb.ID() != "sb_1" || sb.State() != "running" || sb.OrgID() != "org_test" || sb.Name() != "sb-demo" {
		t.Fatalf("unexpected sandbox state: id=%s state=%s org=%s name=%s", sb.ID(), sb.State(), sb.OrgID(), sb.Name())
	}
	if createdReq.GetProjectSpec().GetImage() != "python:3.12-slim" ||
		createdReq.GetProjectSpec().GetWorkingDirectory() != "/workspace" ||
		createdReq.GetProjectSpec().GetResources().GetCpuMillicores() != 1500 ||
		createdReq.GetProjectSpec().GetResources().GetMemoryMib() != 4096 ||
		createdReq.GetProjectSpec().GetResources().GetDiskGib() != 30 ||
		createdReq.GetTtlSeconds() != 600 ||
		createdReq.GetNetworkPolicy() != "restricted" ||
		createdReq.GetSourceSnapshotId() != "snap_base" {
		t.Fatalf("unexpected create request: %+v", createdReq)
	}
	if getCalls.Load() < 2 {
		t.Fatalf("expected wait-for-ready to poll at least twice, got %d", getCalls.Load())
	}

	// Package-level ListSandboxes & GetSandbox
	listed, err := codewire.ListSandboxes(ctx, &codewire.SandboxListOptions{
		Labels: map[string]string{"env": "dev"},
	}, codewire.WithAPIKey("cw_test_key"), codewire.WithAPIURL(server.URL), codewire.WithOrganizationID("org_test"), codewire.WithHTTPClient(server.Client()))
	if err != nil || len(listed) != 1 || listed[0].ID() != "sb_1" {
		t.Fatalf("ListSandboxes: err=%v len=%d", err, len(listed))
	}

	// SetTimeout, Snapshot, Refresh, UpdateLabels, Stop, Start, Delete
	if err := sb.SetTimeout(ctx, 300); err != nil {
		t.Fatalf("SetTimeout: %v", err)
	}
	if extendedSeconds.Load() != 300 {
		t.Fatalf("expected 300s TTL extension, got %d", extendedSeconds.Load())
	}
	if err := sb.SetTimeout(ctx, 0); err == nil {
		t.Fatal("expected error for non-positive SetTimeout")
	}

	snap, err := sb.Snapshot(ctx, "")
	if err != nil || snap.ID != "snap_1" || snap.State != codewire.SandboxSnapshotStateReady || !strings.HasPrefix(snap.Name, "snap-") {
		t.Fatalf("Snapshot: err=%v snap=%+v", err, snap)
	}
	if !snap.HasLiveCheckpoint || snap.LiveCheckpoint == nil ||
		snap.LiveCheckpoint.MemoryBytes != 512*1024*1024 ||
		snap.LiveCheckpoint.VcpuCount != 2 ||
		snap.LiveCheckpoint.MemoryMiB != 4096 ||
		snap.LiveCheckpoint.DiskGiB != 60 ||
		!snap.LiveCheckpoint.RestorableLive ||
		snap.LiveCheckpoint.LiveRestoreUnavailableReason != "" {
		t.Fatalf("Snapshot live checkpoint metadata mismatch: %+v", snap)
	}
	if gotName, _ := snapshotName.Load().(string); !strings.HasPrefix(gotName, "snap-") {
		t.Fatalf("expected generated snap-* name, got %q", gotName)
	}

	labels, err := sb.UpdateLabels(ctx, codewire.UpdateEnvironmentLabelsBody{Set: map[string]string{"env": "staging"}})
	if err != nil || labels["env"] != "staging" || sb.Labels()["env"] != "staging" {
		t.Fatalf("UpdateLabels: err=%v labels=%v cached=%v", err, labels, sb.Labels())
	}
	if err := sb.Refresh(ctx); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if err := sb.Stop(ctx); err != nil || !stopped.Load() {
		t.Fatalf("Stop: err=%v stopped=%v", err, stopped.Load())
	}
	if err := sb.Start(ctx); err != nil || !started.Load() {
		t.Fatalf("Start: err=%v started=%v", err, started.Load())
	}
	if err := sb.Delete(ctx); err != nil || !deleted.Load() {
		t.Fatalf("Delete: err=%v deleted=%v", err, deleted.Load())
	}
}

func TestSandboxCreateValidationAndWaitTimeout(t *testing.T) {
	client, _ := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			create: func(_ context.Context, _ *connect.Request[codewirev1.CreateEnvironmentRequest]) (*connect.Response[codewirev1.CreateEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.CreateEnvironmentResponse{
					Environment: protoEnv("sb_slow", codewirev1.EnvironmentState_ENVIRONMENT_STATE_STARTING, nil),
				}), nil
			},
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment:  protoEnv("sb_slow", codewirev1.EnvironmentState_ENVIRONMENT_STATE_STARTING, nil),
					PollInterval: durationpb.New(20 * time.Millisecond),
				}), nil
			},
		}))
	})
	ctx := context.Background()

	// Mutual exclusion validations
	if _, err := client.Sandboxes.Create(ctx, codewire.SandboxCreateOptions{Preset: "a", PresetID: "b"}); err == nil {
		t.Fatal("expected error when both Preset and PresetID set")
	}
	cpu := 1.0
	mc := uint32(1000)
	if _, err := client.Sandboxes.Create(ctx, codewire.SandboxCreateOptions{
		Resources: &codewire.SandboxResources{CPU: &cpu, CPUMillicores: &mc},
	}); err == nil {
		t.Fatal("expected error when both CPU and CPUMillicores set")
	}

	// Wait=false skips polling
	noWait := false
	sb, err := client.Sandboxes.Create(ctx, codewire.SandboxCreateOptions{Wait: &noWait})
	if err != nil || sb.State() != "starting" {
		t.Fatalf("Wait=false: err=%v state=%v", err, sb)
	}

	// WaitTimeout triggers *TimeoutError (and unwraps to context.DeadlineExceeded)
	_, err = client.Sandboxes.Create(ctx, codewire.SandboxCreateOptions{WaitTimeout: 40 * time.Millisecond})
	var timeoutErr *codewire.TimeoutError
	if !errors.As(err, &timeoutErr) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected TimeoutError wrapping DeadlineExceeded, got %T (%v)", err, err)
	}
}

func TestSandboxCommandsUnaryStreamingStdinAndEmptyArgv(t *testing.T) {
	var lastExecReq *codewirev1.ExecRequest
	var lastRunStart *codewirev1.RunStart
	var capturedStdin bytes.Buffer
	var sawCloseStdin atomic.Bool

	client, _ := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv("sb_cmd", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewExecServiceHandler(sandboxExecHandler{
			exec: func(_ context.Context, req *connect.Request[codewirev1.ExecRequest]) (*connect.Response[codewirev1.ExecResponse], error) {
				lastExecReq = req.Msg
				if len(req.Msg.GetCommand()) == 1 && req.Msg.GetCommand()[0] == "false" {
					return connect.NewResponse(&codewirev1.ExecResponse{
						ExitCode: 2,
						Stderr:   []byte("failed badly\n"),
					}), nil
				}
				return connect.NewResponse(&codewirev1.ExecResponse{
					ExitCode: 0,
					Stdout:   []byte("ok\n"),
				}), nil
			},
			streamExec: func(ctx context.Context, req *connect.Request[codewirev1.StreamExecRequest], stream *connect.ServerStream[codewirev1.StreamExecResponse]) error {
				if len(req.Msg.GetCommand()) > 0 && req.Msg.GetCommand()[0] == "sleep" {
					<-ctx.Done()
					return connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
				}
				_ = stream.Send(&codewirev1.StreamExecResponse{Event: &codewirev1.StreamExecResponse_Stdout{Stdout: []byte("out1 ")}})
				_ = stream.Send(&codewirev1.StreamExecResponse{Event: &codewirev1.StreamExecResponse_Stderr{Stderr: []byte("err1")}})
				_ = stream.Send(&codewirev1.StreamExecResponse{Event: &codewirev1.StreamExecResponse_Stdout{Stdout: []byte("out2")}})
				_ = stream.Send(&codewirev1.StreamExecResponse{Event: &codewirev1.StreamExecResponse_ExitCode{ExitCode: 0}})
				return nil
			},
			run: func(_ context.Context, stream *connect.BidiStream[codewirev1.RunRequest, codewirev1.RunResponse]) error {
				capturedStdin.Reset()
				sawCloseStdin.Store(false)
				for {
					msg, err := stream.Receive()
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						return err
					}
					switch in := msg.GetInput().(type) {
					case *codewirev1.RunRequest_Start:
						lastRunStart = in.Start
					case *codewirev1.RunRequest_Stdin:
						capturedStdin.Write(in.Stdin)
					case *codewirev1.RunRequest_CloseStdin:
						sawCloseStdin.Store(true)
					}
				}
				_ = stream.Send(&codewirev1.RunResponse{Event: &codewirev1.RunResponse_Stdout{Stdout: capturedStdin.Bytes()}})
				_ = stream.Send(&codewirev1.RunResponse{Event: &codewirev1.RunResponse_ExitCode{ExitCode: 0}})
				return nil
			},
		}))
	})

	ctx := context.Background()
	sb, err := client.Sandboxes.Get(ctx, "sb_cmd")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	// Shell string + cwd + env + timeout
	res, err := sb.Commands.Run(ctx, "echo hi", &codewire.CommandRunOptions{
		Cwd:     "/workspace/app",
		Env:     map[string]string{"A": "1"},
		Timeout: 10 * time.Second,
	})
	if err != nil || res.Stdout != "ok\n" || res.ExitCode != 0 {
		t.Fatalf("Run: err=%v res=%+v", err, res)
	}
	if !reflect.DeepEqual(lastExecReq.GetCommand(), []string{"/bin/sh", "-c", "echo hi"}) ||
		lastExecReq.GetWorkingDir() != "/workspace/app" ||
		lastExecReq.GetTimeout().AsDuration() != 10*time.Second {
		t.Fatalf("unexpected ExecRequest: %+v", lastExecReq)
	}

	// Empty argv[1:] must be preserved; empty argv[0] or empty shell rejected
	_, err = sb.Commands.RunArgs(ctx, []string{"printf", "%s", ""}, nil)
	if err != nil {
		t.Fatalf("RunArgs with empty arg: %v", err)
	}
	if !reflect.DeepEqual(lastExecReq.GetCommand(), []string{"printf", "%s", ""}) {
		t.Fatalf("empty argv[2] was not preserved: %#v", lastExecReq.GetCommand())
	}
	if _, err := sb.Commands.RunArgs(ctx, []string{"", "x"}, nil); err == nil {
		t.Fatal("expected error for empty argv[0]")
	}
	if _, err := sb.Commands.Run(ctx, "   ", nil); err == nil {
		t.Fatal("expected error for whitespace-only shell command")
	}

	// Checked non-zero exit returns *CommandExitError unwrapping to *Error
	_, err = sb.Commands.RunArgs(ctx, []string{"false"}, &codewire.CommandRunOptions{Check: true})
	var exitErr *codewire.CommandExitError
	var apiErr *codewire.Error
	if !errors.As(err, &exitErr) || !errors.As(err, &apiErr) {
		t.Fatalf("expected CommandExitError and *Error, got %T (%v)", err, err)
	}
	if exitErr.ExitCode != 2 || exitErr.Stderr != "failed badly\n" || exitErr.Reason != "COMMAND_EXIT_NON_ZERO" {
		t.Fatalf("unexpected CommandExitError: %+v", exitErr)
	}

	// Streaming stdout/stderr callbacks + streaming timeout propagation
	var stdoutChunks, stderrChunks []string
	res, err = sb.Commands.Run(ctx, "stream", &codewire.CommandRunOptions{
		OnStdout: func(c string) { stdoutChunks = append(stdoutChunks, c) },
		OnStderr: func(c string) { stderrChunks = append(stderrChunks, c) },
	})
	if err != nil || res.Stdout != "out1 out2" || res.Stderr != "err1" {
		t.Fatalf("streaming Run: err=%v res=%+v", err, res)
	}
	if !reflect.DeepEqual(stdoutChunks, []string{"out1 ", "out2"}) || !reflect.DeepEqual(stderrChunks, []string{"err1"}) {
		t.Fatalf("unexpected chunks: out=%v err=%v", stdoutChunks, stderrChunks)
	}

	_, err = sb.Commands.RunArgs(ctx, []string{"sleep", "5"}, &codewire.CommandRunOptions{
		Timeout:  40 * time.Millisecond,
		OnStdout: func(string) {},
	})
	var timeoutErr *codewire.TimeoutError
	if !errors.As(err, &timeoutErr) {
		t.Fatalf("expected TimeoutError on streaming timeout, got %T (%v)", err, err)
	}

	// Stdin over ExecService.Run (> 32 KiB chunking + CloseStdin + timeout)
	payload := bytes.Repeat([]byte("hello-stdin-"), 4000) // 48 KiB
	res, err = sb.Commands.RunArgs(ctx, []string{"cat"}, &codewire.CommandRunOptions{
		Stdin:   payload,
		Timeout: 15 * time.Second,
	})
	if err != nil || res.Stdout != string(payload) || !sawCloseStdin.Load() {
		t.Fatalf("Run with stdin: err=%v len=%d closeStdin=%v", err, len(res.Stdout), sawCloseStdin.Load())
	}
	if lastRunStart == nil || lastRunStart.GetTimeout().AsDuration() != 15*time.Second {
		t.Fatalf("expected RunStart timeout 15s, got %+v", lastRunStart)
	}
}

func TestSandboxBackgroundSessionsAndTerminal(t *testing.T) {
	var mu sync.Mutex
	var stdinWritten []byte
	var stopped atomic.Bool
	var pollCount atomic.Int32
	var launchedPTY *codewirev1.LaunchSessionRequest

	client, _ := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv("sb_sess", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewEnvironmentSessionServiceHandler(sandboxSessionHandler{
			launch: func(_ context.Context, req *connect.Request[codewirev1.LaunchSessionRequest]) (*connect.Response[codewirev1.LaunchSessionResponse], error) {
				if req.Msg.GetPty() {
					launchedPTY = req.Msg
				}
				return connect.NewResponse(&codewirev1.LaunchSessionResponse{
					Session: &codewirev1.EnvironmentSession{
						SessionId: "sess_1",
						State:     codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING,
						Command:   req.Msg.GetCommand(),
						Pty:       req.Msg.GetPty(),
					},
				}), nil
			},
			get: func(_ context.Context, req *connect.Request[codewirev1.GetSessionRequest]) (*connect.Response[codewirev1.GetSessionResponse], error) {
				call := pollCount.Add(1)
				state := codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING
				var exitCode *int32
				if call >= 2 {
					state = codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_EXITED
					ec := int32(0)
					exitCode = &ec
				}
				return connect.NewResponse(&codewirev1.GetSessionResponse{
					Session: &codewirev1.EnvironmentSession{
						SessionId: req.Msg.GetSessionId(),
						State:     state,
						Command:   []string{"/bin/sh", "-c", "worker"},
						ExitCode:  exitCode,
					},
				}), nil
			},
			list: func(_ context.Context, _ *connect.Request[codewirev1.ListSessionsRequest]) (*connect.Response[codewirev1.ListSessionsResponse], error) {
				return connect.NewResponse(&codewirev1.ListSessionsResponse{
					Sessions: []*codewirev1.EnvironmentSession{
						{SessionId: "sess_1", State: codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING},
					},
				}), nil
			},
			input: func(_ context.Context, req *connect.Request[codewirev1.SendSessionInputRequest]) (*connect.Response[codewirev1.SendSessionInputResponse], error) {
				mu.Lock()
				stdinWritten = append(stdinWritten, req.Msg.GetData()...)
				mu.Unlock()
				return connect.NewResponse(&codewirev1.SendSessionInputResponse{}), nil
			},
			output: func(_ context.Context, req *connect.Request[codewirev1.ReadSessionOutputRequest]) (*connect.Response[codewirev1.ReadSessionOutputResponse], error) {
				if req.Msg.GetOffset() == 0 {
					return connect.NewResponse(&codewirev1.ReadSessionOutputResponse{
						Chunks: []*codewirev1.EnvironmentSessionOutputChunk{
							{Offset: 0, NextOffset: 5, Stream: codewirev1.EnvironmentSessionOutputStream_ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT, Data: []byte("hello")},
							{Offset: 5, NextOffset: 9, Stream: codewirev1.EnvironmentSessionOutputStream_ENVIRONMENT_SESSION_OUTPUT_STREAM_STDERR, Data: []byte("warn")},
						},
						NextOffset: 9,
						Eof:        true,
					}), nil
				}
				return connect.NewResponse(&codewirev1.ReadSessionOutputResponse{NextOffset: req.Msg.GetOffset(), Eof: true}), nil
			},
			stop: func(_ context.Context, _ *connect.Request[codewirev1.StopSessionRequest]) (*connect.Response[codewirev1.StopSessionResponse], error) {
				stopped.Store(true)
				return connect.NewResponse(&codewirev1.StopSessionResponse{}), nil
			},
		}))
	})

	ctx := context.Background()
	sb, err := client.Sandboxes.Get(ctx, "sb_sess")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	var streamedOut, streamedErr string
	handle, err := sb.Commands.Start(ctx, "worker", &codewire.CommandRunOptions{
		Stdin:    []byte("init\n"),
		OnStdout: func(s string) { streamedOut += s },
		OnStderr: func(s string) { streamedErr += s },
	})
	if err != nil || handle.SessionID() != "sess_1" {
		t.Fatalf("Start: err=%v handle=%+v", err, handle)
	}
	if err := handle.SendStdin(ctx, []byte("more\n")); err != nil {
		t.Fatalf("SendStdin: %v", err)
	}
	if err := handle.SendStdin(ctx, nil); err == nil {
		t.Fatal("expected error for empty SendStdin")
	}
	res, err := handle.Wait(ctx, &codewire.CommandWaitOptions{PollInterval: 5 * time.Millisecond, Check: true})
	if err != nil || res.ExitCode != 0 || res.Stdout != "hello" || res.Stderr != "warn" {
		t.Fatalf("Wait: err=%v res=%+v", err, res)
	}
	if streamedOut != "hello" || streamedErr != "warn" {
		t.Fatalf("callbacks missed output: out=%q err=%q", streamedOut, streamedErr)
	}
	mu.Lock()
	gotStdin := string(stdinWritten)
	mu.Unlock()
	if gotStdin != "init\nmore\n" {
		t.Fatalf("unexpected stdin written: %q", gotStdin)
	}

	sessions, err := sb.Commands.List(ctx)
	if err != nil || len(sessions) != 1 || sessions[0].SessionID != "sess_1" {
		t.Fatalf("Commands.List: err=%v sessions=%+v", err, sessions)
	}

	// Terminal open + close
	term, err := sb.Terminal.Open(ctx, &codewire.TerminalOpenOptions{Cols: 120, Rows: 40, Name: "dev"})
	if err != nil || term.Cols != 120 || term.Rows != 40 {
		t.Fatalf("Terminal.Open: err=%v term=%+v", err, term)
	}
	if launchedPTY == nil || !launchedPTY.GetPty() || launchedPTY.GetColumns() != 120 || launchedPTY.GetRows() != 40 || launchedPTY.GetTerm() != "xterm-256color" {
		t.Fatalf("unexpected LaunchSessionRequest for PTY: %+v", launchedPTY)
	}
	if err := term.Close(ctx); err != nil || !stopped.Load() {
		t.Fatalf("Terminal.Close: err=%v stopped=%v", err, stopped.Load())
	}
}

func TestSandboxFilesAndPorts(t *testing.T) {
	var execCommands [][]string
	var wroteFiles []*codewirev1.WriteFile
	var uploadedPath string
	var uploadedBytes int
	var createdPorts []*codewirev1.CreatePortRequest
	var listedPorts []*codewirev1.Port

	client, _ := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv("sb_fp", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewExecServiceHandler(sandboxExecHandler{
			exec: func(_ context.Context, req *connect.Request[codewirev1.ExecRequest]) (*connect.Response[codewirev1.ExecResponse], error) {
				execCommands = append(execCommands, append([]string(nil), req.Msg.GetCommand()...))
				return connect.NewResponse(&codewirev1.ExecResponse{ExitCode: 0}), nil
			},
		}))
		var mkdirCalls []*codewirev1.MkdirRequest
		var removeCalls []*codewirev1.RemoveRequest
		mux.Handle(codewirev1connect.NewFileServiceHandler(sandboxFileHandler{
			write: func(_ context.Context, req *connect.Request[codewirev1.WriteFilesRequest]) (*connect.Response[codewirev1.WriteFilesResponse], error) {
				wroteFiles = append(wroteFiles, req.Msg.GetFiles()...)
				out := make([]*codewirev1.UploadFileResponse, 0, len(req.Msg.GetFiles()))
				for _, f := range req.Msg.GetFiles() {
					out = append(out, &codewirev1.UploadFileResponse{Path: f.GetPath(), Size: int64(len(f.GetContent()))})
				}
				return connect.NewResponse(&codewirev1.WriteFilesResponse{Files: out}), nil
			},
			upload: func(_ context.Context, stream *connect.ClientStream[codewirev1.UploadFileRequest]) (*connect.Response[codewirev1.UploadFileResponse], error) {
				uploadedBytes = 0
				for stream.Receive() {
					switch p := stream.Msg().GetPayload().(type) {
					case *codewirev1.UploadFileRequest_Header:
						uploadedPath = p.Header.GetPath()
					case *codewirev1.UploadFileRequest_Chunk:
						uploadedBytes += len(p.Chunk)
					}
				}
				return connect.NewResponse(&codewirev1.UploadFileResponse{Path: uploadedPath, Size: int64(uploadedBytes)}), nil
			},
			download: func(_ context.Context, _ *connect.Request[codewirev1.DownloadFileRequest], stream *connect.ServerStream[codewirev1.DownloadFileResponse]) error {
				_ = stream.Send(&codewirev1.DownloadFileResponse{Payload: &codewirev1.DownloadFileResponse_Info{Info: &codewirev1.FileEntry{Name: "a.txt", Size: 5}}})
				_ = stream.Send(&codewirev1.DownloadFileResponse{Payload: &codewirev1.DownloadFileResponse_Chunk{Chunk: []byte("hello")}})
				return nil
			},
			stat: func(_ context.Context, req *connect.Request[codewirev1.StatFileRequest]) (*connect.Response[codewirev1.StatFileResponse], error) {
				if req.Msg.GetPath() == "/missing" {
					err := connect.NewError(connect.CodeNotFound, errors.New("file not found"))
					err.AddDetail(errorInfoDetail(t, "FILE_NOT_FOUND", "req-file"))
					return nil, err
				}
				return connect.NewResponse(&codewirev1.StatFileResponse{
					Entry: &codewirev1.FileEntry{Name: "a.txt", Size: 5, Mode: 0o644},
				}), nil
			},
			list: func(_ context.Context, _ *connect.Request[codewirev1.ListFilesRequest]) (*connect.Response[codewirev1.ListFilesResponse], error) {
				return connect.NewResponse(&codewirev1.ListFilesResponse{
					Entries: []*codewirev1.FileEntry{{Name: "a.txt", Size: 5, Mode: 0o644}},
				}), nil
			},
			mkdir: func(_ context.Context, req *connect.Request[codewirev1.MkdirRequest]) (*connect.Response[codewirev1.MkdirResponse], error) {
				mkdirCalls = append(mkdirCalls, req.Msg)
				return connect.NewResponse(&codewirev1.MkdirResponse{Path: req.Msg.GetPath()}), nil
			},
			remove: func(_ context.Context, req *connect.Request[codewirev1.RemoveRequest]) (*connect.Response[codewirev1.RemoveResponse], error) {
				removeCalls = append(removeCalls, req.Msg)
				return connect.NewResponse(&codewirev1.RemoveResponse{}), nil
			},
		}))
		_ = mkdirCalls
		_ = removeCalls
		mux.Handle(codewirev1connect.NewPortServiceHandler(sandboxPortHandler{
			list: func(_ context.Context, _ *connect.Request[codewirev1.ListPortsRequest]) (*connect.Response[codewirev1.ListPortsResponse], error) {
				return connect.NewResponse(&codewirev1.ListPortsResponse{Ports: listedPorts}), nil
			},
			create: func(_ context.Context, req *connect.Request[codewirev1.CreatePortRequest]) (*connect.Response[codewirev1.CreatePortResponse], error) {
				createdPorts = append(createdPorts, req.Msg)
				access := req.Msg.GetAccess()
				if access == codewirev1.PortAccess_PORT_ACCESS_UNSPECIFIED {
					access = codewirev1.PortAccess_PORT_ACCESS_CREATOR
				}
				preview := "https://8080.preview.example.test"
				port := &codewirev1.Port{
					Id:            "port_1",
					EnvironmentId: req.Msg.GetEnvironmentId(),
					Port:          req.Msg.GetPort(),
					Label:         req.Msg.GetLabel(),
					Access:        access,
					PreviewUrl:    &preview,
					CreatedAt:     timestamppb.Now(),
				}
				listedPorts = append(listedPorts, port)
				return connect.NewResponse(&codewirev1.CreatePortResponse{Port: port}), nil
			},
		}))
	})

	ctx := context.Background()
	sb, err := client.Sandboxes.Get(ctx, "sb_fp")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	// Files: WriteString, WriteMany, Read, ReadBytes, Exists, Stat, List, MakeDir, Rename, Remove
	if err := sb.Files.WriteString(ctx, "/workspace/a.txt", "hello"); err != nil {
		t.Fatalf("WriteString: %v", err)
	}
	if _, err := sb.Files.WriteMany(ctx, []codewire.FileWrite{{Path: "/workspace/b.txt", Content: []byte("world")}}); err != nil {
		t.Fatalf("WriteMany: %v", err)
	}
	if len(wroteFiles) != 2 {
		t.Fatalf("expected 2 WriteFiles entries, got %d", len(wroteFiles))
	}
	// > 16 MiB falls back to streaming UploadFile
	large := make([]byte, 16*1024*1024+1)
	if err := sb.Files.Write(ctx, "/workspace/large.bin", large); err != nil {
		t.Fatalf("large Write: %v", err)
	}
	if uploadedPath != "/workspace/large.bin" || uploadedBytes != len(large) {
		t.Fatalf("expected streaming upload of %d bytes, got path=%q bytes=%d", len(large), uploadedPath, uploadedBytes)
	}

	text, err := sb.Files.Read(ctx, "/workspace/a.txt")
	if err != nil || text != "hello" {
		t.Fatalf("Read: err=%v text=%q", err, text)
	}
	exists, err := sb.Files.Exists(ctx, "/workspace/a.txt")
	if err != nil || !exists {
		t.Fatalf("Exists(present): err=%v exists=%v", err, exists)
	}
	exists, err = sb.Files.Exists(ctx, "/missing")
	if err != nil || exists {
		t.Fatalf("Exists(missing): err=%v exists=%v", err, exists)
	}
	if err := sb.Files.MakeDir(ctx, "/workspace/dir"); err != nil {
		t.Fatalf("MakeDir: %v", err)
	}
	if err := sb.Files.Rename(ctx, "/workspace/a.txt", "/workspace/a2.txt"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	nonRec := false
	if err := sb.Files.Remove(ctx, "/workspace/a2.txt", &codewire.FileRemoveOptions{Recursive: &nonRec}); err != nil {
		t.Fatalf("Remove non-recursive: %v", err)
	}
	if err := sb.Files.Remove(ctx, "/workspace/dir", nil); err != nil {
		t.Fatalf("Remove recursive: %v", err)
	}
	wantCmds := [][]string{
		{"mv", "--", "/workspace/a.txt", "/workspace/a2.txt"},
	}
	if !reflect.DeepEqual(execCommands, wantCmds) {
		t.Fatalf("unexpected file exec commands:\ngot:  %#v\nwant: %#v", execCommands, wantCmds)
	}

	// Ports: URL exposes once, reuses on second call, rejects mismatched access with 409
	url1, err := sb.Ports.URL(ctx, 8080, nil)
	if err != nil || url1 != "https://8080.preview.example.test" {
		t.Fatalf("Ports.URL first: err=%v url=%q", err, url1)
	}
	url2, err := sb.Ports.URL(ctx, 8080, &codewire.PortURLOptions{Access: "CREATOR"})
	if err != nil || url2 != url1 || len(createdPorts) != 1 {
		t.Fatalf("Ports.URL reuse: err=%v url=%q creates=%d", err, url2, len(createdPorts))
	}
	_, err = sb.Ports.URL(ctx, 8080, &codewire.PortURLOptions{Access: "public"})
	var conflictErr *codewire.Error
	if !errors.As(err, &conflictErr) || conflictErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 conflict for mismatched port access, got %T (%v)", err, err)
	}
	if _, err := sb.Ports.URL(ctx, 0, nil); err == nil {
		t.Fatal("expected error for port 0")
	}
	if _, err := sb.Ports.URL(ctx, 70000, nil); err == nil {
		t.Fatal("expected error for port 70000")
	}
}

func TestSandboxSessionWaitTimeoutAndCheckExit(t *testing.T) {
	client, _ := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv("sb_edge", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewEnvironmentSessionServiceHandler(sandboxSessionHandler{
			get: func(_ context.Context, req *connect.Request[codewirev1.GetSessionRequest]) (*connect.Response[codewirev1.GetSessionResponse], error) {
				if req.Msg.GetSessionId() == "sess_fail" {
					ec := int32(7)
					return connect.NewResponse(&codewirev1.GetSessionResponse{
						Session: &codewirev1.EnvironmentSession{
							SessionId: "sess_fail",
							State:     codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_EXITED,
							Command:   []string{"run", ""},
							ExitCode:  &ec,
						},
					}), nil
				}
				return connect.NewResponse(&codewirev1.GetSessionResponse{
					Session: &codewirev1.EnvironmentSession{
						SessionId: req.Msg.GetSessionId(),
						State:     codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING,
						Command:   []string{"sleep", "60"},
					},
				}), nil
			},
			output: func(_ context.Context, req *connect.Request[codewirev1.ReadSessionOutputRequest]) (*connect.Response[codewirev1.ReadSessionOutputResponse], error) {
				return connect.NewResponse(&codewirev1.ReadSessionOutputResponse{
					NextOffset: req.Msg.GetOffset(),
					Eof:        true,
				}), nil
			},
		}))
	})

	ctx := context.Background()
	sb, err := client.Sandboxes.Get(ctx, "sb_edge")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	stuck, err := sb.Commands.Get(ctx, "sess_stuck")
	if err != nil {
		t.Fatalf("Commands.Get(stuck): %v", err)
	}
	_, err = stuck.Wait(ctx, &codewire.CommandWaitOptions{
		Timeout:      30 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
	})
	var timeoutErr *codewire.TimeoutError
	if !errors.As(err, &timeoutErr) {
		t.Fatalf("expected TimeoutError on session wait timeout, got %T (%v)", err, err)
	}

	failed, err := sb.Commands.Get(ctx, "sess_fail")
	if err != nil {
		t.Fatalf("Commands.Get(fail): %v", err)
	}
	_, err = failed.Wait(ctx, &codewire.CommandWaitOptions{
		PollInterval: 5 * time.Millisecond,
		Check:        true,
	})
	var exitErr *codewire.CommandExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode != 7 || !reflect.DeepEqual(exitErr.Command, []string{"run", ""}) {
		t.Fatalf("expected CommandExitError(7), got %T (%v)", err, err)
	}
}

func TestSandboxRunWithStdinEarlyExitAndStreamingClientTimeout(t *testing.T) {
	client, server := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv("sb_run", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewExecServiceHandler(sandboxExecHandler{
			streamExec: func(_ context.Context, _ *connect.Request[codewirev1.StreamExecRequest], stream *connect.ServerStream[codewirev1.StreamExecResponse]) error {
				time.Sleep(180 * time.Millisecond)
				_ = stream.Send(&codewirev1.StreamExecResponse{Event: &codewirev1.StreamExecResponse_Stdout{Stdout: []byte("slow-stream")}})
				_ = stream.Send(&codewirev1.StreamExecResponse{Event: &codewirev1.StreamExecResponse_ExitCode{ExitCode: 0}})
				return nil
			},
			run: func(_ context.Context, stream *connect.BidiStream[codewirev1.RunRequest, codewirev1.RunResponse]) error {
				first, err := stream.Receive()
				if err != nil {
					return err
				}
				start := first.GetStart()
				switch start.GetCommand()[0] {
				case "early-exit":
					// Exit 0 immediately without draining a large Stdin.
					return stream.Send(&codewirev1.RunResponse{
						Event: &codewirev1.RunResponse_ExitCode{ExitCode: 0},
					})
				case "slow-run":
					var stdin bytes.Buffer
					for {
						msg, err := stream.Receive()
						if errors.Is(err, io.EOF) {
							break
						}
						if err != nil {
							return err
						}
						if data := msg.GetStdin(); len(data) > 0 {
							stdin.Write(data)
						}
						if msg.GetCloseStdin() != nil {
							break
						}
					}
					time.Sleep(180 * time.Millisecond)
					_ = stream.Send(&codewirev1.RunResponse{Event: &codewirev1.RunResponse_Stdout{Stdout: stdin.Bytes()}})
					return stream.Send(&codewirev1.RunResponse{Event: &codewirev1.RunResponse_ExitCode{ExitCode: 0}})
				default:
					// Abort mid-stream without sending ExitCode.
					_ = stream.Send(&codewirev1.RunResponse{Event: &codewirev1.RunResponse_Stdout{Stdout: []byte("partial")}})
					return connect.NewError(connect.CodeInternal, errors.New("aborted mid-stream"))
				}
			},
		}))
	})

	sb, err := client.Sandboxes.Get(context.Background(), "sb_run")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	// Early server exit with 2 MiB stdin and context.Background() (no opts.Timeout)
	// must complete promptly without deadlocking the sender goroutine.
	done := make(chan error, 1)
	go func() {
		res, err := sb.Commands.RunArgs(context.Background(), []string{"early-exit"}, &codewire.CommandRunOptions{
			Stdin: bytes.Repeat([]byte("a"), 2*1024*1024),
		})
		if err != nil {
			done <- err
			return
		}
		if res.ExitCode != 0 || res.Stdout != "" || res.Stderr != "" {
			done <- errors.New("unexpected early-exit result")
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("early-exit RunArgs failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("early-exit RunArgs deadlocked waiting for sender goroutine")
	}

	// Mid-stream abort without ExitCode must surface an error.
	if _, err := sb.Commands.RunArgs(context.Background(), []string{"abort"}, &codewire.CommandRunOptions{
		Stdin: bytes.Repeat([]byte("x"), 512*1024),
	}); err == nil {
		t.Fatal("expected error when stream aborts without ExitCode")
	}

	// Client with a short http.Client.Timeout (80ms) must not cut off streaming
	// StreamExec or Run calls when opts.Timeout == 0.
	shortHTTP := *server.Client()
	shortHTTP.Timeout = 80 * time.Millisecond
	shortClient := codewire.New("cw_test_key",
		codewire.WithAPIURL(server.URL),
		codewire.WithOrganizationID("org_test"),
		codewire.WithHTTPClient(&shortHTTP),
	)
	// Fetch the sandbox with a normal client timeout isn't needed since Get is instant,
	// so use shortClient directly.
	shortSB, err := shortClient.Sandboxes.Get(context.Background(), "sb_run")
	if err != nil {
		t.Fatalf("shortClient Get: %v", err)
	}
	res, err := shortSB.Commands.Run(context.Background(), "slow", &codewire.CommandRunOptions{
		OnStdout: func(string) {},
	})
	if err != nil || res.Stdout != "slow-stream" {
		t.Fatalf("StreamExec cut off by http.Client.Timeout: err=%v res=%+v", err, res)
	}
	res, err = shortSB.Commands.RunArgs(context.Background(), []string{"slow-run"}, &codewire.CommandRunOptions{
		Stdin: []byte("hello-slow"),
	})
	if err != nil || res.Stdout != "hello-slow" {
		t.Fatalf("Run with stdin cut off by http.Client.Timeout: err=%v res=%+v", err, res)
	}
}

func TestSandboxPortsExposeNormalizesMixedCaseAccess(t *testing.T) {
	var seenAccess []codewirev1.PortAccess
	client, _ := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv("sb_port_case", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewPortServiceHandler(sandboxPortHandler{
			list: func(_ context.Context, _ *connect.Request[codewirev1.ListPortsRequest]) (*connect.Response[codewirev1.ListPortsResponse], error) {
				return connect.NewResponse(&codewirev1.ListPortsResponse{}), nil
			},
			create: func(_ context.Context, req *connect.Request[codewirev1.CreatePortRequest]) (*connect.Response[codewirev1.CreatePortResponse], error) {
				seenAccess = append(seenAccess, req.Msg.GetAccess())
				preview := "https://preview.example.test"
				return connect.NewResponse(&codewirev1.CreatePortResponse{
					Port: &codewirev1.Port{
						Id:         "p_1",
						Port:       req.Msg.GetPort(),
						Label:      req.Msg.GetLabel(),
						Access:     req.Msg.GetAccess(),
						PreviewUrl: &preview,
						CreatedAt:  timestamppb.Now(),
					},
				}), nil
			},
		}))
	})

	ctx := context.Background()
	sb, err := client.Sandboxes.Get(ctx, "sb_port_case")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if _, err := sb.Ports.Expose(ctx, 8080, &codewire.PortURLOptions{Access: "CREATOR"}); err != nil {
		t.Fatalf("Expose(CREATOR): %v", err)
	}
	if _, err := sb.Ports.URL(ctx, 9090, &codewire.PortURLOptions{Access: "  Public  "}); err != nil {
		t.Fatalf("URL(Public): %v", err)
	}
	want := []codewirev1.PortAccess{
		codewirev1.PortAccess_PORT_ACCESS_CREATOR,
		codewirev1.PortAccess_PORT_ACCESS_PUBLIC,
	}
	if !reflect.DeepEqual(seenAccess, want) {
		t.Fatalf("unexpected PortAccess values: got %v, want %v", seenAccess, want)
	}
}

func TestSandboxWaitBoundsStalledRPCAndGuardsCursor(t *testing.T) {
	var mu sync.Mutex
	var offsetsSeen []uint64
	var readCalls atomic.Int32
	var statusCalls atomic.Int32

	client, _ := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv("sb_wait_guard", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewEnvironmentSessionServiceHandler(sandboxSessionHandler{
			get: func(ctx context.Context, req *connect.Request[codewirev1.GetSessionRequest]) (*connect.Response[codewirev1.GetSessionResponse], error) {
				if req.Msg.GetSessionId() == "sess_stalled" {
					// Stall only after initial Commands.Get lookup.
					if statusCalls.Add(1) >= 2 {
						<-ctx.Done()
						return nil, connect.NewError(connect.CodeDeadlineExceeded, ctx.Err())
					}
					return connect.NewResponse(&codewirev1.GetSessionResponse{
						Session: &codewirev1.EnvironmentSession{
							SessionId: "sess_stalled",
							State:     codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING,
						},
					}), nil
				}
				state := codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING
				var exitCode *int32
				if readCalls.Load() >= 2 {
					state = codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_EXITED
					ec := int32(0)
					exitCode = &ec
				}
				return connect.NewResponse(&codewirev1.GetSessionResponse{
					Session: &codewirev1.EnvironmentSession{
						SessionId: "sess_cursor",
						State:     state,
						ExitCode:  exitCode,
					},
				}), nil
			},
			output: func(_ context.Context, req *connect.Request[codewirev1.ReadSessionOutputRequest]) (*connect.Response[codewirev1.ReadSessionOutputResponse], error) {
				if req.Msg.GetSessionId() == "sess_stalled" {
					return connect.NewResponse(&codewirev1.ReadSessionOutputResponse{NextOffset: 0, Eof: true}), nil
				}
				mu.Lock()
				offsetsSeen = append(offsetsSeen, req.Msg.GetOffset())
				mu.Unlock()
				if readCalls.Add(1) == 1 {
					return connect.NewResponse(&codewirev1.ReadSessionOutputResponse{
						Chunks: []*codewirev1.EnvironmentSessionOutputChunk{
							{Offset: 0, NextOffset: 5, Stream: codewirev1.EnvironmentSessionOutputStream_ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT, Data: []byte("first")},
						},
						NextOffset: 5,
						Eof:        true,
					}), nil
				}
				// Empty page with NextOffset=0 must not rewind cursor from 5.
				return connect.NewResponse(&codewirev1.ReadSessionOutputResponse{NextOffset: 0, Eof: true}), nil
			},
		}))
	})

	ctx := context.Background()
	sb, err := client.Sandboxes.Get(ctx, "sb_wait_guard")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	// Stalled Status RPC must be bounded by CommandWaitOptions.Timeout.
	stalled, err := sb.Commands.Get(ctx, "sess_stalled")
	if err != nil {
		t.Fatalf("Commands.Get(stalled): %v", err)
	}
	start := time.Now()
	_, err = stalled.Wait(ctx, &codewire.CommandWaitOptions{
		Timeout:      40 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
	})
	var timeoutErr *codewire.TimeoutError
	if !errors.As(err, &timeoutErr) {
		t.Fatalf("expected TimeoutError on stalled Status RPC, got %T (%v)", err, err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Wait hung past timeout on stalled RPC: elapsed=%s", elapsed)
	}

	// Cursor must not rewind on an empty/zero-offset page.
	cursorHandle, err := sb.Commands.Get(ctx, "sess_cursor")
	if err != nil {
		t.Fatalf("Commands.Get(cursor): %v", err)
	}
	res, err := cursorHandle.Wait(ctx, &codewire.CommandWaitOptions{PollInterval: 5 * time.Millisecond})
	if err != nil || res.Stdout != "first" {
		t.Fatalf("Wait(cursor): err=%v res=%+v", err, res)
	}
	mu.Lock()
	gotOffsets := append([]uint64(nil), offsetsSeen...)
	mu.Unlock()
	if len(gotOffsets) < 3 || gotOffsets[0] != 0 {
		t.Fatalf("unexpected offsets: %v", gotOffsets)
	}
	for i, off := range gotOffsets[1:] {
		if off != 5 {
			t.Fatalf("cursor rewound at poll %d: %v", i+1, gotOffsets)
		}
	}
}

func TestSandboxCreateAndExecAndHTTP2Reuse(t *testing.T) {
	var (
		mu                sync.Mutex
		mode              = "ok"
		caeCalls          int
		lastCAEReq        *codewirev1.CreateAndExecRequest
		lastCAETimeoutMs  string
		createCalls       int
		lastCreateReq     *codewirev1.CreateEnvironmentRequest
		execCalls         int
		lastExecReq       *codewirev1.ExecRequest
		lastExecTimeoutMs string
		seenProtos        []int
		seenRemoteAddr    []string
	)

	mux := http.NewServeMux()
	mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
		create: func(_ context.Context, req *connect.Request[codewirev1.CreateEnvironmentRequest]) (*connect.Response[codewirev1.CreateEnvironmentResponse], error) {
			mu.Lock()
			createCalls++
			lastCreateReq = req.Msg
			mu.Unlock()
			return connect.NewResponse(&codewirev1.CreateEnvironmentResponse{
				Environment: protoEnv("sb_fallback", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, req.Msg.GetLabels()),
			}), nil
		},
		createAndExec: func(_ context.Context, req *connect.Request[codewirev1.CreateAndExecRequest]) (*connect.Response[codewirev1.CreateAndExecResponse], error) {
			mu.Lock()
			caeCalls++
			lastCAEReq = req.Msg
			lastCAETimeoutMs = req.Header().Get("Connect-Timeout-Ms")
			curMode := mode
			mu.Unlock()
			if curMode == "unimplemented" {
				return nil, connect.NewError(connect.CodeUnimplemented, errors.New("CreateAndExec is not implemented"))
			}
			if curMode == "confidential" || req.Msg.GetCreate().GetIsolationTier() == codewirev1.IsolationTier_ISOLATION_TIER_CONFIDENTIAL {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("control-plane exec is disabled for confidential sandboxes"))
			}
			exitCode := int32(0)
			var stderr []byte
			if curMode == "nonzero" {
				exitCode = 7
				stderr = []byte("cae-stderr")
			}
			return connect.NewResponse(&codewirev1.CreateAndExecResponse{
				Create: &codewirev1.CreateEnvironmentResponse{
					Environment: protoEnv("sb_cae_1", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, req.Msg.GetCreate().GetLabels()),
				},
				Exec: &codewirev1.ExecResponse{
					ExitCode: exitCode,
					Stdout:   []byte("cae-stdout"),
					Stderr:   stderr,
				},
			}), nil
		},
		get: func(_ context.Context, req *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
			return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
				Environment: protoEnv(req.Msg.GetEnvironmentId(), codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
			}), nil
		},
	}))
	mux.Handle(codewirev1connect.NewExecServiceHandler(sandboxExecHandler{
		exec: func(_ context.Context, req *connect.Request[codewirev1.ExecRequest]) (*connect.Response[codewirev1.ExecResponse], error) {
			mu.Lock()
			execCalls++
			lastExecReq = req.Msg
			lastExecTimeoutMs = req.Header().Get("Connect-Timeout-Ms")
			mu.Unlock()
			return connect.NewResponse(&codewirev1.ExecResponse{
				ExitCode: 0,
				Stdout:   []byte("fallback-stdout"),
			}), nil
		},
	}))

	// TLS HTTP/2 server proves persistent HTTP/2 connection reuse across RPCs.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenProtos = append(seenProtos, r.ProtoMajor)
		seenRemoteAddr = append(seenRemoteAddr, r.RemoteAddr)
		mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	client := codewire.New(
		"cw_test",
		codewire.WithAPIURL(server.URL),
		codewire.WithOrganizationID("org_1"),
		codewire.WithHTTPClient(server.Client()),
		codewire.WithTimeout(30*time.Second),
	)
	defer client.CloseIdleConnections()

	ctx := context.Background()
	var streamedStdout string
	sb, res, err := client.Sandboxes.CreateAndExec(ctx, codewire.SandboxCreateOptions{
		Image:  "python:3.12-slim",
		Name:   "one-shot",
		Labels: map[string]string{"mode": "cae"},
	}, "echo hi", &codewire.CommandRunOptions{
		Cwd:      "/workspace/app",
		Env:      map[string]string{"GREETING": "hi"},
		Timeout:  25 * time.Second,
		User:     "root",
		OnStdout: func(chunk string) { streamedStdout += chunk },
	})
	if err != nil {
		t.Fatalf("CreateAndExec: %v", err)
	}
	if sb.ID() != "sb_cae_1" || sb.State() != "running" {
		t.Fatalf("unexpected sandbox: id=%q state=%q", sb.ID(), sb.State())
	}
	if res.ExitCode != 0 || res.Stdout != "cae-stdout" || streamedStdout != "cae-stdout" {
		t.Fatalf("unexpected exec result: %+v streamed=%q", res, streamedStdout)
	}
	if lastCAEReq == nil || !reflect.DeepEqual(lastCAEReq.GetInitialCommand().GetCommand(), []string{"/bin/sh", "-c", "echo hi"}) {
		t.Fatalf("unexpected initial command: %+v", lastCAEReq)
	}
	if lastCAEReq.GetInitialCommand().GetWorkingDir() != "/workspace/app" ||
		lastCAEReq.GetInitialCommand().GetUser() != "root" ||
		lastCAEReq.GetInitialCommand().GetTimeout().AsDuration() != 25*time.Second {
		t.Fatalf("unexpected command metadata: %+v", lastCAEReq.GetInitialCommand())
	}
	assertTimeoutMsInRange := func(label, raw string, minMs, maxMs int64) {
		t.Helper()
		ms, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			t.Fatalf("%s: expected integer Connect-Timeout-Ms header, got %q (%v)", label, raw, err)
		}
		if ms < minMs || ms > maxMs {
			t.Fatalf("%s: expected Connect-Timeout-Ms in [%d, %d], got %d", label, minMs, maxMs, ms)
		}
	}
	assertTimeoutMsInRange("default wait + 25s cmd", lastCAETimeoutMs, 325_000, 330_000)

	// Custom WaitTimeout (60s) + Timeout (25s) + 5s buffer = 90s.
	if _, _, err := client.Sandboxes.CreateAndExec(ctx, codewire.SandboxCreateOptions{
		Image:       "alpine",
		WaitTimeout: 60 * time.Second,
	}, "echo custom-wait", &codewire.CommandRunOptions{
		Timeout: 25 * time.Second,
	}); err != nil {
		t.Fatalf("CreateAndExec custom wait timeout: %v", err)
	}
	assertTimeoutMsInRange("60s wait + 25s cmd", lastCAETimeoutMs, 85_000, 90_000)

	// Omitted command timeout -> default wait (300s) + default exec (600s) + 5s buffer = 905s.
	if _, _, err := client.Sandboxes.CreateAndExec(ctx, codewire.SandboxCreateOptions{
		Image: "alpine",
	}, "echo default-timeouts", nil); err != nil {
		t.Fatalf("CreateAndExec default timeouts: %v", err)
	}
	assertTimeoutMsInRange("default wait + default exec", lastCAETimeoutMs, 900_000, 905_000)

	// Follow-up Get reuses the exact same HTTP/2 TCP connection.
	if _, err := client.Sandboxes.Get(ctx, sb.ID()); err != nil {
		t.Fatalf("Get after CreateAndExec: %v", err)
	}
	mu.Lock()
	if len(seenProtos) < 2 || seenProtos[0] != 2 || seenProtos[1] != 2 {
		mu.Unlock()
		t.Fatalf("expected HTTP/2 on both RPCs, got protos=%v", seenProtos)
	}
	if seenRemoteAddr[0] != seenRemoteAddr[1] {
		mu.Unlock()
		t.Fatalf("expected persistent HTTP/2 connection reuse, got addrs=%v", seenRemoteAddr)
	}
	mu.Unlock()

	// Non-zero exit with Check returns *CommandExitError.
	mu.Lock()
	mode = "nonzero"
	mu.Unlock()
	_, _, err = client.Sandboxes.CreateAndExecArgs(ctx, codewire.SandboxCreateOptions{Image: "alpine"}, []string{"false"}, &codewire.CommandRunOptions{Check: true})
	var exitErr *codewire.CommandExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode != 7 || exitErr.Stderr != "cae-stderr" {
		t.Fatalf("expected CommandExitError(7), got %T (%v)", err, err)
	}

	// Older server UNIMPLEMENTED falls back cleanly to CreateEnvironment + Exec.
	mu.Lock()
	mode = "unimplemented"
	createCalls = 0
	execCalls = 0
	mu.Unlock()
	fbSb, fbRes, err := client.Sandboxes.CreateAndExecArgs(ctx, codewire.SandboxCreateOptions{
		Name:  "fallback-sb",
		Image: "alpine",
	}, []string{"uname", "-a"}, &codewire.CommandRunOptions{
		Cwd:     "/tmp",
		Env:     map[string]string{"FALLBACK": "1"},
		Timeout: 12 * time.Second,
		User:    "root",
	})
	if err != nil {
		t.Fatalf("CreateAndExec fallback: %v", err)
	}
	if fbSb.ID() != "sb_fallback" || fbRes.Stdout != "fallback-stdout" {
		t.Fatalf("unexpected fallback result: id=%q res=%+v", fbSb.ID(), fbRes)
	}
	if createCalls != 1 || execCalls != 1 || lastCreateReq.GetName() != "fallback-sb" || lastExecReq.GetUser() != "root" {
		t.Fatalf("unexpected fallback RPC counts/args: create=%d exec=%d", createCalls, execCalls)
	}
	assertTimeoutMsInRange("fallback 12s cmd", lastExecTimeoutMs, 14_000, 17_000)

	// Fallback with omitted command timeout budgets 600s + 5s (not truncated by WithTimeout(30s)).
	if _, _, err := client.Sandboxes.CreateAndExecArgs(ctx, codewire.SandboxCreateOptions{
		Image: "alpine",
	}, []string{"uname"}, nil); err != nil {
		t.Fatalf("CreateAndExec fallback default timeout: %v", err)
	}
	assertTimeoutMsInRange("fallback default cmd", lastExecTimeoutMs, 600_000, 605_000)

	// Confidential refusal (FailedPrecondition) fails closed without falling back.
	mu.Lock()
	mode = "ok"
	createCalls = 0
	execCalls = 0
	mu.Unlock()
	_, _, err = client.Sandboxes.CreateAndExec(ctx, codewire.SandboxCreateOptions{
		IsolationTier: "confidential",
	}, "echo no", nil)
	var sdkErr *codewire.Error
	if !errors.As(err, &sdkErr) || sdkErr.StatusCode != 400 || !strings.Contains(sdkErr.Detail, "confidential") {
		t.Fatalf("expected confidential refusal error, got %T (%v)", err, err)
	}
	if createCalls != 0 || execCalls != 0 {
		t.Fatalf("confidential refusal must not fall back: create=%d exec=%d", createCalls, execCalls)
	}

	// Validation errors fail before RPC.
	if _, _, err := client.Sandboxes.CreateAndExec(ctx, codewire.SandboxCreateOptions{}, "   ", nil); err == nil {
		t.Fatalf("expected error on blank command")
	}
	if _, _, err := client.Sandboxes.CreateAndExecArgs(ctx, codewire.SandboxCreateOptions{}, []string{"echo"}, &codewire.CommandRunOptions{Stdin: []byte("x")}); err == nil {
		t.Fatalf("expected error when Stdin is set")
	}
	if caeCalls == 0 {
		t.Fatalf("expected CreateAndExec calls to be exercised")
	}
}
