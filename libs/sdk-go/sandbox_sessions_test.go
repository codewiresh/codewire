package codewire_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	codewirev1connect "github.com/codewiresh/codewire/libs/gen-go/codewire/v1/codewirev1connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	codewire "codewire.sh/sdk-go"
)

type managedSessionHandler struct {
	codewirev1connect.UnimplementedEnvironmentSessionServiceHandler
	launch  func(context.Context, *connect.Request[codewirev1.LaunchSessionRequest]) (*connect.Response[codewirev1.LaunchSessionResponse], error)
	list    func(context.Context, *connect.Request[codewirev1.ListSessionsRequest]) (*connect.Response[codewirev1.ListSessionsResponse], error)
	get     func(context.Context, *connect.Request[codewirev1.GetSessionRequest]) (*connect.Response[codewirev1.GetSessionResponse], error)
	stop    func(context.Context, *connect.Request[codewirev1.StopSessionRequest]) (*connect.Response[codewirev1.StopSessionResponse], error)
	restart func(context.Context, *connect.Request[codewirev1.RestartSessionRequest]) (*connect.Response[codewirev1.RestartSessionResponse], error)
	input   func(context.Context, *connect.Request[codewirev1.SendSessionInputRequest]) (*connect.Response[codewirev1.SendSessionInputResponse], error)
	output  func(context.Context, *connect.Request[codewirev1.ReadSessionOutputRequest]) (*connect.Response[codewirev1.ReadSessionOutputResponse], error)
	attach  func(context.Context, *connect.BidiStream[codewirev1.AttachSessionRequest, codewirev1.AttachSessionResponse]) error
}

func (h managedSessionHandler) LaunchSession(ctx context.Context, req *connect.Request[codewirev1.LaunchSessionRequest]) (*connect.Response[codewirev1.LaunchSessionResponse], error) {
	if h.launch != nil {
		return h.launch(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.LaunchSession(ctx, req)
}
func (h managedSessionHandler) ListSessions(ctx context.Context, req *connect.Request[codewirev1.ListSessionsRequest]) (*connect.Response[codewirev1.ListSessionsResponse], error) {
	if h.list != nil {
		return h.list(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.ListSessions(ctx, req)
}
func (h managedSessionHandler) GetSession(ctx context.Context, req *connect.Request[codewirev1.GetSessionRequest]) (*connect.Response[codewirev1.GetSessionResponse], error) {
	if h.get != nil {
		return h.get(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.GetSession(ctx, req)
}
func (h managedSessionHandler) StopSession(ctx context.Context, req *connect.Request[codewirev1.StopSessionRequest]) (*connect.Response[codewirev1.StopSessionResponse], error) {
	if h.stop != nil {
		return h.stop(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.StopSession(ctx, req)
}
func (h managedSessionHandler) RestartSession(ctx context.Context, req *connect.Request[codewirev1.RestartSessionRequest]) (*connect.Response[codewirev1.RestartSessionResponse], error) {
	if h.restart != nil {
		return h.restart(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.RestartSession(ctx, req)
}
func (h managedSessionHandler) SendSessionInput(ctx context.Context, req *connect.Request[codewirev1.SendSessionInputRequest]) (*connect.Response[codewirev1.SendSessionInputResponse], error) {
	if h.input != nil {
		return h.input(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.SendSessionInput(ctx, req)
}
func (h managedSessionHandler) ReadSessionOutput(ctx context.Context, req *connect.Request[codewirev1.ReadSessionOutputRequest]) (*connect.Response[codewirev1.ReadSessionOutputResponse], error) {
	if h.output != nil {
		return h.output(ctx, req)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.ReadSessionOutput(ctx, req)
}
func (h managedSessionHandler) AttachSession(ctx context.Context, stream *connect.BidiStream[codewirev1.AttachSessionRequest, codewirev1.AttachSessionResponse]) error {
	if h.attach != nil {
		return h.attach(ctx, stream)
	}
	return h.UnimplementedEnvironmentSessionServiceHandler.AttachSession(ctx, stream)
}

func fullProtoSession(id string, state codewirev1.EnvironmentSessionState, generation uint64) *codewirev1.EnvironmentSession {
	now := timestamppb.New(time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC))
	parent := "parent-sess-0001"
	inputEnd := uint64(64)
	return &codewirev1.EnvironmentSession{
		SessionId:               id,
		Name:                    "dev-server",
		State:                   state,
		Command:                 []string{"npm", "run", "dev"},
		WorkingDir:              "/workspace/web",
		Pty:                     true,
		CreatedAt:               now,
		StartedAt:               now,
		OutputStartOffset:       128,
		OutputEndOffset:         1024,
		StatusMessage:           "listening on :3000",
		ParentSessionId:         &parent,
		CleanupUnknown:          false,
		LaunchGeneration:        generation,
		EndAfterDetachedSeconds: 900,
		InputEndOffset:          &inputEnd,
		ProgramStatus: &codewirev1.EnvironmentSessionProgramStatus{
			State:     codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_WORKING,
			App:       "vite",
			Kind:      "server",
			Title:     "dev server",
			Message:   "building",
			UpdatedAt: now,
		},
	}
}

func newManagedSessionSandbox(t *testing.T, handler managedSessionHandler) (*codewire.Sandbox, *codewire.Client, string) {
	t.Helper()
	client, server := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv("sb_managed", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewEnvironmentSessionServiceHandler(handler))
	})
	sb, err := client.Sandboxes.Get(context.Background(), "sb_managed")
	if err != nil {
		t.Fatalf("Sandboxes.Get: %v", err)
	}
	return sb, client, server.URL
}

func TestSessionsLaunchRunListGetStopRestartInputOutput(t *testing.T) {
	var launchReqs []*codewirev1.LaunchSessionRequest
	var restartReqs []*codewirev1.RestartSessionRequest
	var readReqs []*codewirev1.ReadSessionOutputRequest
	var sentInputs [][]byte

	sb, _, _ := newManagedSessionSandbox(t, managedSessionHandler{
		launch: func(_ context.Context, req *connect.Request[codewirev1.LaunchSessionRequest]) (*connect.Response[codewirev1.LaunchSessionResponse], error) {
			launchReqs = append(launchReqs, req.Msg)
			sess := fullProtoSession("sess-1", codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING, 1)
			sess.Command = req.Msg.GetCommand()
			sess.WorkingDir = req.Msg.GetWorkingDir()
			sess.Pty = req.Msg.GetPty()
			sess.Name = req.Msg.GetName()
			sess.ParentSessionId = req.Msg.ParentSessionId
			sess.EndAfterDetachedSeconds = req.Msg.GetEndAfterDetachedSeconds()
			return connect.NewResponse(&codewirev1.LaunchSessionResponse{Session: sess}), nil
		},
		list: func(_ context.Context, req *connect.Request[codewirev1.ListSessionsRequest]) (*connect.Response[codewirev1.ListSessionsResponse], error) {
			if req.Msg.GetOrgId() != "org_test" || req.Msg.GetEnvironmentId() != "sb_managed" {
				t.Fatalf("unexpected list scope: %+v", req.Msg)
			}
			return connect.NewResponse(&codewirev1.ListSessionsResponse{
				Sessions: []*codewirev1.EnvironmentSession{
					fullProtoSession("sess-1", codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING, 2),
				},
			}), nil
		},
		get: func(_ context.Context, req *connect.Request[codewirev1.GetSessionRequest]) (*connect.Response[codewirev1.GetSessionResponse], error) {
			return connect.NewResponse(&codewirev1.GetSessionResponse{
				Session: fullProtoSession(req.Msg.GetSessionId(), codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING, 2),
			}), nil
		},
		stop: func(_ context.Context, req *connect.Request[codewirev1.StopSessionRequest]) (*connect.Response[codewirev1.StopSessionResponse], error) {
			sess := fullProtoSession(req.Msg.GetSessionId(), codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_STOPPED, 2)
			sess.CleanupUnknown = true
			return connect.NewResponse(&codewirev1.StopSessionResponse{Session: sess}), nil
		},
		restart: func(_ context.Context, req *connect.Request[codewirev1.RestartSessionRequest]) (*connect.Response[codewirev1.RestartSessionResponse], error) {
			restartReqs = append(restartReqs, req.Msg)
			nextGen := uint64(3)
			if req.Msg.ExpectedLaunchGeneration != nil {
				nextGen = req.Msg.GetExpectedLaunchGeneration() + 1
			}
			return connect.NewResponse(&codewirev1.RestartSessionResponse{
				Session: fullProtoSession(req.Msg.GetSessionId(), codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING, nextGen),
			}), nil
		},
		input: func(_ context.Context, req *connect.Request[codewirev1.SendSessionInputRequest]) (*connect.Response[codewirev1.SendSessionInputResponse], error) {
			sentInputs = append(sentInputs, append([]byte(nil), req.Msg.GetData()...))
			return connect.NewResponse(&codewirev1.SendSessionInputResponse{}), nil
		},
		output: func(_ context.Context, req *connect.Request[codewirev1.ReadSessionOutputRequest]) (*connect.Response[codewirev1.ReadSessionOutputResponse], error) {
			readReqs = append(readReqs, req.Msg)
			return connect.NewResponse(&codewirev1.ReadSessionOutputResponse{
				Chunks: []*codewirev1.EnvironmentSessionOutputChunk{
					{
						Offset:     128,
						NextOffset: 134,
						Stream:     codewirev1.EnvironmentSessionOutputStream_ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY,
						Data:       []byte("ready\n"),
					},
				},
				NextOffset:          134,
				Eof:                 false,
				RetainedStartOffset: 128,
				HistoryGap:          req.Msg.GetOffset() < 128,
			}), nil
		},
	})

	ctx := context.Background()

	// Launch with full options.
	handle, err := sb.Sessions().Launch(ctx, codewire.LaunchSessionOptions{
		Command:                 []string{"npm", "run", "dev"},
		WorkingDir:              "/workspace/web",
		Env:                     map[string]string{"NODE_ENV": "development"},
		PTY:                     true,
		Term:                    "xterm-256color",
		Columns:                 132,
		Rows:                    42,
		Name:                    "dev-server",
		ParentSessionID:         "parent-sess-0001",
		EndAfterDetachedSeconds: 900,
	})
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if handle.ID() != "sess-1" || handle.SessionID() != "sess-1" {
		t.Fatalf("unexpected handle ID: %q / %q", handle.ID(), handle.SessionID())
	}
	if len(launchReqs) != 1 {
		t.Fatalf("expected 1 launch req, got %d", len(launchReqs))
	}
	lr := launchReqs[0]
	if lr.GetOrgId() != "org_test" || lr.GetEnvironmentId() != "sb_managed" ||
		!reflect.DeepEqual(lr.GetCommand(), []string{"npm", "run", "dev"}) ||
		lr.GetWorkingDir() != "/workspace/web" ||
		lr.GetEnv()["NODE_ENV"] != "development" ||
		!lr.GetPty() || lr.GetTerm() != "xterm-256color" ||
		lr.GetColumns() != 132 || lr.GetRows() != 42 ||
		lr.GetName() != "dev-server" ||
		lr.GetParentSessionId() != "parent-sess-0001" ||
		lr.GetEndAfterDetachedSeconds() != 900 {
		t.Fatalf("unexpected LaunchSessionRequest: %+v", lr)
	}

	// Run alias with Cwd, ShellCommand, and PTY defaults.
	runHandle, err := sb.Sessions().Run(ctx, codewire.LaunchSessionOptions{
		ShellCommand: "echo hi",
		Cwd:          "/workspace/sub",
		PTY:          true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if runHandle.ID() != "sess-1" {
		t.Fatalf("unexpected Run handle ID: %q", runHandle.ID())
	}
	lr2 := launchReqs[1]
	if !reflect.DeepEqual(lr2.GetCommand(), []string{"/bin/sh", "-c", "echo hi"}) ||
		lr2.GetWorkingDir() != "/workspace/sub" ||
		lr2.GetColumns() != 80 || lr2.GetRows() != 24 || lr2.GetTerm() != "xterm-256color" {
		t.Fatalf("unexpected Run LaunchSessionRequest: %+v", lr2)
	}

	// List & Get full metadata.
	listed, err := sb.Sessions().List(ctx)
	if err != nil || len(listed) != 1 {
		t.Fatalf("List: err=%v len=%d", err, len(listed))
	}
	got, err := sb.Sessions().Get(ctx, "sess-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	for _, s := range []codewire.EnvironmentSession{listed[0], *got} {
		if s.ID != "sess-1" || s.SessionID != "sess-1" || s.Name != "dev-server" ||
			s.State != codewire.SandboxSessionStateRunning ||
			s.OutputStartOffset != 128 || s.OutputEndOffset != 1024 ||
			s.ParentSessionID == nil || *s.ParentSessionID != "parent-sess-0001" ||
			s.LaunchGeneration != 2 || s.EndAfterDetachedSeconds != 900 ||
			s.InputEndOffset == nil || *s.InputEndOffset != 64 ||
			s.ProgramStatus == nil || s.ProgramStatus.App != "vite" ||
			s.ProgramStatus.State != codewire.EnvironmentSessionProgramStatusStateWorking {
			t.Fatalf("incomplete EnvironmentSession metadata: %+v", s)
		}
	}

	// Handle / Refresh / GetHandle.
	unbound := sb.Sessions().Handle("sess-1")
	if unbound.Session() != nil {
		t.Fatalf("expected nil snapshot before Refresh, got %+v", unbound.Session())
	}
	refreshed, err := unbound.Refresh(ctx)
	if err != nil || refreshed.LaunchGeneration != 2 || unbound.Session() == nil || unbound.Session().LaunchGeneration != 2 {
		t.Fatalf("Refresh: err=%v refreshed=%+v cached=%+v", err, refreshed, unbound.Session())
	}
	fetchedHandle, err := sb.Sessions().GetHandle(ctx, "sess-1")
	if err != nil || fetchedHandle.Session() == nil || fetchedHandle.Session().ID != "sess-1" {
		t.Fatalf("GetHandle: err=%v handle=%+v", err, fetchedHandle)
	}

	// SendInput via client & handle.
	if err := sb.Sessions().SendInput(ctx, "sess-1", []byte("rs\n")); err != nil {
		t.Fatalf("SendInput: %v", err)
	}
	if err := handle.SendInput(ctx, []byte("q\n")); err != nil {
		t.Fatalf("handle.SendInput: %v", err)
	}
	if len(sentInputs) != 2 || string(sentInputs[0]) != "rs\n" || string(sentInputs[1]) != "q\n" {
		t.Fatalf("unexpected sentInputs: %q", sentInputs)
	}

	// ReadOutput with cursor, MaxBytes, AllowHistoryGap, and gap metadata.
	page, err := handle.ReadOutput(ctx, &codewire.ReadSessionOutputOptions{
		Offset:          0,
		MaxBytes:        4096,
		AllowHistoryGap: true,
	})
	if err != nil {
		t.Fatalf("ReadOutput: %v", err)
	}
	if len(readReqs) != 1 || readReqs[0].GetOffset() != 0 || readReqs[0].GetLimit() != 4096 || !readReqs[0].GetAllowHistoryGap() {
		t.Fatalf("unexpected ReadSessionOutputRequest: %+v", readReqs)
	}
	if !page.HistoryGap || page.RetainedStartOffset != 128 || page.OutputStartOffset != 128 ||
		page.OutputEndOffset != 134 || page.NextOffset != 134 || page.EOF ||
		len(page.Chunks) != 1 || page.Chunks[0].Stream != codewire.SessionOutputStreamPTY ||
		page.Chunks[0].Text != "ready\n" {
		t.Fatalf("unexpected ReadOutput page: %+v", page)
	}

	// Restart without and with ExpectedLaunchGeneration.
	restarted, err := handle.Restart(ctx)
	if err != nil || restarted.LaunchGeneration != 3 {
		t.Fatalf("Restart (no opts): err=%v session=%+v", err, restarted)
	}
	if restartReqs[0].ExpectedLaunchGeneration != nil {
		t.Fatalf("expected nil ExpectedLaunchGeneration, got %v", *restartReqs[0].ExpectedLaunchGeneration)
	}
	expectedGen := uint64(3)
	restarted2, err := sb.Sessions().Restart(ctx, "sess-1", codewire.RestartSessionOptions{
		ExpectedLaunchGeneration: &expectedGen,
	})
	if err != nil || restarted2.LaunchGeneration != 4 {
		t.Fatalf("Restart (with gen): err=%v session=%+v", err, restarted2)
	}
	if restartReqs[1].ExpectedLaunchGeneration == nil || *restartReqs[1].ExpectedLaunchGeneration != 3 {
		t.Fatalf("expected ExpectedLaunchGeneration=3, got %+v", restartReqs[1].ExpectedLaunchGeneration)
	}

	// Stop updates cached handle snapshot.
	stopped, err := handle.Stop(ctx)
	if err != nil || stopped.State != codewire.SandboxSessionStateStopped || !stopped.CleanupUnknown {
		t.Fatalf("Stop: err=%v session=%+v", err, stopped)
	}
	if handle.Session().State != codewire.SandboxSessionStateStopped {
		t.Fatalf("handle cached state not updated after Stop: %+v", handle.Session())
	}
}

func TestSessionsValidationErrors(t *testing.T) {
	sb, _, _ := newManagedSessionSandbox(t, managedSessionHandler{})
	ctx := context.Background()

	cases := []struct {
		name string
		fn   func() error
	}{
		{"launch non-pty empty cmd", func() error { _, err := sb.Sessions().Launch(ctx, codewire.LaunchSessionOptions{}); return err }},
		{"launch both Command and ShellCommand", func() error {
			_, err := sb.Sessions().Launch(ctx, codewire.LaunchSessionOptions{Command: []string{"ls"}, ShellCommand: "ls"})
			return err
		}},
		{"launch conflicting WorkingDir and Cwd", func() error {
			_, err := sb.Sessions().Launch(ctx, codewire.LaunchSessionOptions{Command: []string{"ls"}, WorkingDir: "/a", Cwd: "/b"})
			return err
		}},
		{"launch conflicting Columns and Cols", func() error {
			_, err := sb.Sessions().Launch(ctx, codewire.LaunchSessionOptions{PTY: true, Columns: 80, Cols: 120})
			return err
		}},
		{"get empty sessionID", func() error { _, err := sb.Sessions().Get(ctx, ""); return err }},
		{"stop empty sessionID", func() error { _, err := sb.Sessions().Stop(ctx, ""); return err }},
		{"restart empty sessionID", func() error { _, err := sb.Sessions().Restart(ctx, ""); return err }},
		{"sendInput empty sessionID", func() error { return sb.Sessions().SendInput(ctx, "", []byte("x")) }},
		{"sendInput empty data", func() error { return sb.Sessions().SendInput(ctx, "sess-1", nil) }},
		{"readOutput empty sessionID", func() error { _, err := sb.Sessions().ReadOutput(ctx, "", nil); return err }},
		{"readOutput conflicting MaxBytes and Limit", func() error {
			_, err := sb.Sessions().ReadOutput(ctx, "sess-1", &codewire.ReadSessionOutputOptions{MaxBytes: 10, Limit: 20})
			return err
		}},
		{"attach empty sessionID", func() error { _, err := sb.Sessions().Attach(ctx, "", nil); return err }},
		{"wait empty sessionID", func() error { _, err := sb.Sessions().Wait(ctx, "", nil); return err }},
		{"wait negative timeout", func() error {
			_, err := sb.Sessions().Wait(ctx, "sess-1", &codewire.SessionWaitOptions{Timeout: -time.Second})
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.fn(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestSessionsAttachBidiStreamingAndClientTimeout(t *testing.T) {
	var mu sync.Mutex
	var gotOpen *codewirev1.AttachSessionOpen
	var gotStdin [][]byte
	var gotStdinAt []*codewirev1.AttachSessionInput
	var gotResizes []*codewirev1.AttachSessionResize
	var gotDetach bool

	_, _, serverURL := newManagedSessionSandbox(t, managedSessionHandler{})
	_ = serverURL

	client, server := newSandboxTestServer(t, func(mux *http.ServeMux) {
		mux.Handle(codewirev1connect.NewEnvironmentServiceHandler(sandboxEnvHandler{
			get: func(_ context.Context, _ *connect.Request[codewirev1.GetEnvironmentRequest]) (*connect.Response[codewirev1.GetEnvironmentResponse], error) {
				return connect.NewResponse(&codewirev1.GetEnvironmentResponse{
					Environment: protoEnv("sb_attach", codewirev1.EnvironmentState_ENVIRONMENT_STATE_RUNNING, nil),
				}), nil
			},
		}))
		mux.Handle(codewirev1connect.NewEnvironmentSessionServiceHandler(managedSessionHandler{
			attach: func(_ context.Context, stream *connect.BidiStream[codewirev1.AttachSessionRequest, codewirev1.AttachSessionResponse]) error {
				if ct := stream.RequestHeader().Get("Content-Type"); ct != "application/grpc" && ct != "application/grpc+proto" {
					return connect.NewError(connect.CodeInvalidArgument, errors.New("expected gRPC content-type over HTTPS, got "+ct))
				}
				first, err := stream.Receive()
				if err != nil {
					return err
				}
				mu.Lock()
				gotOpen = first.GetOpen()
				mu.Unlock()

				// Send gap, status with ProgramStatus, and output events.
				if err := stream.Send(&codewirev1.AttachSessionResponse{
					Event: &codewirev1.AttachSessionResponse_HistoryGap{
						HistoryGap: &codewirev1.EnvironmentSessionOutputGap{
							RequestedOffset:     10,
							RetainedStartOffset: 128,
						},
					},
				}); err != nil {
					return err
				}
				if err := stream.Send(&codewirev1.AttachSessionResponse{
					Event: &codewirev1.AttachSessionResponse_Status{
						Status: &codewirev1.AttachSessionStatus{
							Session: fullProtoSession("sess-attach", codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING, 1),
						},
					},
				}); err != nil {
					return err
				}
				if err := stream.Send(&codewirev1.AttachSessionResponse{
					Event: &codewirev1.AttachSessionResponse_Output{
						Output: &codewirev1.EnvironmentSessionOutputChunk{
							Offset:     128,
							NextOffset: 133,
							Stream:     codewirev1.EnvironmentSessionOutputStream_ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY,
							Data:       []byte("hello"),
						},
					},
				}); err != nil {
					return err
				}

				for {
					msg, err := stream.Receive()
					if errors.Is(err, io.EOF) {
						return nil
					}
					if err != nil {
						return err
					}
					mu.Lock()
					switch in := msg.GetInput().(type) {
					case *codewirev1.AttachSessionRequest_Stdin:
						gotStdin = append(gotStdin, append([]byte(nil), in.Stdin...))
					case *codewirev1.AttachSessionRequest_StdinAt:
						gotStdinAt = append(gotStdinAt, in.StdinAt)
					case *codewirev1.AttachSessionRequest_Resize:
						gotResizes = append(gotResizes, in.Resize)
					case *codewirev1.AttachSessionRequest_Detach:
						gotDetach = true
						mu.Unlock()
						return nil
					}
					mu.Unlock()
				}
			},
		}))
	})

	// Construct a client with a very short Timeout to prove Attach clears
	// http.Client.Timeout on streaming calls.
	shortHTTP := *server.Client()
	shortHTTP.Timeout = 100 * time.Millisecond
	shortClient := codewire.New("cw_test_key",
		codewire.WithAPIURL(server.URL),
		codewire.WithOrganizationID("org_test"),
		codewire.WithHTTPClient(&shortHTTP),
	)
	_ = client
	sb, err := shortClient.Sandboxes.Get(context.Background(), "sb_attach")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	att, err := sb.Sessions().Handle("sess-attach").Attach(context.Background(), &codewire.AttachSessionOptions{
		OutputOffset: 10,
		InputStream:  "client-stream-1",
		InputOffset:  64,
	})
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	defer func() { _ = att.Close() }()

	if att.SessionID() != "sess-attach" {
		t.Fatalf("unexpected attachment SessionID: %q", att.SessionID())
	}

	// Receive 1: HistoryGap
	ev1, err := att.Receive()
	if err != nil || ev1.Kind != codewire.AttachSessionEventHistoryGap ||
		ev1.HistoryGap == nil || ev1.HistoryGap.RequestedOffset != 10 || ev1.HistoryGap.RetainedStartOffset != 128 {
		t.Fatalf("unexpected event 1: err=%v ev=%+v", err, ev1)
	}

	// Receive 2: Status + ProgramStatus
	ev2, err := att.Receive()
	if err != nil || ev2.Kind != codewire.AttachSessionEventStatus ||
		ev2.Status == nil || ev2.Status.ID != "sess-attach" ||
		ev2.ProgramStatus == nil || ev2.ProgramStatus.App != "vite" ||
		ev2.ProgramStatus.State != codewire.EnvironmentSessionProgramStatusStateWorking {
		t.Fatalf("unexpected event 2: err=%v ev=%+v", err, ev2)
	}

	// Receive 3: Output
	ev3, err := att.Receive()
	if err != nil || ev3.Kind != codewire.AttachSessionEventOutput ||
		ev3.Output == nil || ev3.Output.Text != "hello" || ev3.Output.Offset != 128 || ev3.Output.NextOffset != 133 {
		t.Fatalf("unexpected event 3: err=%v ev=%+v", err, ev3)
	}

	// Sleep past the 100ms client timeout to confirm stream stays alive.
	time.Sleep(150 * time.Millisecond)

	// Client validation checks on live attachment.
	if err := att.SendInput(nil); err == nil {
		t.Fatal("expected error for empty SendInput")
	}
	if err := att.SendInputAt(nil, 64); err == nil {
		t.Fatal("expected error for empty SendInputAt")
	}
	if err := att.Resize(0, 24); err == nil {
		t.Fatal("expected error for zero columns Resize")
	}

	// Send input, deduplicated input, resize, and detach.
	if err := att.SendInput([]byte("ls\n")); err != nil {
		t.Fatalf("SendInput: %v", err)
	}
	if err := att.SendInputAt([]byte("pwd\n"), 64); err != nil {
		t.Fatalf("SendInputAt: %v", err)
	}
	if err := att.Resize(140, 48); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	if err := att.Detach(); err != nil {
		t.Fatalf("Detach: %v", err)
	}
	if err := att.SendInput([]byte("after-detach")); err == nil {
		t.Fatal("expected error sending after Detach")
	}

	// Server ends stream cleanly with io.EOF.
	if _, err := att.Receive(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF after detach, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotOpen == nil || gotOpen.GetOrgId() != "org_test" || gotOpen.GetEnvironmentId() != "sb_attach" ||
		gotOpen.GetSessionId() != "sess-attach" || gotOpen.GetOutputOffset() != 10 ||
		gotOpen.GetInputStream() != "client-stream-1" || gotOpen.GetInputOffset() != 64 {
		t.Fatalf("unexpected AttachSessionOpen: %+v", gotOpen)
	}
	if len(gotStdin) != 1 || string(gotStdin[0]) != "ls\n" {
		t.Fatalf("unexpected gotStdin: %q", gotStdin)
	}
	if len(gotStdinAt) != 1 || string(gotStdinAt[0].GetData()) != "pwd\n" || gotStdinAt[0].GetOffset() != 64 {
		t.Fatalf("unexpected gotStdinAt: %+v", gotStdinAt)
	}
	if len(gotResizes) != 1 || gotResizes[0].GetColumns() != 140 || gotResizes[0].GetRows() != 48 {
		t.Fatalf("unexpected gotResizes: %+v", gotResizes)
	}
	if !gotDetach {
		t.Fatal("expected server to receive Detach frame")
	}
}

func TestSessionsWaitAndErrorMapping(t *testing.T) {
	var okPolls atomic.Int32

	sb, _, _ := newManagedSessionSandbox(t, managedSessionHandler{
		get: func(_ context.Context, req *connect.Request[codewirev1.GetSessionRequest]) (*connect.Response[codewirev1.GetSessionResponse], error) {
			switch req.Msg.GetSessionId() {
			case "sess-ok":
				n := okPolls.Add(1)
				state := codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING
				var ec *int32
				if n >= 2 {
					state = codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_EXITED
					v := int32(0)
					ec = &v
				}
				sess := fullProtoSession("sess-ok", state, 1)
				sess.ExitCode = ec
				return connect.NewResponse(&codewirev1.GetSessionResponse{Session: sess}), nil
			case "sess-nonzero":
				v := int32(23)
				sess := fullProtoSession("sess-nonzero", codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_EXITED, 1)
				sess.ExitCode = &v
				sess.StatusMessage = "boom"
				return connect.NewResponse(&codewirev1.GetSessionResponse{Session: sess}), nil
			case "sess-stuck":
				return connect.NewResponse(&codewirev1.GetSessionResponse{
					Session: fullProtoSession("sess-stuck", codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING, 1),
				}), nil
			case "sess-missing":
				err := connect.NewError(connect.CodeNotFound, errors.New("session not found"))
				err.AddDetail(errorInfoDetail(t, "SESSION_NOT_FOUND", "req-sess-404"))
				return nil, err
			case "sess-denied":
				err := connect.NewError(connect.CodePermissionDenied, errors.New("forbidden"))
				err.AddDetail(errorInfoDetail(t, "FORBIDDEN", "req-sess-403"))
				return nil, err
			default:
				return connect.NewResponse(&codewirev1.GetSessionResponse{}), nil
			}
		},
	})

	ctx := context.Background()

	// Wait succeeds on 2nd poll and updates SessionHandle snapshot.
	h := sb.Sessions().Handle("sess-ok")
	done, err := h.Wait(ctx, &codewire.SessionWaitOptions{PollInterval: 5 * time.Millisecond, Check: true})
	if err != nil || done.State != codewire.SandboxSessionStateExited || done.ExitCode == nil || *done.ExitCode != 0 {
		t.Fatalf("Wait(sess-ok): err=%v done=%+v", err, done)
	}
	if h.Session() == nil || h.Session().State != codewire.SandboxSessionStateExited {
		t.Fatalf("handle cached session not updated after Wait: %+v", h.Session())
	}

	// Wait with Check: true returns *CommandExitError on non-zero exit.
	_, err = sb.Sessions().Wait(ctx, "sess-nonzero", &codewire.SessionWaitOptions{PollInterval: 5 * time.Millisecond, Check: true})
	var exitErr *codewire.CommandExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode != 23 {
		t.Fatalf("expected CommandExitError(23), got %T (%v)", err, err)
	}

	// Wait with Timeout returns *TimeoutError wrapping context.DeadlineExceeded.
	_, err = sb.Sessions().Wait(ctx, "sess-stuck", &codewire.SessionWaitOptions{
		Timeout:      25 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
	})
	var timeoutErr *codewire.TimeoutError
	if !errors.As(err, &timeoutErr) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected TimeoutError wrapping DeadlineExceeded, got %T (%v)", err, err)
	}

	// Error mapping: NotFoundError & PermissionDeniedError.
	_, err = sb.Sessions().Get(ctx, "sess-missing")
	var notFound *codewire.NotFoundError
	if !errors.As(err, &notFound) || notFound.StatusCode != 404 || notFound.Reason != "SESSION_NOT_FOUND" || notFound.RequestID != "req-sess-404" {
		t.Fatalf("expected NotFoundError, got %T (%v)", err, err)
	}

	_, err = sb.Sessions().Get(ctx, "sess-denied")
	var permErr *codewire.PermissionDeniedError
	if !errors.As(err, &permErr) || permErr.StatusCode != 403 || permErr.RequestID != "req-sess-403" {
		t.Fatalf("expected PermissionDeniedError, got %T (%v)", err, err)
	}

	// Omitted session in response returns an error.
	if _, err := sb.Sessions().Get(ctx, "sess-empty"); err == nil {
		t.Fatal("expected error when GetSession omits session")
	}
}

func TestCommandAndTerminalSessionPassThroughAndRestart(t *testing.T) {
	var launchReqs []*codewirev1.LaunchSessionRequest
	var restartReqs []*codewirev1.RestartSessionRequest

	sb, _, _ := newManagedSessionSandbox(t, managedSessionHandler{
		launch: func(_ context.Context, req *connect.Request[codewirev1.LaunchSessionRequest]) (*connect.Response[codewirev1.LaunchSessionResponse], error) {
			launchReqs = append(launchReqs, req.Msg)
			sess := fullProtoSession("sess-cmd", codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING, 1)
			sess.Command = req.Msg.GetCommand()
			sess.Pty = req.Msg.GetPty()
			sess.Name = req.Msg.GetName()
			sess.ParentSessionId = req.Msg.ParentSessionId
			sess.EndAfterDetachedSeconds = req.Msg.GetEndAfterDetachedSeconds()
			return connect.NewResponse(&codewirev1.LaunchSessionResponse{Session: sess}), nil
		},
		restart: func(_ context.Context, req *connect.Request[codewirev1.RestartSessionRequest]) (*connect.Response[codewirev1.RestartSessionResponse], error) {
			restartReqs = append(restartReqs, req.Msg)
			return connect.NewResponse(&codewirev1.RestartSessionResponse{
				Session: fullProtoSession(req.Msg.GetSessionId(), codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING, 2),
			}), nil
		},
	})

	ctx := context.Background()

	// Commands.Start pass-through of Name, ParentSessionID, EndAfterDetachedSeconds + Session() + Restart().
	cmdHandle, err := sb.Commands.Start(ctx, "tail -f /var/log/app.log", &codewire.CommandRunOptions{
		Name:                    "log-tail",
		ParentSessionID:         "parent-cmd-1",
		EndAfterDetachedSeconds: 1800,
	})
	if err != nil {
		t.Fatalf("Commands.Start: %v", err)
	}
	if len(launchReqs) != 1 || launchReqs[0].GetName() != "log-tail" ||
		launchReqs[0].GetParentSessionId() != "parent-cmd-1" ||
		launchReqs[0].GetEndAfterDetachedSeconds() != 1800 {
		t.Fatalf("unexpected Commands.Start LaunchSessionRequest: %+v", launchReqs[0])
	}
	if cmdHandle.Session() == nil || cmdHandle.Session().Name != "log-tail" || cmdHandle.Session().LaunchGeneration != 1 {
		t.Fatalf("unexpected cmdHandle.Session(): %+v", cmdHandle.Session())
	}
	restarted, err := cmdHandle.Restart(ctx)
	if err != nil || restarted.LaunchGeneration != 2 || cmdHandle.Session().LaunchGeneration != 2 {
		t.Fatalf("cmdHandle.Restart: err=%v restarted=%+v cached=%+v", err, restarted, cmdHandle.Session())
	}

	// Terminal.Open pass-through of Name, ParentSessionID, EndAfterDetachedSeconds + Restart().
	term, err := sb.Terminal.Open(ctx, &codewire.TerminalOpenOptions{
		Cols:                    100,
		Rows:                    30,
		Name:                    "shell-1",
		ParentSessionID:         "parent-term-1",
		EndAfterDetachedSeconds: 600,
	})
	if err != nil {
		t.Fatalf("Terminal.Open: %v", err)
	}
	if len(launchReqs) != 2 || launchReqs[1].GetName() != "shell-1" ||
		launchReqs[1].GetParentSessionId() != "parent-term-1" ||
		launchReqs[1].GetEndAfterDetachedSeconds() != 600 {
		t.Fatalf("unexpected Terminal.Open LaunchSessionRequest: %+v", launchReqs[1])
	}
	gen := uint64(1)
	termRestarted, err := term.Restart(ctx, codewire.RestartSessionOptions{ExpectedLaunchGeneration: &gen})
	if err != nil || termRestarted.LaunchGeneration != 2 || len(restartReqs) != 2 ||
		restartReqs[1].ExpectedLaunchGeneration == nil || *restartReqs[1].ExpectedLaunchGeneration != 1 {
		t.Fatalf("term.Restart: err=%v restarted=%+v reqs=%+v", err, termRestarted, restartReqs)
	}
}
