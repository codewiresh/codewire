package codewire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	codewirev1connect "github.com/codewiresh/codewire/libs/gen-go/codewire/v1/codewirev1connect"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/emptypb"
)

// EnvironmentSessionState is the lifecycle state of a durable session.
type EnvironmentSessionState = SandboxSessionState

// EnvironmentSessionProgramStatusState is the sanitized OSC 7501 program
// status state reported by a live PTY session.
type EnvironmentSessionProgramStatusState string

const (
	EnvironmentSessionProgramStatusStateUnspecified EnvironmentSessionProgramStatusState = "unspecified"
	EnvironmentSessionProgramStatusStateIdle        EnvironmentSessionProgramStatusState = "idle"
	EnvironmentSessionProgramStatusStateWorking     EnvironmentSessionProgramStatusState = "working"
	EnvironmentSessionProgramStatusStateBlocked     EnvironmentSessionProgramStatusState = "blocked"
	EnvironmentSessionProgramStatusStateDone        EnvironmentSessionProgramStatusState = "done"
	EnvironmentSessionProgramStatusStateError       EnvironmentSessionProgramStatusState = "error"
)

// EnvironmentSessionProgramStatus is the latest sanitized OSC 7501 program
// status report from a live PTY session.
type EnvironmentSessionProgramStatus struct {
	State     EnvironmentSessionProgramStatusState `json:"state"`
	App       string                               `json:"app"`
	Kind      string                               `json:"kind"`
	Title     string                               `json:"title"`
	Message   string                               `json:"message"`
	UpdatedAt *string                              `json:"updated_at,omitempty"`
}

// EnvironmentSession is the published durable-session record.
type EnvironmentSession struct {
	ID                      string                           `json:"id"`
	SessionID               string                           `json:"session_id"`
	Name                    string                           `json:"name"`
	State                   SandboxSessionState              `json:"state"`
	Command                 []string                         `json:"command"`
	WorkingDir              string                           `json:"working_dir"`
	PTY                     bool                             `json:"pty"`
	CreatedAt               *string                          `json:"created_at,omitempty"`
	StartedAt               *string                          `json:"started_at,omitempty"`
	FinishedAt              *string                          `json:"finished_at,omitempty"`
	ExitCode                *int32                           `json:"exit_code,omitempty"`
	OutputStartOffset       uint64                           `json:"output_start_offset"`
	OutputEndOffset         uint64                           `json:"output_end_offset"`
	StatusMessage           string                           `json:"status_message"`
	ParentSessionID         *string                          `json:"parent_session_id,omitempty"`
	CleanupUnknown          bool                             `json:"cleanup_unknown"`
	LaunchGeneration        uint64                           `json:"launch_generation"`
	EndAfterDetachedSeconds uint32                           `json:"end_after_detached_seconds"`
	InputEndOffset          *uint64                          `json:"input_end_offset,omitempty"`
	ProgramStatus           *EnvironmentSessionProgramStatus `json:"program_status,omitempty"`
}

// LaunchSessionOptions configures [SessionsClient.Launch] and
// [SessionsClient.Run].
type LaunchSessionOptions struct {
	// Command is the explicit argv vector to run. Mutually exclusive with
	// ShellCommand. For PTY sessions, omitting both Command and ShellCommand
	// runs the environment's default shell.
	Command []string
	// ShellCommand runs a shell command string via ["/bin/sh", "-c", cmd].
	// Mutually exclusive with Command.
	ShellCommand string
	// WorkingDir sets the working directory inside the Sandbox. Mutually
	// exclusive with a different Cwd.
	WorkingDir string
	// Cwd is an alias for WorkingDir.
	Cwd string
	// Env sets extra environment variables for the session.
	Env map[string]string
	// PTY allocates a pseudo-terminal for the session.
	PTY bool
	// Term sets TERM when PTY is true. Defaults to "xterm-256color" when empty
	// and PTY is true.
	Term string
	// Columns sets PTY width in columns. Mutually exclusive with a different
	// Cols. Defaults to 80 when PTY is true and both are zero.
	Columns uint32
	// Cols is an alias for Columns.
	Cols uint32
	// Rows sets PTY height in rows. Defaults to 24 when PTY is true and zero.
	Rows uint32
	// Name is an optional session label unique among retained records in this
	// environment (1..64 ASCII bytes, alphanumeric first).
	Name string
	// ParentSessionID is the canonical UUID of a parent session in the same
	// environment.
	ParentSessionID string
	// EndAfterDetachedSeconds ends the session once no client has been attached
	// for this many seconds (0 means never; at most 604800).
	EndAfterDetachedSeconds uint32
}

// RestartSessionOptions configures [SessionsClient.Restart],
// [SessionHandle.Restart], and [CommandHandle.Restart].
type RestartSessionOptions struct {
	// ExpectedLaunchGeneration, when non-nil, requires the session's current
	// launch generation to match before restarting.
	ExpectedLaunchGeneration *uint64
}

// ReadSessionOutputOptions configures [SessionsClient.ReadOutput] and
// [SessionHandle.ReadOutput].
type ReadSessionOutputOptions struct {
	// Offset is the absolute byte cursor to read from.
	Offset uint64
	// MaxBytes caps the number of output bytes returned (maps to proto limit).
	MaxBytes uint64
	// Limit is an alias for MaxBytes. Mutually exclusive with a different
	// non-zero MaxBytes.
	Limit uint64
	// AllowHistoryGap opts into partial replay when Offset precedes retained
	// history.
	AllowHistoryGap bool
}

// AttachSessionOptions configures [SessionsClient.Attach],
// [SessionHandle.Attach], and [CommandHandle.Attach].
type AttachSessionOptions struct {
	// OutputOffset resumes output replay from this absolute byte cursor.
	OutputOffset uint64
	// InputStream identifies the client's deduplicated input stream across
	// reattachments. Empty disables input-offset tracking.
	InputStream string
	// InputOffset is the client's current byte position in InputStream.
	InputOffset uint64
}

// SessionWaitOptions configures [SessionsClient.Wait] and [SessionHandle.Wait].
type SessionWaitOptions struct {
	// Timeout bounds waiting before returning [*TimeoutError]. Zero waits until
	// ctx is cancelled or the session terminates.
	Timeout time.Duration
	// PollInterval sets the polling cadence. Defaults to 200ms.
	PollInterval time.Duration
	// Check returns a [*CommandExitError] when the session terminates with a
	// non-zero exit code or in a non-exited failure state.
	Check bool
}

// SessionOutputGap reports that the requested output cursor preceded the
// oldest retained output byte.
type SessionOutputGap struct {
	RequestedOffset     uint64 `json:"requested_offset"`
	RetainedStartOffset uint64 `json:"retained_start_offset"`
}

// AttachSessionEventKind identifies which event was received on a
// [SessionAttachment].
type AttachSessionEventKind string

const (
	AttachSessionEventOutput     AttachSessionEventKind = "output"
	AttachSessionEventStatus     AttachSessionEventKind = "status"
	AttachSessionEventHistoryGap AttachSessionEventKind = "history_gap"
)

// AttachSessionEvent is one server event received on a [SessionAttachment].
type AttachSessionEvent struct {
	Kind          AttachSessionEventKind           `json:"kind"`
	Output        *SessionOutputChunk              `json:"output,omitempty"`
	Status        *EnvironmentSession              `json:"status,omitempty"`
	HistoryGap    *SessionOutputGap                `json:"history_gap,omitempty"`
	ProgramStatus *EnvironmentSessionProgramStatus `json:"program_status,omitempty"`
}

// SessionsClient provides full durable session (managed run) operations on a
// [Sandbox].
type SessionsClient struct {
	client *Client
	orgID  string
	envID  string
}

// Launch starts a durable command or PTY session and returns its
// [*SessionHandle].
func (c *SessionsClient) Launch(ctx context.Context, opts LaunchSessionOptions) (*SessionHandle, error) {
	req, err := buildLaunchSessionRequest(c.orgID, c.envID, opts)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.sessions.LaunchSession(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetSession() == nil {
		return nil, errors.New("codewire: launch session response omitted session")
	}
	session := fromProtoSession(resp.Msg.GetSession())
	return newSessionHandle(c, session.SessionID, &session), nil
}

// Run launches a managed session and returns its [*SessionHandle]. It is an
// alias for [SessionsClient.Launch].
func (c *SessionsClient) Run(ctx context.Context, opts LaunchSessionOptions) (*SessionHandle, error) {
	return c.Launch(ctx, opts)
}

// List returns all retained durable sessions in this Sandbox.
func (c *SessionsClient) List(ctx context.Context) ([]EnvironmentSession, error) {
	resp, err := c.client.sessions.ListSessions(ctx, connect.NewRequest(&codewirev1.ListSessionsRequest{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	sessions := make([]EnvironmentSession, 0, len(resp.Msg.GetSessions()))
	for _, s := range resp.Msg.GetSessions() {
		sessions = append(sessions, fromProtoSession(s))
	}
	return sessions, nil
}

// Get fetches one durable session record by ID.
func (c *SessionsClient) Get(ctx context.Context, sessionID string) (*EnvironmentSession, error) {
	if err := validateSessionID(sessionID); err != nil {
		return nil, err
	}
	resp, err := c.client.sessions.GetSession(ctx, connect.NewRequest(&codewirev1.GetSessionRequest{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
		SessionId:     sessionID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetSession() == nil {
		return nil, errors.New("codewire: session response omitted session")
	}
	session := fromProtoSession(resp.Msg.GetSession())
	return &session, nil
}

// Handle returns a [*SessionHandle] bound to sessionID without issuing an RPC.
func (c *SessionsClient) Handle(sessionID string) *SessionHandle {
	return newSessionHandle(c, sessionID, nil)
}

// GetHandle fetches sessionID and returns a [*SessionHandle] populated with
// the latest [*EnvironmentSession] snapshot.
func (c *SessionsClient) GetHandle(ctx context.Context, sessionID string) (*SessionHandle, error) {
	session, err := c.Get(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	return newSessionHandle(c, session.SessionID, session), nil
}

// Stop terminates a running durable session and returns its updated record.
func (c *SessionsClient) Stop(ctx context.Context, sessionID string) (*EnvironmentSession, error) {
	if err := validateSessionID(sessionID); err != nil {
		return nil, err
	}
	resp, err := c.client.sessions.StopSession(ctx, connect.NewRequest(&codewirev1.StopSessionRequest{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
		SessionId:     sessionID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetSession() == nil {
		return nil, errors.New("codewire: stop session response omitted session")
	}
	session := fromProtoSession(resp.Msg.GetSession())
	return &session, nil
}

// Restart restarts a durable session via RestartSession and returns its
// updated record.
func (c *SessionsClient) Restart(ctx context.Context, sessionID string, opts ...RestartSessionOptions) (*EnvironmentSession, error) {
	if err := validateSessionID(sessionID); err != nil {
		return nil, err
	}
	req := &codewirev1.RestartSessionRequest{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
		SessionId:     sessionID,
	}
	if len(opts) > 0 && opts[0].ExpectedLaunchGeneration != nil {
		gen := *opts[0].ExpectedLaunchGeneration
		req.ExpectedLaunchGeneration = &gen
	}
	resp, err := c.client.sessions.RestartSession(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetSession() == nil {
		return nil, errors.New("codewire: restart session response omitted session")
	}
	session := fromProtoSession(resp.Msg.GetSession())
	return &session, nil
}

// SendInput writes bytes to the running session's stdin or PTY.
func (c *SessionsClient) SendInput(ctx context.Context, sessionID string, data []byte) error {
	if err := validateSessionID(sessionID); err != nil {
		return err
	}
	if len(data) == 0 {
		return errors.New("codewire: session input payload must not be empty")
	}
	_, err := c.client.sessions.SendSessionInput(ctx, connect.NewRequest(&codewirev1.SendSessionInputRequest{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
		SessionId:     sessionID,
		Data:          append([]byte(nil), data...),
	}))
	return connectSDKError(err)
}

// ReadOutput reads retained output chunks starting from opts.Offset (default 0).
func (c *SessionsClient) ReadOutput(ctx context.Context, sessionID string, opts *ReadSessionOutputOptions) (*SessionOutputPage, error) {
	if err := validateSessionID(sessionID); err != nil {
		return nil, err
	}
	req := &codewirev1.ReadSessionOutputRequest{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
		SessionId:     sessionID,
	}
	if opts != nil {
		if opts.MaxBytes > 0 && opts.Limit > 0 && opts.MaxBytes != opts.Limit {
			return nil, errors.New("codewire: set either MaxBytes or Limit, not both")
		}
		limit := opts.MaxBytes
		if limit == 0 {
			limit = opts.Limit
		}
		req.Offset = opts.Offset
		req.Limit = limit
		req.AllowHistoryGap = opts.AllowHistoryGap
	}
	resp, err := c.client.sessions.ReadSessionOutput(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	return fromProtoOutputPage(resp.Msg), nil
}

// Attach opens a bidirectional AttachSession stream for sessionID, sends the
// initial AttachSessionOpen frame, and returns a live [*SessionAttachment].
func (c *SessionsClient) Attach(ctx context.Context, sessionID string, opts *AttachSessionOptions) (*SessionAttachment, error) {
	if err := validateSessionID(sessionID); err != nil {
		return nil, err
	}
	var o AttachSessionOptions
	if opts != nil {
		o = *opts
	}
	streamCtx, cancel := context.WithCancel(ctx)
	stream := c.sessionStreamClient().AttachSession(streamCtx)
	if err := stream.Send(&codewirev1.AttachSessionRequest{
		Input: &codewirev1.AttachSessionRequest_Open{
			Open: &codewirev1.AttachSessionOpen{
				OrgId:         c.orgID,
				EnvironmentId: c.envID,
				SessionId:     sessionID,
				OutputOffset:  o.OutputOffset,
				InputStream:   o.InputStream,
				InputOffset:   o.InputOffset,
			},
		},
	}); err != nil {
		cancel()
		_ = stream.CloseRequest()
		_ = stream.CloseResponse()
		return nil, connectSDKError(err)
	}
	return &SessionAttachment{
		sessionID: sessionID,
		stream:    stream,
		cancel:    cancel,
	}, nil
}

// Wait polls until sessionID reaches a terminal state and returns its final
// [*EnvironmentSession] record.
func (c *SessionsClient) Wait(ctx context.Context, sessionID string, opts *SessionWaitOptions) (*EnvironmentSession, error) {
	if err := validateSessionID(sessionID); err != nil {
		return nil, err
	}
	pollInterval := defaultSessionPollInterval
	var timeout time.Duration
	var check bool
	if opts != nil {
		if opts.PollInterval > 0 {
			pollInterval = opts.PollInterval
		}
		if opts.Timeout < 0 {
			return nil, errors.New("codewire: timeout must be positive")
		}
		timeout = opts.Timeout
		check = opts.Check
	}

	waitCtx := ctx
	var cancel context.CancelFunc
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
		waitCtx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}

	for {
		session, err := c.Get(waitCtx, sessionID)
		if err != nil {
			return nil, err
		}
		if isTerminalSessionState(session.State) {
			if check {
				exitCode := 1
				if session.ExitCode != nil {
					exitCode = int(*session.ExitCode)
				} else if session.State == SandboxSessionStateExited {
					exitCode = 0
				}
				if exitCode != 0 {
					return nil, newCommandExitError(exitCode, "", session.StatusMessage, session.Command)
				}
			}
			return session, nil
		}
		waitFor := pollInterval
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return nil, newTimeoutError(
					fmt.Sprintf("session %s did not finish within %s", sessionID, timeout),
					context.DeadlineExceeded,
				)
			}
			if rem < waitFor {
				waitFor = rem
			}
		}
		timer := time.NewTimer(waitFor)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			if errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
				detail := fmt.Sprintf("session %s did not finish before deadline", sessionID)
				if timeout > 0 {
					detail = fmt.Sprintf("session %s did not finish within %s", sessionID, timeout)
				}
				return nil, newTimeoutError(detail, waitCtx.Err())
			}
			return nil, waitCtx.Err()
		case <-timer.C:
		}
	}
}

// sessionStreamClient clears http.Client.Timeout so a client constructed with
// WithTimeout does not truncate long-lived AttachSession streams, and uses the
// gRPC protocol over HTTPS so full-duplex bidirectional streaming is not
// buffered by edge proxies that only pass full-duplex HTTP/2 for gRPC.
func (c *SessionsClient) sessionStreamClient() codewirev1connect.EnvironmentSessionServiceClient {
	opts := []connect.ClientOption{connect.WithInterceptors(c.client.auth)}
	if strings.HasPrefix(strings.ToLower(c.client.baseURL), "https://") {
		opts = append(opts, connect.WithGRPC())
	}
	httpClient := c.client.httpClient
	if httpClient != nil && httpClient.Timeout != 0 {
		httpCopy := *httpClient
		httpCopy.Timeout = 0
		httpClient = &httpCopy
	}
	return codewirev1connect.NewEnvironmentSessionServiceClient(httpClient, c.client.baseURL, opts...)
}

// SessionHandle is a handle to a durable session bound to a [Sandbox].
type SessionHandle struct {
	sessions  *SessionsClient
	sessionID string
	mu        sync.RWMutex
	session   *EnvironmentSession
}

func newSessionHandle(sessions *SessionsClient, sessionID string, snapshot *EnvironmentSession) *SessionHandle {
	return &SessionHandle{
		sessions:  sessions,
		sessionID: sessionID,
		session:   cloneEnvironmentSession(snapshot),
	}
}

// ID returns the session's stable opaque identifier.
func (h *SessionHandle) ID() string { return h.sessionID }

// SessionID returns the session's stable opaque identifier.
func (h *SessionHandle) SessionID() string { return h.sessionID }

// Session returns a copy of the last observed [*EnvironmentSession] metadata,
// or nil if the handle was created via [SessionsClient.Handle] and has not
// yet been refreshed.
func (h *SessionHandle) Session() *EnvironmentSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return cloneEnvironmentSession(h.session)
}

func (h *SessionHandle) setSession(session *EnvironmentSession) {
	if session == nil {
		return
	}
	h.mu.Lock()
	h.session = cloneEnvironmentSession(session)
	h.mu.Unlock()
}

// Get fetches the latest [*EnvironmentSession] record and updates the handle's
// cached snapshot.
func (h *SessionHandle) Get(ctx context.Context) (*EnvironmentSession, error) {
	session, err := h.sessions.Get(ctx, h.sessionID)
	if err != nil {
		return nil, err
	}
	h.setSession(session)
	return session, nil
}

// Refresh reloads the session record from the server. It is an alias for
// [SessionHandle.Get].
func (h *SessionHandle) Refresh(ctx context.Context) (*EnvironmentSession, error) {
	return h.Get(ctx)
}

// Stop stops the session and updates the handle's cached snapshot.
func (h *SessionHandle) Stop(ctx context.Context) (*EnvironmentSession, error) {
	session, err := h.sessions.Stop(ctx, h.sessionID)
	if err != nil {
		return nil, err
	}
	h.setSession(session)
	return session, nil
}

// Restart restarts the session via RestartSession and updates the handle's
// cached snapshot.
func (h *SessionHandle) Restart(ctx context.Context, opts ...RestartSessionOptions) (*EnvironmentSession, error) {
	session, err := h.sessions.Restart(ctx, h.sessionID, opts...)
	if err != nil {
		return nil, err
	}
	h.setSession(session)
	return session, nil
}

// SendInput writes bytes to the running session's stdin or PTY.
func (h *SessionHandle) SendInput(ctx context.Context, data []byte) error {
	return h.sessions.SendInput(ctx, h.sessionID, data)
}

// ReadOutput reads retained output chunks starting from opts.Offset (default 0).
func (h *SessionHandle) ReadOutput(ctx context.Context, opts *ReadSessionOutputOptions) (*SessionOutputPage, error) {
	return h.sessions.ReadOutput(ctx, h.sessionID, opts)
}

// Attach opens a live bidirectional [SessionAttachment] to this session.
func (h *SessionHandle) Attach(ctx context.Context, opts *AttachSessionOptions) (*SessionAttachment, error) {
	return h.sessions.Attach(ctx, h.sessionID, opts)
}

// Wait blocks until the session reaches a terminal state, updates the handle's
// cached snapshot, and returns the final [*EnvironmentSession].
func (h *SessionHandle) Wait(ctx context.Context, opts *SessionWaitOptions) (*EnvironmentSession, error) {
	session, err := h.sessions.Wait(ctx, h.sessionID, opts)
	if err != nil {
		return nil, err
	}
	h.setSession(session)
	return session, nil
}

// SessionAttachment is a live bidirectional AttachSession stream.
type SessionAttachment struct {
	sessionID string
	stream    *connect.BidiStreamForClient[codewirev1.AttachSessionRequest, codewirev1.AttachSessionResponse]
	cancel    context.CancelFunc

	sendMu   sync.Mutex
	detached bool
	closed   bool
}

// SessionID returns the attached session's identifier.
func (a *SessionAttachment) SessionID() string { return a.sessionID }

// Receive waits for the next server event on the attachment stream. It returns
// [io.EOF] when the server closes the stream cleanly.
func (a *SessionAttachment) Receive() (*AttachSessionEvent, error) {
	msg, err := a.stream.Receive()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, connectSDKError(err)
	}
	return fromProtoAttachEvent(msg), nil
}

// SendInput sends raw stdin/PTY bytes over the attachment stream.
func (a *SessionAttachment) SendInput(data []byte) error {
	if len(data) == 0 {
		return errors.New("codewire: session input payload must not be empty")
	}
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if a.closed || a.detached {
		return errors.New("codewire: session attachment is closed")
	}
	return connectSDKError(a.stream.Send(&codewirev1.AttachSessionRequest{
		Input: &codewirev1.AttachSessionRequest_Stdin{
			Stdin: append([]byte(nil), data...),
		},
	}))
}

// SendInputAt sends deduplicated input bytes at offset in the attachment's
// named input stream.
func (a *SessionAttachment) SendInputAt(data []byte, offset uint64) error {
	if len(data) == 0 {
		return errors.New("codewire: session input payload must not be empty")
	}
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if a.closed || a.detached {
		return errors.New("codewire: session attachment is closed")
	}
	return connectSDKError(a.stream.Send(&codewirev1.AttachSessionRequest{
		Input: &codewirev1.AttachSessionRequest_StdinAt{
			StdinAt: &codewirev1.AttachSessionInput{
				Data:   append([]byte(nil), data...),
				Offset: offset,
			},
		},
	}))
}

// Resize sends a terminal resize event on the attachment stream.
func (a *SessionAttachment) Resize(columns, rows uint32) error {
	if columns == 0 || rows == 0 {
		return errors.New("codewire: terminal resize columns and rows must be positive")
	}
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if a.closed || a.detached {
		return errors.New("codewire: session attachment is closed")
	}
	return connectSDKError(a.stream.Send(&codewirev1.AttachSessionRequest{
		Input: &codewirev1.AttachSessionRequest_Resize{
			Resize: &codewirev1.AttachSessionResize{
				Columns: columns,
				Rows:    rows,
			},
		},
	}))
}

// Detach sends an explicit detach frame and closes the client request stream.
func (a *SessionAttachment) Detach() error {
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	if a.closed || a.detached {
		return nil
	}
	a.detached = true
	sendErr := a.stream.Send(&codewirev1.AttachSessionRequest{
		Input: &codewirev1.AttachSessionRequest_Detach{
			Detach: &emptypb.Empty{},
		},
	})
	closeErr := a.stream.CloseRequest()
	if sendErr != nil {
		return connectSDKError(sendErr)
	}
	return connectSDKError(closeErr)
}

// Close cancels and closes both sides of the attachment stream.
func (a *SessionAttachment) Close() error {
	a.sendMu.Lock()
	if a.closed {
		a.sendMu.Unlock()
		return nil
	}
	a.closed = true
	reqErr := a.stream.CloseRequest()
	a.sendMu.Unlock()

	a.cancel()
	respErr := a.stream.CloseResponse()
	if reqErr != nil && !errors.Is(reqErr, io.EOF) {
		return connectSDKError(reqErr)
	}
	if respErr != nil && !errors.Is(respErr, io.EOF) {
		return connectSDKError(respErr)
	}
	return nil
}

func validateSessionID(sessionID string) error {
	if sessionID == "" {
		return errors.New("codewire: session ID must be non-empty")
	}
	return nil
}

func buildLaunchSessionRequest(orgID, envID string, opts LaunchSessionOptions) (*codewirev1.LaunchSessionRequest, error) {
	if len(opts.Command) > 0 && opts.ShellCommand != "" {
		return nil, errors.New("codewire: set either Command or ShellCommand, not both")
	}
	if opts.WorkingDir != "" && opts.Cwd != "" && opts.WorkingDir != opts.Cwd {
		return nil, errors.New("codewire: set either WorkingDir or Cwd, not both")
	}
	if opts.Columns > 0 && opts.Cols > 0 && opts.Columns != opts.Cols {
		return nil, errors.New("codewire: set either Columns or Cols, not both")
	}

	var argv []string
	var err error
	if opts.ShellCommand != "" {
		argv, err = normalizeShellCommand(opts.ShellCommand)
		if err != nil {
			return nil, err
		}
	} else if len(opts.Command) > 0 {
		argv, err = normalizeArgvCommand(opts.Command)
		if err != nil {
			return nil, err
		}
	} else if !opts.PTY {
		return nil, errors.New("codewire: command must be a non-empty slice for non-PTY sessions")
	}

	workingDir := opts.WorkingDir
	if workingDir == "" {
		workingDir = opts.Cwd
	}

	cols := opts.Columns
	if cols == 0 {
		cols = opts.Cols
	}
	rows := opts.Rows
	term := opts.Term
	if opts.PTY {
		if cols == 0 {
			cols = 80
		}
		if rows == 0 {
			rows = 24
		}
		if term == "" {
			term = "xterm-256color"
		}
	}

	req := &codewirev1.LaunchSessionRequest{
		OrgId:                   orgID,
		EnvironmentId:           envID,
		Command:                 argv,
		WorkingDir:              workingDir,
		Env:                     copyStringMap(opts.Env),
		Pty:                     opts.PTY,
		Term:                    term,
		Columns:                 cols,
		Rows:                    rows,
		Name:                    opts.Name,
		EndAfterDetachedSeconds: opts.EndAfterDetachedSeconds,
	}
	if opts.ParentSessionID != "" {
		parentID := opts.ParentSessionID
		req.ParentSessionId = &parentID
	}
	return req, nil
}

func fromProtoProgramStatusState(state codewirev1.EnvironmentSessionProgramStatusState) EnvironmentSessionProgramStatusState {
	switch state {
	case codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_IDLE:
		return EnvironmentSessionProgramStatusStateIdle
	case codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_WORKING:
		return EnvironmentSessionProgramStatusStateWorking
	case codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_BLOCKED:
		return EnvironmentSessionProgramStatusStateBlocked
	case codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_DONE:
		return EnvironmentSessionProgramStatusStateDone
	case codewirev1.EnvironmentSessionProgramStatusState_ENVIRONMENT_SESSION_PROGRAM_STATUS_STATE_ERROR:
		return EnvironmentSessionProgramStatusStateError
	default:
		return EnvironmentSessionProgramStatusStateUnspecified
	}
}

func fromProtoProgramStatus(status *codewirev1.EnvironmentSessionProgramStatus) *EnvironmentSessionProgramStatus {
	if status == nil {
		return nil
	}
	return &EnvironmentSessionProgramStatus{
		State:     fromProtoProgramStatusState(status.GetState()),
		App:       status.GetApp(),
		Kind:      status.GetKind(),
		Title:     status.GetTitle(),
		Message:   status.GetMessage(),
		UpdatedAt: formatProtoTimestamp(status.GetUpdatedAt()),
	}
}

func fromProtoOutputChunk(chunk *codewirev1.EnvironmentSessionOutputChunk) SessionOutputChunk {
	raw := append([]byte(nil), chunk.GetData()...)
	return SessionOutputChunk{
		Offset:     chunk.GetOffset(),
		NextOffset: chunk.GetNextOffset(),
		Stream:     fromProtoOutputStream(chunk.GetStream()),
		Data:       raw,
		Text:       string(raw),
	}
}

func fromProtoOutputPage(resp *codewirev1.ReadSessionOutputResponse) *SessionOutputPage {
	chunks := make([]SessionOutputChunk, 0, len(resp.GetChunks()))
	for _, chunk := range resp.GetChunks() {
		chunks = append(chunks, fromProtoOutputChunk(chunk))
	}
	retainedStart := resp.GetRetainedStartOffset()
	nextOffset := resp.GetNextOffset()
	return &SessionOutputPage{
		Chunks:              chunks,
		NextOffset:          nextOffset,
		EOF:                 resp.GetEof(),
		RetainedStartOffset: retainedStart,
		OutputStartOffset:   retainedStart,
		OutputEndOffset:     nextOffset,
		HistoryGap:          resp.GetHistoryGap(),
	}
}

func fromProtoAttachEvent(msg *codewirev1.AttachSessionResponse) *AttachSessionEvent {
	switch ev := msg.GetEvent().(type) {
	case *codewirev1.AttachSessionResponse_Output:
		chunk := fromProtoOutputChunk(ev.Output)
		return &AttachSessionEvent{
			Kind:   AttachSessionEventOutput,
			Output: &chunk,
		}
	case *codewirev1.AttachSessionResponse_Status:
		var session *EnvironmentSession
		var programStatus *EnvironmentSessionProgramStatus
		if ev.Status != nil && ev.Status.GetSession() != nil {
			converted := fromProtoSession(ev.Status.GetSession())
			session = &converted
			programStatus = cloneProgramStatus(converted.ProgramStatus)
		}
		return &AttachSessionEvent{
			Kind:          AttachSessionEventStatus,
			Status:        session,
			ProgramStatus: programStatus,
		}
	case *codewirev1.AttachSessionResponse_HistoryGap:
		return &AttachSessionEvent{
			Kind: AttachSessionEventHistoryGap,
			HistoryGap: &SessionOutputGap{
				RequestedOffset:     ev.HistoryGap.GetRequestedOffset(),
				RetainedStartOffset: ev.HistoryGap.GetRetainedStartOffset(),
			},
		}
	default:
		return &AttachSessionEvent{}
	}
}

func cloneProgramStatus(ps *EnvironmentSessionProgramStatus) *EnvironmentSessionProgramStatus {
	if ps == nil {
		return nil
	}
	copied := *ps
	copied.UpdatedAt = copyStringPointer(ps.UpdatedAt)
	return &copied
}

func cloneEnvironmentSession(s *EnvironmentSession) *EnvironmentSession {
	if s == nil {
		return nil
	}
	copied := *s
	copied.Command = append([]string(nil), s.Command...)
	copied.CreatedAt = copyStringPointer(s.CreatedAt)
	copied.StartedAt = copyStringPointer(s.StartedAt)
	copied.FinishedAt = copyStringPointer(s.FinishedAt)
	if s.ExitCode != nil {
		ec := *s.ExitCode
		copied.ExitCode = &ec
	}
	copied.ParentSessionID = copyStringPointer(s.ParentSessionID)
	copied.InputEndOffset = copyUint64Pointer(s.InputEndOffset)
	copied.ProgramStatus = cloneProgramStatus(s.ProgramStatus)
	return &copied
}

var (
	environmentSessionCoverageOnce sync.Once
	environmentSessionCoverageErr  error
)

func ensureEnvironmentSessionConverterCoverage() error {
	environmentSessionCoverageOnce.Do(func() {
		messages := codewirev1.File_codewire_v1_environment_session_proto.Messages()
		if err := ensureDescriptorCoverage("environment session", messages.ByName("EnvironmentSession"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "session_id", 2: "state", 3: "command", 4: "working_dir", 5: "pty",
			6: "created_at", 7: "started_at", 8: "finished_at", 9: "exit_code",
			10: "output_end_offset", 11: "status_message", 12: "output_start_offset",
			13: "name", 14: "parent_session_id", 15: "cleanup_unknown",
			16: "launch_generation", 17: "end_after_detached_seconds",
			18: "input_end_offset", 19: "program_status",
		}); err != nil {
			environmentSessionCoverageErr = err
			return
		}
		if err := ensureDescriptorCoverage("environment session program status", messages.ByName("EnvironmentSessionProgramStatus"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "state", 2: "app", 3: "kind", 4: "title", 5: "message", 6: "updated_at",
		}); err != nil {
			environmentSessionCoverageErr = err
			return
		}
		if err := ensureDescriptorCoverage("launch session request", messages.ByName("LaunchSessionRequest"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "org_id", 2: "environment_id", 3: "command", 4: "working_dir", 5: "env",
			6: "pty", 7: "term", 8: "columns", 9: "rows", 10: "name",
			11: "parent_session_id", 12: "end_after_detached_seconds",
		}); err != nil {
			environmentSessionCoverageErr = err
			return
		}
		if err := ensureDescriptorCoverage("restart session request", messages.ByName("RestartSessionRequest"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "org_id", 2: "environment_id", 3: "session_id", 4: "expected_launch_generation",
		}); err != nil {
			environmentSessionCoverageErr = err
			return
		}
		if err := ensureDescriptorCoverage("read session output request", messages.ByName("ReadSessionOutputRequest"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "org_id", 2: "environment_id", 3: "session_id", 4: "offset", 5: "limit", 6: "allow_history_gap",
		}); err != nil {
			environmentSessionCoverageErr = err
			return
		}
		if err := ensureDescriptorCoverage("read session output response", messages.ByName("ReadSessionOutputResponse"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "chunks", 2: "next_offset", 3: "eof", 4: "retained_start_offset", 5: "history_gap",
		}); err != nil {
			environmentSessionCoverageErr = err
			return
		}
		if err := ensureDescriptorCoverage("attach session open", messages.ByName("AttachSessionOpen"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "org_id", 2: "environment_id", 3: "session_id", 4: "output_offset",
			5: "input_stream", 6: "input_offset",
		}); err != nil {
			environmentSessionCoverageErr = err
			return
		}
		environmentSessionCoverageErr = ensureDescriptorCoverage("environment session output gap", messages.ByName("EnvironmentSessionOutputGap"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "requested_offset", 2: "retained_start_offset",
		})
	})
	return environmentSessionCoverageErr
}
