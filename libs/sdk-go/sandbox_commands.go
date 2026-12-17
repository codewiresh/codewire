package codewire

import (
	"bytes"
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
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/emptypb"
)

// CommandResult is the completed output of a command run in a [Sandbox].
type CommandResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// CommandRunOptions configures [SandboxCommands.Run], [SandboxCommands.RunArgs],
// [SandboxCommands.Start], and [SandboxCommands.StartArgs].
type CommandRunOptions struct {
	// Cwd sets the working directory inside the Sandbox.
	Cwd string
	// Env sets extra environment variables for this command.
	Env map[string]string
	// Timeout bounds command execution. Must be non-negative.
	Timeout time.Duration
	// OnStdout is called with decoded UTF-8 stdout chunks as they arrive.
	OnStdout func(chunk string)
	// OnStderr is called with decoded UTF-8 stderr chunks as they arrive.
	OnStderr func(chunk string)
	// Stdin delivers standard input bytes to the command via ExecService.Run
	// (or SendSessionInput for background sessions). A non-nil slice selects
	// ExecService.Run even when empty.
	Stdin []byte
	// User is an optional OS user to run the command as (e.g. "root").
	// Empty defaults to the workspace user (uid 1000).
	User string
	// Check returns a [*CommandExitError] when the command exits non-zero.
	Check bool
	// Name sets an optional durable session label for background runs
	// ([SandboxCommands.Start] / [SandboxCommands.StartArgs]).
	Name string
	// ParentSessionID links a background session to a canonical parent session
	// UUID in the same environment.
	ParentSessionID string
	// EndAfterDetachedSeconds ends a background session once no client has been
	// attached for this many seconds (0 means never; at most 604800).
	EndAfterDetachedSeconds uint32
}

// CommandWaitOptions configures [CommandHandle.Wait].
type CommandWaitOptions struct {
	// Timeout bounds waiting before returning [*TimeoutError]. Zero waits until
	// ctx is cancelled or the session terminates.
	Timeout time.Duration
	// PollInterval sets the polling cadence. Defaults to 200ms.
	PollInterval time.Duration
	// Check returns a [*CommandExitError] when the session exits non-zero.
	Check bool
}

// SandboxSessionState is the lifecycle state of a durable session.
type SandboxSessionState string

const (
	SandboxSessionStateUnspecified SandboxSessionState = "unspecified"
	SandboxSessionStateStarting    SandboxSessionState = "starting"
	SandboxSessionStateRunning     SandboxSessionState = "running"
	SandboxSessionStateStopping    SandboxSessionState = "stopping"
	SandboxSessionStateStopped     SandboxSessionState = "stopped"
	SandboxSessionStateExited      SandboxSessionState = "exited"
	SandboxSessionStateFailed      SandboxSessionState = "failed"
	SandboxSessionStateInterrupted SandboxSessionState = "interrupted"
)

// SandboxSession is a snapshot of one durable command or PTY session. It is
// an alias for [EnvironmentSession].
type SandboxSession = EnvironmentSession

// SessionOutputStream identifies which output stream produced a chunk.
type SessionOutputStream string

const (
	SessionOutputStreamUnspecified SessionOutputStream = "unspecified"
	SessionOutputStreamStdout      SessionOutputStream = "stdout"
	SessionOutputStreamStderr      SessionOutputStream = "stderr"
	SessionOutputStreamPTY         SessionOutputStream = "pty"
)

// SessionOutputChunk is one retained output slice from a durable session.
type SessionOutputChunk struct {
	Offset     uint64              `json:"offset"`
	NextOffset uint64              `json:"next_offset"`
	Stream     SessionOutputStream `json:"stream"`
	Data       []byte              `json:"data"`
	Text       string              `json:"text"`
}

// SessionOutputPage is one page of retained durable session output.
type SessionOutputPage struct {
	Chunks              []SessionOutputChunk `json:"chunks"`
	NextOffset          uint64               `json:"next_offset"`
	EOF                 bool                 `json:"eof"`
	RetainedStartOffset uint64               `json:"retained_start_offset"`
	OutputStartOffset   uint64               `json:"output_start_offset"`
	OutputEndOffset     uint64               `json:"output_end_offset"`
	HistoryGap          bool                 `json:"history_gap"`
}

// SessionOutputOptions configures [CommandHandle.ReadOutput].
type SessionOutputOptions struct {
	Offset          uint64
	Limit           uint64
	AllowHistoryGap bool
}

// TerminalOpenOptions configures [SandboxTerminal.Open].
type TerminalOpenOptions struct {
	// Cols defaults to 80 when zero.
	Cols uint32
	// Rows defaults to 24 when zero.
	Rows uint32
	// Command runs a shell string in the PTY (mutually exclusive with Args).
	Command string
	// Args runs an explicit argv vector in the PTY (mutually exclusive with
	// Command). If neither Command nor Args is set, the default shell runs.
	Args []string
	Cwd  string
	Env  map[string]string
	// Term defaults to "xterm-256color" when empty.
	Term string
	Name string
	// ParentSessionID links the PTY session to a canonical parent session UUID
	// in the same environment.
	ParentSessionID string
	// EndAfterDetachedSeconds ends the PTY session once no client has been
	// attached for this many seconds (0 means never; at most 604800).
	EndAfterDetachedSeconds uint32
}

// CommandHandle is a handle to a durable command session started via
// [SandboxCommands.Start] or [SandboxCommands.StartArgs].
type CommandHandle struct {
	sessionID string
	command   []string
	cursor    uint64
	client    *Client
	orgID     string
	envID     string
	onStdout  func(string)
	onStderr  func(string)
	mu        sync.RWMutex
	session   *EnvironmentSession
}

// SessionID returns the durable session's stable identifier.
func (h *CommandHandle) SessionID() string { return h.sessionID }

// Command returns a copy of the session's command vector.
func (h *CommandHandle) Command() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return append([]string(nil), h.command...)
}

// Session returns a copy of the last observed [*EnvironmentSession] metadata.
func (h *CommandHandle) Session() *EnvironmentSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return cloneEnvironmentSession(h.session)
}

func (h *CommandHandle) setSession(session *EnvironmentSession) {
	if session == nil {
		return
	}
	h.mu.Lock()
	h.session = cloneEnvironmentSession(session)
	if len(session.Command) > 0 {
		h.command = append([]string(nil), session.Command...)
	}
	h.mu.Unlock()
}

// Status fetches the latest durable session record from the server.
func (h *CommandHandle) Status(ctx context.Context) (*SandboxSession, error) {
	resp, err := h.client.sessions.GetSession(ctx, connect.NewRequest(&codewirev1.GetSessionRequest{
		OrgId:         h.orgID,
		EnvironmentId: h.envID,
		SessionId:     h.sessionID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetSession() == nil {
		return nil, errors.New("codewire: session response omitted session")
	}
	session := fromProtoSession(resp.Msg.GetSession())
	h.setSession(&session)
	return &session, nil
}

// Restart restarts this durable session via RestartSession and updates cached
// session metadata.
func (h *CommandHandle) Restart(ctx context.Context, opts ...RestartSessionOptions) (*SandboxSession, error) {
	sc := &SessionsClient{client: h.client, orgID: h.orgID, envID: h.envID}
	session, err := sc.Restart(ctx, h.sessionID, opts...)
	if err != nil {
		return nil, err
	}
	h.setSession(session)
	return session, nil
}

// Attach opens a live bidirectional [SessionAttachment] to this session.
func (h *CommandHandle) Attach(ctx context.Context, opts *AttachSessionOptions) (*SessionAttachment, error) {
	sc := &SessionsClient{client: h.client, orgID: h.orgID, envID: h.envID}
	return sc.Attach(ctx, h.sessionID, opts)
}

// SendStdin writes bytes to the running session's stdin.
func (h *CommandHandle) SendStdin(ctx context.Context, data []byte) error {
	if len(data) == 0 {
		return errors.New("codewire: stdin payload must not be empty")
	}
	_, err := h.client.sessions.SendSessionInput(ctx, connect.NewRequest(&codewirev1.SendSessionInputRequest{
		OrgId:         h.orgID,
		EnvironmentId: h.envID,
		SessionId:     h.sessionID,
		Data:          append([]byte(nil), data...),
	}))
	return connectSDKError(err)
}

// ReadOutput reads retained output chunks starting from opts.Offset (default 0).
func (h *CommandHandle) ReadOutput(ctx context.Context, opts *SessionOutputOptions) (*SessionOutputPage, error) {
	req := &codewirev1.ReadSessionOutputRequest{
		OrgId:         h.orgID,
		EnvironmentId: h.envID,
		SessionId:     h.sessionID,
	}
	if opts != nil {
		req.Offset = opts.Offset
		req.Limit = opts.Limit
		req.AllowHistoryGap = opts.AllowHistoryGap
	}
	resp, err := h.client.sessions.ReadSessionOutput(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	return fromProtoOutputPage(resp.Msg), nil
}

// Kill stops the running session.
func (h *CommandHandle) Kill(ctx context.Context) error {
	_, err := h.client.sessions.StopSession(ctx, connect.NewRequest(&codewirev1.StopSessionRequest{
		OrgId:         h.orgID,
		EnvironmentId: h.envID,
		SessionId:     h.sessionID,
	}))
	return connectSDKError(err)
}

// Wait polls until the session reaches a terminal state and returns its
// combined stdout and stderr.
func (h *CommandHandle) Wait(ctx context.Context, opts *CommandWaitOptions) (*CommandResult, error) {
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

	var stdout, stderr strings.Builder
	drain := func(drainCtx context.Context) error {
		for {
			page, err := h.ReadOutput(drainCtx, &SessionOutputOptions{
				Offset:          h.cursor,
				AllowHistoryGap: true,
			})
			if err != nil {
				return err
			}
			for _, chunk := range page.Chunks {
				if chunk.Stream == SessionOutputStreamStderr {
					stderr.WriteString(chunk.Text)
					if h.onStderr != nil {
						h.onStderr(chunk.Text)
					}
				} else {
					stdout.WriteString(chunk.Text)
					if h.onStdout != nil {
						h.onStdout(chunk.Text)
					}
				}
			}
			advanced := page.NextOffset > h.cursor
			if advanced {
				h.cursor = page.NextOffset
			}
			if !advanced || len(page.Chunks) == 0 || page.EOF {
				return nil
			}
		}
	}

	for {
		if err := drain(waitCtx); err != nil {
			return nil, err
		}
		session, err := h.Status(waitCtx)
		if err != nil {
			return nil, err
		}
		if isTerminalSessionState(session.State) {
			if err := drain(waitCtx); err != nil {
				return nil, err
			}
			exitCode := 1
			if session.ExitCode != nil {
				exitCode = int(*session.ExitCode)
			} else if session.State == SandboxSessionStateExited {
				exitCode = 0
			}
			return checkCommandResult(&CommandResult{
				ExitCode: exitCode,
				Stdout:   stdout.String(),
				Stderr:   stderr.String(),
			}, h.command, check)
		}
		waitFor := pollInterval
		if !deadline.IsZero() {
			rem := time.Until(deadline)
			if rem <= 0 {
				return nil, newTimeoutError(
					fmt.Sprintf("command session %s did not finish within %s", h.sessionID, timeout),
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
				detail := fmt.Sprintf("command session %s did not finish before deadline", h.sessionID)
				if timeout > 0 {
					detail = fmt.Sprintf("command session %s did not finish within %s", h.sessionID, timeout)
				}
				return nil, newTimeoutError(detail, waitCtx.Err())
			}
			return nil, waitCtx.Err()
		case <-timer.C:
		}
	}
}

// TerminalSession is a handle to a PTY session opened via
// [SandboxTerminal.Open].
type TerminalSession struct {
	*CommandHandle
	Cols uint32
	Rows uint32
}

// Close is an alias for [CommandHandle.Kill] to stop the terminal session.
func (t *TerminalSession) Close(ctx context.Context) error {
	return t.Kill(ctx)
}

// SandboxCommands provides command execution on a [Sandbox].
type SandboxCommands struct {
	client *Client
	orgID  string
	envID  string
}

// Run executes a shell command string (`["/bin/sh", "-c", cmd]`) and waits for
// it to finish.
func (c *SandboxCommands) Run(ctx context.Context, cmd string, opts *CommandRunOptions) (*CommandResult, error) {
	argv, err := normalizeShellCommand(cmd)
	if err != nil {
		return nil, err
	}
	return c.runArgv(ctx, argv, opts)
}

// RunArgs executes an explicit argv vector without shell interpretation and
// waits for it to finish. Only argv[0] must be non-empty; subsequent arguments
// may be empty strings.
func (c *SandboxCommands) RunArgs(ctx context.Context, argv []string, opts *CommandRunOptions) (*CommandResult, error) {
	normalized, err := normalizeArgvCommand(argv)
	if err != nil {
		return nil, err
	}
	return c.runArgv(ctx, normalized, opts)
}

// Start launches a shell command string as a durable background session and
// returns its [*CommandHandle] immediately.
func (c *SandboxCommands) Start(ctx context.Context, cmd string, opts *CommandRunOptions) (*CommandHandle, error) {
	argv, err := normalizeShellCommand(cmd)
	if err != nil {
		return nil, err
	}
	return c.launchBackground(ctx, argv, opts)
}

// StartArgs launches an explicit argv vector as a durable background session
// and returns its [*CommandHandle] immediately.
func (c *SandboxCommands) StartArgs(ctx context.Context, argv []string, opts *CommandRunOptions) (*CommandHandle, error) {
	normalized, err := normalizeArgvCommand(argv)
	if err != nil {
		return nil, err
	}
	return c.launchBackground(ctx, normalized, opts)
}

// List returns durable command and terminal sessions in this Sandbox.
func (c *SandboxCommands) List(ctx context.Context) ([]SandboxSession, error) {
	resp, err := c.client.sessions.ListSessions(ctx, connect.NewRequest(&codewirev1.ListSessionsRequest{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	sessions := make([]SandboxSession, 0, len(resp.Msg.GetSessions()))
	for _, s := range resp.Msg.GetSessions() {
		sessions = append(sessions, fromProtoSession(s))
	}
	return sessions, nil
}

// Get fetches one durable session handle by ID.
func (c *SandboxCommands) Get(ctx context.Context, sessionID string) (*CommandHandle, error) {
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
	return &CommandHandle{
		sessionID: session.SessionID,
		command:   append([]string(nil), session.Command...),
		client:    c.client,
		orgID:     c.orgID,
		envID:     c.envID,
		session:   cloneEnvironmentSession(&session),
	}, nil
}

func (c *SandboxCommands) runArgv(ctx context.Context, argv []string, opts *CommandRunOptions) (*CommandResult, error) {
	var o CommandRunOptions
	if opts != nil {
		o = *opts
	}
	if o.Timeout < 0 {
		return nil, errors.New("codewire: timeout must be positive")
	}
	if o.Stdin != nil {
		return c.runWithStdin(ctx, argv, o)
	}
	if o.OnStdout != nil || o.OnStderr != nil {
		return c.runStreaming(ctx, argv, o)
	}
	return c.runUnary(ctx, argv, o)
}

func (c *SandboxCommands) execUnaryClient(hasTimeout bool) codewirev1connect.ExecServiceClient {
	if !hasTimeout || c.client.httpClient == nil || c.client.httpClient.Timeout == 0 {
		return c.client.exec
	}
	httpCopy := *c.client.httpClient
	httpCopy.Timeout = 0
	return codewirev1connect.NewExecServiceClient(&httpCopy, c.client.baseURL, connect.WithInterceptors(c.client.auth))
}

// execStreamClient clears http.Client.Timeout unconditionally so a client
// constructed with WithTimeout does not truncate long-running StreamExec or
// Run calls mid-stream when opts.Timeout == 0.
func (c *SandboxCommands) execStreamClient() codewirev1connect.ExecServiceClient {
	if c.client.httpClient == nil || c.client.httpClient.Timeout == 0 {
		return c.client.exec
	}
	httpCopy := *c.client.httpClient
	httpCopy.Timeout = 0
	return codewirev1connect.NewExecServiceClient(&httpCopy, c.client.baseURL, connect.WithInterceptors(c.client.auth))
}

func (c *SandboxCommands) runUnary(ctx context.Context, argv []string, opts CommandRunOptions) (*CommandResult, error) {
	req := &codewirev1.ExecRequest{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
		Command:       argv,
		WorkingDir:    opts.Cwd,
		Env:           copyStringMap(opts.Env),
		User:          opts.User,
	}
	callCtx := ctx
	var cancel context.CancelFunc
	if opts.Timeout > 0 {
		req.Timeout = durationpb.New(opts.Timeout)
		callCtx, cancel = context.WithTimeout(ctx, opts.Timeout+serverTimeoutBuffer)
		defer cancel()
	}
	resp, err := c.execUnaryClient(opts.Timeout > 0).Exec(callCtx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	result := &CommandResult{
		ExitCode: int(resp.Msg.GetExitCode()),
		Stdout:   string(resp.Msg.GetStdout()),
		Stderr:   string(resp.Msg.GetStderr()),
	}
	return checkCommandResult(result, argv, opts.Check)
}

func (c *SandboxCommands) runStreaming(ctx context.Context, argv []string, opts CommandRunOptions) (*CommandResult, error) {
	callCtx := ctx
	var cancel context.CancelFunc
	if opts.Timeout > 0 {
		callCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	stream, err := c.execStreamClient().StreamExec(callCtx, connect.NewRequest(&codewirev1.StreamExecRequest{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
		Command:       argv,
		WorkingDir:    opts.Cwd,
		Env:           copyStringMap(opts.Env),
		User:          opts.User,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	defer func() { _ = stream.Close() }()

	var stdoutBuf, stderrBuf bytes.Buffer
	exitCode := 0
	for stream.Receive() {
		msg := stream.Msg()
		switch ev := msg.GetEvent().(type) {
		case *codewirev1.StreamExecResponse_Stdout:
			stdoutBuf.Write(ev.Stdout)
			if opts.OnStdout != nil {
				opts.OnStdout(string(ev.Stdout))
			}
		case *codewirev1.StreamExecResponse_Stderr:
			stderrBuf.Write(ev.Stderr)
			if opts.OnStderr != nil {
				opts.OnStderr(string(ev.Stderr))
			}
		case *codewirev1.StreamExecResponse_ExitCode:
			exitCode = int(ev.ExitCode)
		}
	}
	if err := stream.Err(); err != nil {
		return nil, connectSDKError(err)
	}
	result := &CommandResult{
		ExitCode: exitCode,
		Stdout:   stdoutBuf.String(),
		Stderr:   stderrBuf.String(),
	}
	return checkCommandResult(result, argv, opts.Check)
}

func (c *SandboxCommands) runWithStdin(ctx context.Context, argv []string, opts CommandRunOptions) (*CommandResult, error) {
	callCtx := ctx
	var timeoutCancel context.CancelFunc
	if opts.Timeout > 0 {
		callCtx, timeoutCancel = context.WithTimeout(ctx, opts.Timeout+serverTimeoutBuffer)
		defer timeoutCancel()
	}
	streamCtx, streamCancel := context.WithCancel(callCtx)
	defer streamCancel()

	stream := c.execStreamClient().Run(streamCtx)
	defer func() { _ = stream.CloseResponse() }()

	start := &codewirev1.RunStart{
		OrgId:         c.orgID,
		EnvironmentId: c.envID,
		Command:       argv,
		WorkingDir:    opts.Cwd,
		Env:           copyStringMap(opts.Env),
		User:          opts.User,
	}
	if opts.Timeout > 0 {
		start.Timeout = durationpb.New(opts.Timeout)
	}

	stdinBytes := opts.Stdin
	sendErrCh := make(chan error, 1)
	go func() {
		var sendErr error
		defer func() {
			closeErr := stream.CloseRequest()
			if sendErr == nil {
				sendErr = closeErr
			}
			sendErrCh <- sendErr
		}()
		if err := stream.Send(&codewirev1.RunRequest{
			Input: &codewirev1.RunRequest_Start{Start: start},
		}); err != nil {
			sendErr = err
			return
		}
		for offset := 0; offset < len(stdinBytes); offset += sandboxStdinChunkBytes {
			end := offset + sandboxStdinChunkBytes
			if end > len(stdinBytes) {
				end = len(stdinBytes)
			}
			if err := stream.Send(&codewirev1.RunRequest{
				Input: &codewirev1.RunRequest_Stdin{Stdin: stdinBytes[offset:end]},
			}); err != nil {
				sendErr = err
				return
			}
		}
		if err := stream.Send(&codewirev1.RunRequest{
			Input: &codewirev1.RunRequest_CloseStdin{CloseStdin: &emptypb.Empty{}},
		}); err != nil {
			sendErr = err
			return
		}
	}()

	var stdoutBuf, stderrBuf bytes.Buffer
	exitCode := 0
	sawExitCode := false
	var recvErr error
	for {
		msg, err := stream.Receive()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			recvErr = err
			break
		}
		switch ev := msg.GetEvent().(type) {
		case *codewirev1.RunResponse_Stdout:
			stdoutBuf.Write(ev.Stdout)
			if opts.OnStdout != nil {
				opts.OnStdout(string(ev.Stdout))
			}
		case *codewirev1.RunResponse_Stderr:
			stderrBuf.Write(ev.Stderr)
			if opts.OnStderr != nil {
				opts.OnStderr(string(ev.Stderr))
			}
		case *codewirev1.RunResponse_ExitCode:
			exitCode = int(ev.ExitCode)
			sawExitCode = true
		}
	}
	_ = stream.CloseResponse()
	// Cancel the stream context before waiting for the sender goroutine so an
	// early-exiting server that never drains a large Stdin cannot deadlock it.
	streamCancel()
	sendErr := <-sendErrCh
	if recvErr != nil {
		return nil, connectSDKError(recvErr)
	}
	if sendErr != nil && !errors.Is(sendErr, io.EOF) && !sawExitCode {
		return nil, connectSDKError(sendErr)
	}

	result := &CommandResult{
		ExitCode: exitCode,
		Stdout:   stdoutBuf.String(),
		Stderr:   stderrBuf.String(),
	}
	return checkCommandResult(result, argv, opts.Check)
}

func (c *SandboxCommands) launchBackground(ctx context.Context, argv []string, opts *CommandRunOptions) (*CommandHandle, error) {
	var o CommandRunOptions
	if opts != nil {
		o = *opts
	}
	if o.Timeout < 0 {
		return nil, errors.New("codewire: timeout must be positive")
	}
	req := &codewirev1.LaunchSessionRequest{
		OrgId:                   c.orgID,
		EnvironmentId:           c.envID,
		Command:                 argv,
		WorkingDir:              o.Cwd,
		Env:                     copyStringMap(o.Env),
		Pty:                     false,
		Name:                    o.Name,
		EndAfterDetachedSeconds: o.EndAfterDetachedSeconds,
	}
	if o.ParentSessionID != "" {
		parentID := o.ParentSessionID
		req.ParentSessionId = &parentID
	}
	resp, err := c.client.sessions.LaunchSession(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetSession() == nil {
		return nil, errors.New("codewire: launch session response omitted session")
	}
	session := fromProtoSession(resp.Msg.GetSession())
	handle := &CommandHandle{
		sessionID: session.SessionID,
		command:   append([]string(nil), session.Command...),
		client:    c.client,
		orgID:     c.orgID,
		envID:     c.envID,
		onStdout:  o.OnStdout,
		onStderr:  o.OnStderr,
		session:   cloneEnvironmentSession(&session),
	}
	if len(o.Stdin) > 0 {
		if err := handle.SendStdin(ctx, o.Stdin); err != nil {
			return nil, err
		}
	}
	return handle, nil
}

// SandboxTerminal opens durable PTY sessions inside a [Sandbox].
type SandboxTerminal struct {
	client *Client
	orgID  string
	envID  string
}

// Open launches a durable PTY session with the requested dimensions (defaulting
// to 80x24 and term "xterm-256color").
func (t *SandboxTerminal) Open(ctx context.Context, opts *TerminalOpenOptions) (*TerminalSession, error) {
	var o TerminalOpenOptions
	if opts != nil {
		o = *opts
	}
	cols := o.Cols
	if cols == 0 {
		cols = 80
	}
	rows := o.Rows
	if rows == 0 {
		rows = 24
	}
	term := o.Term
	if term == "" {
		term = "xterm-256color"
	}
	if o.Command != "" && len(o.Args) > 0 {
		return nil, errors.New("codewire: set either Command or Args, not both")
	}
	var argv []string
	var err error
	if o.Command != "" {
		argv, err = normalizeShellCommand(o.Command)
		if err != nil {
			return nil, err
		}
	} else if len(o.Args) > 0 {
		argv, err = normalizeArgvCommand(o.Args)
		if err != nil {
			return nil, err
		}
	}

	req := &codewirev1.LaunchSessionRequest{
		OrgId:                   t.orgID,
		EnvironmentId:           t.envID,
		Command:                 argv,
		WorkingDir:              o.Cwd,
		Env:                     copyStringMap(o.Env),
		Pty:                     true,
		Term:                    term,
		Columns:                 cols,
		Rows:                    rows,
		Name:                    o.Name,
		EndAfterDetachedSeconds: o.EndAfterDetachedSeconds,
	}
	if o.ParentSessionID != "" {
		parentID := o.ParentSessionID
		req.ParentSessionId = &parentID
	}
	resp, err := t.client.sessions.LaunchSession(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetSession() == nil {
		return nil, errors.New("codewire: launch session response omitted session")
	}
	session := fromProtoSession(resp.Msg.GetSession())
	handle := &CommandHandle{
		sessionID: session.SessionID,
		command:   append([]string(nil), session.Command...),
		client:    t.client,
		orgID:     t.orgID,
		envID:     t.envID,
		session:   cloneEnvironmentSession(&session),
	}
	return &TerminalSession{
		CommandHandle: handle,
		Cols:          cols,
		Rows:          rows,
	}, nil
}

func normalizeShellCommand(cmd string) ([]string, error) {
	if strings.TrimSpace(cmd) == "" {
		return nil, errors.New("codewire: command must be a non-empty string")
	}
	return []string{"/bin/sh", "-c", cmd}, nil
}

func normalizeArgvCommand(argv []string) ([]string, error) {
	if len(argv) == 0 {
		return nil, errors.New("codewire: command must be a non-empty slice")
	}
	// Only argv[0] must be non-empty; later elements may legitimately be empty
	// strings (for example, `["printf", "%s", ""]`).
	if argv[0] == "" {
		return nil, errors.New("codewire: command executable must be a non-empty string")
	}
	return append([]string(nil), argv...), nil
}

func checkCommandResult(result *CommandResult, command []string, check bool) (*CommandResult, error) {
	if check && result.ExitCode != 0 {
		return nil, newCommandExitError(result.ExitCode, result.Stdout, result.Stderr, command)
	}
	return result, nil
}

func fromProtoSessionState(state codewirev1.EnvironmentSessionState) SandboxSessionState {
	switch state {
	case codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_STARTING:
		return SandboxSessionStateStarting
	case codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_RUNNING:
		return SandboxSessionStateRunning
	case codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_STOPPING:
		return SandboxSessionStateStopping
	case codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_STOPPED:
		return SandboxSessionStateStopped
	case codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_EXITED:
		return SandboxSessionStateExited
	case codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_FAILED:
		return SandboxSessionStateFailed
	case codewirev1.EnvironmentSessionState_ENVIRONMENT_SESSION_STATE_INTERRUPTED:
		return SandboxSessionStateInterrupted
	default:
		return SandboxSessionStateUnspecified
	}
}

func isTerminalSessionState(state SandboxSessionState) bool {
	switch state {
	case SandboxSessionStateExited,
		SandboxSessionStateStopped,
		SandboxSessionStateFailed,
		SandboxSessionStateInterrupted:
		return true
	default:
		return false
	}
}

func fromProtoOutputStream(stream codewirev1.EnvironmentSessionOutputStream) SessionOutputStream {
	switch stream {
	case codewirev1.EnvironmentSessionOutputStream_ENVIRONMENT_SESSION_OUTPUT_STREAM_STDOUT:
		return SessionOutputStreamStdout
	case codewirev1.EnvironmentSessionOutputStream_ENVIRONMENT_SESSION_OUTPUT_STREAM_STDERR:
		return SessionOutputStreamStderr
	case codewirev1.EnvironmentSessionOutputStream_ENVIRONMENT_SESSION_OUTPUT_STREAM_PTY:
		return SessionOutputStreamPTY
	default:
		return SessionOutputStreamUnspecified
	}
}

func fromProtoSession(session *codewirev1.EnvironmentSession) EnvironmentSession {
	id := session.GetSessionId()
	out := EnvironmentSession{
		ID:                      id,
		SessionID:               id,
		Name:                    session.GetName(),
		State:                   fromProtoSessionState(session.GetState()),
		Command:                 append([]string(nil), session.GetCommand()...),
		WorkingDir:              session.GetWorkingDir(),
		PTY:                     session.GetPty(),
		CreatedAt:               formatProtoTimestamp(session.GetCreatedAt()),
		StartedAt:               formatProtoTimestamp(session.GetStartedAt()),
		FinishedAt:              formatProtoTimestamp(session.GetFinishedAt()),
		OutputStartOffset:       session.GetOutputStartOffset(),
		OutputEndOffset:         session.GetOutputEndOffset(),
		StatusMessage:           session.GetStatusMessage(),
		ParentSessionID:         copyStringPointer(session.ParentSessionId),
		CleanupUnknown:          session.GetCleanupUnknown(),
		LaunchGeneration:        session.GetLaunchGeneration(),
		EndAfterDetachedSeconds: session.GetEndAfterDetachedSeconds(),
		InputEndOffset:          copyUint64Pointer(session.InputEndOffset),
		ProgramStatus:           fromProtoProgramStatus(session.GetProgramStatus()),
	}
	if session.ExitCode != nil {
		ec := session.GetExitCode()
		out.ExitCode = &ec
	}
	return out
}
