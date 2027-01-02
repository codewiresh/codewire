package codewire

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	defaultSandboxWorkingDir   = "/workspace"
	defaultSandboxWaitTimeout  = 300 * time.Second
	sandboxWriteManyLimitBytes = 16 * 1024 * 1024
	sandboxStdinChunkBytes     = 32 * 1024
	defaultSessionPollInterval = 200 * time.Millisecond
	// Give server-enforced Exec/Run timeouts a 5s transport buffer so the
	// server's structured DEADLINE_EXCEEDED arrives before the client cancels.
	serverTimeoutBuffer = 5 * time.Second
)

// SandboxResources configures compute and disk sizing for a new [Sandbox].
type SandboxResources struct {
	// CPU is the vCPU count (for example, 2.0 -> 2000 millicores). Mutually
	// exclusive with CPUMillicores.
	CPU           *float64
	CPUMillicores *uint32
	// MemoryMB is memory in MiB. Mutually exclusive with MemoryMiB.
	MemoryMB  *uint64
	MemoryMiB *uint64
	// DiskGB is disk in GiB. Mutually exclusive with DiskGiB.
	DiskGB  *uint64
	DiskGiB *uint64
}

// SandboxCreateOptions configures [SandboxService.Create] and [CreateSandbox].
type SandboxCreateOptions struct {
	// Image is the container image reference (for example, "python:3.12-slim").
	Image string
	// Preset is an organization or official preset slug. Mutually exclusive
	// with PresetID.
	Preset string
	// PresetID is an exact preset ID. Mutually exclusive with Preset.
	PresetID string
	// Name is an optional Sandbox name.
	Name string
	// Env sets environment variables baked into the Sandbox project spec.
	Env map[string]string
	// Timeout sets the Sandbox lifetime TTL in seconds (must be positive).
	Timeout *int64
	// Resources configures compute and disk sizing.
	Resources *SandboxResources
	// Labels sets key-value labels for discovery and grouping.
	Labels map[string]string
	// NetworkPolicy selects an organization network policy; empty selects the
	// default open policy.
	NetworkPolicy string
	// Snapshot is a hosted disk snapshot ID to boot from.
	Snapshot string
	// WorkingDirectory sets the initial working directory (defaults to
	// "/workspace").
	WorkingDirectory string
	// Profile names a personal credential profile to bind (requires a user
	// token and ConfirmPersonalCredentials = true).
	Profile                    string
	ConfirmPersonalCredentials bool
	IsolationTier              string
	Visibility                 string
	Network                    string
	// Wait blocks until the Sandbox reaches state "running". When nil, Wait
	// defaults to true.
	Wait *bool
	// WaitTimeout bounds readiness polling when Wait is true. Defaults to 300s
	// when <= 0 and ctx has no sooner deadline.
	WaitTimeout time.Duration
}

// SandboxListOptions filters [SandboxService.List] and [ListSandboxes].
type SandboxListOptions struct {
	Labels           map[string]string
	State            string
	Type             string
	IncludeDestroyed *bool
}

// SandboxSnapshotState describes where a hosted disk snapshot stands.
type SandboxSnapshotState string

const (
	SandboxSnapshotStateUnspecified SandboxSnapshotState = "unspecified"
	SandboxSnapshotStateCapturing   SandboxSnapshotState = "capturing"
	SandboxSnapshotStateReady       SandboxSnapshotState = "ready"
	SandboxSnapshotStateFailed      SandboxSnapshotState = "failed"
	SandboxSnapshotStateDeleting    SandboxSnapshotState = "deleting"
)

// SandboxSnapshotLiveCheckpoint describes a verified Cloud Hypervisor live VM
// checkpoint attached to a hosted standard Sandbox snapshot.
type SandboxSnapshotLiveCheckpoint struct {
	MemoryBytes                  uint64 `json:"memory_bytes"`
	VcpuCount                    uint32 `json:"vcpu_count"`
	MemoryMiB                    uint32 `json:"memory_mib"`
	DiskGiB                      uint32 `json:"disk_gib"`
	RestorableLive               bool   `json:"restorable_live"`
	LiveRestoreUnavailableReason string `json:"live_restore_unavailable_reason,omitempty"`
}

// SandboxSnapshot is the hosted snapshot returned by [Sandbox.Snapshot].
type SandboxSnapshot struct {
	ID                  string                           `json:"id"`
	OrgID               string                           `json:"org_id"`
	Name                string                           `json:"name"`
	SourceEnvironmentID string                           `json:"source_environment_id"`
	State               SandboxSnapshotState             `json:"state"`
	FailureCode         *string                          `json:"failure_code,omitempty"`
	SizeBytes           *int64                           `json:"size_bytes,omitempty"`
	CreatedAt           *string                          `json:"created_at,omitempty"`
	LastUsedAt          *string                          `json:"last_used_at,omitempty"`
	HasLiveCheckpoint   bool                             `json:"has_live_checkpoint"`
	LiveCheckpoint      *SandboxSnapshotLiveCheckpoint   `json:"live_checkpoint,omitempty"`
}

// PortURLOptions configures [SandboxPorts.URL] and [SandboxPorts.Expose].
type PortURLOptions struct {
	Access string
	Label  string
}

// SandboxService is the client-bound entry point for creating, finding, and
// listing [Sandbox] handles.
type SandboxService struct {
	client *Client
}

// CreateSandbox creates a new [Sandbox] using environment/option credentials
// and (by default) waits until it reaches state "running".
func CreateSandbox(ctx context.Context, opts SandboxCreateOptions, clientOpts ...Option) (*Sandbox, error) {
	return New("", clientOpts...).Sandboxes.Create(ctx, opts)
}

// CreateAndExecSandbox creates a new standard [Sandbox] and immediately runs
// a shell command in one RPC round trip.
func CreateAndExecSandbox(ctx context.Context, opts SandboxCreateOptions, cmd string, cmdOpts *CommandRunOptions, clientOpts ...Option) (*Sandbox, *CommandResult, error) {
	return New("", clientOpts...).Sandboxes.CreateAndExec(ctx, opts, cmd, cmdOpts)
}

// CreateAndExecSandboxArgs creates a new standard [Sandbox] and immediately
// runs an argv vector in one RPC round trip.
func CreateAndExecSandboxArgs(ctx context.Context, opts SandboxCreateOptions, args []string, cmdOpts *CommandRunOptions, clientOpts ...Option) (*Sandbox, *CommandResult, error) {
	return New("", clientOpts...).Sandboxes.CreateAndExecArgs(ctx, opts, args, cmdOpts)
}

// GetSandbox fetches an existing [Sandbox] by ID using environment/option
// credentials.
func GetSandbox(ctx context.Context, id string, clientOpts ...Option) (*Sandbox, error) {
	return New("", clientOpts...).Sandboxes.Get(ctx, id)
}

// ListSandboxes lists Sandboxes using environment/option credentials,
// optionally filtered by labels, state, or type.
func ListSandboxes(ctx context.Context, opts *SandboxListOptions, clientOpts ...Option) ([]*Sandbox, error) {
	return New("", clientOpts...).Sandboxes.List(ctx, opts)
}

func buildSandboxCreateBody(opts SandboxCreateOptions) (CreateEnvironmentBody, error) {
	if opts.Preset != "" && opts.PresetID != "" {
		return CreateEnvironmentBody{}, errors.New("codewire: set either Preset or PresetID, not both")
	}
	resources, err := resolveSandboxResources(opts.Resources)
	if err != nil {
		return CreateEnvironmentBody{}, err
	}
	workingDir := opts.WorkingDirectory
	if workingDir == "" {
		workingDir = defaultSandboxWorkingDir
	}
	spec := ProjectSpec{
		SchemaVersion:    1,
		WorkingDirectory: workingDir,
		Image:            opts.Image,
		Preset:           opts.Preset,
		Environment:      copyStringMap(opts.Env),
		Resources:        resources,
	}

	body := CreateEnvironmentBody{
		ProjectSpec:                spec,
		Profile:                    opts.Profile,
		ConfirmPersonalCredentials: opts.ConfirmPersonalCredentials,
		Labels:                     copyStringMap(opts.Labels),
	}
	if opts.Name != "" {
		name := opts.Name
		body.Name = &name
	}
	if opts.PresetID != "" {
		presetID := opts.PresetID
		body.PresetId = &presetID
	}
	if opts.Timeout != nil {
		if *opts.Timeout <= 0 {
			return CreateEnvironmentBody{}, errors.New("codewire: timeout must be a positive integer")
		}
		ttl := *opts.Timeout
		body.TtlSeconds = &ttl
	}
	if opts.NetworkPolicy != "" {
		policy := opts.NetworkPolicy
		body.NetworkPolicy = &policy
	}
	if opts.Snapshot != "" {
		snapshot := opts.Snapshot
		body.SourceSnapshotId = &snapshot
	}
	if opts.IsolationTier != "" {
		tier := opts.IsolationTier
		body.IsolationTier = &tier
	}
	if opts.Visibility != "" {
		vis := opts.Visibility
		body.Visibility = &vis
	}
	if opts.Network != "" {
		network := opts.Network
		body.Network = &network
	}
	return body, nil
}

// Create provisions a new [Sandbox] and (unless opts.Wait is explicitly false)
// waits until it reaches state "running".
func (s *SandboxService) Create(ctx context.Context, opts SandboxCreateOptions) (*Sandbox, error) {
	body, err := buildSandboxCreateBody(opts)
	if err != nil {
		return nil, err
	}

	env, err := s.client.Environments.Create(ctx, body, CreateOptions{Wait: false})
	if err != nil {
		return nil, err
	}
	sb := newSandbox(env, s.client)

	shouldWait := opts.Wait == nil || *opts.Wait
	if shouldWait && sb.State() != "running" {
		waitCtx := ctx
		var cancel context.CancelFunc
		waitTimeout := opts.WaitTimeout
		if waitTimeout <= 0 {
			waitTimeout = defaultSandboxWaitTimeout
		}
		waitCtx, cancel = context.WithTimeout(ctx, waitTimeout)
		defer cancel()
		if err := sb.WaitReady(waitCtx); err != nil {
			return nil, err
		}
	}
	return sb, nil
}

// CreateAndExec provisions a standard cloud [Sandbox] and runs shell command
// cmd via `/bin/sh -c` in one RPC round trip, falling back to Create + Exec
// only when targeting an older server that returns UNIMPLEMENTED.
func (s *SandboxService) CreateAndExec(ctx context.Context, opts SandboxCreateOptions, cmd string, cmdOpts *CommandRunOptions) (*Sandbox, *CommandResult, error) {
	if strings.TrimSpace(cmd) == "" {
		return nil, nil, errors.New("codewire: command must be a non-empty string")
	}
	return s.CreateAndExecArgs(ctx, opts, []string{"/bin/sh", "-c", cmd}, cmdOpts)
}

// CreateAndExecArgs provisions a standard cloud [Sandbox] and runs argv vector
// args in one RPC round trip, falling back to Create + Exec only when targeting
// an older server that returns UNIMPLEMENTED.
func (s *SandboxService) CreateAndExecArgs(ctx context.Context, opts SandboxCreateOptions, args []string, cmdOpts *CommandRunOptions) (*Sandbox, *CommandResult, error) {
	if len(args) == 0 || args[0] == "" {
		return nil, nil, errors.New("codewire: command must be a non-empty string slice")
	}
	body, err := buildSandboxCreateBody(opts)
	if err != nil {
		return nil, nil, err
	}
	command := CreateAndExecCommand{
		Command: append([]string(nil), args...),
	}
	var runOpts CommandRunOptions
	if cmdOpts != nil {
		runOpts = *cmdOpts
		if runOpts.Stdin != nil {
			return nil, nil, errors.New("codewire: stdin is not supported for CreateAndExec")
		}
		if runOpts.Name != "" || runOpts.ParentSessionID != "" || runOpts.EndAfterDetachedSeconds != 0 {
			return nil, nil, errors.New("codewire: Name, ParentSessionID, and EndAfterDetachedSeconds are only supported for background sessions")
		}
		if runOpts.Timeout < 0 {
			return nil, nil, errors.New("codewire: timeout must be non-negative")
		}
		command.WorkingDir = runOpts.Cwd
		command.Env = copyStringMap(runOpts.Env)
		command.Timeout = runOpts.Timeout
		command.User = runOpts.User
	}

	callCtx := ctx
	var cancel context.CancelFunc
	if opts.WaitTimeout > 0 {
		if deadline, hasDeadline := ctx.Deadline(); !hasDeadline || time.Until(deadline) > opts.WaitTimeout {
			callCtx, cancel = context.WithTimeout(ctx, opts.WaitTimeout)
			defer cancel()
		}
	}

	res, err := s.client.Environments.CreateAndExec(callCtx, body, command)
	if err != nil {
		return nil, nil, err
	}
	sb := newSandbox(res.Environment, s.client)
	cmdResult := &CommandResult{
		ExitCode: int(res.Exec.ExitCode),
		Stdout:   res.Exec.Stdout,
		Stderr:   res.Exec.Stderr,
	}
	if runOpts.OnStdout != nil && cmdResult.Stdout != "" {
		runOpts.OnStdout(cmdResult.Stdout)
	}
	if runOpts.OnStderr != nil && cmdResult.Stderr != "" {
		runOpts.OnStderr(cmdResult.Stderr)
	}
	if runOpts.Check && cmdResult.ExitCode != 0 {
		return sb, cmdResult, &CommandExitError{
			ExitCode: cmdResult.ExitCode,
			Stdout:   cmdResult.Stdout,
			Stderr:   cmdResult.Stderr,
			Command:  append([]string(nil), args...),
		}
	}
	return sb, cmdResult, nil
}

// Get fetches an existing [Sandbox] by ID.
func (s *SandboxService) Get(ctx context.Context, id string) (*Sandbox, error) {
	env, err := s.client.Environments.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	return newSandbox(env, s.client), nil
}

// List returns Sandboxes in the configured organization, optionally filtered.
func (s *SandboxService) List(ctx context.Context, opts *SandboxListOptions) ([]*Sandbox, error) {
	var params *ListEnvironmentsParams
	if opts != nil {
		params = &ListEnvironmentsParams{
			IncludeDestroyed: opts.IncludeDestroyed,
			Labels:           copyStringMap(opts.Labels),
		}
		if opts.State != "" {
			state := opts.State
			params.State = &state
		}
		if opts.Type != "" {
			typ := opts.Type
			params.Type = &typ
		}
	}
	envs, err := s.client.Environments.List(ctx, params)
	if err != nil {
		return nil, err
	}
	out := make([]*Sandbox, len(envs))
	for i, env := range envs {
		out[i] = newSandbox(env, s.client)
	}
	return out, nil
}

// Sandbox is the native high-level handle over Codewire's Connect API.
type Sandbox struct {
	Commands *SandboxCommands
	Files    *SandboxFiles
	Ports    *SandboxPorts
	Terminal *SandboxTerminal
	Browser  *Browser

	sessions *SessionsClient
	env      *Environment
	client   *Client
	orgID    string
}

func newSandbox(env *Environment, client *Client) *Sandbox {
	orgID := env.OrgId
	if orgID == "" {
		orgID = env.orgID
	}
	if orgID == "" {
		orgID = client.orgID
	}
	commands := &SandboxCommands{
		client: client,
		orgID:  orgID,
		envID:  env.Id,
	}
	return &Sandbox{
		Commands: commands,
		Files:    &SandboxFiles{env: env, commands: commands},
		Ports:    &SandboxPorts{env: env},
		Terminal: &SandboxTerminal{client: client, orgID: orgID, envID: env.Id},
		Browser:  newBrowser(client, orgID, env.Id),
		sessions: &SessionsClient{client: client, orgID: orgID, envID: env.Id},
		env:      env,
		client:   client,
		orgID:    orgID,
	}
}

// Sessions returns the managed run / durable session client for this Sandbox.
func (s *Sandbox) Sessions() *SessionsClient { return s.sessions }

// Environment returns the underlying [*Environment] handle.
func (s *Sandbox) Environment() *Environment { return s.env }

// ID returns the Sandbox ID.
func (s *Sandbox) ID() string { return s.env.Id }

// OrgID returns the owning organization ID.
func (s *Sandbox) OrgID() string { return s.orgID }

// Name returns the Sandbox name, or an empty string if unnamed.
func (s *Sandbox) Name() string { return valueOrEmpty(s.env.Name) }

// State returns the Sandbox's last observed state (for example, "running").
func (s *Sandbox) State() string { return s.env.State }

// Labels returns a copy of the Sandbox's current labels.
func (s *Sandbox) Labels() map[string]string {
	out := make(map[string]string, len(s.env.Labels))
	for k, v := range s.env.Labels {
		out[k] = v
	}
	return out
}

// Start starts a stopped Sandbox.
func (s *Sandbox) Start(ctx context.Context) error {
	return s.env.Start(ctx)
}

// Stop stops a running Sandbox.
func (s *Sandbox) Stop(ctx context.Context) error {
	return s.env.Stop(ctx)
}

// Delete destroys this Sandbox.
func (s *Sandbox) Delete(ctx context.Context) error {
	return s.env.Remove(ctx)
}

// SetTimeout extends this Sandbox's TTL by seconds (60 to 86400).
func (s *Sandbox) SetTimeout(ctx context.Context, seconds int64) error {
	if seconds <= 0 {
		return errors.New("codewire: seconds must be a positive integer")
	}
	return s.env.ExtendTTL(ctx, seconds)
}

// Snapshot captures a hosted disk snapshot of this Sandbox. If name is empty
// or whitespace, a timestamped name is generated automatically.
func (s *Sandbox) Snapshot(ctx context.Context, name string) (*SandboxSnapshot, error) {
	snapshotName := strings.TrimSpace(name)
	if snapshotName == "" {
		snapshotName = fmt.Sprintf("snap-%d", time.Now().UnixMilli())
	}
	resp, err := s.client.snapshots.CreateSnapshot(ctx, connect.NewRequest(&codewirev1.CreateSnapshotRequest{
		OrgId:         s.orgID,
		EnvironmentId: s.env.Id,
		Name:          snapshotName,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if resp.Msg.GetSnapshot() == nil {
		return nil, errors.New("codewire: snapshot response omitted snapshot")
	}
	snap := fromProtoSnapshot(resp.Msg.GetSnapshot())
	return &snap, nil
}

// WaitReady blocks until this Sandbox reaches state "running" or ctx expires.
func (s *Sandbox) WaitReady(ctx context.Context) error {
	return s.env.WaitReady(ctx)
}

// Refresh reloads Sandbox metadata and state from the server.
func (s *Sandbox) Refresh(ctx context.Context) error {
	updated, err := s.client.Environments.Get(ctx, s.env.Id)
	if err != nil {
		return err
	}
	s.env.EnvironmentData = updated.EnvironmentData
	s.env.pollInterval = updated.pollInterval
	return nil
}

// UpdateLabels updates or replaces labels on this Sandbox and refreshes the
// cached label map on the handle.
func (s *Sandbox) UpdateLabels(ctx context.Context, body UpdateEnvironmentLabelsBody) (map[string]string, error) {
	updated, err := s.client.Environments.UpdateLabels(ctx, s.env.Id, body)
	if err != nil {
		return nil, err
	}
	s.env.Labels = copyLabels(updated)
	return s.Labels(), nil
}

// SandboxPorts provides port preview URL management on a [Sandbox].
type SandboxPorts struct {
	env *Environment
}

// List returns all exposed ports on this Sandbox.
func (p *SandboxPorts) List(ctx context.Context) ([]EnvironmentPort, error) {
	return p.env.ListPorts(ctx)
}

// Expose registers an exposed port on this Sandbox.
func (p *SandboxPorts) Expose(ctx context.Context, port int, opts *PortURLOptions) (*EnvironmentPort, error) {
	if err := validatePort(port); err != nil {
		return nil, err
	}
	label := fmt.Sprintf("port-%d", port)
	var access *string
	if opts != nil {
		if opts.Label != "" {
			label = opts.Label
		}
		if normalized := strings.ToLower(strings.TrimSpace(opts.Access)); normalized != "" {
			access = &normalized
		}
	}
	return p.env.CreatePort(ctx, CreatePortBody{
		Port:   int64(port),
		Label:  label,
		Access: access,
	})
}

// Delete removes an exposed port by its port record ID.
func (p *SandboxPorts) Delete(ctx context.Context, portID string) error {
	return p.env.DeletePort(ctx, portID)
}

// URL returns the preview URL for port, reusing an existing exposed port record
// or exposing it when not yet registered. When opts.Access is explicitly
// requested and the port is already exposed with a different access level, URL
// returns an [*Error] with StatusCode 409 instead of silently returning a
// mismatched-access URL.
func (p *SandboxPorts) URL(ctx context.Context, port int, opts *PortURLOptions) (string, error) {
	if err := validatePort(port); err != nil {
		return "", err
	}
	requestedAccess := ""
	if opts != nil {
		requestedAccess = strings.ToLower(strings.TrimSpace(opts.Access))
	}
	ports, err := p.env.ListPorts(ctx)
	if err != nil {
		return "", err
	}
	for _, existing := range ports {
		if existing.Port == int64(port) {
			if requestedAccess != "" && !strings.EqualFold(existing.Access, requestedAccess) {
				return "", &Error{
					StatusCode: http.StatusConflict,
					Detail:     fmt.Sprintf("port %d is already exposed with access %q, not %q", port, existing.Access, requestedAccess),
				}
			}
			if existing.PreviewUrl != nil && *existing.PreviewUrl != "" {
				return *existing.PreviewUrl, nil
			}
			break
		}
	}
	created, err := p.Expose(ctx, port, opts)
	if err != nil {
		return "", err
	}
	if created.PreviewUrl == nil || *created.PreviewUrl == "" {
		return "", &Error{
			StatusCode: 0,
			Detail:     fmt.Sprintf("port %d has no preview URL", port),
		}
	}
	return *created.PreviewUrl, nil
}

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return errors.New("codewire: port must be an integer between 1 and 65535")
	}
	return nil
}

func resolveSandboxResources(resources *SandboxResources) (*ProjectResources, error) {
	if resources == nil {
		return nil, nil
	}
	out := &ProjectResources{}
	var anySet bool

	if resources.CPU != nil && resources.CPUMillicores != nil {
		return nil, errors.New("codewire: set either Resources.CPU or Resources.CPUMillicores, not both")
	}
	if resources.CPU != nil {
		cpu := *resources.CPU
		if math.IsNaN(cpu) || math.IsInf(cpu, 0) || cpu <= 0 {
			return nil, errors.New("codewire: Resources.CPU must be a positive number")
		}
		rounded := math.Round(cpu * 1000)
		if rounded <= 0 || rounded > float64(math.MaxUint32) {
			return nil, errors.New("codewire: Resources.CPU is out of range")
		}
		mc := uint32(rounded)
		out.CpuMillicores = &mc
		anySet = true
	} else if resources.CPUMillicores != nil {
		if *resources.CPUMillicores == 0 {
			return nil, errors.New("codewire: Resources.CPUMillicores must be positive")
		}
		mc := *resources.CPUMillicores
		out.CpuMillicores = &mc
		anySet = true
	}

	if resources.MemoryMB != nil && resources.MemoryMiB != nil {
		return nil, errors.New("codewire: set either Resources.MemoryMB or Resources.MemoryMiB, not both")
	}
	rawMemory := resources.MemoryMiB
	if rawMemory == nil {
		rawMemory = resources.MemoryMB
	}
	if rawMemory != nil {
		if *rawMemory == 0 {
			return nil, errors.New("codewire: Resources.MemoryMiB must be positive")
		}
		mem := *rawMemory
		out.MemoryMib = &mem
		anySet = true
	}

	if resources.DiskGB != nil && resources.DiskGiB != nil {
		return nil, errors.New("codewire: set either Resources.DiskGB or Resources.DiskGiB, not both")
	}
	rawDisk := resources.DiskGiB
	if rawDisk == nil {
		rawDisk = resources.DiskGB
	}
	if rawDisk != nil {
		if *rawDisk == 0 {
			return nil, errors.New("codewire: Resources.DiskGiB must be positive")
		}
		disk := *rawDisk
		out.DiskGib = &disk
		anySet = true
	}

	if !anySet {
		return nil, nil
	}
	return out, nil
}

func fromProtoSnapshotState(state codewirev1.SnapshotState) SandboxSnapshotState {
	switch state {
	case codewirev1.SnapshotState_SNAPSHOT_STATE_CAPTURING:
		return SandboxSnapshotStateCapturing
	case codewirev1.SnapshotState_SNAPSHOT_STATE_READY:
		return SandboxSnapshotStateReady
	case codewirev1.SnapshotState_SNAPSHOT_STATE_FAILED:
		return SandboxSnapshotStateFailed
	case codewirev1.SnapshotState_SNAPSHOT_STATE_DELETING:
		return SandboxSnapshotStateDeleting
	default:
		return SandboxSnapshotStateUnspecified
	}
}

func fromProtoSnapshot(snapshot *codewirev1.Snapshot) SandboxSnapshot {
	out := SandboxSnapshot{
		ID:                  snapshot.GetId(),
		OrgID:               snapshot.GetOrgId(),
		Name:                snapshot.GetName(),
		SourceEnvironmentID: snapshot.GetSourceEnvironmentId(),
		State:               fromProtoSnapshotState(snapshot.GetState()),
		CreatedAt:           formatProtoTimestamp(snapshot.GetCreatedAt()),
		LastUsedAt:          formatProtoTimestamp(snapshot.GetLastUsedAt()),
		HasLiveCheckpoint:   snapshot.GetHasLiveCheckpoint(),
	}
	if snapshot.FailureCode != nil {
		fc := snapshot.GetFailureCode()
		out.FailureCode = &fc
	}
	if snapshot.SizeBytes != nil {
		sz := snapshot.GetSizeBytes()
		out.SizeBytes = &sz
	}
	if lc := snapshot.GetLiveCheckpoint(); lc != nil {
		out.LiveCheckpoint = &SandboxSnapshotLiveCheckpoint{
			MemoryBytes:                  lc.GetMemoryBytes(),
			VcpuCount:                    lc.GetVcpuCount(),
			MemoryMiB:                    lc.GetMemoryMib(),
			DiskGiB:                      lc.GetDiskGib(),
			RestorableLive:               lc.GetRestorableLive(),
			LiveRestoreUnavailableReason: lc.GetLiveRestoreUnavailableReason(),
		}
	}
	return out
}

func formatProtoTimestamp(ts *timestamppb.Timestamp) *string {
	if ts == nil {
		return nil
	}
	formatted := ts.AsTime().UTC().Format(time.RFC3339Nano)
	return &formatted
}
