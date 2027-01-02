package codewire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	codewirev1connect "github.com/codewiresh/codewire/libs/gen-go/codewire/v1/codewirev1connect"
	"google.golang.org/protobuf/types/known/durationpb"
)

const defaultEnvironmentPollInterval = 2 * time.Second

// EnvironmentService is the entry point for environment CRUD and lifecycle
// operations.
type EnvironmentService struct {
	client *Client
}

// CreateOptions configures optional behavior for Create.
type CreateOptions struct {
	// Wait blocks until the environment reaches "running" state.
	Wait bool
}

func parseProfileSelector(raw string) (*codewirev1.GetAccessProfileRequest, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("codewire: profile must not be empty")
	}
	if strings.HasPrefix(trimmed, "local:") {
		return nil, errors.New("codewire: cloud environments cannot use local credential profiles")
	}
	selector := strings.TrimPrefix(trimmed, "platform:")
	if id, ok := strings.CutPrefix(selector, "id:"); ok {
		if id == "" || strings.Contains(id, "/") || strings.IndexFunc(id, unicode.IsSpace) >= 0 {
			return nil, errors.New("codewire: invalid credential profile ID selector")
		}
		return &codewirev1.GetAccessProfileRequest{
			Selector: &codewirev1.GetAccessProfileRequest_AccessProfileId{AccessProfileId: id},
		}, nil
	}
	name := strings.TrimPrefix(selector, "user/")
	if name == "" {
		return nil, errors.New("codewire: credential profile name must not be empty")
	}
	if strings.Contains(name, "/") {
		return nil, errors.New("codewire: organization credential profile resolution is not supported yet")
	}
	return &codewirev1.GetAccessProfileRequest{
		Selector: &codewirev1.GetAccessProfileRequest_Name{Name: name},
	}, nil
}

func (s *EnvironmentService) prepareCreateRequest(ctx context.Context, body CreateEnvironmentBody) (string, *codewirev1.CreateEnvironmentRequest, error) {
	if s.client.settingsErr != nil {
		return "", nil, s.client.settingsErr
	}
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return "", nil, err
	}
	if body.Profile != "" {
		if body.ProjectSpec.Credentials != nil || body.ExpectedProfileRevision != nil {
			return "", nil, errors.New("codewire: do not set ProjectSpec.Credentials or ExpectedProfileRevision when passing Profile")
		}
		if s.client.credential == "api key" {
			return "", nil, errors.New("codewire: an API key cannot bind a personal credential profile; use a user token (CODEWIRE_JWT_TOKEN from `cw auth token`)")
		}
		if !body.ConfirmPersonalCredentials {
			return "", nil, errors.New("codewire: ConfirmPersonalCredentials must be true to bind a personal credential profile")
		}
		selectorReq, err := parseProfileSelector(body.Profile)
		if err != nil {
			return "", nil, err
		}
		profileResp, err := s.client.accessProfiles.GetAccessProfile(ctx, connect.NewRequest(selectorReq))
		if err != nil {
			return "", nil, connectSDKError(err)
		}
		resolved, err := fromProtoAccessProfile(profileResp.Msg.GetAccessProfile())
		if err != nil {
			return "", nil, err
		}
		body.ProjectSpec.Credentials = &ProjectCredentialBinding{Profile: "platform:id:" + resolved.ID}
		rev := resolved.Revision
		body.ExpectedProfileRevision = &rev
		body.ConfirmPersonalCredentials = true
		body.Profile = ""
	}
	req, err := createEnvironmentRequest(orgID, body)
	if err != nil {
		return "", nil, err
	}
	return orgID, req, nil
}

// Create provisions a new environment. If opts.Wait is set the call blocks
// until the environment reaches "running".
func (s *EnvironmentService) Create(ctx context.Context, body CreateEnvironmentBody, opts ...CreateOptions) (*Environment, error) {
	orgID, req, err := s.prepareCreateRequest(ctx, body)
	if err != nil {
		return nil, err
	}
	response, err := s.client.environments.CreateEnvironment(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	data, err := fromProtoEnvironment(response.Msg.GetEnvironment())
	if err != nil {
		return nil, err
	}
	env := s.wrap(orgID, data, defaultEnvironmentPollInterval)
	if len(opts) > 0 && opts[0].Wait && env.State != "running" {
		if err := env.WaitReady(ctx); err != nil {
			return env, err
		}
	}
	return env, nil
}

// CreateAndExec provisions a standard cloud environment and runs an initial
// non-interactive command in one RPC round trip. Falls back to Create(Wait=true)
// followed by Exec only when an older server returns UNIMPLEMENTED.
func (s *EnvironmentService) CreateAndExec(ctx context.Context, body CreateEnvironmentBody, command CreateAndExecCommand) (*CreateAndExecResult, error) {
	return s.createAndExec(ctx, body, command, 0)
}

func (s *EnvironmentService) createAndExecClient() codewirev1connect.EnvironmentServiceClient {
	if s.client.httpClient == nil || s.client.httpClient.Timeout == 0 {
		return s.client.environments
	}
	httpCopy := *s.client.httpClient
	httpCopy.Timeout = 0
	return codewirev1connect.NewEnvironmentServiceClient(&httpCopy, s.client.baseURL, connect.WithInterceptors(s.client.auth))
}

func (s *EnvironmentService) createAndExecFallbackExecClient() codewirev1connect.ExecServiceClient {
	if s.client.httpClient == nil || s.client.httpClient.Timeout == 0 {
		return s.client.exec
	}
	httpCopy := *s.client.httpClient
	httpCopy.Timeout = 0
	return codewirev1connect.NewExecServiceClient(&httpCopy, s.client.baseURL, connect.WithInterceptors(s.client.auth))
}

func (s *EnvironmentService) createAndExec(ctx context.Context, body CreateEnvironmentBody, command CreateAndExecCommand, waitTimeout time.Duration) (*CreateAndExecResult, error) {
	if len(command.Command) == 0 || command.Command[0] == "" {
		return nil, errors.New("codewire: initial command must be a non-empty string slice")
	}
	if command.Timeout < 0 {
		return nil, errors.New("codewire: timeout must be non-negative")
	}
	orgID, createReq, err := s.prepareCreateRequest(ctx, body)
	if err != nil {
		return nil, err
	}
	initialCmd := &codewirev1.CreateAndExecCommand{
		Command:    append([]string(nil), command.Command...),
		WorkingDir: command.WorkingDir,
		Env:        copyStringMap(command.Env),
		User:       command.User,
	}
	effectiveWait := waitTimeout
	if effectiveWait <= 0 {
		effectiveWait = defaultSandboxWaitTimeout
	}
	effectiveCmd := command.Timeout
	if effectiveCmd <= 0 {
		effectiveCmd = defaultExecTimeout
	}
	if command.Timeout > 0 {
		dur := durationpb.New(command.Timeout)
		if err := dur.CheckValid(); err != nil {
			return nil, fmt.Errorf("codewire: timeout is outside the API duration range: %w", err)
		}
		initialCmd.Timeout = dur
	}
	rpcBudget := effectiveWait + effectiveCmd + serverTimeoutBuffer
	callCtx := ctx
	var cancel context.CancelFunc
	if deadline, hasDeadline := ctx.Deadline(); !hasDeadline || time.Until(deadline) > rpcBudget {
		callCtx, cancel = context.WithTimeout(ctx, rpcBudget)
		defer cancel()
	}

	response, err := s.createAndExecClient().CreateAndExec(callCtx, connect.NewRequest(&codewirev1.CreateAndExecRequest{
		Create:         createReq,
		InitialCommand: initialCmd,
	}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			return s.createAndExecFallback(ctx, orgID, createReq, command, effectiveWait)
		}
		return nil, connectSDKError(err)
	}
	if response.Msg.GetCreate() == nil || response.Msg.GetCreate().GetEnvironment() == nil {
		return nil, errors.New("codewire: create_and_exec response omitted environment")
	}
	if response.Msg.GetExec() == nil {
		return nil, errors.New("codewire: create_and_exec response omitted exec result")
	}
	data, err := fromProtoEnvironment(response.Msg.GetCreate().GetEnvironment())
	if err != nil {
		return nil, err
	}
	return &CreateAndExecResult{
		Environment: s.wrap(orgID, data, defaultEnvironmentPollInterval),
		Exec:        fromProtoExecResult(response.Msg.GetExec()),
	}, nil
}

func (s *EnvironmentService) createAndExecFallback(
	ctx context.Context,
	orgID string,
	createReq *codewirev1.CreateEnvironmentRequest,
	command CreateAndExecCommand,
	waitTimeout time.Duration,
) (*CreateAndExecResult, error) {
	createResp, err := s.client.environments.CreateEnvironment(ctx, connect.NewRequest(createReq))
	if err != nil {
		return nil, connectSDKError(err)
	}
	data, err := fromProtoEnvironment(createResp.Msg.GetEnvironment())
	if err != nil {
		return nil, err
	}
	env := s.wrap(orgID, data, defaultEnvironmentPollInterval)
	if env.State != "running" {
		waitCtx, cancel := context.WithTimeout(ctx, waitTimeout)
		defer cancel()
		if err := env.WaitReady(waitCtx); err != nil {
			return nil, err
		}
	}
	cmdCopy := append([]string(nil), command.Command...)
	execBody := ExecBody{Command: &cmdCopy}
	if command.WorkingDir != "" {
		wd := command.WorkingDir
		execBody.WorkingDir = &wd
	}
	if len(command.Env) > 0 {
		envCopy := copyStringMap(command.Env)
		execBody.Env = &envCopy
	}
	if command.Timeout > 0 {
		secs := int64((command.Timeout + time.Second - 1) / time.Second)
		execBody.Timeout = &secs
	}
	if command.User != "" {
		u := command.User
		execBody.User = &u
	}
	execReq, err := execEnvironmentRequest(orgID, env.Id, execBody)
	if err != nil {
		return nil, err
	}
	effectiveCmd := command.Timeout
	if effectiveCmd <= 0 {
		effectiveCmd = defaultExecTimeout
	}
	execBudget := effectiveCmd + serverTimeoutBuffer
	execCtx := ctx
	var execCancel context.CancelFunc
	if deadline, hasDeadline := ctx.Deadline(); !hasDeadline || time.Until(deadline) > execBudget {
		execCtx, execCancel = context.WithTimeout(ctx, execBudget)
		defer execCancel()
	}
	execResp, err := s.createAndExecFallbackExecClient().Exec(execCtx, connect.NewRequest(execReq))
	if err != nil {
		return nil, connectSDKError(err)
	}
	return &CreateAndExecResult{
		Environment: env,
		Exec:        fromProtoExecResult(execResp.Msg),
	}, nil
}

// List returns environments for the configured organization, optionally
// filtered by state, type and labels.
func (s *EnvironmentService) List(ctx context.Context, params *ListEnvironmentsParams) ([]*Environment, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	req := &codewirev1.ListEnvironmentsRequest{OrgId: orgID}
	if params != nil {
		req.Type = valueOrEmpty(params.Type)
		req.State = toProtoEnvironmentState(params.State)
		if params.IncludeDestroyed != nil {
			req.IncludeDestroyed = *params.IncludeDestroyed
		}
		req.Labels = copyLabels(params.Labels)
	}
	var environments []*Environment
	for {
		response, err := s.client.environments.ListEnvironments(ctx, connect.NewRequest(req))
		if err != nil {
			return nil, connectSDKError(err)
		}
		pollInterval := environmentPollInterval(response.Msg.GetPollInterval())
		for _, environment := range response.Msg.GetEnvironments() {
			data, err := fromProtoEnvironment(environment)
			if err != nil {
				return nil, err
			}
			environments = append(environments, s.wrap(orgID, data, pollInterval))
		}
		req.PageToken = response.Msg.GetNextPageToken()
		if req.PageToken == "" {
			return environments, nil
		}
	}
}

// Get retrieves an environment by ID.
func (s *EnvironmentService) Get(ctx context.Context, envID string) (*Environment, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	response, err := s.client.environments.GetEnvironment(ctx, connect.NewRequest(&codewirev1.GetEnvironmentRequest{
		OrgId: orgID, EnvironmentId: envID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	data, err := fromProtoEnvironment(response.Msg.GetEnvironment())
	if err != nil {
		return nil, err
	}
	return s.wrap(orgID, data, environmentPollInterval(response.Msg.GetPollInterval())), nil
}

// Resize starts an idempotent platform resize for an environment.
func (s *EnvironmentService) Resize(ctx context.Context, envID string, body ResizeEnvironmentRequest) (*EnvironmentResizeOperation, error) {
	if err := ensureResizeRequestConverterCoverage(); err != nil {
		return nil, err
	}
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	resources, err := toProtoEnvironmentResources(body.EnvironmentResources)
	if err != nil {
		return nil, err
	}
	disruptionPolicy := codewirev1.EnvironmentResizeDisruptionPolicy_ENVIRONMENT_RESIZE_DISRUPTION_POLICY_LIVE_ONLY
	if body.AllowRestart {
		disruptionPolicy = codewirev1.EnvironmentResizeDisruptionPolicy_ENVIRONMENT_RESIZE_DISRUPTION_POLICY_ALLOW_RESTART
	}
	response, err := s.client.environments.ResizeEnvironment(ctx, connect.NewRequest(&codewirev1.ResizeEnvironmentRequest{
		OrgId:            orgID,
		EnvironmentId:    envID,
		CpuMillicores:    resources.GetCpuMillicores(),
		MemoryMb:         resources.GetMemoryMb(),
		DiskGb:           resources.GetDiskGb(),
		RequestId:        body.RequestId,
		Force:            body.Force,
		DisruptionPolicy: disruptionPolicy,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if response.Msg.GetOperation() == nil {
		return nil, fmt.Errorf("codewire: resize response omitted operation")
	}
	operation, err := fromProtoEnvironmentResizeOperation(response.Msg.GetOperation())
	if err != nil {
		return nil, err
	}
	return &operation, nil
}

// PlanResize asks whether a desired allocation is live, deferred, or disruptive.
func (s *EnvironmentService) PlanResize(ctx context.Context, envID string, desired EnvironmentResources) (*EnvironmentResizePlan, error) {
	if err := ensureResizeRequestConverterCoverage(); err != nil {
		return nil, err
	}
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	resources, err := toProtoEnvironmentResources(desired)
	if err != nil {
		return nil, err
	}
	response, err := s.client.environments.PlanEnvironmentResize(ctx, connect.NewRequest(&codewirev1.PlanEnvironmentResizeRequest{
		OrgId:         orgID,
		EnvironmentId: envID,
		CpuMillicores: resources.GetCpuMillicores(),
		MemoryMb:      resources.GetMemoryMb(),
		DiskGb:        resources.GetDiskGb(),
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if response.Msg.GetPlan() == nil {
		return nil, fmt.Errorf("codewire: resize plan response omitted plan")
	}
	plan, err := fromProtoEnvironmentResizePlan(response.Msg.GetPlan())
	if err != nil {
		return nil, err
	}
	return &plan, nil
}

// GetResizeOperation reads a durable platform resize operation.
func (s *EnvironmentService) GetResizeOperation(ctx context.Context, envID, operationID string) (*EnvironmentResizeOperation, error) {
	if err := ensureResizeRequestConverterCoverage(); err != nil {
		return nil, err
	}
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	response, err := s.client.environments.GetEnvironmentResizeOperation(ctx, connect.NewRequest(&codewirev1.GetEnvironmentResizeOperationRequest{
		OrgId:         orgID,
		EnvironmentId: envID,
		OperationId:   operationID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if response.Msg.GetOperation() == nil {
		return nil, fmt.Errorf("codewire: resize response omitted operation")
	}
	operation, err := fromProtoEnvironmentResizeOperation(response.Msg.GetOperation())
	if err != nil {
		return nil, err
	}
	return &operation, nil
}

// Delete destroys an environment by ID.
func (s *EnvironmentService) Delete(ctx context.Context, envID string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.environments.DeleteEnvironment(ctx, connect.NewRequest(&codewirev1.DeleteEnvironmentRequest{
		OrgId: orgID, EnvironmentId: envID,
	}))
	return connectSDKError(err)
}

// Stop stops a running environment.
func (s *EnvironmentService) Stop(ctx context.Context, envID string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.environments.StopEnvironment(ctx, connect.NewRequest(&codewirev1.StopEnvironmentRequest{
		OrgId: orgID, EnvironmentId: envID,
	}))
	return connectSDKError(err)
}

// Start starts a stopped environment.
func (s *EnvironmentService) Start(ctx context.Context, envID string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.environments.StartEnvironment(ctx, connect.NewRequest(&codewirev1.StartEnvironmentRequest{
		OrgId: orgID, EnvironmentId: envID,
	}))
	return connectSDKError(err)
}

// Suspend pauses a running standard environment's VM inside its Pod.
func (s *EnvironmentService) Suspend(ctx context.Context, envID string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.environments.SuspendEnvironment(ctx, connect.NewRequest(&codewirev1.SuspendEnvironmentRequest{
		OrgId: orgID, EnvironmentId: envID,
	}))
	return connectSDKError(err)
}

// Resume wakes a suspended standard environment's VM.
func (s *EnvironmentService) Resume(ctx context.Context, envID string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.environments.ResumeEnvironment(ctx, connect.NewRequest(&codewirev1.ResumeEnvironmentRequest{
		OrgId: orgID, EnvironmentId: envID,
	}))
	return connectSDKError(err)
}

// ExtendTTL extends an environment's TTL by additionalSeconds (60 to 86400).
func (s *EnvironmentService) ExtendTTL(ctx context.Context, envID string, additionalSeconds int64) error {
	if additionalSeconds <= 0 {
		return errors.New("codewire: additionalSeconds must be a positive integer")
	}
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	seconds, err := int32FromInt64("additional_seconds", &additionalSeconds)
	if err != nil {
		return err
	}
	_, err = s.client.environments.ExtendEnvironmentTtl(ctx, connect.NewRequest(&codewirev1.ExtendEnvironmentTtlRequest{
		OrgId: orgID, EnvironmentId: envID, AdditionalSeconds: valueOrZero(seconds),
	}))
	return connectSDKError(err)
}

// UpdateLabels sets and removes an environment's labels in one change, or
// with body.Replace makes body.Set the whole set, and returns the labels it
// leaves. A change over a limit is refused whole.
func (s *EnvironmentService) UpdateLabels(ctx context.Context, envID string, body UpdateEnvironmentLabelsBody) (map[string]string, error) {
	if err := ensureEnvironmentConverterCoverage(); err != nil {
		return nil, err
	}
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	response, err := s.client.environments.UpdateEnvironmentLabels(ctx, connect.NewRequest(&codewirev1.UpdateEnvironmentLabelsRequest{
		OrgId: orgID, EnvironmentId: envID, Set: copyLabels(body.Set),
		Remove: append([]string(nil), body.Remove...), Replace: body.Replace,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	return copyLabels(response.Msg.GetLabels()), nil
}

// UpdateEnvironmentSources replaces only application-secret sources and the
// provider-profile selection. The caller supplies the exact current selection
// and operation generation; running environments restart only when explicitly
// allowed, and personal source confirmations are never inferred.
func (s *EnvironmentService) UpdateEnvironmentSources(ctx context.Context, envID string, body UpdateEnvironmentSourcesRequest) (*EnvironmentSourcesUpdate, error) {
	if err := ensureEnvironmentConverterCoverage(); err != nil {
		return nil, err
	}
	if body.ExpectedOperationGeneration == 0 {
		return nil, fmt.Errorf("codewire: expected operation generation must be a positive uint64")
	}
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	expected, err := toProtoEnvironmentSourceSelection(body.Expected)
	if err != nil {
		return nil, err
	}
	replacement, err := toProtoEnvironmentSourceSelection(body.Replacement)
	if err != nil {
		return nil, err
	}
	response, err := s.client.environments.UpdateEnvironmentSources(ctx, connect.NewRequest(&codewirev1.UpdateEnvironmentSourcesRequest{
		OrgId: orgID, EnvironmentId: envID, ExpectedOperationGeneration: body.ExpectedOperationGeneration,
		Expected: expected, Replacement: replacement, AllowRestart: body.AllowRestart,
		ConfirmPersonalCredentials: body.ConfirmPersonalCredentials, ConfirmPersonalSecrets: body.ConfirmPersonalSecrets,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	if response.Msg.GetSelection() == nil {
		return nil, fmt.Errorf("codewire: environment sources response omitted selection")
	}
	if response.Msg.GetEnvironmentId() != envID {
		return nil, fmt.Errorf("codewire: environment sources response changed environment identity")
	}
	if response.Msg.GetOperationGeneration() == 0 {
		return nil, fmt.Errorf("codewire: environment sources response omitted operation generation")
	}
	selection, err := fromProtoEnvironmentSourceSelection(response.Msg.GetSelection())
	if err != nil {
		return nil, err
	}
	outcome, err := environmentSourcesUpdateOutcome(response.Msg.GetOutcome())
	if err != nil {
		return nil, err
	}
	return &EnvironmentSourcesUpdate{
		EnvironmentID: response.Msg.GetEnvironmentId(), OperationGeneration: response.Msg.GetOperationGeneration(),
		Selection: *selection, Outcome: outcome,
	}, nil
}

// SetStartupScript saves the script every start of the environment runs; an
// empty script removes it. Only the environment's creator may, while it is
// running or stopped. A running environment keeps running and runs the new
// script at its next start.
func (s *EnvironmentService) SetStartupScript(ctx context.Context, envID, startupScript string) (*StartupScriptUpdate, error) {
	if err := ensureEnvironmentConverterCoverage(); err != nil {
		return nil, err
	}
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	response, err := s.client.environments.SetEnvironmentStartupScript(ctx, connect.NewRequest(&codewirev1.SetEnvironmentStartupScriptRequest{
		OrgId: orgID, EnvironmentId: envID, StartupScript: startupScript,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	state := environmentState(response.Msg.GetState())
	if state != "running" && state != "stopped" {
		return nil, fmt.Errorf("codewire: startup script response omitted a running or stopped state")
	}
	return &StartupScriptUpdate{Changed: response.Msg.GetChanged(), State: state}, nil
}

// Exec runs a command in the environment and returns the result.
func (s *EnvironmentService) Exec(ctx context.Context, envID string, body ExecBody) (*ExecResult, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	req, err := execEnvironmentRequest(orgID, envID, body)
	if err != nil {
		return nil, err
	}
	response, err := s.client.exec.Exec(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	result := fromProtoExecResult(response.Msg)
	return &result, nil
}

// ListFiles delegates to a [Files] handle.
func (s *EnvironmentService) ListFiles(ctx context.Context, envID string, dirPath *string) ([]FileEntry, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	return newFiles(s.client, orgID, envID).List(ctx, dirPath)
}

// UploadFile delegates to a [Files] handle.
func (s *EnvironmentService) UploadFile(ctx context.Context, envID string, src io.Reader, remotePath string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	return newFiles(s.client, orgID, envID).Upload(ctx, src, remotePath)
}

// DownloadFile delegates to a [Files] handle.
func (s *EnvironmentService) DownloadFile(ctx context.Context, envID string, remotePath string) (io.ReadCloser, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	return newFiles(s.client, orgID, envID).Download(ctx, remotePath)
}

// ListPorts returns all forwarded ports for the environment.
func (s *EnvironmentService) ListPorts(ctx context.Context, envID string) ([]EnvironmentPort, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	req := &codewirev1.ListPortsRequest{OrgId: orgID, EnvironmentId: envID}
	var ports []EnvironmentPort
	for {
		response, err := s.client.ports.ListPorts(ctx, connect.NewRequest(req))
		if err != nil {
			return nil, connectSDKError(err)
		}
		for _, port := range response.Msg.GetPorts() {
			converted, err := fromProtoEnvironmentPort(port)
			if err != nil {
				return nil, err
			}
			ports = append(ports, converted)
		}
		req.PageToken = response.Msg.GetNextPageToken()
		if req.PageToken == "" {
			return ports, nil
		}
	}
}

// CreatePort creates a new port forward for the environment.
func (s *EnvironmentService) CreatePort(ctx context.Context, envID string, body CreatePortBody) (*EnvironmentPort, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	port, err := int32FromInt64("port", &body.Port)
	if err != nil {
		return nil, err
	}
	response, err := s.client.ports.CreatePort(ctx, connect.NewRequest(&codewirev1.CreatePortRequest{
		OrgId: orgID, EnvironmentId: envID, Port: valueOrZero(port), Label: body.Label, Access: toProtoPortAccess(body.Access),
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	converted, err := fromProtoEnvironmentPort(response.Msg.GetPort())
	if err != nil {
		return nil, err
	}
	return &converted, nil
}

// DeletePort removes a port forward from the environment.
func (s *EnvironmentService) DeletePort(ctx context.Context, envID, portID string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.ports.DeletePort(ctx, connect.NewRequest(&codewirev1.DeletePortRequest{
		OrgId: orgID, EnvironmentId: envID, PortId: portID,
	}))
	return connectSDKError(err)
}

func (s *EnvironmentService) wrap(orgID string, data EnvironmentData, pollInterval time.Duration) *Environment {
	return &Environment{
		EnvironmentData: data,
		Files:           newFiles(s.client, orgID, data.Id),
		Runtime:         newCwRuntime(s.client, orgID, data.Id),
		Agents:          newPlatformAgents(s.client, orgID, data.Id),
		Desktop:         newDesktop(s.client, orgID, data.Id),
		Browser:         newBrowser(s.client, orgID, data.Id),
		client:          s.client,
		orgID:           orgID,
		pollInterval:    pollInterval,
	}
}

func execEnvironmentRequest(orgID, envID string, body ExecBody) (*codewirev1.ExecRequest, error) {
	req := &codewirev1.ExecRequest{
		OrgId: orgID, EnvironmentId: envID, WorkingDir: valueOrEmpty(body.WorkingDir),
		Env: copyStringMapPointer(body.Env), User: valueOrEmpty(body.User),
	}
	if body.Command != nil {
		req.Command = append([]string(nil), (*body.Command)...)
	}
	if body.Timeout != nil {
		timeout := &durationpb.Duration{Seconds: *body.Timeout}
		if err := timeout.CheckValid(); err != nil {
			return nil, fmt.Errorf("codewire: timeout is outside the API duration range: %w", err)
		}
		req.Timeout = timeout
	}
	return req, nil
}

func environmentPollInterval(interval *durationpb.Duration) time.Duration {
	if interval == nil || interval.CheckValid() != nil {
		return defaultEnvironmentPollInterval
	}
	duration := interval.AsDuration()
	if duration <= 0 {
		return defaultEnvironmentPollInterval
	}
	return duration
}

func valueOrZero(value *int32) int32 {
	if value == nil {
		return 0
	}
	return *value
}
