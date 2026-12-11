package codewire

import (
	"context"
	"fmt"
	"maps"
	"sync"
	"time"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	codewirev1connect "github.com/codewiresh/codewire/libs/gen-go/codewire/v1/codewirev1connect"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	browserStartTimeout         = 45 * time.Second
	browserCreateSessionTimeout = 75 * time.Second
)

// EnvironmentBrowser is the state of an environment's managed Chromium browser.
type EnvironmentBrowser struct {
	// State is "unavailable", "stopped", "starting", "running" or "unknown".
	State string `json:"state"`
	// UnavailableReason says what the image lacks, when State is "unavailable".
	UnavailableReason *string `json:"unavailable_reason,omitempty"`
	// Running is set while State is "running".
	Running *EnvironmentBrowserRunning `json:"running,omitempty"`
}

// EnvironmentBrowserRunning describes a running managed browser.
type EnvironmentBrowserRunning struct {
	Port           int64   `json:"port"`
	Headless       bool    `json:"headless"`
	ViewportWidth  int64   `json:"viewport_width"`
	ViewportHeight int64   `json:"viewport_height"`
	StartedAt      *string `json:"started_at,omitempty"`
}

// BrowserStartOptions configures starting Chromium inside an environment.
type BrowserStartOptions struct {
	Headless       *bool
	ViewportWidth  int32
	ViewportHeight int32
	ProxyServer    string
}

// BrowserConnectURL holds a freshly minted CDP WebSocket connect URL and its
// handshake expiry timestamp. Do not log ConnectURL.
type BrowserConnectURL struct {
	ConnectURL string  `json:"connect_url"`
	ExpiresAt  *string `json:"expires_at,omitempty"`
}

// BrowserStartResult is returned by Browser.Start.
type BrowserStartResult struct {
	Browser             *EnvironmentBrowser `json:"browser"`
	ConnectURL          string              `json:"connect_url"`
	ConnectURLExpiresAt *string             `json:"connect_url_expires_at,omitempty"`
}

// BrowserSession describes an ephemeral browser session backed by a Sandbox.
type BrowserSession struct {
	SessionID      string            `json:"session_id"`
	OrgID          string            `json:"org_id"`
	Status         string            `json:"status"`
	Headless       bool              `json:"headless"`
	ViewportWidth  int64             `json:"viewport_width"`
	ViewportHeight int64             `json:"viewport_height"`
	CreatedAt      *string           `json:"created_at,omitempty"`
	ExpiresAt      *string           `json:"expires_at,omitempty"`
	EndedAt        *string           `json:"ended_at,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
}

// CreateBrowserSessionOptions configures BrowserSessionService.Create.
type CreateBrowserSessionOptions struct {
	Headless       *bool
	ViewportWidth  int32
	ViewportHeight int32
	TimeoutSeconds int32
	ProxyServer    string
	Labels         map[string]string
	IdempotencyKey string
}

// BrowserSessionWithConnectURL is returned by BrowserSessionService.Create.
type BrowserSessionWithConnectURL struct {
	Session             *BrowserSession `json:"session"`
	ConnectURL          string          `json:"connect_url"`
	ConnectURLExpiresAt *string         `json:"connect_url_expires_at,omitempty"`
}

// GetBrowserSessionOptions configures BrowserSessionService.Get.
type GetBrowserSessionOptions struct {
	IncludeConnectURL bool
}

// GetBrowserSessionResult is returned by BrowserSessionService.Get.
type GetBrowserSessionResult struct {
	Session             *BrowserSession `json:"session"`
	ConnectURL          string          `json:"connect_url,omitempty"`
	ConnectURLExpiresAt *string         `json:"connect_url_expires_at,omitempty"`
}

// ListBrowserSessionsOptions configures BrowserSessionService.List.
type ListBrowserSessionsOptions struct {
	IncludeEnded bool
}

// Browser starts, reads, mints connect URLs for, and stops the managed browser
// inside one environment.
type Browser struct {
	client       codewirev1connect.EnvironmentBrowserServiceClient
	orgID, envID string
}

func newBrowser(client *Client, orgID, envID string) *Browser {
	httpClient := *client.httpClient
	httpClient.Timeout = 0
	return &Browser{
		client: codewirev1connect.NewEnvironmentBrowserServiceClient(
			&httpClient,
			client.baseURL,
			connect.WithInterceptors(client.auth),
		),
		orgID: orgID,
		envID: envID,
	}
}

// Browser returns the managed browser handle for environment envID.
func (s *EnvironmentService) Browser(envID string) (*Browser, error) {
	org, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	return newBrowser(s.client, org, envID), nil
}

// Start starts the managed browser (or returns the running one) and mints a
// short-lived CDP WebSocket connect URL.
func (b *Browser) Start(ctx context.Context, opts *BrowserStartOptions) (*BrowserStartResult, error) {
	ctx, cancel := context.WithTimeout(ctx, browserStartTimeout)
	defer cancel()
	req := &codewirev1.StartBrowserRequest{
		OrgId:         b.orgID,
		EnvironmentId: b.envID,
	}
	if opts != nil {
		req.Headless = opts.Headless
		req.ViewportWidth = opts.ViewportWidth
		req.ViewportHeight = opts.ViewportHeight
		req.ProxyServer = opts.ProxyServer
	}
	response, err := b.client.StartBrowser(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	browser, err := fromProtoEnvironmentBrowser(response.Msg.GetBrowser())
	if err != nil {
		return nil, err
	}
	expiresAt, err := formatSDKTimestamp("browser connect_url_expires_at", response.Msg.GetConnectUrlExpiresAt())
	if err != nil {
		return nil, err
	}
	return &BrowserStartResult{
		Browser:             browser,
		ConnectURL:          response.Msg.GetConnectUrl(),
		ConnectURLExpiresAt: expiresAt,
	}, nil
}

// Get reads the managed browser's state without minting a connect URL.
func (b *Browser) Get(ctx context.Context) (*EnvironmentBrowser, error) {
	response, err := b.client.GetBrowser(ctx, connect.NewRequest(&codewirev1.GetBrowserRequest{
		OrgId:         b.orgID,
		EnvironmentId: b.envID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	return fromProtoEnvironmentBrowser(response.Msg.GetBrowser())
}

// MintConnectURL mints a fresh short-lived CDP WebSocket connect URL for a
// running managed browser.
func (b *Browser) MintConnectURL(ctx context.Context) (*BrowserConnectURL, error) {
	response, err := b.client.MintBrowserConnectUrl(ctx, connect.NewRequest(&codewirev1.MintBrowserConnectUrlRequest{
		OrgId:         b.orgID,
		EnvironmentId: b.envID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	expiresAt, err := formatSDKTimestamp("browser connect_url expires_at", response.Msg.GetExpiresAt())
	if err != nil {
		return nil, err
	}
	return &BrowserConnectURL{
		ConnectURL: response.Msg.GetConnectUrl(),
		ExpiresAt:  expiresAt,
	}, nil
}

// Stop stops the managed browser. Stopping one that does not run succeeds.
func (b *Browser) Stop(ctx context.Context) (*EnvironmentBrowser, error) {
	response, err := b.client.StopBrowser(ctx, connect.NewRequest(&codewirev1.StopBrowserRequest{
		OrgId:         b.orgID,
		EnvironmentId: b.envID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	return fromProtoEnvironmentBrowser(response.Msg.GetBrowser())
}

// BrowserSessionService provides the 1-call ephemeral browser session API.
type BrowserSessionService struct {
	client *Client
	rpc    codewirev1connect.BrowserSessionServiceClient
}

func newBrowserSessionService(client *Client) *BrowserSessionService {
	httpClient := *client.httpClient
	httpClient.Timeout = 0
	return &BrowserSessionService{
		client: client,
		rpc: codewirev1connect.NewBrowserSessionServiceClient(
			&httpClient,
			client.baseURL,
			connect.WithInterceptors(client.auth),
		),
	}
}

// Create creates a dedicated ephemeral browser session in one round trip and
// returns its session metadata plus a connectable CDP WebSocket URL.
func (s *BrowserSessionService) Create(ctx context.Context, opts *CreateBrowserSessionOptions) (*BrowserSessionWithConnectURL, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, browserCreateSessionTimeout)
	defer cancel()
	req := &codewirev1.CreateBrowserSessionRequest{OrgId: orgID}
	if opts != nil {
		req.Headless = opts.Headless
		req.ViewportWidth = opts.ViewportWidth
		req.ViewportHeight = opts.ViewportHeight
		req.TimeoutSeconds = opts.TimeoutSeconds
		req.ProxyServer = opts.ProxyServer
		req.Labels = opts.Labels
		req.IdempotencyKey = opts.IdempotencyKey
	}
	response, err := s.rpc.CreateBrowserSession(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, connectSDKError(err)
	}
	session, err := fromProtoBrowserSession(response.Msg.GetSession())
	if err != nil {
		return nil, err
	}
	expiresAt, err := formatSDKTimestamp("browser session connect_url_expires_at", response.Msg.GetConnectUrlExpiresAt())
	if err != nil {
		return nil, err
	}
	return &BrowserSessionWithConnectURL{
		Session:             session,
		ConnectURL:          response.Msg.GetConnectUrl(),
		ConnectURLExpiresAt: expiresAt,
	}, nil
}

// Get retrieves a browser session by ID.
func (s *BrowserSessionService) Get(ctx context.Context, sessionID string, opts *GetBrowserSessionOptions) (*GetBrowserSessionResult, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	includeURL := opts != nil && opts.IncludeConnectURL
	response, err := s.rpc.GetBrowserSession(ctx, connect.NewRequest(&codewirev1.GetBrowserSessionRequest{
		OrgId:             orgID,
		SessionId:         sessionID,
		IncludeConnectUrl: includeURL,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	session, err := fromProtoBrowserSession(response.Msg.GetSession())
	if err != nil {
		return nil, err
	}
	expiresAt, err := formatSDKTimestamp("browser session connect_url_expires_at", response.Msg.GetConnectUrlExpiresAt())
	if err != nil {
		return nil, err
	}
	return &GetBrowserSessionResult{
		Session:             session,
		ConnectURL:          response.Msg.GetConnectUrl(),
		ConnectURLExpiresAt: expiresAt,
	}, nil
}

// List lists browser sessions in the organization. Never returns connect URLs.
func (s *BrowserSessionService) List(ctx context.Context, opts *ListBrowserSessionsOptions) ([]BrowserSession, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	includeEnded := opts != nil && opts.IncludeEnded
	response, err := s.rpc.ListBrowserSessions(ctx, connect.NewRequest(&codewirev1.ListBrowserSessionsRequest{
		OrgId:        orgID,
		IncludeEnded: includeEnded,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	out := make([]BrowserSession, 0, len(response.Msg.GetSessions()))
	for _, item := range response.Msg.GetSessions() {
		session, err := fromProtoBrowserSession(item)
		if err != nil {
			return nil, err
		}
		out = append(out, *session)
	}
	return out, nil
}

// Destroy destroys a browser session and its underlying environment idempotently.
func (s *BrowserSessionService) Destroy(ctx context.Context, sessionID string) (*BrowserSession, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	response, err := s.rpc.DestroyBrowserSession(ctx, connect.NewRequest(&codewirev1.DestroyBrowserSessionRequest{
		OrgId:     orgID,
		SessionId: sessionID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	return fromProtoBrowserSession(response.Msg.GetSession())
}

// GetConnectURL mints a fresh short-lived CDP WebSocket connect URL for a
// running browser session.
func (s *BrowserSessionService) GetConnectURL(ctx context.Context, sessionID string) (*BrowserConnectURL, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	response, err := s.rpc.GetBrowserSessionConnectUrl(ctx, connect.NewRequest(&codewirev1.GetBrowserSessionConnectUrlRequest{
		OrgId:     orgID,
		SessionId: sessionID,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	expiresAt, err := formatSDKTimestamp("browser session connect_url expires_at", response.Msg.GetExpiresAt())
	if err != nil {
		return nil, err
	}
	return &BrowserConnectURL{
		ConnectURL: response.Msg.GetConnectUrl(),
		ExpiresAt:  expiresAt,
	}, nil
}

var (
	browserCoverageOnce sync.Once
	browserCoverageErr  error
)

func ensureBrowserConverterCoverage() error {
	browserCoverageOnce.Do(func() {
		messages := codewirev1.File_codewire_v1_environment_browser_proto.Messages()
		browserCoverageErr = ensureDescriptorCoverage("environment browser", messages.ByName("EnvironmentBrowser"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "state", 2: "unavailable_reason", 3: "running",
		})
		if browserCoverageErr != nil {
			return
		}
		browserCoverageErr = ensureDescriptorCoverage("running environment browser", messages.ByName("EnvironmentBrowserRunning"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "port", 2: "headless", 3: "viewport_width", 4: "viewport_height", 5: "started_at",
		})
		if browserCoverageErr != nil {
			return
		}
		browserCoverageErr = ensureDescriptorCoverage("browser session", messages.ByName("BrowserSession"), map[protoreflect.FieldNumber]protoreflect.Name{
			1: "session_id", 2: "org_id", 3: "status", 4: "headless", 5: "viewport_width",
			6: "viewport_height", 7: "created_at", 8: "expires_at", 9: "ended_at", 10: "labels",
		})
	})
	return browserCoverageErr
}

func fromProtoEnvironmentBrowser(browser *codewirev1.EnvironmentBrowser) (*EnvironmentBrowser, error) {
	if err := ensureBrowserConverterCoverage(); err != nil {
		return nil, err
	}
	if browser == nil {
		return nil, fmt.Errorf("codewire: browser response omitted browser")
	}
	converted := &EnvironmentBrowser{State: browserState(browser.GetState())}
	if reason := browser.GetUnavailableReason(); reason != "" {
		converted.UnavailableReason = &reason
	}
	if running := browser.GetRunning(); running != nil {
		startedAt, err := formatSDKTimestamp("environment browser started_at", running.GetStartedAt())
		if err != nil {
			return nil, err
		}
		converted.Running = &EnvironmentBrowserRunning{
			Port:           int64(running.GetPort()),
			Headless:       running.GetHeadless(),
			ViewportWidth:  int64(running.GetViewportWidth()),
			ViewportHeight: int64(running.GetViewportHeight()),
			StartedAt:      startedAt,
		}
	}
	return converted, nil
}

func fromProtoBrowserSession(session *codewirev1.BrowserSession) (*BrowserSession, error) {
	if err := ensureBrowserConverterCoverage(); err != nil {
		return nil, err
	}
	if session == nil {
		return nil, fmt.Errorf("codewire: browser session response omitted session")
	}
	createdAt, err := formatSDKTimestamp("browser session created_at", session.GetCreatedAt())
	if err != nil {
		return nil, err
	}
	expiresAt, err := formatSDKTimestamp("browser session expires_at", session.GetExpiresAt())
	if err != nil {
		return nil, err
	}
	endedAt, err := formatSDKTimestamp("browser session ended_at", session.GetEndedAt())
	if err != nil {
		return nil, err
	}
	var labels map[string]string
	if len(session.GetLabels()) > 0 {
		labels = maps.Clone(session.GetLabels())
	}
	return &BrowserSession{
		SessionID:      session.GetSessionId(),
		OrgID:          session.GetOrgId(),
		Status:         browserSessionStatus(session.GetStatus()),
		Headless:       session.GetHeadless(),
		ViewportWidth:  int64(session.GetViewportWidth()),
		ViewportHeight: int64(session.GetViewportHeight()),
		CreatedAt:      createdAt,
		ExpiresAt:      expiresAt,
		EndedAt:        endedAt,
		Labels:         labels,
	}, nil
}

func browserState(state codewirev1.EnvironmentBrowserState) string {
	switch state {
	case codewirev1.EnvironmentBrowserState_ENVIRONMENT_BROWSER_STATE_UNAVAILABLE:
		return "unavailable"
	case codewirev1.EnvironmentBrowserState_ENVIRONMENT_BROWSER_STATE_STOPPED:
		return "stopped"
	case codewirev1.EnvironmentBrowserState_ENVIRONMENT_BROWSER_STATE_STARTING:
		return "starting"
	case codewirev1.EnvironmentBrowserState_ENVIRONMENT_BROWSER_STATE_RUNNING:
		return "running"
	default:
		return "unknown"
	}
}

func browserSessionStatus(status codewirev1.BrowserSessionStatus) string {
	switch status {
	case codewirev1.BrowserSessionStatus_BROWSER_SESSION_STATUS_CREATED:
		return "created"
	case codewirev1.BrowserSessionStatus_BROWSER_SESSION_STATUS_RUNNING:
		return "running"
	case codewirev1.BrowserSessionStatus_BROWSER_SESSION_STATUS_COMPLETED:
		return "completed"
	case codewirev1.BrowserSessionStatus_BROWSER_SESSION_STATUS_FAILED:
		return "failed"
	case codewirev1.BrowserSessionStatus_BROWSER_SESSION_STATUS_TIMED_OUT:
		return "timed_out"
	default:
		return "unknown"
	}
}
