package codewire

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	codewirev1connect "github.com/codewiresh/codewire/libs/gen-go/codewire/v1/codewirev1connect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type fakeEnvironmentBrowserHandler struct {
	codewirev1connect.UnimplementedEnvironmentBrowserServiceHandler
}

func (fakeEnvironmentBrowserHandler) StartBrowser(_ context.Context, req *connect.Request[codewirev1.StartBrowserRequest]) (*connect.Response[codewirev1.StartBrowserResponse], error) {
	return connect.NewResponse(&codewirev1.StartBrowserResponse{
		Browser: &codewirev1.EnvironmentBrowser{
			State: codewirev1.EnvironmentBrowserState_ENVIRONMENT_BROWSER_STATE_RUNNING,
			Running: &codewirev1.EnvironmentBrowserRunning{
				Port:           9222,
				Headless:       req.Msg.GetHeadless(),
				ViewportWidth:  1280,
				ViewportHeight: 720,
				StartedAt:      timestamppb.New(time.Unix(1795000000, 0).UTC()),
			},
		},
		ConnectUrl:          "wss://cdp.example.test/connect?token=cwb_test",
		ConnectUrlExpiresAt: timestamppb.New(time.Unix(1795000900, 0).UTC()),
	}), nil
}

func (fakeEnvironmentBrowserHandler) GetBrowser(_ context.Context, _ *connect.Request[codewirev1.GetBrowserRequest]) (*connect.Response[codewirev1.GetBrowserResponse], error) {
	return connect.NewResponse(&codewirev1.GetBrowserResponse{
		Browser: &codewirev1.EnvironmentBrowser{
			State: codewirev1.EnvironmentBrowserState_ENVIRONMENT_BROWSER_STATE_RUNNING,
			Running: &codewirev1.EnvironmentBrowserRunning{
				Port:           9222,
				Headless:       true,
				ViewportWidth:  1280,
				ViewportHeight: 720,
			},
		},
	}), nil
}

func (fakeEnvironmentBrowserHandler) MintBrowserConnectUrl(_ context.Context, _ *connect.Request[codewirev1.MintBrowserConnectUrlRequest]) (*connect.Response[codewirev1.MintBrowserConnectUrlResponse], error) {
	return connect.NewResponse(&codewirev1.MintBrowserConnectUrlResponse{
		ConnectUrl: "wss://cdp.example.test/connect?token=cwb_fresh",
		ExpiresAt:  timestamppb.New(time.Unix(1795000900, 0).UTC()),
	}), nil
}

func (fakeEnvironmentBrowserHandler) StopBrowser(_ context.Context, _ *connect.Request[codewirev1.StopBrowserRequest]) (*connect.Response[codewirev1.StopBrowserResponse], error) {
	return connect.NewResponse(&codewirev1.StopBrowserResponse{
		Browser: &codewirev1.EnvironmentBrowser{
			State: codewirev1.EnvironmentBrowserState_ENVIRONMENT_BROWSER_STATE_STOPPED,
		},
	}), nil
}

type fakeBrowserSessionHandler struct {
	codewirev1connect.UnimplementedBrowserSessionServiceHandler
}

func (fakeBrowserSessionHandler) CreateBrowserSession(_ context.Context, req *connect.Request[codewirev1.CreateBrowserSessionRequest]) (*connect.Response[codewirev1.CreateBrowserSessionResponse], error) {
	return connect.NewResponse(&codewirev1.CreateBrowserSessionResponse{
		Session: &codewirev1.BrowserSession{
			SessionId:      "env_123",
			OrgId:          req.Msg.GetOrgId(),
			Status:         codewirev1.BrowserSessionStatus_BROWSER_SESSION_STATUS_RUNNING,
			Headless:       true,
			ViewportWidth:  1280,
			ViewportHeight: 720,
			Labels:         req.Msg.GetLabels(),
		},
		ConnectUrl:          "wss://cdp.example.test/connect?token=cwb_sess",
		ConnectUrlExpiresAt: timestamppb.New(time.Unix(1795000900, 0).UTC()),
	}), nil
}

func (fakeBrowserSessionHandler) GetBrowserSession(_ context.Context, req *connect.Request[codewirev1.GetBrowserSessionRequest]) (*connect.Response[codewirev1.GetBrowserSessionResponse], error) {
	return connect.NewResponse(&codewirev1.GetBrowserSessionResponse{
		Session: &codewirev1.BrowserSession{
			SessionId: req.Msg.GetSessionId(),
			OrgId:     req.Msg.GetOrgId(),
			Status:    codewirev1.BrowserSessionStatus_BROWSER_SESSION_STATUS_RUNNING,
		},
	}), nil
}

func (fakeBrowserSessionHandler) ListBrowserSessions(_ context.Context, req *connect.Request[codewirev1.ListBrowserSessionsRequest]) (*connect.Response[codewirev1.ListBrowserSessionsResponse], error) {
	return connect.NewResponse(&codewirev1.ListBrowserSessionsResponse{
		Sessions: []*codewirev1.BrowserSession{{
			SessionId: "env_123",
			OrgId:     req.Msg.GetOrgId(),
			Status:    codewirev1.BrowserSessionStatus_BROWSER_SESSION_STATUS_RUNNING,
		}},
	}), nil
}

func (fakeBrowserSessionHandler) DestroyBrowserSession(_ context.Context, req *connect.Request[codewirev1.DestroyBrowserSessionRequest]) (*connect.Response[codewirev1.DestroyBrowserSessionResponse], error) {
	return connect.NewResponse(&codewirev1.DestroyBrowserSessionResponse{
		Session: &codewirev1.BrowserSession{
			SessionId: req.Msg.GetSessionId(),
			OrgId:     req.Msg.GetOrgId(),
			Status:    codewirev1.BrowserSessionStatus_BROWSER_SESSION_STATUS_COMPLETED,
		},
	}), nil
}

func (fakeBrowserSessionHandler) GetBrowserSessionConnectUrl(_ context.Context, _ *connect.Request[codewirev1.GetBrowserSessionConnectUrlRequest]) (*connect.Response[codewirev1.GetBrowserSessionConnectUrlResponse], error) {
	return connect.NewResponse(&codewirev1.GetBrowserSessionConnectUrlResponse{
		ConnectUrl: "wss://cdp.example.test/connect?token=cwb_url",
		ExpiresAt:  timestamppb.New(time.Unix(1795000900, 0).UTC()),
	}), nil
}

func TestBrowserAndSessionWrappers(t *testing.T) {
	mux := http.NewServeMux()
	p1, h1 := codewirev1connect.NewEnvironmentBrowserServiceHandler(fakeEnvironmentBrowserHandler{})
	p2, h2 := codewirev1connect.NewBrowserSessionServiceHandler(fakeBrowserSessionHandler{})
	mux.Handle(p1, h1)
	mux.Handle(p2, h2)
	server := httptest.NewServer(mux)
	defer server.Close()

	client := New("cw_test_key", WithAPIURL(server.URL), WithOrganizationID("org_123"))
	ctx := context.Background()

	browser, err := client.Environments.Browser("env_123")
	if err != nil {
		t.Fatalf("Environments.Browser: %v", err)
	}
	headless := true
	started, err := browser.Start(ctx, &BrowserStartOptions{Headless: &headless})
	if err != nil || started.Browser.State != "running" || started.ConnectURL == "" {
		t.Fatalf("Browser.Start: res=%+v err=%v", started, err)
	}
	gotBrowser, err := browser.Get(ctx)
	if err != nil || gotBrowser.Running == nil || gotBrowser.Running.Port != 9222 {
		t.Fatalf("Browser.Get: res=%+v err=%v", gotBrowser, err)
	}
	minted, err := browser.MintConnectURL(ctx)
	if err != nil || minted.ConnectURL == "" {
		t.Fatalf("Browser.MintConnectURL: res=%+v err=%v", minted, err)
	}
	stopped, err := browser.Stop(ctx)
	if err != nil || stopped.State != "stopped" {
		t.Fatalf("Browser.Stop: res=%+v err=%v", stopped, err)
	}

	created, err := client.Browsers.Create(ctx, &CreateBrowserSessionOptions{
		Labels: map[string]string{"env": "ci"},
	})
	if err != nil || created.Session.Status != "running" || created.Session.Labels["env"] != "ci" || created.ConnectURL == "" {
		t.Fatalf("Browsers.Create: res=%+v err=%v", created, err)
	}
	gotSess, err := client.Browsers.Get(ctx, "env_123", nil)
	if err != nil || gotSess.Session.SessionID != "env_123" {
		t.Fatalf("Browsers.Get: res=%+v err=%v", gotSess, err)
	}
	listed, err := client.Browsers.List(ctx, nil)
	if err != nil || len(listed) != 1 {
		t.Fatalf("Browsers.List: res=%+v err=%v", listed, err)
	}
	sessURL, err := client.Browsers.GetConnectURL(ctx, "env_123")
	if err != nil || sessURL.ConnectURL == "" {
		t.Fatalf("Browsers.GetConnectURL: res=%+v err=%v", sessURL, err)
	}
	destroyed, err := client.Browsers.Destroy(ctx, "env_123")
	if err != nil || destroyed.Status != "completed" {
		t.Fatalf("Browsers.Destroy: res=%+v err=%v", destroyed, err)
	}
}
