package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func TestMeshProxyHandler_StripsSpoofedHeadersAndRewritesPaths(t *testing.T) {
	var gotPath, gotSecret, gotLogin, gotAuth, gotCookie string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotSecret = r.Header.Get("X-Rex-Gateway-Secret")
		gotLogin = r.Header.Get("X-Tailscale-User-Login")
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("proxied"))
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{
		OrgID:           "org-123",
		NetworkID:       "mesh-prod",
		TailnetHostname: "cw-mesh-prod",
	}
	handler := NewMeshProxyHandler(u, "super-secret", target, func(_ context.Context, _ string) (string, error) {
		return "alice@example.com", nil
	})

	req := httptest.NewRequest(http.MethodGet, "/api/control", nil)
	req.Header.Set("X-Rex-Gateway-Secret", "spoofed-secret")
	req.Header.Set("X-Tailscale-User-Login", "admin@example.com")
	req.Header.Set("Authorization", "Bearer stolen")
	req.Header.Set("Cookie", "codewire_session=stolen")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	if gotPath != "/api/rex/org/org-123/mesh/mesh-prod/api/control" {
		t.Fatalf("unexpected upstream path: %q", gotPath)
	}
	if gotSecret != "super-secret" {
		t.Fatalf("expected real secret, got %q", gotSecret)
	}
	if gotLogin != "alice@example.com" {
		t.Fatalf("expected verified WhoIs login, got %q", gotLogin)
	}
	if gotAuth != "" || gotCookie != "" {
		t.Fatalf("expected Authorization and Cookie stripped, got auth=%q cookie=%q", gotAuth, gotCookie)
	}
}

func TestMeshProxyHandler_BlocksNonRexPathsAndFailedWhoIs(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	target := Target{OrgID: "org-1", NetworkID: "mesh-1"}

	// Reject non-Rex paths.
	h := NewMeshProxyHandler(u, "sec", target, func(_ context.Context, _ string) (string, error) {
		return "alice@example.com", nil
	})
	for _, badPath := range []string{"/", "/api/rex/internal/targets", "/admin", "/api/control/extra"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, badPath, nil))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("path %q: expected 404, got %d", badPath, rr.Code)
		}
	}

	// Reject when WhoIs fails.
	hFail := NewMeshProxyHandler(u, "sec", target, func(_ context.Context, _ string) (string, error) {
		return "", errors.New("not on tailnet")
	})
	rr := httptest.NewRecorder()
	hFail.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/data", nil))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on WhoIs error, got %d", rr.Code)
	}
}

type fakeInstance struct {
	mu     sync.Mutex
	closed bool
}

func (f *fakeInstance) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

type fakeFactory struct {
	mu      sync.Mutex
	started []Target
	created []*fakeInstance
}

func (f *fakeFactory) Start(_ context.Context, target Target) (MeshInstance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.started = append(f.started, target)
	inst := &fakeInstance{}
	f.created = append(f.created, inst)
	return inst, nil
}

func TestReconciler_AddsUpdatesAndRemovesTargets(t *testing.T) {
	factory := &fakeFactory{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rec := NewReconciler(factory, logger)

	t1 := Target{OrgID: "org-1", NetworkID: "mesh-a", TailnetHostname: "cw-mesh-a", ConnectionID: "conn-1"}
	rec.Reconcile(context.Background(), []Target{t1})
	if len(factory.started) != 1 {
		t.Fatalf("expected 1 start, got %d", len(factory.started))
	}

	// Unchanged target should not restart.
	rec.Reconcile(context.Background(), []Target{t1})
	if len(factory.started) != 1 || factory.created[0].closed {
		t.Fatalf("unchanged target should remain running")
	}

	// Changed hostname should close old and start new.
	t1Renamed := t1
	t1Renamed.TailnetHostname = "cw-mesh-a-v2"
	rec.Reconcile(context.Background(), []Target{t1Renamed})
	if !factory.created[0].closed || len(factory.started) != 2 {
		t.Fatalf("expected old instance closed and new started")
	}

	// Empty desired set should close remaining instance.
	rec.Reconcile(context.Background(), nil)
	if !factory.created[1].closed {
		t.Fatalf("expected removed target closed")
	}
}

func TestResolveAuthKey_FailsClosedWhenMissing(t *testing.T) {
	keys := map[string]string{"conn-a": "tskey-auth-a"}
	got, err := resolveAuthKey(keys, "conn-a")
	if err != nil || got != "tskey-auth-a" {
		t.Fatalf("expected conn-a key, got %q err=%v", got, err)
	}
	if _, err := resolveAuthKey(keys, "conn-b"); err == nil {
		t.Fatalf("expected missing connection_id to fail closed without fallback")
	}
	if _, err := resolveAuthKey(keys, ""); err == nil {
		t.Fatalf("expected empty connection_id to fail closed")
	}
}

func TestLoginFromWhoIs_RejectsTaggedNodes(t *testing.T) {
	tagged := &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{Tags: []string{"tag:ci"}},
		UserProfile: &tailcfg.UserProfile{LoginName: "tagged-devices"},
	}
	if _, err := loginFromWhoIs(tagged); err == nil {
		t.Fatalf("expected tagged node to be rejected")
	}

	user := &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{},
		UserProfile: &tailcfg.UserProfile{LoginName: "alice@example.com"},
	}
	login, err := loginFromWhoIs(user)
	if err != nil || login != "alice@example.com" {
		t.Fatalf("expected valid user login, got %q err=%v", login, err)
	}
}

func TestFetchTargets_RejectsOversizedBody(t *testing.T) {
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Repeat("a", maxTargetsResponseBytes+64)))
	}))
	defer big.Close()
	u, _ := url.Parse(big.URL)
	if _, err := fetchTargets(context.Background(), big.Client(), u, "sec"); err == nil {
		t.Fatalf("expected oversized targets response to be rejected")
	}
}
