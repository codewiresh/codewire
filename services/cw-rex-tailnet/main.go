package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tsnet"
)

const maxTargetsResponseBytes = 4 << 20 // 4 MiB hard cap on /api/rex/internal/targets response

// Target matches codewire-orchestration's GET /api/rex/internal/targets response.
type Target struct {
	OrgID               string  `json:"org_id"`
	NetworkID           string  `json:"network_id"`
	TailnetHostname     string  `json:"tailnet_hostname"`
	AllowTailnetMembers bool    `json:"allow_tailnet_members"`
	ConnectionID        string  `json:"connection_id"`
	Provider            string  `json:"provider"`
	ControlURL          *string `json:"control_url"`
	AuthMode            string  `json:"auth_mode"`
	ClientID            *string `json:"client_id"`
	Audience            *string `json:"audience"`
	Tag                 *string `json:"tag"`
}

func (t Target) Key() string {
	return t.OrgID + "/" + t.NetworkID
}

func (t Target) Fingerprint() string {
	ctrl := ""
	if t.ControlURL != nil {
		ctrl = *t.ControlURL
	}
	return fmt.Sprintf("%s|%s|%s|%s|%v", t.TailnetHostname, t.ConnectionID, ctrl, t.AuthMode, t.AllowTailnetMembers)
}

type targetsResponse struct {
	Targets []Target `json:"targets"`
}

// WhoIsFunc resolves a verified Tailscale peer login email from a remote address.
type WhoIsFunc func(ctx context.Context, remoteAddr string) (string, error)

// MeshInstance represents a running per-Mesh virtual Rex server on a tailnet.
type MeshInstance interface {
	Close() error
}

// InstanceFactory starts a MeshInstance for a Target.
type InstanceFactory interface {
	Start(ctx context.Context, target Target) (MeshInstance, error)
}

// NewMeshProxyHandler creates an HTTP/WebSocket reverse proxy handler for a single
// Mesh's virtual Rex server. Only /api/control and /api/data are forwarded; all
// caller-supplied trust headers are stripped and replaced with the verified
// Tailscale WhoIs login and internal gateway secret.
func NewMeshProxyHandler(upstream *url.URL, internalSecret string, target Target, whoIs WhoIsFunc) http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(upstream)
			pr.Out.Host = upstream.Host
			// Rewrite /api/control -> /api/rex/org/{org_id}/mesh/{network_id}/api/control
			pr.Out.URL.Path = fmt.Sprintf(
				"/api/rex/org/%s/mesh/%s%s",
				url.PathEscape(target.OrgID),
				url.PathEscape(target.NetworkID),
				pr.In.URL.Path,
			)
			pr.Out.URL.RawPath = ""
		},
		FlushInterval: -1,
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only expose the two Rex WebSocket endpoints on the tailnet.
		if r.URL.Path != "/api/control" && r.URL.Path != "/api/data" {
			http.NotFound(w, r)
			return
		}
		login, err := whoIs(r.Context(), r.RemoteAddr)
		login = strings.TrimSpace(login)
		if err != nil || login == "" {
			http.Error(w, "tailnet identity required", http.StatusForbidden)
			return
		}

		// Clone request and strip any caller-supplied trust/auth headers to prevent spoofing.
		req := r.Clone(r.Context())
		req.Header = r.Header.Clone()
		req.Header.Del("X-Rex-Gateway-Secret")
		req.Header.Del("X-Tailscale-User-Login")
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
		req.Header.Set("X-Rex-Gateway-Secret", internalSecret)
		req.Header.Set("X-Tailscale-User-Login", login)

		proxy.ServeHTTP(w, req)
	})
}

type runningEntry struct {
	fingerprint string
	instance    MeshInstance
}

// Reconciler keeps the set of running tsnet MeshInstances aligned with the
// desired targets returned by codewire-orchestration.
type Reconciler struct {
	factory InstanceFactory
	logger  *slog.Logger

	mu      sync.Mutex
	running map[string]runningEntry
}

func NewReconciler(factory InstanceFactory, logger *slog.Logger) *Reconciler {
	return &Reconciler{
		factory: factory,
		logger:  logger,
		running: make(map[string]runningEntry),
	}
}

func (r *Reconciler) Reconcile(ctx context.Context, desired []Target) {
	desiredMap := make(map[string]Target, len(desired))
	for _, t := range desired {
		desiredMap[t.Key()] = t
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	// Stop removed or changed targets.
	for key, entry := range r.running {
		t, ok := desiredMap[key]
		if !ok || t.Fingerprint() != entry.fingerprint {
			r.logger.Info("stopping mesh rex tailnet instance", "key", key)
			if err := entry.instance.Close(); err != nil {
				r.logger.Warn("error closing mesh rex tailnet instance", "key", key, "err", err)
			}
			delete(r.running, key)
		}
	}

	// Start new or changed targets.
	for key, t := range desiredMap {
		if _, exists := r.running[key]; exists {
			continue
		}
		r.logger.Info("starting mesh rex tailnet instance", "key", key, "hostname", t.TailnetHostname)
		inst, err := r.factory.Start(ctx, t)
		if err != nil {
			r.logger.Error("failed to start mesh rex tailnet instance", "key", key, "err", err)
			continue
		}
		r.running[key] = runningEntry{
			fingerprint: t.Fingerprint(),
			instance:    inst,
		}
	}
}

func (r *Reconciler) CloseAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, entry := range r.running {
		if err := entry.instance.Close(); err != nil {
			r.logger.Warn("error closing mesh rex tailnet instance on shutdown", "key", key, "err", err)
		}
		delete(r.running, key)
	}
}

type tsnetInstance struct {
	srv       *tsnet.Server
	httpSrv   *http.Server
	listeners []net.Listener
}

func (i *tsnetInstance) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var errs []error
	if i.httpSrv != nil {
		if err := i.httpSrv.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	for _, ln := range i.listeners {
		_ = ln.Close()
	}
	if i.srv != nil {
		if err := i.srv.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type tsnetFactory struct {
	upstream       *url.URL
	internalSecret string
	stateDir       string
	authKeys       map[string]string
	logger         *slog.Logger
}

func resolveAuthKey(authKeys map[string]string, connectionID string) (string, error) {
	connID := strings.TrimSpace(connectionID)
	if connID == "" {
		return "", errors.New("missing connection_id for tailnet target")
	}
	authKey := strings.TrimSpace(authKeys[connID])
	if authKey == "" {
		return "", fmt.Errorf("no auth key configured for tailscale connection %q", connID)
	}
	return authKey, nil
}

func loginFromWhoIs(res *apitype.WhoIsResponse) (string, error) {
	if res == nil {
		return "", errors.New("missing whois response")
	}
	if res.Node != nil && res.Node.IsTagged() {
		return "", errors.New("tagged nodes are not permitted")
	}
	if res.UserProfile == nil {
		return "", errors.New("missing tailscale user profile")
	}
	login := strings.TrimSpace(res.UserProfile.LoginName)
	if login == "" || strings.EqualFold(login, "tagged-devices") {
		return "", errors.New("invalid tailscale user login")
	}
	return login, nil
}

func sanitizePathSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func (f *tsnetFactory) Start(ctx context.Context, target Target) (MeshInstance, error) {
	dir := filepath.Join(f.stateDir, sanitizePathSegment(target.OrgID), sanitizePathSegment(target.NetworkID))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}

	ctrlURL := ""
	if target.ControlURL != nil {
		ctrlURL = *target.ControlURL
	}
	authKey, err := resolveAuthKey(f.authKeys, target.ConnectionID)
	if err != nil {
		return nil, err
	}

	srv := &tsnet.Server{
		Hostname:   target.TailnetHostname,
		ControlURL: ctrlURL,
		Dir:        dir,
		AuthKey:    authKey,
		Logf:       func(format string, args ...any) { f.logger.Debug(fmt.Sprintf(format, args...), "mesh", target.Key()) },
	}
	if err := srv.Start(); err != nil {
		_ = srv.Close()
		return nil, fmt.Errorf("tsnet start: %w", err)
	}

	lc, err := srv.LocalClient()
	if err != nil {
		_ = srv.Close()
		return nil, fmt.Errorf("tsnet local client: %w", err)
	}

	whoIs := func(ctx context.Context, remoteAddr string) (string, error) {
		res, err := lc.WhoIs(ctx, remoteAddr)
		if err != nil {
			return "", err
		}
		return loginFromWhoIs(res)
	}

	handler := NewMeshProxyHandler(f.upstream, f.internalSecret, target, whoIs)
	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	var listeners []net.Listener
	// Bind :7297 HTTP (Rex native tailnet probe fallback, e.g. Headscale without HTTPS).
	ln7297, err := srv.Listen("tcp", ":7297")
	if err != nil {
		_ = srv.Close()
		return nil, fmt.Errorf("tsnet listen :7297: %w", err)
	}
	listeners = append(listeners, ln7297)
	go func() {
		if err := httpSrv.Serve(ln7297); err != nil && !errors.Is(err, http.ErrServerClosed) {
			f.logger.Warn("mesh rex :7297 server exited", "mesh", target.Key(), "err", err)
		}
	}()

	// Bind :443 HTTPS (Rex primary native tailnet discovery probe on Tailscale MagicDNS).
	if ln443, err := srv.ListenTLS("tcp", ":443"); err == nil {
		listeners = append(listeners, ln443)
		go func() {
			if err := httpSrv.Serve(ln443); err != nil && !errors.Is(err, http.ErrServerClosed) {
				f.logger.Warn("mesh rex :443 server exited", "mesh", target.Key(), "err", err)
			}
		}()
	} else {
		f.logger.Warn("tsnet :443 TLS listener unavailable; serving :7297 only", "mesh", target.Key(), "err", err)
	}

	return &tsnetInstance{
		srv:       srv,
		httpSrv:   httpSrv,
		listeners: listeners,
	}, nil
}

func fetchTargets(ctx context.Context, client *http.Client, upstream *url.URL, secret string) ([]Target, error) {
	reqURL := upstream.ResolveReference(&url.URL{Path: "/api/rex/internal/targets"})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Rex-Gateway-Secret", secret)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("targets endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	limited := io.LimitReader(resp.Body, maxTargetsResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxTargetsResponseBytes {
		return nil, fmt.Errorf("targets response exceeded %d bytes", maxTargetsResponseBytes)
	}
	var parsed targetsResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	return parsed.Targets, nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	orchRaw := strings.TrimSpace(os.Getenv("ORCHESTRATION_URL"))
	if orchRaw == "" {
		orchRaw = "http://codewire-orchestration:8080"
	}
	upstream, err := url.Parse(orchRaw)
	if err != nil {
		logger.Error("invalid ORCHESTRATION_URL", "err", err)
		os.Exit(1)
	}
	secret := strings.TrimSpace(os.Getenv("REX_GATEWAY_INTERNAL_SECRET"))
	if secret == "" {
		logger.Error("REX_GATEWAY_INTERNAL_SECRET must be set")
		os.Exit(1)
	}
	stateDir := strings.TrimSpace(os.Getenv("STATE_DIR"))
	if stateDir == "" {
		stateDir = "/var/lib/cw-rex-tailnet"
	}
	pollInterval := 15 * time.Second
	if raw := strings.TrimSpace(os.Getenv("POLL_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= time.Second {
			pollInterval = d
		}
	}
	healthAddr := strings.TrimSpace(os.Getenv("HEALTH_ADDR"))
	if healthAddr == "" {
		healthAddr = ":8081"
	}
	authKeys := make(map[string]string)
	if raw := strings.TrimSpace(os.Getenv("TS_AUTHKEY_MAP")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &authKeys); err != nil {
			logger.Error("invalid TS_AUTHKEY_MAP JSON", "err", err)
			os.Exit(1)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	healthSrv := &http.Server{
		Addr:              healthAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := healthSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("health server exited", "err", err)
		}
	}()

	factory := &tsnetFactory{
		upstream:       upstream,
		internalSecret: secret,
		stateDir:       stateDir,
		authKeys:       authKeys,
		logger:         logger,
	}
	reconciler := NewReconciler(factory, logger)
	defer reconciler.CloseAll()

	httpClient := &http.Client{Timeout: 10 * time.Second}
	reconcileOnce := func() {
		targets, err := fetchTargets(ctx, httpClient, upstream, secret)
		if err != nil {
			logger.Warn("failed to fetch rex tailnet targets", "err", err)
			return
		}
		reconciler.Reconcile(ctx, targets)
	}

	reconcileOnce()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			logger.Info("shutting down cw-rex-tailnet")
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = healthSrv.Shutdown(shutCtx)
			cancel()
			return
		case <-ticker.C:
			reconcileOnce()
		}
	}
}
