package codewire_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	codewirev1connect "github.com/codewiresh/codewire/libs/gen-go/codewire/v1/codewirev1connect"

	codewire "codewire.sh/sdk-go"
)

type profileBindingAccessHandler struct {
	codewirev1connect.UnimplementedAccessProfileServiceHandler
	get func(context.Context, *connect.Request[codewirev1.GetAccessProfileRequest]) (*connect.Response[codewirev1.GetAccessProfileResponse], error)
}

func (h profileBindingAccessHandler) GetAccessProfile(
	ctx context.Context,
	req *connect.Request[codewirev1.GetAccessProfileRequest],
) (*connect.Response[codewirev1.GetAccessProfileResponse], error) {
	return h.get(ctx, req)
}

func TestCreateEnvironmentWithProfileRefusalsAndOneCallBinding(t *testing.T) {
	var calls []string
	var gotAuth []string
	var gotSelector *codewirev1.GetAccessProfileRequest
	var gotCreate *codewirev1.CreateEnvironmentRequest

	mux := http.NewServeMux()
	apPath, apHandler := codewirev1connect.NewAccessProfileServiceHandler(profileBindingAccessHandler{
		get: func(_ context.Context, req *connect.Request[codewirev1.GetAccessProfileRequest]) (*connect.Response[codewirev1.GetAccessProfileResponse], error) {
			calls = append(calls, "GetAccessProfile")
			gotAuth = append(gotAuth, req.Header().Get("Authorization"))
			gotSelector = req.Msg
			return connect.NewResponse(&codewirev1.GetAccessProfileResponse{
				AccessProfile: &codewirev1.AccessProfile{
					Id:       "11111111-1111-1111-1111-111111111111",
					Name:     "work",
					Revision: 13,
				},
			}), nil
		},
	})
	envPath, envHandler := codewirev1connect.NewEnvironmentServiceHandler(environmentServiceHandler{
		create: func(_ context.Context, req *connect.Request[codewirev1.CreateEnvironmentRequest]) (*connect.Response[codewirev1.CreateEnvironmentResponse], error) {
			calls = append(calls, "CreateEnvironment")
			gotAuth = append(gotAuth, req.Header().Get("Authorization"))
			gotCreate = req.Msg
			return connect.NewResponse(&codewirev1.CreateEnvironmentResponse{
				Environment: environmentProto(codewire.EnvironmentData{
					Id: "env_bound", OrgId: "org_test", State: "running", DesiredState: "running",
					Type: "sandbox", StateChangedAt: "2026-11-26T00:00:00Z", CreatedAt: "2026-11-26T00:00:00Z",
				}),
			}), nil
		},
	})
	mux.Handle(apPath, apHandler)
	mux.Handle(envPath, envHandler)
	server := httptest.NewServer(mux)
	defer server.Close()

	ctx := context.Background()
	spec := codewire.ProjectSpec{SchemaVersion: 1, Image: "workspace", WorkingDirectory: "/workspace"}

	apiClient := codewire.New("cw_synthetic", codewire.WithAPIURL(server.URL), codewire.WithOrganizationID("org_test"), codewire.WithHTTPClient(server.Client()))
	if _, err := apiClient.Environments.Create(ctx, codewire.CreateEnvironmentBody{
		ProjectSpec:                spec,
		Profile:                    "work",
		ConfirmPersonalCredentials: true,
	}); err == nil || !strings.Contains(err.Error(), "CODEWIRE_JWT_TOKEN") || !strings.Contains(err.Error(), "cw auth token") {
		t.Fatalf("expected API key refusal naming user token, got %v", err)
	}

	tokenClient := codewire.New("", codewire.WithJWTToken("ut_synthetic"), codewire.WithAPIURL(server.URL), codewire.WithOrganizationID("org_test"), codewire.WithHTTPClient(server.Client()))
	if _, err := tokenClient.Environments.Create(ctx, codewire.CreateEnvironmentBody{
		ProjectSpec: spec,
		Profile:     "work",
	}); err == nil || !strings.Contains(err.Error(), "ConfirmPersonalCredentials") {
		t.Fatalf("expected confirmation refusal, got %v", err)
	}
	if _, err := tokenClient.Environments.Create(ctx, codewire.CreateEnvironmentBody{
		ProjectSpec:                spec,
		Profile:                    "local:work",
		ConfirmPersonalCredentials: true,
	}); err == nil || !strings.Contains(err.Error(), "local credential profiles") {
		t.Fatalf("expected local profile refusal, got %v", err)
	}
	rev := uint64(2)
	if _, err := tokenClient.Environments.Create(ctx, codewire.CreateEnvironmentBody{
		ProjectSpec:                spec,
		Profile:                    "work",
		ExpectedProfileRevision:    &rev,
		ConfirmPersonalCredentials: true,
	}); err == nil || !strings.Contains(err.Error(), "ExpectedProfileRevision") {
		t.Fatalf("expected conflict refusal, got %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected zero requests on client-side refusals, got %v", calls)
	}

	env, err := tokenClient.Environments.Create(ctx, codewire.CreateEnvironmentBody{
		ProjectSpec:                spec,
		Profile:                    "work",
		ConfirmPersonalCredentials: true,
	})
	if err != nil {
		t.Fatalf("create with profile: %v", err)
	}
	if env.Id != "env_bound" {
		t.Fatalf("env.Id = %q, want env_bound", env.Id)
	}
	if len(calls) != 2 || calls[0] != "GetAccessProfile" || calls[1] != "CreateEnvironment" {
		t.Fatalf("calls = %v, want [GetAccessProfile CreateEnvironment]", calls)
	}
	if gotAuth[0] != "Bearer ut_synthetic" || gotAuth[1] != "Bearer ut_synthetic" {
		t.Fatalf("auth headers = %v", gotAuth)
	}
	if gotSelector.GetName() != "work" {
		t.Fatalf("selector name = %q, want work", gotSelector.GetName())
	}
	if gotCreate.GetProjectSpec().GetCredentials().GetProfile() != "platform:id:11111111-1111-1111-1111-111111111111" {
		t.Fatalf("bound profile = %q", gotCreate.GetProjectSpec().GetCredentials().GetProfile())
	}
	if gotCreate.GetExpectedProfileRevision() != 13 || !gotCreate.GetConfirmPersonalCredentials() {
		t.Fatalf("revision=%d confirm=%v", gotCreate.GetExpectedProfileRevision(), gotCreate.GetConfirmPersonalCredentials())
	}

	// Explicit id:<uuid> selector also resolves by AccessProfileId.
	if _, err := tokenClient.Environments.Create(ctx, codewire.CreateEnvironmentBody{
		ProjectSpec:                spec,
		Profile:                    "id:11111111-1111-1111-1111-111111111111",
		ConfirmPersonalCredentials: true,
	}); err != nil {
		t.Fatalf("create with id profile: %v", err)
	}
	if gotSelector.GetAccessProfileId() != "11111111-1111-1111-1111-111111111111" {
		t.Fatalf("selector id = %q", gotSelector.GetAccessProfileId())
	}
}
