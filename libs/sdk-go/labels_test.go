package codewire_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/anypb"

	codewire "codewire.sh/sdk-go"
)

func labelledEnvironment(id string, labels map[string]string) *codewirev1.Environment {
	return environmentProto(codewire.EnvironmentData{
		Id: id, OrgId: "org_test", State: "running", DesiredState: "running", Type: "sandbox",
		StateChangedAt: "2026-01-01T00:00:00Z", CreatedAt: "2026-01-01T00:00:00Z", Labels: labels,
	})
}

func TestEnvironmentLabelsAtCreateInTheListFilterAndOnEveryEnvironment(t *testing.T) {
	var filters []map[string]string
	client, _ := testRuntimeServer(t, environmentServiceHandler{
		create: func(_ context.Context, req *connect.Request[codewirev1.CreateEnvironmentRequest]) (*connect.Response[codewirev1.CreateEnvironmentResponse], error) {
			want := map[string]string{"team": "search", "job": "nightly"}
			if !maps.Equal(req.Msg.GetLabels(), want) {
				t.Errorf("create sent labels %v, want %v", req.Msg.GetLabels(), want)
			}
			return connect.NewResponse(&codewirev1.CreateEnvironmentResponse{Environment: labelledEnvironment("env_a", want)}), nil
		},
		list: func(_ context.Context, req *connect.Request[codewirev1.ListEnvironmentsRequest]) (*connect.Response[codewirev1.ListEnvironmentsResponse], error) {
			filters = append(filters, req.Msg.GetLabels())
			return connect.NewResponse(&codewirev1.ListEnvironmentsResponse{Environments: []*codewirev1.Environment{
				labelledEnvironment("env_a", map[string]string{"team": "search"}),
				labelledEnvironment("env_b", nil),
			}}), nil
		},
	}, execServiceHandler{}, fileServiceHandler{}, portServiceHandler{})
	ctx := context.Background()

	env, err := client.Environments.Create(ctx, codewire.CreateEnvironmentBody{
		ProjectSpec: codewire.ProjectSpec{SchemaVersion: 1, WorkingDirectory: "/workspace"},
		Labels:      map[string]string{"team": "search", "job": "nightly"},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if env.Labels["job"] != "nightly" || len(env.Labels) != 2 {
		t.Errorf("created environment labels: %v", env.Labels)
	}

	// No filter, an empty one and a filter of two pairs.
	for _, params := range []*codewire.ListEnvironmentsParams{nil, {}, {Labels: map[string]string{"team": "search", "job": "nightly"}}} {
		envs, err := client.Environments.List(ctx, params)
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		if len(envs) != 2 || envs[0].Labels["team"] != "search" {
			t.Fatalf("listed: %#v", envs)
		}
		// An environment with no labels has an empty map, never nil.
		if envs[1].Labels == nil || len(envs[1].Labels) != 0 {
			t.Errorf("an environment without labels: %#v", envs[1].Labels)
		}
	}
	if len(filters) != 3 || len(filters[0]) != 0 || len(filters[1]) != 0 {
		t.Fatalf("unset and empty filters must send none: %v", filters)
	}
	if !maps.Equal(filters[2], map[string]string{"team": "search", "job": "nightly"}) {
		t.Errorf("filter sent %v", filters[2])
	}
}

func TestUpdateLabelsSendsTheChangeAndReturnsTheLabelsItLeaves(t *testing.T) {
	client, _ := testRuntimeServer(t, environmentServiceHandler{
		updateLabels: func(_ context.Context, req *connect.Request[codewirev1.UpdateEnvironmentLabelsRequest]) (*connect.Response[codewirev1.UpdateEnvironmentLabelsResponse], error) {
			if req.Msg.GetOrgId() != "org_test" || req.Msg.GetEnvironmentId() != "env_b" || !req.Msg.GetReplace() ||
				!maps.Equal(req.Msg.GetSet(), map[string]string{"team": "search"}) || len(req.Msg.GetRemove()) != 0 {
				t.Errorf("unexpected replace: %#v", req.Msg)
			}
			return connect.NewResponse(&codewirev1.UpdateEnvironmentLabelsResponse{Labels: req.Msg.GetSet()}), nil
		},
	}, execServiceHandler{}, fileServiceHandler{}, portServiceHandler{})
	labels, err := client.Environments.UpdateLabels(context.Background(), "env_b", codewire.UpdateEnvironmentLabelsBody{
		Set: map[string]string{"team": "search"}, Replace: true,
	})
	if err != nil {
		t.Fatalf("update labels: %v", err)
	}
	if !maps.Equal(labels, map[string]string{"team": "search"}) {
		t.Errorf("labels after replace: %v", labels)
	}

	client, _ = testRuntimeServer(t, environmentServiceHandler{
		updateLabels: func(_ context.Context, req *connect.Request[codewirev1.UpdateEnvironmentLabelsRequest]) (*connect.Response[codewirev1.UpdateEnvironmentLabelsResponse], error) {
			if req.Msg.GetReplace() || !slices.Equal(req.Msg.GetRemove(), []string{"owner"}) || len(req.Msg.GetSet()) != 0 {
				t.Errorf("unexpected removal: %#v", req.Msg)
			}
			return connect.NewResponse(&codewirev1.UpdateEnvironmentLabelsResponse{}), nil
		},
	}, execServiceHandler{}, fileServiceHandler{}, portServiceHandler{})
	labels, err = client.Environments.UpdateLabels(context.Background(), "env_b", codewire.UpdateEnvironmentLabelsBody{Remove: []string{"owner"}})
	if err != nil {
		t.Fatalf("remove label: %v", err)
	}
	if labels == nil || len(labels) != 0 {
		t.Errorf("no labels left must be an empty map: %#v", labels)
	}
}

func TestUpdateLabelsRefusalCarriesTheServersMessage(t *testing.T) {
	const description = "an environment has at most 64 labels; this would leave 65"
	violation := protowire.AppendTag(nil, 1, protowire.BytesType)
	violation = protowire.AppendString(violation, "labels")
	violation = protowire.AppendTag(violation, 2, protowire.BytesType)
	violation = protowire.AppendString(violation, description)
	badRequest := protowire.AppendTag(nil, 1, protowire.BytesType)
	badRequest = protowire.AppendBytes(badRequest, violation)
	detail, err := connect.NewErrorDetail(&anypb.Any{TypeUrl: "type.googleapis.com/google.rpc.BadRequest", Value: badRequest})
	if err != nil {
		t.Fatalf("BadRequest detail: %v", err)
	}
	client, _ := testRuntimeServer(t, environmentServiceHandler{
		updateLabels: func(context.Context, *connect.Request[codewirev1.UpdateEnvironmentLabelsRequest]) (*connect.Response[codewirev1.UpdateEnvironmentLabelsResponse], error) {
			refusal := connect.NewError(connect.CodeInvalidArgument, errors.New("validation failed"))
			refusal.AddDetail(detail)
			return nil, refusal
		},
	}, execServiceHandler{}, fileServiceHandler{}, portServiceHandler{})
	_, err = client.Environments.UpdateLabels(context.Background(), "env_b", codewire.UpdateEnvironmentLabelsBody{
		Set: map[string]string{"k65": "v"},
	})
	var sdkError *codewire.Error
	if !errors.As(err, &sdkError) {
		t.Fatalf("refusal is not an SDK error: %v", err)
	}
	if sdkError.StatusCode != 400 {
		t.Errorf("status %d", sdkError.StatusCode)
	}
	violations := sdkError.Violations()
	if len(violations) != 1 || violations[0] != (codewire.FieldViolation{Field: "labels", Message: description}) {
		t.Errorf("violations: %#v", violations)
	}
}
