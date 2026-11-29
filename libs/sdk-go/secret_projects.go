package codewire

import (
	"context"

	"connectrpc.com/connect"
	codewirev1 "github.com/codewiresh/codewire/libs/gen-go/codewire/v1"
)

// SecretProjectService manages secret projects.
type SecretProjectService struct {
	client *Client
}

// Create creates a new secret project.
func (s *SecretProjectService) Create(ctx context.Context, body CreateSecretProjectInputBody) (*SecretProject, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	response, err := s.client.secrets.CreateSecretProject(ctx, connect.NewRequest(&codewirev1.CreateSecretProjectRequest{OrgId: orgID, Name: body.Name}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	p, err := fromProtoSecretProject(response.Msg.GetSecretProject())
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// List returns all secret projects for the organization.
func (s *SecretProjectService) List(ctx context.Context) ([]SecretProject, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	var projects []SecretProject
	for pageToken := ""; ; {
		response, err := s.client.secrets.ListSecretProjects(ctx, connect.NewRequest(&codewirev1.ListSecretProjectsRequest{OrgId: orgID, PageToken: pageToken}))
		if err != nil {
			return nil, connectSDKError(err)
		}
		for _, project := range response.Msg.GetSecretProjects() {
			converted, err := fromProtoSecretProject(project)
			if err != nil {
				return nil, err
			}
			projects = append(projects, converted)
		}
		pageToken = response.Msg.GetNextPageToken()
		if pageToken == "" {
			return projects, nil
		}
	}
}

// Delete removes a secret project by ID.
func (s *SecretProjectService) Delete(ctx context.Context, projectID string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.secrets.DeleteSecretProject(ctx, connect.NewRequest(&codewirev1.DeleteSecretProjectRequest{OrgId: orgID, SecretProjectId: projectID}))
	return connectSDKError(err)
}

// ListSecrets returns all secrets within a secret project.
func (s *SecretProjectService) ListSecrets(ctx context.Context, projectID string) ([]SecretMetadata, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	var secrets []SecretMetadata
	for pageToken := ""; ; {
		response, err := s.client.secrets.ListProjectSecrets(ctx, connect.NewRequest(&codewirev1.ListProjectSecretsRequest{OrgId: orgID, SecretProjectId: projectID, PageToken: pageToken}))
		if err != nil {
			return nil, connectSDKError(err)
		}
		for _, secret := range response.Msg.GetSecrets() {
			converted, err := fromProtoSecretMetadata(secret)
			if err != nil {
				return nil, err
			}
			secrets = append(secrets, converted)
		}
		pageToken = response.Msg.GetNextPageToken()
		if pageToken == "" {
			return secrets, nil
		}
	}
}

// SetSecret creates or updates a secret within a secret project, keeping its
// binding.
func (s *SecretProjectService) SetSecret(ctx context.Context, projectID, key, value string) error {
	return s.SetSecretWithBinding(ctx, projectID, key, value, SecretBindingChange{})
}

// SetSecretWithBinding creates or updates a secret within a secret project,
// and binds it to hosts or makes it plain.
func (s *SecretProjectService) SetSecretWithBinding(ctx context.Context, projectID, key, value string, change SecretBindingChange) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	binding, plain, err := toProtoSecretBindingChange(change)
	if err != nil {
		return err
	}
	_, err = s.client.secrets.SetProjectSecret(ctx, connect.NewRequest(&codewirev1.SetProjectSecretRequest{OrgId: orgID, SecretProjectId: projectID, Key: key, Value: value, Binding: binding, Plain: plain}))
	return connectSDKError(err)
}

// DeleteSecret removes a secret from a secret project by key.
func (s *SecretProjectService) DeleteSecret(ctx context.Context, projectID, key string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.secrets.DeleteProjectSecret(ctx, connect.NewRequest(&codewirev1.DeleteProjectSecretRequest{OrgId: orgID, SecretProjectId: projectID, Key: key}))
	return connectSDKError(err)
}

// RenameProjectSecret changes a project-scoped secret key without exposing its value.
func (s *SecretProjectService) RenameProjectSecret(ctx context.Context, projectID, key, newKey string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.secrets.RenameProjectSecret(ctx, connect.NewRequest(&codewirev1.RenameProjectSecretRequest{OrgId: orgID, SecretProjectId: projectID, Key: key, NewKey: newKey}))
	return connectSDKError(err)
}

// ListEnvironments returns all named environments within a secret project.
func (s *SecretProjectService) ListEnvironments(ctx context.Context, projectID string) ([]SecretProjectEnvironment, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	var environments []SecretProjectEnvironment
	for pageToken := ""; ; {
		response, err := s.client.secrets.ListSecretProjectEnvironments(ctx, connect.NewRequest(&codewirev1.ListSecretProjectEnvironmentsRequest{
			OrgId:           orgID,
			SecretProjectId: projectID,
			PageToken:       pageToken,
		}))
		if err != nil {
			return nil, connectSDKError(err)
		}
		for _, env := range response.Msg.GetEnvironments() {
			converted, err := fromProtoSecretProjectEnvironment(env)
			if err != nil {
				return nil, err
			}
			environments = append(environments, converted)
		}
		pageToken = response.Msg.GetNextPageToken()
		if pageToken == "" {
			return environments, nil
		}
	}
}

// CreateEnvironment creates a named environment inside a secret project.
func (s *SecretProjectService) CreateEnvironment(ctx context.Context, projectID, name string) (*SecretProjectEnvironment, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	response, err := s.client.secrets.CreateSecretProjectEnvironment(ctx, connect.NewRequest(&codewirev1.CreateSecretProjectEnvironmentRequest{
		OrgId:           orgID,
		SecretProjectId: projectID,
		Name:            name,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	env, err := fromProtoSecretProjectEnvironment(response.Msg.GetEnvironment())
	if err != nil {
		return nil, err
	}
	return &env, nil
}

// RenameEnvironment renames an environment inside a secret project.
func (s *SecretProjectService) RenameEnvironment(ctx context.Context, projectID, environmentID, name string) (*SecretProjectEnvironment, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	response, err := s.client.secrets.RenameSecretProjectEnvironment(ctx, connect.NewRequest(&codewirev1.RenameSecretProjectEnvironmentRequest{
		OrgId:           orgID,
		SecretProjectId: projectID,
		EnvironmentId:   environmentID,
		NewName:         name,
	}))
	if err != nil {
		return nil, connectSDKError(err)
	}
	env, err := fromProtoSecretProjectEnvironment(response.Msg.GetEnvironment())
	if err != nil {
		return nil, err
	}
	return &env, nil
}

// DeleteEnvironment removes a named environment inside a secret project.
func (s *SecretProjectService) DeleteEnvironment(ctx context.Context, projectID, environmentID string, force bool) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.secrets.DeleteSecretProjectEnvironment(ctx, connect.NewRequest(&codewirev1.DeleteSecretProjectEnvironmentRequest{
		OrgId:           orgID,
		SecretProjectId: projectID,
		EnvironmentId:   environmentID,
		Force:           force,
	}))
	return connectSDKError(err)
}

// ListEnvironmentSecrets returns all secrets stored directly in a project environment.
func (s *SecretProjectService) ListEnvironmentSecrets(ctx context.Context, projectID, environmentID string) ([]SecretMetadata, error) {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return nil, err
	}
	var secrets []SecretMetadata
	for pageToken := ""; ; {
		response, err := s.client.secrets.ListProjectEnvironmentSecrets(ctx, connect.NewRequest(&codewirev1.ListProjectEnvironmentSecretsRequest{
			OrgId:           orgID,
			SecretProjectId: projectID,
			EnvironmentId:   environmentID,
			PageToken:       pageToken,
		}))
		if err != nil {
			return nil, connectSDKError(err)
		}
		for _, secret := range response.Msg.GetSecrets() {
			converted, err := fromProtoSecretMetadata(secret)
			if err != nil {
				return nil, err
			}
			secrets = append(secrets, converted)
		}
		pageToken = response.Msg.GetNextPageToken()
		if pageToken == "" {
			return secrets, nil
		}
	}
}

// SetEnvironmentSecret creates or updates a secret in a project environment, keeping its binding.
func (s *SecretProjectService) SetEnvironmentSecret(ctx context.Context, projectID, environmentID, key, value string) error {
	return s.SetEnvironmentSecretWithBinding(ctx, projectID, environmentID, key, value, SecretBindingChange{})
}

// SetEnvironmentSecretWithBinding creates or updates a secret in a project environment,
// and binds it to hosts or makes it plain.
func (s *SecretProjectService) SetEnvironmentSecretWithBinding(ctx context.Context, projectID, environmentID, key, value string, change SecretBindingChange) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	binding, plain, err := toProtoSecretBindingChange(change)
	if err != nil {
		return err
	}
	_, err = s.client.secrets.SetProjectEnvironmentSecret(ctx, connect.NewRequest(&codewirev1.SetProjectEnvironmentSecretRequest{
		OrgId:           orgID,
		SecretProjectId: projectID,
		EnvironmentId:   environmentID,
		Key:             key,
		Value:           value,
		Binding:         binding,
		Plain:           plain,
	}))
	return connectSDKError(err)
}

// DeleteEnvironmentSecret removes a secret from a project environment by key.
func (s *SecretProjectService) DeleteEnvironmentSecret(ctx context.Context, projectID, environmentID, key string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.secrets.DeleteProjectEnvironmentSecret(ctx, connect.NewRequest(&codewirev1.DeleteProjectEnvironmentSecretRequest{
		OrgId:           orgID,
		SecretProjectId: projectID,
		EnvironmentId:   environmentID,
		Key:             key,
	}))
	return connectSDKError(err)
}

// RenameEnvironmentSecret changes a project-environment secret key without exposing its value.
func (s *SecretProjectService) RenameEnvironmentSecret(ctx context.Context, projectID, environmentID, key, newKey string) error {
	orgID, err := s.client.resolveOrgID()
	if err != nil {
		return err
	}
	_, err = s.client.secrets.RenameProjectEnvironmentSecret(ctx, connect.NewRequest(&codewirev1.RenameProjectEnvironmentSecretRequest{
		OrgId:           orgID,
		SecretProjectId: projectID,
		EnvironmentId:   environmentID,
		Key:             key,
		NewKey:          newKey,
	}))
	return connectSDKError(err)
}
