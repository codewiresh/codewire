//! The secret service's calls: organization, personal and project secrets,
//! their projects, and the workload-secret preview.

use codewire_proto::codewire::v1::{
    CreateSecretProjectEnvironmentRequest, CreateSecretProjectEnvironmentResponse,
    CreateSecretProjectRequest, CreateSecretProjectResponse, DeleteProjectEnvironmentSecretRequest,
    DeleteProjectEnvironmentSecretResponse, DeleteProjectSecretRequest,
    DeleteProjectSecretResponse, DeleteSecretProjectEnvironmentRequest,
    DeleteSecretProjectEnvironmentResponse, DeleteSecretProjectRequest,
    DeleteSecretProjectResponse, DeleteSecretRequest, DeleteSecretResponse,
    DeleteUserSecretRequest, DeleteUserSecretResponse, ListProjectEnvironmentSecretsRequest,
    ListProjectEnvironmentSecretsResponse, ListProjectSecretsRequest, ListProjectSecretsResponse,
    ListSecretProjectEnvironmentsRequest, ListSecretProjectEnvironmentsResponse,
    ListSecretProjectsRequest, ListSecretProjectsResponse, ListSecretsRequest, ListSecretsResponse,
    ListUserSecretsRequest, ListUserSecretsResponse, PreviewWorkloadSecretResolutionRequest,
    PreviewWorkloadSecretResolutionResponse, RenameProjectEnvironmentSecretRequest,
    RenameProjectEnvironmentSecretResponse, RenameProjectSecretRequest,
    RenameProjectSecretResponse, RenameSecretProjectEnvironmentRequest,
    RenameSecretProjectEnvironmentResponse, RenameSecretRequest, RenameSecretResponse,
    RenameUserSecretRequest, RenameUserSecretResponse, SetProjectEnvironmentSecretRequest,
    SetProjectEnvironmentSecretResponse, SetProjectSecretRequest, SetProjectSecretResponse,
    SetSecretRequest, SetSecretResponse, SetUserSecretRequest, SetUserSecretResponse,
};

use crate::{ClientError, CodewireClient};

impl CodewireClient {
    pub async fn list_secrets(
        &self,
        request: ListSecretsRequest,
    ) -> Result<ListSecretsResponse, ClientError> {
        self.inner
            .secrets
            .list_secrets_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn set_secret(
        &self,
        request: SetSecretRequest,
    ) -> Result<SetSecretResponse, ClientError> {
        self.inner
            .secrets
            .set_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn delete_secret(
        &self,
        request: DeleteSecretRequest,
    ) -> Result<DeleteSecretResponse, ClientError> {
        self.inner
            .secrets
            .delete_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn rename_secret(
        &self,
        request: RenameSecretRequest,
    ) -> Result<RenameSecretResponse, ClientError> {
        self.inner
            .secrets
            .rename_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_user_secrets(
        &self,
        request: ListUserSecretsRequest,
    ) -> Result<ListUserSecretsResponse, ClientError> {
        self.inner
            .secrets
            .list_user_secrets_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn set_user_secret(
        &self,
        request: SetUserSecretRequest,
    ) -> Result<SetUserSecretResponse, ClientError> {
        self.inner
            .secrets
            .set_user_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn delete_user_secret(
        &self,
        request: DeleteUserSecretRequest,
    ) -> Result<DeleteUserSecretResponse, ClientError> {
        self.inner
            .secrets
            .delete_user_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn rename_user_secret(
        &self,
        request: RenameUserSecretRequest,
    ) -> Result<RenameUserSecretResponse, ClientError> {
        self.inner
            .secrets
            .rename_user_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_secret_projects(
        &self,
        request: ListSecretProjectsRequest,
    ) -> Result<ListSecretProjectsResponse, ClientError> {
        self.inner
            .secrets
            .list_secret_projects_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn create_secret_project(
        &self,
        request: CreateSecretProjectRequest,
    ) -> Result<CreateSecretProjectResponse, ClientError> {
        self.inner
            .secrets
            .create_secret_project_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn delete_secret_project(
        &self,
        request: DeleteSecretProjectRequest,
    ) -> Result<DeleteSecretProjectResponse, ClientError> {
        self.inner
            .secrets
            .delete_secret_project_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_project_secrets(
        &self,
        request: ListProjectSecretsRequest,
    ) -> Result<ListProjectSecretsResponse, ClientError> {
        self.inner
            .secrets
            .list_project_secrets_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn set_project_secret(
        &self,
        request: SetProjectSecretRequest,
    ) -> Result<SetProjectSecretResponse, ClientError> {
        self.inner
            .secrets
            .set_project_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn delete_project_secret(
        &self,
        request: DeleteProjectSecretRequest,
    ) -> Result<DeleteProjectSecretResponse, ClientError> {
        self.inner
            .secrets
            .delete_project_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn rename_project_secret(
        &self,
        request: RenameProjectSecretRequest,
    ) -> Result<RenameProjectSecretResponse, ClientError> {
        self.inner
            .secrets
            .rename_project_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_secret_project_environments(
        &self,
        request: ListSecretProjectEnvironmentsRequest,
    ) -> Result<ListSecretProjectEnvironmentsResponse, ClientError> {
        self.inner
            .secrets
            .list_secret_project_environments_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn create_secret_project_environment(
        &self,
        request: CreateSecretProjectEnvironmentRequest,
    ) -> Result<CreateSecretProjectEnvironmentResponse, ClientError> {
        self.inner
            .secrets
            .create_secret_project_environment_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn rename_secret_project_environment(
        &self,
        request: RenameSecretProjectEnvironmentRequest,
    ) -> Result<RenameSecretProjectEnvironmentResponse, ClientError> {
        self.inner
            .secrets
            .rename_secret_project_environment_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn delete_secret_project_environment(
        &self,
        request: DeleteSecretProjectEnvironmentRequest,
    ) -> Result<DeleteSecretProjectEnvironmentResponse, ClientError> {
        self.inner
            .secrets
            .delete_secret_project_environment_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_project_environment_secrets(
        &self,
        request: ListProjectEnvironmentSecretsRequest,
    ) -> Result<ListProjectEnvironmentSecretsResponse, ClientError> {
        self.inner
            .secrets
            .list_project_environment_secrets_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn set_project_environment_secret(
        &self,
        request: SetProjectEnvironmentSecretRequest,
    ) -> Result<SetProjectEnvironmentSecretResponse, ClientError> {
        self.inner
            .secrets
            .set_project_environment_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn delete_project_environment_secret(
        &self,
        request: DeleteProjectEnvironmentSecretRequest,
    ) -> Result<DeleteProjectEnvironmentSecretResponse, ClientError> {
        self.inner
            .secrets
            .delete_project_environment_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn rename_project_environment_secret(
        &self,
        request: RenameProjectEnvironmentSecretRequest,
    ) -> Result<RenameProjectEnvironmentSecretResponse, ClientError> {
        self.inner
            .secrets
            .rename_project_environment_secret_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn preview_workload_secret_resolution(
        &self,
        request: PreviewWorkloadSecretResolutionRequest,
    ) -> Result<PreviewWorkloadSecretResolutionResponse, ClientError> {
        self.inner
            .secrets
            .preview_workload_secret_resolution_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }
}

#[cfg(test)]
#[path = "secrets_tests.rs"]
mod tests;
