//! An environment's settings that change while it keeps running: how long it
//! lives and its labels.

use crate::{
    ClientError, CodewireClient, ExtendEnvironmentTtlRequest, ExtendEnvironmentTtlResponse,
    UpdateEnvironmentLabelsRequest, UpdateEnvironmentLabelsResponse,
};

impl CodewireClient {
    pub async fn extend_environment_ttl(
        &self,
        request: ExtendEnvironmentTtlRequest,
    ) -> Result<ExtendEnvironmentTtlResponse, ClientError> {
        self.inner
            .environments
            .extend_environment_ttl_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    /// Sets and removes the environment's labels in one change, or with
    /// `replace` makes `set` the whole set, and returns the labels it leaves.
    pub async fn update_environment_labels(
        &self,
        request: UpdateEnvironmentLabelsRequest,
    ) -> Result<UpdateEnvironmentLabelsResponse, ClientError> {
        self.inner
            .environments
            .update_environment_labels_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }
}

#[cfg(test)]
#[path = "environment_settings_tests.rs"]
mod tests;
