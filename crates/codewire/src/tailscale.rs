//! Organization Tailscale / Headscale connections and per-Sandbox tailnet
//! attachment (#5741) through the generated Connect client.

use crate::*;

impl CodewireClient {
    pub async fn create_tailscale_connection(
        &self,
        request: CreateTailscaleConnectionRequest,
    ) -> Result<CreateTailscaleConnectionResponse, ClientError> {
        self.tailscale_connections
            .create_tailscale_connection_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_tailscale_connections(
        &self,
        request: ListTailscaleConnectionsRequest,
    ) -> Result<ListTailscaleConnectionsResponse, ClientError> {
        self.tailscale_connections
            .list_tailscale_connections_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn delete_tailscale_connection(
        &self,
        request: DeleteTailscaleConnectionRequest,
    ) -> Result<DeleteTailscaleConnectionResponse, ClientError> {
        self.tailscale_connections
            .delete_tailscale_connection_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn update_environment_tailscale(
        &self,
        request: UpdateEnvironmentTailscaleRequest,
    ) -> Result<UpdateEnvironmentTailscaleResponse, ClientError> {
        self.tailscale_connections
            .update_environment_tailscale_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }
}
