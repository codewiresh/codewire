//! Host credential-bridge access and boot-binding protocol checks (#3609,
//! slice 3b, protocol 34).

use super::*;

const HOST_CREDENTIAL_BRIDGE_UNSUPPORTED: &str = "your local VMs run on an older cw's supervisor, which has no host credential bridge; `cw upgrade --vms` moves them to this cw once they are idle";

impl NativeSupervisorClient {
    /// Fails with `Unimplemented` before contacting a supervisor older than
    /// protocol 34.
    pub fn require_host_credential_bridge(&self) -> Result<(), Status> {
        if self.supports(SupervisorFeature::HostCredentialBridge) {
            Ok(())
        } else {
            Err(Status::unimplemented(HOST_CREDENTIAL_BRIDGE_UNSUPPORTED))
        }
    }

    pub async fn daemon_access(&mut self, name: &str) -> Result<v1::DaemonAccess, Status> {
        Ok(self
            .inner
            .get_daemon_access(read_selector(name))
            .await?
            .into_inner())
    }

    /// The live generation's daemon access and front-door pairing secret for
    /// `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` (#3609, slice 3b).
    pub async fn credential_bridge_access(
        &mut self,
        name: &str,
        environment_id: Uuid,
        expected_generation: u64,
    ) -> Result<v1::CredentialBridgeAccess, Status> {
        self.require_host_credential_bridge()?;
        Ok(self
            .inner
            .get_credential_bridge_access(v1::GetCredentialBridgeAccessRequest {
                name: name.to_owned(),
                environment_id: environment_id.to_string(),
                expected_generation,
            })
            .await?
            .into_inner())
    }

    /// [`Self::start_selected`], reporting each non-terminal operation update
    /// to `observe` so the host agent can announce `Starting` once the runner
    /// enters guest wait (#3609, slice 3b).
    pub async fn start_selected_observed(
        &mut self,
        selector: v1::EnvironmentSelector,
        observe: &mut (dyn FnMut(&v1::Operation) + Send),
    ) -> Result<v1::Operation, Status> {
        if selector.host_credential_bridge.is_some() {
            self.require_host_credential_bridge()?;
        }
        let operation = self.inner.start_environment(selector).await?.into_inner();
        self.follow_operation(operation, observe).await
    }
}
