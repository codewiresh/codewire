//! Runtime grant evaluation for hosted Sandboxes (`RuntimeFence::Running`) and
//! host-placed Sandboxes (`RuntimeFence::HostBootingOrRunning`, #3609 slice 3b).
//!
//! Host-placed local VMs boot with `seed.environment_projection_sha256` set so
//! the OCI image entrypoint/command requests its startup projection during
//! `StartVm` before the environment transitions from `creating`/`starting` to
//! `running`. Hosted Kubernetes Pods retain the strict `running`-only fence.

use super::*;

impl PlatformAccessProfileStore {
    pub async fn evaluate_grants(&self, context: &GrantContext) -> Result<AvailableGrants, Error> {
        self.evaluate_grants_fenced(context, RuntimeFence::Running)
            .await
    }

    pub async fn evaluate_host_grants(
        &self,
        context: &GrantContext,
    ) -> Result<AvailableGrants, Error> {
        self.evaluate_grants_fenced(context, RuntimeFence::HostBootingOrRunning)
            .await
    }

    async fn evaluate_grants_fenced(
        &self,
        context: &GrantContext,
        fence: RuntimeFence,
    ) -> Result<AvailableGrants, Error> {
        let mut tx = self.begin_transaction().await?;
        lock_runtime_environment(&mut tx, context, fence).await?;
        let grants = match load_bound_profile(&mut tx, context, None).await? {
            Some(bound) => {
                validate_personal_confirmation(
                    context,
                    &bound.profile,
                    &bound.binding.personal_confirmation,
                )?;
                let credentials = lock_profile_credentials(&mut tx, &bound.profile).await?;
                derive_available_grants(
                    context,
                    &bound.binding.binding,
                    &bound.profile,
                    &credentials,
                    &self.catalog,
                    unix_now()?,
                )
                .map_err(access_error)?
            }
            None => self.admit_account_github(&mut tx, context).await?,
        };
        tx.commit().await.map_err(database_error)?;
        Ok(grants)
    }

    pub async fn evaluate_registry_grants(
        &self,
        context: &GrantContext,
        reserved: &ReservedHosts,
    ) -> Result<AvailableRegistryGrants, Error> {
        self.evaluate_registry_grants_fenced(context, reserved, RuntimeFence::Running)
            .await
    }

    pub async fn evaluate_host_registry_grants(
        &self,
        context: &GrantContext,
        reserved: &ReservedHosts,
    ) -> Result<AvailableRegistryGrants, Error> {
        self.evaluate_registry_grants_fenced(context, reserved, RuntimeFence::HostBootingOrRunning)
            .await
    }

    async fn evaluate_registry_grants_fenced(
        &self,
        context: &GrantContext,
        reserved: &ReservedHosts,
        fence: RuntimeFence,
    ) -> Result<AvailableRegistryGrants, Error> {
        let mut tx = self.begin_transaction().await?;
        lock_runtime_environment(&mut tx, context, fence).await?;
        let grants = match load_bound_profile(&mut tx, context, None).await? {
            Some(bound) => {
                validate_personal_confirmation(
                    context,
                    &bound.profile,
                    &bound.binding.personal_confirmation,
                )?;
                let credentials = lock_profile_credentials(&mut tx, &bound.profile).await?;
                derive_registry_grants(
                    context,
                    &bound.binding.binding,
                    &bound.profile,
                    &credentials,
                    &self.catalog,
                    reserved,
                    unix_now()?,
                )
                .map_err(access_error)?
            }
            None => AvailableRegistryGrants::default(),
        };
        tx.commit().await.map_err(database_error)?;
        Ok(grants)
    }

    pub async fn evaluate_bound_credential_grants(
        &self,
        context: &GrantContext,
        reserved: &ReservedHosts,
    ) -> Result<AvailableBoundCredentialGrants, Error> {
        self.evaluate_bound_credential_grants_fenced(context, reserved, RuntimeFence::Running)
            .await
    }

    pub async fn evaluate_host_bound_credential_grants(
        &self,
        context: &GrantContext,
        reserved: &ReservedHosts,
    ) -> Result<AvailableBoundCredentialGrants, Error> {
        self.evaluate_bound_credential_grants_fenced(
            context,
            reserved,
            RuntimeFence::HostBootingOrRunning,
        )
        .await
    }

    async fn evaluate_bound_credential_grants_fenced(
        &self,
        context: &GrantContext,
        reserved: &ReservedHosts,
        fence: RuntimeFence,
    ) -> Result<AvailableBoundCredentialGrants, Error> {
        let mut tx = self.begin_transaction().await?;
        lock_runtime_environment(&mut tx, context, fence).await?;
        let grants = match load_bound_profile(&mut tx, context, None).await? {
            Some(bound) => {
                validate_personal_confirmation(
                    context,
                    &bound.profile,
                    &bound.binding.personal_confirmation,
                )?;
                let credentials = lock_profile_credentials(&mut tx, &bound.profile).await?;
                derive_bound_credential_grants(
                    context,
                    &bound.binding.binding,
                    &bound.profile,
                    &credentials,
                    &self.catalog,
                    reserved,
                    unix_now()?,
                )
                .map_err(access_error)?
            }
            None => AvailableBoundCredentialGrants::default(),
        };
        tx.commit().await.map_err(database_error)?;
        Ok(grants)
    }
}
