//! The local store's keys for a set: personal and project.

use codewire_access::BindingWrite;
use codewire_local_credentials::{AuthorityFeature, LocalCredentialClient};
use codewire_protected_store::ProtectedValue;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::KeyStore;
use crate::secret_client::SecretMetadata;

pub(in crate::commands) struct LocalKeys<'a> {
    client: &'a mut LocalCredentialClient,
    scope: LocalScope<'a>,
}

enum LocalScope<'a> {
    User,
    Project {
        id: Uuid,
        name: &'a str,
    },
    ProjectEnvironment {
        project_id: Uuid,
        project_name: &'a str,
        env_id: Uuid,
        env_name: &'a str,
        overrides_project: bool,
    },
}

impl<'a> LocalKeys<'a> {
    pub(in crate::commands) fn user(client: &'a mut LocalCredentialClient) -> Self {
        Self {
            client,
            scope: LocalScope::User,
        }
    }

    pub(in crate::commands) fn project(
        client: &'a mut LocalCredentialClient,
        id: Uuid,
        name: &'a str,
    ) -> Self {
        Self {
            client,
            scope: LocalScope::Project { id, name },
        }
    }

    pub(in crate::commands) fn project_environment(
        client: &'a mut LocalCredentialClient,
        project_id: Uuid,
        project_name: &'a str,
        env_id: Uuid,
        env_name: &'a str,
        overrides_project: bool,
    ) -> Self {
        Self {
            client,
            scope: LocalScope::ProjectEnvironment {
                project_id,
                project_name,
                env_id,
                env_name,
                overrides_project,
            },
        }
    }
}

impl KeyStore for LocalKeys<'_> {
    fn command(&self) -> String {
        match self.scope {
            LocalScope::User => "cw secrets --local --user".to_owned(),
            LocalScope::Project { name, .. } => format!("cw secrets --local --project={name}"),
            LocalScope::ProjectEnvironment {
                project_name,
                env_name,
                ..
            } => format!("cw secrets --local --project={project_name} --env={env_name}"),
        }
    }

    fn place(&self) -> String {
        match self.scope {
            LocalScope::User => String::new(),
            LocalScope::Project { name, .. } => format!(" in project {name}"),
            LocalScope::ProjectEnvironment {
                project_name,
                env_name,
                ..
            } => format!(" in {project_name} · {env_name}"),
        }
    }

    fn plain_set_line(&self, key: &str) -> String {
        match self.scope {
            LocalScope::User => format!("Local user secret {key} set."),
            LocalScope::Project { name, .. } => {
                format!("Local secret {key} set in project {name:?}.")
            }
            LocalScope::ProjectEnvironment {
                project_name,
                env_name,
                overrides_project,
                ..
            } => {
                let style =
                    crate::output::Capabilities::from_process(crate::output::OutputMode::Text)
                        .stderr_style();
                let done = style.status(crate::output::Status::Done);
                let sep = style.separator();
                let first = format!("{done} Secret {key} set in {project_name}{sep}{env_name}");
                if overrides_project {
                    format!(
                        "{first}\n  It overrides {project_name}'s {key} for Sandboxes that select {project_name}/{env_name}."
                    )
                } else {
                    first
                }
            }
        }
    }

    async fn find(&mut self, key: &str) -> anyhow::Result<Option<SecretMetadata>> {
        let secrets = match self.scope {
            LocalScope::User => self.client.list_user_workload_secrets().await?,
            LocalScope::Project { id, .. } => self.client.list_project_workload_secrets(id).await?,
            LocalScope::ProjectEnvironment {
                project_id, env_id, ..
            } => {
                self.client
                    .list_project_environment_workload_secrets(project_id, env_id)
                    .await?
            }
        };
        Ok(secrets
            .iter()
            .find(|secret| secret.key == key)
            .map(super::super::local_metadata))
    }

    async fn require_bindings(&mut self) -> anyhow::Result<()> {
        let feature = match self.scope {
            LocalScope::ProjectEnvironment { .. } => AuthorityFeature::SecretProjectEnvironments,
            _ => AuthorityFeature::SecretBindings,
        };
        if !feature.served_by(self.client.info().protocol_version) {
            *self.client = crate::commands::connect_local_credential_authority_serving(
                feature,
                "keep a secret's hosts",
            )
            .await?;
        }
        Ok(())
    }

    fn before_material_write(&mut self) {
        crate::commands::credentials::warn_before_keyring_write(self.client);
    }

    async fn write(
        &mut self,
        key: &str,
        value: Option<Zeroizing<Vec<u8>>>,
        binding: &BindingWrite,
    ) -> anyhow::Result<Option<SecretMetadata>> {
        let value = value
            .map(|mut bytes| ProtectedValue::new(std::mem::take(&mut *bytes)))
            .transpose()
            .map_err(|_| anyhow::anyhow!("invalid workload-secret value"))?;
        let key = key.to_owned();
        let (written, context) = match self.scope {
            LocalScope::User => (
                self.client
                    .write_user_workload_secret(key, value, binding)
                    .await,
                "set local user secret",
            ),
            LocalScope::Project { id, .. } => (
                self.client
                    .write_project_workload_secret(id, key, value, binding)
                    .await,
                "set local project secret",
            ),
            LocalScope::ProjectEnvironment {
                project_id, env_id, ..
            } => (
                self.client
                    .write_project_environment_workload_secret(
                        project_id, env_id, key, value, binding,
                    )
                    .await,
                "set local project environment secret",
            ),
        };
        let written = written.map_err(|status| anyhow::Error::new(status).context(context))?;
        Ok(Some(super::super::local_metadata(&written)))
    }
}
