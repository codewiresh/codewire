//! Local client helper for enrolling host-bound credentials (#5043), kept out
//! of `client.rs`, which is past its size limit.

use codewire_access::StoredPresentation;
use codewire_protected_store::ProtectedValue;
use tonic::Status;

use super::{LocalCredentialClient, credential_from_proto};
use crate::control::v1;
use crate::{AuthorityFeature, CredentialRecord, NewBoundCredential};

impl LocalCredentialClient {
    /// Enroll a new local host-bound credential (`header` or `basic`). Needs
    /// [`AuthorityFeature::BoundCredentials`].
    pub async fn add_bound_credential(
        &mut self,
        input: NewBoundCredential,
        material: ProtectedValue,
    ) -> Result<CredentialRecord, Status> {
        if !AuthorityFeature::BoundCredentials.served_by(self.info.protocol_version) {
            return Err(Status::failed_precondition(
                "the running local credential authority predates host-bound credentials",
            ));
        }
        let (presentation, headers, scheme, username) = match input.binding.presentation {
            StoredPresentation::Header { headers, scheme } => (
                "header".to_owned(),
                headers,
                Some(scheme.unwrap_or_else(|| "none".to_owned())),
                None,
            ),
            StoredPresentation::Basic { username } => {
                ("basic".to_owned(), Vec::new(), None, Some(username))
            }
            StoredPresentation::BasicUser => {
                return Err(Status::invalid_argument(
                    "basic-user presentation is not supported for host-bound credentials",
                ));
            }
        };
        credential_from_proto(
            self.inner
                .add_bound_credential(v1::AddBoundCredentialRequest {
                    name: input.display_name,
                    hosts: input.binding.hosts,
                    presentation,
                    headers,
                    scheme,
                    prefix: input.binding.prefix,
                    username,
                    env_var: input.binding.env_var,
                    token: material.expose_secret().to_vec(),
                    expires_at_unix: input.expires_at_unix,
                })
                .await?
                .into_inner(),
        )
    }
}
