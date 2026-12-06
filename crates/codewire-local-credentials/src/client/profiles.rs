//! Access profiles through the authority: create, change, read and delete.

use codewire_access::BoundCredentialSlot;

use super::*;
use crate::AuthorityFeature;

impl LocalCredentialClient {
    pub async fn create_profile(
        &mut self,
        name: &AccessProfileName,
        entries: &BTreeMap<CapabilitySlot, CredentialId>,
    ) -> Result<AccessProfileRecord, Status> {
        self.create_profile_with_bound(name, entries, &BTreeMap::new())
            .await
    }

    pub async fn create_profile_with_bound(
        &mut self,
        name: &AccessProfileName,
        entries: &BTreeMap<CapabilitySlot, CredentialId>,
        bound_entries: &BTreeMap<BoundCredentialSlot, CredentialId>,
    ) -> Result<AccessProfileRecord, Status> {
        if !bound_entries.is_empty()
            && !AuthorityFeature::BoundCredentials.served_by(self.info.protocol_version)
        {
            return Err(Status::failed_precondition(
                "the running local credential authority predates host-bound credentials",
            ));
        }
        profile_record_from_proto(
            self.inner
                .create_access_profile(v1::CreateAccessProfileRequest {
                    name: name.to_string(),
                    entries: profile_entries_to_proto(entries, bound_entries),
                })
                .await?
                .into_inner(),
        )
    }

    pub async fn update_profile(
        &mut self,
        id: &AccessProfileId,
        expected_revision: u64,
        entries: &BTreeMap<CapabilitySlot, CredentialId>,
    ) -> Result<AccessProfileRecord, Status> {
        Ok(self
            .update_profile_with_bound_and_reach(id, expected_revision, entries, &BTreeMap::new())
            .await?
            .0)
    }

    pub async fn update_profile_with_bound(
        &mut self,
        id: &AccessProfileId,
        expected_revision: u64,
        entries: &BTreeMap<CapabilitySlot, CredentialId>,
        bound_entries: &BTreeMap<BoundCredentialSlot, CredentialId>,
    ) -> Result<AccessProfileRecord, Status> {
        Ok(self
            .update_profile_with_bound_and_reach(id, expected_revision, entries, bound_entries)
            .await?
            .0)
    }

    pub async fn update_profile_with_reach(
        &mut self,
        id: &AccessProfileId,
        expected_revision: u64,
        entries: &BTreeMap<CapabilitySlot, CredentialId>,
    ) -> Result<(AccessProfileRecord, Option<crate::LocalProfileEditReach>), Status> {
        self.update_profile_with_bound_and_reach(id, expected_revision, entries, &BTreeMap::new())
            .await
    }

    pub async fn update_profile_with_bound_and_reach(
        &mut self,
        id: &AccessProfileId,
        expected_revision: u64,
        entries: &BTreeMap<CapabilitySlot, CredentialId>,
        bound_entries: &BTreeMap<BoundCredentialSlot, CredentialId>,
    ) -> Result<(AccessProfileRecord, Option<crate::LocalProfileEditReach>), Status> {
        if !bound_entries.is_empty()
            && !AuthorityFeature::BoundCredentials.served_by(self.info.protocol_version)
        {
            return Err(Status::failed_precondition(
                "the running local credential authority predates host-bound credentials",
            ));
        }
        let response = self
            .inner
            .update_access_profile(v1::UpdateAccessProfileRequest {
                profile_id: id.to_string(),
                expected_revision,
                entries: profile_entries_to_proto(entries, bound_entries),
            })
            .await?
            .into_inner();
        let reach = response
            .edit_reach
            .map(|reach| crate::LocalProfileEditReach {
                applied: reach.applied,
                stopped: reach.stopped,
            });
        Ok((profile_record_from_proto(response)?, reach))
    }

    pub async fn list_profiles(&mut self) -> Result<Vec<AccessProfileRecord>, Status> {
        self.inner
            .list_access_profiles(v1::ListAccessProfilesRequest {})
            .await?
            .into_inner()
            .profiles
            .into_iter()
            .map(profile_record_from_proto)
            .collect()
    }

    pub async fn get_profile(
        &mut self,
        id: &AccessProfileId,
    ) -> Result<AccessProfileRecord, Status> {
        profile_record_from_proto(
            self.inner
                .get_access_profile(profile_selector(id))
                .await?
                .into_inner(),
        )
    }

    pub async fn get_profile_revision(
        &mut self,
        id: &AccessProfileId,
        revision: u64,
    ) -> Result<AccessProfileRevisionRecord, Status> {
        profile_revision_from_proto(
            self.inner
                .get_access_profile_revision(v1::GetAccessProfileRevisionRequest {
                    profile_id: id.to_string(),
                    revision,
                })
                .await?
                .into_inner(),
        )
    }

    pub async fn list_profile_revisions(
        &mut self,
        id: &AccessProfileId,
    ) -> Result<Vec<AccessProfileRevisionRecord>, Status> {
        self.inner
            .list_access_profile_revisions(v1::ListAccessProfileRevisionsRequest {
                profile_id: id.to_string(),
            })
            .await?
            .into_inner()
            .revisions
            .into_iter()
            .map(profile_revision_from_proto)
            .collect()
    }

    pub async fn resolve_profile(
        &mut self,
        reference: &AccessProfileReference,
    ) -> Result<AccessProfileRecord, Status> {
        profile_record_from_proto(
            self.inner
                .resolve_access_profile(v1::ResolveAccessProfileRequest {
                    reference: reference.to_string(),
                })
                .await?
                .into_inner(),
        )
    }

    /// Make `id` the store's default profile. Needs
    /// [`crate::AuthorityFeature::DefaultProfile`].
    pub async fn set_default_profile(
        &mut self,
        id: &AccessProfileId,
    ) -> Result<AccessProfileRecord, Status> {
        profile_record_from_proto(
            self.inner
                .set_default_access_profile(profile_selector(id))
                .await?
                .into_inner(),
        )
    }

    pub async fn delete_profile(&mut self, id: &AccessProfileId) -> Result<(), Status> {
        self.inner
            .delete_access_profile(profile_selector(id))
            .await?;
        Ok(())
    }
}

fn profile_entries_to_proto(
    entries: &BTreeMap<CapabilitySlot, CredentialId>,
    bound_entries: &BTreeMap<BoundCredentialSlot, CredentialId>,
) -> Vec<v1::AccessProfileEntry> {
    entries
        .iter()
        .map(|(slot, credential)| v1::AccessProfileEntry {
            capability_slot: slot.to_string(),
            credential_id: credential.to_string(),
        })
        .chain(
            bound_entries
                .iter()
                .map(|(slot, credential)| v1::AccessProfileEntry {
                    capability_slot: slot.to_string(),
                    credential_id: credential.to_string(),
                }),
        )
        .collect()
}

pub(super) fn profile_from_proto(
    value: v1::AccessProfileRevision,
) -> Result<AccessProfile, Status> {
    let mut entries = BTreeMap::new();
    let mut bound_entries = BTreeMap::new();
    for entry in value.entries {
        let credential = CredentialId::parse(entry.credential_id).map_err(data_loss)?;
        if let Ok(bound_slot) = BoundCredentialSlot::parse(&entry.capability_slot) {
            if bound_slot.credential_id() != &credential
                || bound_entries.insert(bound_slot, credential).is_some()
            {
                return Err(Status::data_loss(
                    "local credential authority returned invalid metadata",
                ));
            }
        } else {
            let slot = CapabilitySlot::parse(entry.capability_slot).map_err(data_loss)?;
            if entries.insert(slot, credential).is_some() {
                return Err(Status::data_loss(
                    "local credential authority returned invalid metadata",
                ));
            }
        }
    }
    let profile = AccessProfile {
        id: AccessProfileId::parse(value.id).map_err(data_loss)?,
        placement: Placement::Local,
        owner: Owner::User(OwnerId::parse(LOCAL_OWNER_ID).map_err(data_loss)?),
        name: AccessProfileName::parse(value.name).map_err(data_loss)?,
        revision: value.revision,
        entries,
        bound_entries,
    };
    profile.validate().map_err(data_loss)?;
    Ok(profile)
}
