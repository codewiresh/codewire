//! A local VM's labels (SPEC.md, "Environments", #5804): set at create,
//! changed by name, and used to filter the list. They live in the
//! environment's local record and never reach the server; their limits are
//! the cloud's, from `codewire_project::labels`.

use codewire_project::labels::{LabelChange, Labels, validate_labels};

use super::*;

/// A create's labels, refused whole with the reason before anything is
/// recorded.
pub(super) fn check_create(request: &v1::CreateEnvironmentRequest) -> Result<(), Status> {
    validate_labels(&request.labels.clone().into_iter().collect())
        .map_err(|error| Status::invalid_argument(error.to_string()))
}

/// The labels a new record takes: exactly its create's own.
pub(super) fn of_create(request: &v1::CreateEnvironmentRequest) -> Labels {
    request.labels.clone().into_iter().collect()
}

/// Adds a create's labels to its journal entry. Only a create with labels
/// adds the key, so one journaled before labels existed replays unchanged.
pub(super) fn journal_payload(
    payload: &mut serde_json::Value,
    request: &v1::CreateEnvironmentRequest,
) {
    if request.labels.is_empty() {
        return;
    }
    payload
        .as_object_mut()
        .expect("create payload is an object")
        .insert("labels".to_owned(), serde_json::json!(of_create(request)));
}

/// The labels a journaled create names; a key that is present names some.
pub(super) fn from_payload(
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<HashMap<String, String>, SupervisorError> {
    let Some(value) = fields.get("labels") else {
        return Ok(HashMap::new());
    };
    let labels: Labels =
        serde_json::from_value(value.clone()).map_err(|_| SupervisorError::InvalidState)?;
    if labels.is_empty() || validate_labels(&labels).is_err() {
        return Err(SupervisorError::InvalidState);
    }
    Ok(labels.into_iter().collect())
}

/// Whether a list filtered by `filter` shows this environment: it has every
/// given key with the given value.
pub(super) fn listed(environment: &EnvironmentRecord, filter: &HashMap<String, String>) -> bool {
    filter
        .iter()
        .all(|(key, value)| environment.labels.get(key) == Some(value))
}

impl SupervisorRpc {
    /// `UpdateEnvironmentLabels`. The change reads and writes the record in
    /// one section of the state lock, so two changes of different keys both
    /// survive, and a result over a limit changes nothing.
    pub(super) fn update_labels(
        &self,
        request: v1::UpdateEnvironmentLabelsRequest,
    ) -> Result<v1::UpdateEnvironmentLabelsResponse, Status> {
        let change = LabelChange {
            set: request.set.into_iter().collect(),
            remove: request.remove,
            replace: request.replace,
        };
        change
            .check()
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let expected = parse_optional_environment_id(&request.environment_id)?;
        self.start_drains()?;
        let mut labels = Labels::new();
        self.supervisor
            .update_environment(&request.name, |environment| {
                if expected.is_some_and(|expected| expected != environment.id) {
                    return Err(SupervisorError::NotFound(request.name.clone()));
                }
                let next = change.apply(environment.labels.clone());
                validate_labels(&next)?;
                environment.labels.clone_from(&next);
                labels = next;
                Ok(())
            })
            .map_err(Status::from)?;
        Ok(v1::UpdateEnvironmentLabelsResponse {
            labels: labels.into_iter().collect(),
        })
    }
}

#[cfg(test)]
mod tests;
