//! An environment's labels: their limits, and the one change of them after
//! create (SPEC.md, "Environments", #5804). Cloud environments and local VMs
//! check them here, so a refusal reads the same in both placements. Codewire
//! stores and returns them and never reads them to decide anything.

use std::collections::BTreeMap;

/// An environment's labels, in key order.
pub type Labels = BTreeMap<String, String>;

pub const MAX_LABELS: usize = 64;
pub const MAX_KEY_CHARS: usize = 63;
pub const MAX_VALUE_CHARS: usize = 256;

/// Why a set of labels, or a change to them, is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    #[error("an environment has at most {MAX_LABELS} labels; this would leave {0}")]
    TooMany(usize),
    #[error("label key {0:?} is not 1 to {MAX_KEY_CHARS} characters long")]
    KeyLength(String),
    #[error("label key {0:?} must start with a letter or a digit")]
    KeyStart(String),
    #[error("label key {0:?} holds {1:?}; a key holds only letters, digits, '-', '_', '.' and '/'")]
    KeyCharacter(String, char),
    #[error("label {0:?} has a value longer than {MAX_VALUE_CHARS} characters")]
    ValueLength(String),
    #[error("label {0:?} has a control character in its value")]
    ValueControl(String),
    #[error("label {0:?} is both set and removed")]
    SetAndRemoved(String),
    #[error("a replace can't also remove labels")]
    ReplaceWithRemove,
}

/// Checks a whole set of labels against the limits: what a create names, or
/// what an update would leave.
pub fn validate_labels(labels: &Labels) -> Result<(), LabelError> {
    if labels.len() > MAX_LABELS {
        return Err(LabelError::TooMany(labels.len()));
    }
    for (key, value) in labels {
        validate_key(key)?;
        if value.chars().count() > MAX_VALUE_CHARS {
            return Err(LabelError::ValueLength(key.clone()));
        }
        if value.chars().any(char::is_control) {
            return Err(LabelError::ValueControl(key.clone()));
        }
    }
    Ok(())
}

fn validate_key(key: &str) -> Result<(), LabelError> {
    if key.is_empty() || key.chars().count() > MAX_KEY_CHARS {
        return Err(LabelError::KeyLength(key.to_owned()));
    }
    if !key.starts_with(|first: char| first.is_ascii_alphanumeric()) {
        return Err(LabelError::KeyStart(key.to_owned()));
    }
    match key
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')))
    {
        Some(c) => Err(LabelError::KeyCharacter(key.to_owned(), c)),
        None => Ok(()),
    }
}

/// One `UpdateEnvironmentLabels` request: keys to set and keys to remove, or
/// with `replace`, the whole new set.
#[derive(Debug, Clone, Default)]
pub struct LabelChange {
    pub set: Labels,
    pub remove: Vec<String>,
    pub replace: bool,
}

impl LabelChange {
    /// Refuses a change that contradicts itself, before anything is read.
    pub fn check(&self) -> Result<(), LabelError> {
        if self.replace && !self.remove.is_empty() {
            return Err(LabelError::ReplaceWithRemove);
        }
        match self.remove.iter().find(|key| self.set.contains_key(*key)) {
            Some(key) => Err(LabelError::SetAndRemoved(key.clone())),
            None => Ok(()),
        }
    }

    /// The labels this change leaves on an environment that has `current`.
    pub fn apply(&self, current: Labels) -> Labels {
        let mut labels = if self.replace { Labels::new() } else { current };
        for key in &self.remove {
            labels.remove(key);
        }
        labels.extend(self.set.clone());
        labels
    }
}

#[cfg(test)]
mod tests;
