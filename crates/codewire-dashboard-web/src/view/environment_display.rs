use super::EnvironmentRow;

impl EnvironmentRow {
    /// Full automatic-deletion explanation for the TTL cell's tooltip.
    pub(crate) fn ttl_title(&self) -> String {
        if self.shutdown_at.is_some() {
            format!("Automatic deletion: {}", self.shutdown_at_label)
        } else {
            self.shutdown_at_label.clone()
        }
    }

    /// Relative timestamp for line 2 of the Sandbox list's Last event cell.
    /// Suspended and hibernated Sandboxes keep their stored state ("running" /
    /// "stopped"), so their own timestamps take precedence over
    /// `state_changed_at`.
    pub(crate) fn last_event_time(&self) -> &str {
        if self.hibernated && !self.hibernated_at.is_empty() {
            return &self.hibernated_at;
        }
        if self.suspended && !self.suspended_at.is_empty() {
            return &self.suspended_at;
        }
        if self.last_event.is_empty() {
            "—"
        } else {
            &self.last_event
        }
    }

    /// Short event name for line 1 of the Sandbox list's Last event cell.
    /// Returns `None` when no event timestamp is available so the cell renders
    /// a single em-dash.
    pub(crate) fn last_event_action(&self) -> Option<&'static str> {
        let time = self.last_event_time();
        if time.is_empty() || time == "—" {
            return None;
        }
        if self.hibernated {
            return Some("Hibernated");
        }
        if self.suspended {
            return Some("Suspended");
        }
        let action = match self.state {
            "running" if self.status_code == "sandbox_restarted" => "Restarted",
            "running" => "Started",
            "stopped" => "Stopped",
            "starting" => "Starting",
            "stopping" => "Stopping",
            "creating" => "Creating",
            "pending" => "Pending",
            "pending build" => "Pending build",
            "building" => "Building",
            "build failed" => "Build failed",
            "pulling snapshot" => "Pulling snapshot",
            "archiving" => "Archiving",
            "archived" => "Archived",
            "restoring" => "Restoring",
            "resizing" => "Resizing",
            "destroying" => "Deleting",
            "destroyed" => "Deleted",
            "error" => "Failed",
            _ => return None,
        };
        Some(action)
    }
}
