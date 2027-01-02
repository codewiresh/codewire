//! Start progress for a cloud environment's `cw create`, `cw start` and
//! `cw logs ENV --setup --follow`.
//!
//! Stages come from `environment_logs` rows delivered by `StreamLogs`. The
//! follower resumes after the last row it rendered when a connection drops or
//! stops sending heartbeats, so a reconnect neither repeats nor skips a row.
//! Rows are drawn through the shared [`StatusLine`]: one live row with the
//! rotating spinner for the newest open stage on a terminal, one plain line
//! per row when redirected, and nothing for machine output. Each finished
//! stage shows its elapsed time, taken from the row's `duration_ms` metadata
//! when present and otherwise from the server `created_at` of its `started`
//! and final rows.
//!
//! # Clone progress rows (Program #2238, A5a contract, version 1)
//!
//! Orchestration reports repository clone progress as ordinary
//! `environment_logs` rows. Readers (this CLI and the dashboard) rely only on
//! the fields below and ignore every other metadata key.
//!
//! - A `progress` row is transient telemetry for a stage that is running:
//!   - `phase`: the running stage, `git_clone` for repository clones.
//!   - `status`: `progress`.
//!   - `message`: a label. The server fills the phase label when it is empty.
//!     It never carries raw tool output.
//!   - `metadata`, numbers and fixed tokens only:
//!     - `repo_index`: integer, the 1-based position of the repository in the
//!       environment's repository list.
//!     - `repo_count`: integer, the number of repositories being cloned.
//!     - `stage`: a lowercase snake_case token naming the Git stage, such as
//!       `counting_objects`, `compressing_objects`, `receiving_objects`,
//!       `resolving_deltas` or `updating_files`.
//!     - `percent`: integer from 0 to 100, within that stage.
//! - Each field is optional to a reader, which renders what is present.
//! - A `progress` row is never terminal and never a lifecycle checkpoint.
//! - Per-repository `git_clone` `started`, `completed` and `failed` rows may
//!   carry the same `repo_index` and `repo_count`. They nest under the
//!   phase-level `git_clone` rows, which carry neither.
//!
//! The fixture `tests/fixtures/environment-log-clone-progress-v1.json` in this
//! crate is the reference stream for this contract.
//!
//! The rows, the facts they carry and the resuming follower are the client
//! core's (`codewire_client::environment_setup`, #3825); this module renders
//! them and words them.
//!
//! # The daemon status setup read (#3684)
//!
//! The `daemon_ready` row is described in `codewire_client::environment_setup`.
//! `cw create` judges it with the rule it applies to the API's answer:
//! `ready` ends the create at `complete`, and a refused state fails it with
//! the same message. A daemon still starting, or a server that writes no such
//! row, is asked through the API as before. That fallback exists for version
//! skew and goes once Production writes the row (#3705).

use std::future::Future;
use std::io::Write;
use std::time::{Duration, Instant};

use codewire_client::environment_setup::{
    self as setup, EnvironmentFacts, FollowError, Interruption, LogStreamError, PlatformEnd,
    ServerStep, SetupEnd, SetupObserver, SetupStop, SetupWaitError, SetupWaitObserver,
    metadata_count, reported_duration_ms, repository_scope, stage_key,
};
use serde_json::Value;
use time::OffsetDateTime;

use std::sync::{Arc, Mutex};

pub(crate) use codewire_client::environment_setup::{
    EnvironmentLogFeed, FollowPolicy, LogFeedConnection,
};

use crate::environment_client::{EnvironmentClient, log_stream_error};
use crate::output::{Capabilities, Motion, OutputMode, Status, StatusLine};
use crate::presentation::{EnvironmentDaemonStatus, EnvironmentLog};

const DAEMON_STAGE_KEY: &str = "cli:daemon_ready";
const DAEMON_WAIT_LABEL: &str = "Waiting for the workspace daemon";
const DAEMON_READY_LABEL: &str = "Workspace daemon ready";
const SCHEDULING_LABEL: &str = "Scheduling VM";
const CREATE_CLAIM_LABEL: &str = "Creating VM";
const ACCESS_READY_LABEL: &str = "Connecting to VM";
const CONFIGURE_WORKSPACE_LABEL: &str = "Configuring workspace";
const FINALIZE_LABEL: &str = "Finalizing";
/// Minimum unaccounted wall-clock gap before rendering a `Finalizing` row,
/// avoiding noisy single-digit millisecond rows from formatting rounding.
const FINALIZE_MIN_DURATION: Duration = Duration::from_millis(50);

mod timing;
pub(crate) use timing::{
    CreateServerTiming, parse_server_timing_header, render_inline_create_timing,
};

pub(crate) struct PlatformLogFeed<'a> {
    pub(crate) client: &'a EnvironmentClient,
    pub(crate) org_id: &'a str,
    pub(crate) environment_id: &'a str,
}

impl EnvironmentLogFeed for PlatformLogFeed<'_> {
    fn open(&self, after_log_id: Option<String>) -> LogFeedConnection {
        setup::PlatformLogFeed::new(
            self.client.codewire().clone(),
            self.org_id,
            self.environment_id,
        )
        .open(after_log_id)
    }
}

/// How a followed log stream ended: the `complete` row, or a `failed` row's
/// stage.
pub(crate) type FollowEnd = setup::FollowEnd<StageFailure>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StageFailure {
    pub(crate) phase: String,
    /// The label of the stage that failed, from its `started` row.
    pub(crate) stage: String,
    pub(crate) message: String,
    /// The platform ended the create because a container could not start.
    /// `message` is then the whole message for the user (#4483).
    pub(crate) sandbox_start: bool,
}

/// The stage a container that could not start fails.
const SANDBOX_START_LABEL: &str = "Starting the sandbox";

impl StageFailure {
    /// `environment` names the environment in the error and its next step:
    /// a create passes its name, a start its ID.
    pub(crate) fn into_error(self, environment: &str) -> anyhow::Error {
        if self.sandbox_start && !self.message.is_empty() {
            return anyhow::anyhow!("{}", self.message);
        }
        let detail = if self.message.is_empty() || self.message == self.stage {
            String::new()
        } else {
            format!(": {}", self.message)
        };
        anyhow::anyhow!(
            "environment {environment} failed at stage {:?}{detail} (see `cw logs {environment} --setup`)",
            self.stage
        )
    }
}

struct OpenStage {
    key: String,
    label: String,
    /// Indent depth: 0 for a phase, 1 for a per-repository stage.
    depth: usize,
    /// Whether this stage represents a hidden server bookkeeping step.
    hidden: bool,
    started_at: Option<OffsetDateTime>,
    /// Local instant the stage was first seen; the live row ticks from it so
    /// a skewed local clock cannot distort it.
    anchor: Instant,
    detail: Option<String>,
}

/// A writer whose bytes stay readable after the progress view that wrote
/// them, for rendering rows into a string.
#[derive(Clone, Default)]
pub(crate) struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

impl CapturedOutput {
    pub(crate) fn text(&self) -> String {
        let bytes = self.0.lock().map(|bytes| bytes.clone()).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl Write for CapturedOutput {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| std::io::Error::other("captured output lock poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Renders environment log rows as start progress through the shared
/// [`StatusLine`]: one live row for the newest open stage on a terminal,
/// plain lines when redirected, nothing for machine output.
pub(crate) struct StartProgress<W: Write> {
    status: StatusLine<W>,
    /// The time the status line reads; set from each call's `now`, so the
    /// stage clocks follow the instants the caller observed.
    now: Arc<Mutex<Instant>>,
    live: bool,
    began: Instant,
    idle_label: &'static str,
    open: Vec<OpenStage>,
    /// The Pod whose start timing rows are on screen, so their header is
    /// drawn once per Pod.
    pod_breakdown: Option<String>,
    /// Whether the server's own bookkeeping rows are shown: `cw logs` shows
    /// every row, a create or start only the stages a user follows (#4596).
    bookkeeping: bool,
    /// A hidden step that ended well, so the next hidden step with the same
    /// name carries on its clock instead of starting again at 0 s.
    last_hidden: Option<OpenStage>,
    /// Client-observed `CreateEnvironment` RPC duration when the environment
    /// was not yet `running` on return, rendered separately as `Scheduling VM`
    /// rather than folded into `Creating VM`.
    request_elapsed: Option<Duration>,
    /// Sum of top-level (`depth == 0`) completed stage durations rendered so
    /// far, used to report any remaining wall-clock overhead honestly.
    accounted: Duration,
    /// Whether `Scheduling VM` has been rendered.
    saw_scheduling: bool,
    /// Whether `Creating VM` (`create_claim`) has been rendered.
    saw_request_accepted: bool,
}

impl<W: Write> StartProgress<W> {
    /// Progress drawn as `caps` allows: a live row on a terminal, one plain
    /// line per row elsewhere, nothing in machine mode.
    pub(crate) fn new(
        out: W,
        caps: &Capabilities,
        began: Instant,
        idle_label: &'static str,
    ) -> Self {
        let now = Arc::new(Mutex::new(began));
        let clock = Arc::clone(&now);
        Self {
            status: StatusLine::with_clock(out, caps, move || {
                clock
                    .lock()
                    .map(|now| *now)
                    .unwrap_or_else(|_| Instant::now())
            }),
            now,
            live: caps.live && !caps.is_machine(),
            began,
            idle_label,
            open: Vec::new(),
            pod_breakdown: None,
            bookkeeping: false,
            last_hidden: None,
            request_elapsed: None,
            accounted: Duration::ZERO,
            saw_scheduling: false,
            saw_request_accepted: false,
        }
    }

    /// Attaches the client-observed `CreateEnvironment` RPC wait so network,
    /// auth, and control-plane admission time is rendered as `Scheduling VM`
    /// separately from `Creating VM`.
    pub(crate) fn with_request_elapsed(mut self, elapsed: Option<Duration>) -> Self {
        self.request_elapsed = elapsed;
        self
    }

    /// The view both `cw logs` paths render with: every server step as it
    /// is, where a create or start shows only the stages a user follows.
    pub(crate) fn for_logs(
        out: W,
        caps: &Capabilities,
        began: Instant,
        idle_label: &'static str,
    ) -> Self {
        let mut view = Self::new(out, caps, began, idle_label);
        view.bookkeeping = true;
        view
    }

    /// How often [`StartProgress::redraw`] should run: `None` when nothing
    /// on screen moves.
    pub(crate) fn tick_interval(&self) -> Option<Duration> {
        self.status.tick_interval()
    }

    /// Renders one row. Returns the failure when the row is a `failed` row.
    pub(crate) fn apply(
        &mut self,
        event: &EnvironmentLog,
        received: Instant,
    ) -> std::io::Result<Option<StageFailure>> {
        self.set_now(received);
        // A create's progress names what the user waits for. The server's
        // own steps stay open under a stage in user terms, so a wait or a
        // failure in one is named, but print no line of their own unless
        // they report a problem; `cw logs` shows them as they are.
        let hidden = if self.bookkeeping {
            None
        } else {
            server_step(&event.phase)
        };
        let repo = repository_scope(event.metadata.as_ref());
        let key = stage_key(&event.phase, repo);
        let pod_timing = pod_timing_uid(event);
        let start_path = event
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("start_path"))
            .and_then(Value::as_str);
        if !self.bookkeeping && pod_timing.is_some() && start_path == Some("warm") {
            // A warm start is a single "Connecting to VM" line with no
            // pre-create pod breakdown (#6291).
            self.refresh()?;
            return Ok(None);
        }
        let depth = if pod_timing.is_some() {
            pod_timing_depth(&event.phase)
        } else {
            usize::from(repo.is_some())
        };
        let label = hidden.map_or_else(|| display_label(event, self.bookkeeping), str::to_owned);
        if hidden.is_none() {
            self.last_hidden = None;
        }
        let mut failure = None;
        // Pod start timing is measured after access is ready, and its time is
        // part of "Connecting to VM". Create/start shows a cold-start line
        // indented under that step (omitting warm starts above); `cw logs`
        // keeps the full server breakdown header.
        if let Some(pod_uid) = pod_timing
            && self.pod_breakdown.as_deref() != Some(pod_uid)
        {
            self.pod_breakdown = Some(pod_uid.to_owned());
            if self.bookkeeping {
                self.status
                    .record(0, None, pod_breakdown_header(event), None)?;
            } else if let Some(header) = cold_start_header(event, start_path) {
                self.status.record(1, None, &header, None)?;
            }
        }
        match event.status.as_str() {
            "started" => {
                // Piped, the one long hidden wait says so once, so a create
                // isn't silent through it.
                if !self.live && (hidden.is_none() || event.phase == "health_check") {
                    self.status
                        .record(depth, Some(Status::Active), &label, None)?;
                }
                let resumed = self
                    .last_hidden
                    .take()
                    .filter(|previous| hidden.is_some() && previous.label == label);
                self.open.retain(|stage| stage.key != key);
                self.open.push(OpenStage {
                    key,
                    label,
                    depth,
                    hidden: hidden.is_some(),
                    started_at: resumed.as_ref().map_or_else(
                        || parse_log_time(&event.created_at),
                        |previous| previous.started_at,
                    ),
                    anchor: resumed.map_or(received, |previous| previous.anchor),
                    detail: None,
                });
            }
            "progress" => {
                let position = self.progress_stage(&key, &event.phase);
                let nested = position.is_some_and(|index| self.open[index].depth > 0);
                let detail =
                    format_clone_progress(event.metadata.as_ref(), !nested).or_else(|| {
                        let message = terminal_text(&event.message);
                        (!message.is_empty() && message != label).then_some(message)
                    });
                let stage_label =
                    position.map_or_else(|| label.clone(), |index| self.open[index].label.clone());
                if self.live {
                    let index = match position {
                        Some(index) => index,
                        None => {
                            self.open.push(OpenStage {
                                key,
                                label: stage_label,
                                depth,
                                hidden: hidden.is_some(),
                                started_at: parse_log_time(&event.created_at),
                                anchor: received,
                                detail: None,
                            });
                            self.open.len() - 1
                        }
                    };
                    self.open[index].detail = detail;
                } else if hidden.is_none() {
                    // Progress lines always sit under the stage they report on.
                    let text = match detail {
                        Some(detail) => format!("{stage_label}: {detail}"),
                        None => stage_label,
                    };
                    self.status.record(1, None, &text, None)?;
                }
            }
            "completed" | "warning" | "failed" => {
                let stage = self
                    .open
                    .iter()
                    .rposition(|stage| stage.key == key)
                    .map(|index| self.open.remove(index));
                let measured = stage_duration(event, stage.as_ref());
                let elapsed =
                    measured.map(|(duration, precise)| format_duration(duration, precise));
                // A hidden step's warning or failure names its stage in user
                // terms even when no row opened it.
                let stage_label = stage
                    .as_ref()
                    .map(|stage| stage.label.clone())
                    .or_else(|| hidden.map(str::to_owned));
                let message = terminal_text(&event.message);
                match event.status.as_str() {
                    "completed" if hidden.is_some() => self.last_hidden = stage,
                    "completed"
                        if !self.bookkeeping
                            && event.phase == "complete"
                            && label == "Setup complete" => {}
                    "completed" => {
                        self.record_completed_stage(event, depth, &label, measured, received)?;
                    }
                    "warning" => {
                        let text = labelled(stage_label.as_deref(), &message, &label);
                        self.status.record(
                            depth,
                            Some(Status::Attention),
                            &text,
                            elapsed.as_deref(),
                        )?;
                    }
                    _ => {
                        let sandbox_start = fails_sandbox_start(event.metadata.as_ref());
                        let stage_label = if sandbox_start {
                            Some(SANDBOX_START_LABEL.to_owned())
                        } else {
                            stage_label
                        };
                        let text = labelled(stage_label.as_deref(), &message, &label);
                        self.status.record(
                            depth,
                            Some(Status::Failed),
                            &text,
                            elapsed.as_deref(),
                        )?;
                        failure = Some(StageFailure {
                            phase: event.phase.clone(),
                            stage: stage_label.unwrap_or_else(|| humanize_phase(&event.phase)),
                            message,
                            sandbox_start,
                        });
                    }
                }
            }
            _ if hidden.is_some() => {}
            _ => self.status.record(depth, None, &label, None)?,
        }
        if event.phase == "complete" {
            self.flush_unclosed_before_complete(event, received)?;
            self.open.retain(|stage| stage.key.starts_with("cli:"));
        }
        self.refresh()?;
        Ok(failure)
    }

    /// Opens a stage the CLI itself waits on, such as daemon readiness.
    pub(crate) fn begin_local_stage(
        &mut self,
        key: &str,
        label: &str,
        now: Instant,
    ) -> std::io::Result<()> {
        self.set_now(now);
        if !self.live {
            self.status.record(0, Some(Status::Active), label, None)?;
        }
        self.open.retain(|stage| stage.key != key);
        self.open.push(OpenStage {
            key: key.to_owned(),
            label: label.to_owned(),
            depth: 0,
            hidden: false,
            started_at: None,
            anchor: now,
            detail: None,
        });
        self.refresh()
    }

    pub(crate) fn complete_local_stage(
        &mut self,
        key: &str,
        label: &str,
        now: Instant,
    ) -> std::io::Result<()> {
        self.set_now(now);
        let duration = self
            .open
            .iter()
            .rposition(|stage| stage.key == key)
            .map(|index| self.open.remove(index))
            .map(|stage| now.saturating_duration_since(stage.anchor));
        if let Some(duration) = duration {
            self.accounted = self.accounted.saturating_add(duration);
        }
        let elapsed = duration.map(|d| format_duration(d, true));
        self.status
            .record(0, Some(Status::Done), label, elapsed.as_deref())?;
        self.refresh()
    }

    /// Ensures the rendered top-level stages account for the full wall-clock
    /// elapsed time since `began`, emitting a `Finalizing` row when meaningful
    /// post-boot, stream, or admission overhead remains unaccounted.
    pub(crate) fn finalize_wall_clock(&mut self, now: Instant) -> std::io::Result<()> {
        if self.bookkeeping {
            return Ok(());
        }
        self.set_now(now);
        if !self.saw_scheduling
            && let Some(rpc_elapsed) = self.request_elapsed.take()
        {
            self.accounted = self.accounted.saturating_add(rpc_elapsed);
            self.saw_scheduling = true;
            self.saw_request_accepted = true;
            let text = format_duration(rpc_elapsed, true);
            self.status
                .record(0, Some(Status::Done), SCHEDULING_LABEL, Some(&text))?;
        }
        let total = now.saturating_duration_since(self.began);
        let remaining = total.saturating_sub(self.accounted);
        if remaining >= FINALIZE_MIN_DURATION {
            self.accounted = self.accounted.saturating_add(remaining);
            let text = format_duration(remaining, true);
            self.status
                .record(0, Some(Status::Done), FINALIZE_LABEL, Some(&text))?;
        }
        Ok(())
    }

    fn record_completed_stage(
        &mut self,
        event: &EnvironmentLog,
        depth: usize,
        label: &str,
        measured: Option<(Duration, bool)>,
        received: Instant,
    ) -> std::io::Result<()> {
        if !self.bookkeeping
            && depth == 0
            && event.phase != "create_claim"
            && event.phase != "complete"
        {
            let current_dur = measured.map(|(d, _)| d).unwrap_or(Duration::ZERO);
            self.close_unclosed_stage("create_claim", event, current_dur, received)?;
        }
        let adjusted = if !self.bookkeeping && depth == 0 && event.phase == "create_claim" {
            if self.saw_request_accepted {
                return Ok(());
            }
            self.saw_request_accepted = true;
            let (scheduling, vm_create) = timing::split_create_claim_durations(
                event.metadata.as_ref(),
                measured,
                self.request_elapsed.take(),
            );
            if let Some(sched_d) = scheduling
                && !self.saw_scheduling
            {
                self.saw_scheduling = true;
                self.accounted = self.accounted.saturating_add(sched_d);
                let sched_text = format_duration(sched_d, true);
                self.status
                    .record(0, Some(Status::Done), SCHEDULING_LABEL, Some(&sched_text))?;
            }
            vm_create
        } else {
            measured
        };
        if depth == 0
            && let Some((duration, _)) = adjusted
        {
            self.accounted = self.accounted.saturating_add(duration);
        }
        let elapsed = adjusted.map(|(d, precise)| format_duration(d, precise));
        self.status
            .record(depth, Some(Status::Done), label, elapsed.as_deref())
    }

    fn close_unclosed_stage(
        &mut self,
        key: &str,
        closing_event: &EnvironmentLog,
        closing_stage_duration: Duration,
        received: Instant,
    ) -> std::io::Result<()> {
        let Some(pos) = self
            .open
            .iter()
            .position(|stage| stage.key == key && !stage.hidden && stage.depth == 0)
        else {
            return Ok(());
        };
        let stage = self.open.remove(pos);
        if key == "create_claim"
            && let Some(rpc_d) = self.request_elapsed.take()
        {
            self.saw_scheduling = true;
            self.saw_request_accepted = true;
            self.accounted = self.accounted.saturating_add(rpc_d);
            let text = format_duration(rpc_d, true);
            return self
                .status
                .record(0, Some(Status::Done), SCHEDULING_LABEL, Some(&text));
        }
        let duration = if let (Some(started), Some(ended)) =
            (stage.started_at, parse_log_time(&closing_event.created_at))
        {
            Duration::try_from(ended - started)
                .unwrap_or(Duration::ZERO)
                .saturating_sub(closing_stage_duration)
        } else {
            received.saturating_duration_since(stage.anchor)
        };
        if key == "create_claim" {
            self.saw_request_accepted = true;
        }
        self.accounted = self.accounted.saturating_add(duration);
        let text = format_duration(duration, true);
        self.status
            .record(0, Some(Status::Done), &stage.label, Some(&text))
    }

    fn flush_unclosed_before_complete(
        &mut self,
        complete_event: &EnvironmentLog,
        received: Instant,
    ) -> std::io::Result<()> {
        if self.bookkeeping {
            return Ok(());
        }
        let pending_keys: Vec<String> = self
            .open
            .iter()
            .filter(|stage| !stage.hidden && stage.depth == 0 && !stage.key.starts_with("cli:"))
            .map(|stage| stage.key.clone())
            .collect();
        for key in pending_keys {
            self.close_unclosed_stage(&key, complete_event, self.accounted, received)?;
        }
        if !self.saw_scheduling
            && let Some(rpc_elapsed) = self.request_elapsed.take()
        {
            self.accounted = self.accounted.saturating_add(rpc_elapsed);
            self.saw_scheduling = true;
            self.saw_request_accepted = true;
            let text = format_duration(rpc_elapsed, true);
            self.status
                .record(0, Some(Status::Done), SCHEDULING_LABEL, Some(&text))?;
        }
        Ok(())
    }

    /// Ends the open stage `key`, or the newest one, with a failure line
    /// naming it, when the outcome came from outside the log rows (a lost
    /// stream, a setup guard or an unready daemon). Returns its label.
    pub(crate) fn fail_open_stage(
        &mut self,
        key: Option<&str>,
        now: Instant,
    ) -> std::io::Result<Option<String>> {
        self.set_now(now);
        let position = match key {
            Some(key) => self.open.iter().rposition(|stage| stage.key == key),
            None => self.open.len().checked_sub(1),
        };
        let Some(stage) = position.map(|index| self.open.remove(index)) else {
            return Ok(None);
        };
        let elapsed = format_duration(now.saturating_duration_since(stage.anchor), true);
        self.status.record(
            stage.depth,
            Some(Status::Failed),
            &stage.label,
            Some(&elapsed),
        )?;
        self.refresh()?;
        Ok(Some(stage.label))
    }

    /// Writes a permanent failed line when no matching open stage exists to
    /// time (for example, a background daemon failure while server stages run).
    fn fail_stage(&mut self, label: &str, now: Instant) -> std::io::Result<()> {
        self.set_now(now);
        self.status.record(0, Some(Status::Failed), label, None)?;
        self.refresh()
    }

    /// Writes a permanent notice line.
    pub(crate) fn note(&mut self, text: &str) -> std::io::Result<()> {
        self.set_now(Instant::now());
        self.status.record(0, Some(Status::Attention), text, None)
    }

    /// Draws the live row, advancing its spinner and elapsed time. Plain
    /// output has no live row.
    pub(crate) fn redraw(&mut self, now: Instant) -> std::io::Result<()> {
        self.set_now(now);
        self.refresh()
    }

    /// Removes the live row so later output starts on a clean line.
    pub(crate) fn finish(&mut self) -> std::io::Result<()> {
        self.status.clear()
    }

    fn set_now(&self, now: Instant) {
        if let Ok(mut current) = self.now.lock() {
            *current = now;
        }
    }

    /// Shows the newest open stage, or the idle label, on the live row.
    fn refresh(&mut self) -> std::io::Result<()> {
        if !self.live {
            return Ok(());
        }
        match self.open.last() {
            Some(stage) => self
                .status
                .show(&stage.label, stage.detail.as_deref(), stage.anchor),
            None => self.status.show(self.idle_label, None, self.began),
        }
    }

    fn progress_stage(&self, key: &str, phase: &str) -> Option<usize> {
        self.open
            .iter()
            .rposition(|stage| stage.key == key)
            .or_else(|| self.open.iter().rposition(|stage| stage.key == phase))
    }
}

/// Follows the log feed until the `complete` row or a `failed` row, resuming
/// after `cursor` on every reconnect. `cursor` tracks the last rendered row.
pub(crate) async fn follow_start_progress<F, W>(
    feed: &F,
    view: &mut StartProgress<W>,
    cursor: &mut Option<String>,
    policy: &FollowPolicy,
) -> anyhow::Result<FollowEnd>
where
    F: EnvironmentLogFeed,
    W: Write,
{
    setup::follow_setup(feed, view, cursor, policy)
        .await
        .map_err(follow_error)
}

fn follow_error(error: FollowError<std::io::Error>) -> anyhow::Error {
    match error {
        FollowError::Fatal(error) => log_stream_error(error).context("follow environment logs"),
        FollowError::Lost {
            max_reconnects,
            last,
        } => anyhow::anyhow!(
            "lost the environment log stream after {max_reconnects} reconnect attempts: {}",
            interruption_reason(&last)
        ),
        FollowError::Observer(error) => error.into(),
    }
}

/// Why a connection was resumed, as the CLI says it.
fn interruption_reason(interruption: &Interruption) -> String {
    match interruption {
        Interruption::Stream(LogStreamError::Client(error)) => {
            format!(
                "{:#}",
                log_stream_error(LogStreamError::Client(error.clone()))
            )
        }
        Interruption::Stream(LogStreamError::Decode(error)) => error.to_string(),
        Interruption::Closed => "the stream closed before setup finished".to_owned(),
        Interruption::Silent(idle) => format!("no heartbeat for {}", format_duration(*idle, false)),
    }
}

impl<W: Write> SetupObserver for StartProgress<W> {
    type Failure = StageFailure;
    type Error = std::io::Error;

    fn row(
        &mut self,
        row: &EnvironmentLog,
        received: Instant,
    ) -> std::io::Result<Option<StageFailure>> {
        self.apply(row, received)
    }

    fn interrupted(
        &mut self,
        interruption: &Interruption,
        attempt: u32,
        max_reconnects: u32,
    ) -> std::io::Result<()> {
        self.note(&format!(
            "Log stream interrupted ({}); resuming, attempt {attempt} of {max_reconnects}",
            interruption_reason(interruption)
        ))
    }

    fn redraw(&mut self, now: Instant) -> std::io::Result<()> {
        StartProgress::redraw(self, now)
    }

    fn tick_interval(&self) -> Option<Duration> {
        StartProgress::tick_interval(self)
    }
}

impl<W: Write> SetupWaitObserver for StartProgress<W> {
    fn daemon_waiting(&mut self, now: Instant) -> std::io::Result<()> {
        self.begin_local_stage(DAEMON_STAGE_KEY, DAEMON_WAIT_LABEL, now)
    }

    fn daemon_ready(&mut self, now: Instant) -> std::io::Result<()> {
        self.complete_local_stage(DAEMON_STAGE_KEY, DAEMON_READY_LABEL, now)
    }
}

/// Awaits `future`, redrawing the live row meanwhile at the spinner's pace,
/// and at least every `max_tick`.
pub(crate) async fn wait_with_ticks<W, T>(
    view: &mut StartProgress<W>,
    max_tick: Duration,
    future: impl Future<Output = T>,
) -> anyhow::Result<T>
where
    W: Write,
{
    Ok(setup::wait_with_ticks(view, max_tick, future).await?)
}

/// `cw create`: every setup stage through `complete`, then daemon
/// readiness. Fails on a `failed` row or when `setup_guard` reports that the
/// environment can no longer finish setup. `name` is the environment as a
/// failed setup's next steps name it.
pub(crate) async fn await_environment_setup<F, W, D, R>(
    feed: &F,
    view: &mut StartProgress<W>,
    policy: &FollowPolicy,
    name: &str,
    setup_guard: impl Future<Output = anyhow::Error>,
    daemon_ready: D,
) -> anyhow::Result<()>
where
    F: EnvironmentLogFeed,
    W: Write,
    D: FnOnce() -> R,
    R: Future<Output = anyhow::Result<()>>,
{
    let waited = setup::await_setup(feed, view, policy, setup_guard, daemon_ready).await;
    match waited {
        Ok(SetupEnd::Ready) => {
            view.finalize_wall_clock(Instant::now())?;
            view.finish()?;
            Ok(())
        }
        // A sandbox that could not start says so in its own words; any
        // other failed stage leaves a running Sandbox to fix and retry.
        Ok(SetupEnd::Failed(failure)) if failure.sandbox_start => {
            view.finish()?;
            Err(failure.into_error(name))
        }
        Ok(SetupEnd::Failed(failure)) => {
            view.finish()?;
            Err(super::lifecycle::retry::setup_failed_error(
                name,
                Some(&failure.stage),
                &failure.message,
            ))
        }
        Err(SetupWaitError::Follow(error)) => {
            let stage = view.fail_open_stage(None, Instant::now())?;
            view.finish()?;
            Err(stage_error(follow_error(error), stage))
        }
        Err(SetupWaitError::Stopped(error)) => {
            let stage = view.fail_open_stage(None, Instant::now())?;
            view.finish()?;
            Err(stage_error(error, stage))
        }
        // Setup read the daemon's status in-cluster (#3684), and the same
        // rule as the API's answer words it.
        Err(SetupWaitError::DaemonRow(row)) => {
            view.finish()?;
            let status = EnvironmentDaemonStatus {
                state: row.state.token().to_owned(),
                message: row.message,
                ..Default::default()
            };
            Err(super::environment_daemon_readiness(&status)
                .err()
                .unwrap_or_else(|| anyhow::anyhow!("environment daemon is not ready")))
        }
        Err(SetupWaitError::Daemon(error)) => {
            let stage = view.fail_open_stage(Some(DAEMON_STAGE_KEY), Instant::now())?;
            view.finish()?;
            Err(stage_error(error, stage))
        }
        Err(SetupWaitError::Observer(error)) => Err(error.into()),
    }
}

/// `cw start`: shows the rows the start produces after `cursor` while
/// waiting for daemon readiness. Fails on a `failed` row. With a
/// `start_guard`, the start also waits for its `complete` row, written once
/// the startup script has finished, and fails when the guard reports that the
/// environment left the start (#3938). Losing the log stream only loses the
/// display; readiness still decides the outcome.
pub(crate) async fn await_environment_start<F, W>(
    feed: &F,
    view: &mut StartProgress<W>,
    policy: &FollowPolicy,
    environment_id: &str,
    cursor: Option<String>,
    start_guard: Option<impl Future<Output = anyhow::Error>>,
    daemon_ready: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()>
where
    F: EnvironmentLogFeed,
    W: Write,
{
    enum Ended {
        Followed(anyhow::Result<FollowEnd>),
        Left(anyhow::Error),
        Ready,
    }
    let until_complete = start_guard.is_some();
    if until_complete {
        // The server drives the start through `complete`; open the daemon wait
        // stage only if the daemon is still not ready afterwards, so its clock
        // never charges the whole start as a post-complete daemon wait.
        view.redraw(Instant::now())?;
    } else {
        view.begin_local_stage(DAEMON_STAGE_KEY, DAEMON_WAIT_LABEL, Instant::now())?;
    }
    let start_guard = async move {
        match start_guard {
            Some(guard) => guard.await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(daemon_ready);
    tokio::pin!(start_guard);
    let mut cursor = cursor;
    let mut daemon = None;
    let ended = {
        let follow = follow_start_progress(feed, view, &mut cursor, policy);
        tokio::pin!(follow);
        loop {
            tokio::select! {
                biased;
                end = &mut follow => break Ended::Followed(end),
                error = &mut start_guard => break Ended::Left(error),
                ready = &mut daemon_ready, if daemon.is_none() => {
                    let failed = ready.is_err();
                    daemon = Some(ready);
                    // A ready daemon ends the wait only for a server whose
                    // start writes no `complete` row.
                    if failed || !until_complete {
                        break Ended::Ready;
                    }
                }
            }
        }
    };
    let ready = match daemon {
        Some(Err(error)) => {
            let now = Instant::now();
            let stage = match view.fail_open_stage(Some(DAEMON_STAGE_KEY), now)? {
                Some(stage) => Some(stage),
                None => {
                    view.fail_stage(DAEMON_WAIT_LABEL, now)?;
                    Some(DAEMON_WAIT_LABEL.to_owned())
                }
            };
            view.finish()?;
            return Err(stage_error(error, stage));
        }
        Some(Ok(())) => true,
        None => false,
    };
    match ended {
        Ended::Ready => {}
        Ended::Left(error) => {
            let stage = view.fail_open_stage(None, Instant::now())?;
            view.finish()?;
            return Err(stage_error(error, stage));
        }
        // A start's failed stage isn't always setup (the gateway, the
        // daemon), so it keeps the stage's own words, not `cw retry`'s.
        Ended::Followed(Ok(FollowEnd::Failed(failure))) => {
            view.finish()?;
            return Err(failure.into_error(environment_id));
        }
        Ended::Followed(Ok(FollowEnd::Complete)) => {
            if !ready {
                finish_start_daemon_wait(view, policy, until_complete, daemon_ready.as_mut())
                    .await?;
            }
        }
        Ended::Followed(Err(error)) => {
            view.note(&format!("Start progress is unavailable: {error:#}"))?;
            if !ready {
                finish_start_daemon_wait(view, policy, until_complete, daemon_ready.as_mut())
                    .await?;
            }
        }
    }
    view.complete_local_stage(DAEMON_STAGE_KEY, DAEMON_READY_LABEL, Instant::now())?;
    view.finish()?;
    Ok(())
}

async fn finish_start_daemon_wait<W: Write>(
    view: &mut StartProgress<W>,
    policy: &FollowPolicy,
    until_complete: bool,
    mut daemon_ready: std::pin::Pin<&mut impl Future<Output = anyhow::Result<()>>>,
) -> anyhow::Result<()> {
    if until_complete {
        let immediate = tokio::select! {
            biased;
            ready = &mut daemon_ready => Some(ready),
            () = std::future::ready(()) => None,
        };
        if let Some(result) = immediate {
            if let Err(error) = result {
                view.fail_stage(DAEMON_WAIT_LABEL, Instant::now())?;
                view.finish()?;
                return Err(stage_error(error, Some(DAEMON_WAIT_LABEL.to_owned())));
            }
            return Ok(());
        }
        view.begin_local_stage(DAEMON_STAGE_KEY, DAEMON_WAIT_LABEL, Instant::now())?;
    }
    finish_daemon_wait(view, policy, daemon_ready).await
}

async fn finish_daemon_wait<W: Write>(
    view: &mut StartProgress<W>,
    policy: &FollowPolicy,
    daemon_ready: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    if let Err(error) = wait_with_ticks(view, policy.tick, daemon_ready).await? {
        let stage = view.fail_open_stage(Some(DAEMON_STAGE_KEY), Instant::now())?;
        view.finish()?;
        return Err(stage_error(error, stage));
    }
    Ok(())
}

/// A failure that came from outside the log rows names the stage that was
/// running when it happened.
fn stage_error(error: anyhow::Error, stage: Option<String>) -> anyhow::Error {
    match stage {
        Some(stage) => error.context(format!("stopped at stage {stage:?}")),
        None => error,
    }
}

/// Waits for daemon readiness as its own stage.
pub(crate) async fn await_daemon_ready<W: Write>(
    view: &mut StartProgress<W>,
    policy: &FollowPolicy,
    daemon_ready: impl Future<Output = anyhow::Result<()>>,
) -> anyhow::Result<()> {
    view.begin_local_stage(DAEMON_STAGE_KEY, DAEMON_WAIT_LABEL, Instant::now())?;
    finish_daemon_wait(view, policy, daemon_ready).await?;
    view.complete_local_stage(DAEMON_STAGE_KEY, DAEMON_READY_LABEL, Instant::now())?;
    view.finish()?;
    Ok(())
}

/// Resolves only when the environment can no longer finish setup: it left
/// the start path, or setup recorded an error without a `failed` row.
/// Evaluates `initial` first so `cw create` does not fire a redundant t=0
/// `GetEnvironment` RPC right after `CreateEnvironment` returned.
pub(crate) async fn watch_setup_failure(
    client: &EnvironmentClient,
    org_id: &str,
    environment: &crate::presentation::Environment,
) -> anyhow::Error {
    let initial = EnvironmentFacts {
        id: environment.id.clone(),
        state: environment.state.clone(),
        desired_state: environment.desired_state.clone(),
        confidential: environment.isolation_tier == "confidential",
        error_code: environment.error_code.clone(),
        error_reason: environment.error_reason.clone(),
        setup_error: environment.setup_error.clone(),
    };
    setup::watch_environment_from(
        client.codewire(),
        org_id,
        &environment.id,
        initial,
        setup_stop_error,
    )
    .await
}

/// Resolves only when a start can no longer finish: the environment was
/// stopped or removed, or failed, after the start was accepted (#3938).
pub(crate) async fn watch_start_failure(
    client: &EnvironmentClient,
    org_id: &str,
    environment_id: &str,
) -> anyhow::Error {
    setup::watch_environment(client.codewire(), org_id, environment_id, start_stop_error).await
}

fn start_stop_error(facts: &EnvironmentFacts) -> Option<anyhow::Error> {
    Some(match facts.start_stop()? {
        SetupStop::PlatformEnded(end) => platform_end_error(facts, end),
        SetupStop::Left | SetupStop::SetupError => anyhow::anyhow!(
            "environment {} became {} before its start finished{}",
            facts.id,
            facts.state,
            reason_suffix(facts)
        ),
    })
}

/// The message when the platform ended this environment's create or start and
/// said why: the cluster had no room, or a container of its sandbox could not
/// start. It is written for the user, whatever state the environment has
/// reached on the way out.
pub(crate) fn platform_end_error(facts: &EnvironmentFacts, end: PlatformEnd) -> anyhow::Error {
    let fallback = match end {
        PlatformEnd::NoCapacity => "No capacity right now. Try again shortly.",
        PlatformEnd::NodeMaintenance => {
            "The node is temporarily unavailable for maintenance. Try again shortly."
        }
        PlatformEnd::ContainerStartFailed => "The sandbox could not start.",
    };
    let message = facts
        .error_reason
        .as_deref()
        .map(terminal_text)
        .filter(|reason| !reason.is_empty())
        .unwrap_or_else(|| fallback.to_owned());
    anyhow::anyhow!(message)
}

fn setup_stop_error(facts: &EnvironmentFacts) -> Option<anyhow::Error> {
    let id = &facts.id;
    match facts.setup_stop()? {
        SetupStop::PlatformEnded(end) => Some(platform_end_error(facts, end)),
        SetupStop::Left => Some(anyhow::anyhow!(
            "environment {id} became {} before setup completed{}",
            facts.state,
            reason_suffix(facts)
        )),
        SetupStop::SetupError => facts
            .setup_error
            .as_deref()
            .map(terminal_text)
            .filter(|error| !error.is_empty())
            .map(|error| {
                anyhow::anyhow!(
                    "environment {id} setup failed: {error} (see `cw logs {id} --setup`)"
                )
            }),
    }
}

/// `: REASON` when the environment gave one.
fn reason_suffix(facts: &EnvironmentFacts) -> String {
    facts
        .error_reason
        .as_deref()
        .map(terminal_text)
        .filter(|reason| !reason.is_empty())
        .map(|reason| format!(": {reason}"))
        .unwrap_or_default()
}

/// The id of the newest row, so a follow shows only rows written after it.
pub(crate) fn last_log_id(logs: &[EnvironmentLog]) -> Option<String> {
    logs.last().map(|log| log.id.clone())
}

/// The stage a user would call one of the server's own steps (#4596); `cw
/// logs` shows them as they are.
fn server_step(phase: &str) -> Option<&'static str> {
    setup::server_step(phase).map(|step| match step {
        ServerStep::DaemonWait => "Waiting for the workspace daemon",
        ServerStep::SandboxPrep => "Preparing the sandbox",
        ServerStep::SandboxStart => ACCESS_READY_LABEL,
    })
}

/// Renders stored rows as plain lines, styled as `caps` allows but never
/// as a live row.
pub(crate) fn format_environment_logs_plain(
    logs: &[EnvironmentLog],
    caps: &Capabilities,
) -> String {
    let now = Instant::now();
    let captured = CapturedOutput::default();
    {
        let mut view = StartProgress::for_logs(captured.clone(), &without_live_row(*caps), now, "");
        for log in logs {
            // Writing to memory cannot fail.
            let _ = view.apply(log, now);
        }
    }
    captured.text()
}

/// The same presentation with one plain line per event instead of a live
/// row.
pub(crate) fn without_live_row(caps: Capabilities) -> Capabilities {
    Capabilities {
        live: false,
        motion: Motion::Off,
        ..caps
    }
}

/// Text-mode progress capabilities of this process: a live row when stderr
/// is a terminal.
pub(crate) fn text_progress_capabilities() -> Capabilities {
    Capabilities::from_process(OutputMode::Text)
}

/// Parsed A5a clone progress metadata. Every field is optional.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CloneProgress {
    pub(crate) repo_index: Option<u64>,
    pub(crate) repo_count: Option<u64>,
    pub(crate) stage: Option<String>,
    pub(crate) percent: Option<u64>,
}

pub(crate) fn parse_clone_progress(metadata: Option<&Value>) -> CloneProgress {
    let field = |name: &str| metadata.and_then(|metadata| metadata.get(name));
    CloneProgress {
        repo_index: field("repo_index").and_then(metadata_count),
        repo_count: field("repo_count").and_then(metadata_count),
        stage: field("stage")
            .and_then(Value::as_str)
            .map(|stage| terminal_text(&stage.replace('_', " ")))
            .filter(|stage| !stage.is_empty())
            .map(|stage| stage.chars().take(40).collect()),
        percent: field("percent")
            .and_then(metadata_count)
            .map(|percent| percent.min(100)),
    }
}

/// `repository 1/2, receiving objects 45%`. The repository position is left
/// out when the row belongs to a per-repository stage that already names it.
pub(crate) fn format_clone_progress(
    metadata: Option<&Value>,
    include_repository: bool,
) -> Option<String> {
    let progress = parse_clone_progress(metadata);
    let repository = match (progress.repo_index, progress.repo_count) {
        _ if !include_repository => None,
        (Some(index), Some(count)) if count > 1 => Some(format!("repository {index}/{count}")),
        (Some(index), None) => Some(format!("repository {index}")),
        _ => None,
    };
    let stage = match (progress.stage, progress.percent) {
        (Some(stage), Some(percent)) => Some(format!("{stage} {percent}%")),
        (Some(stage), None) => Some(stage),
        (None, Some(percent)) => Some(format!("{percent}%")),
        (None, None) => None,
    };
    match (repository, stage) {
        (Some(repository), Some(stage)) => Some(format!("{repository}, {stage}")),
        (Some(text), None) | (None, Some(text)) => Some(text),
        (None, None) => None,
    }
}

/// Heads the Pod start timing rows (`pod_scheduled` and the rest) in `cw logs`.
/// A warm pool member booted before this create claimed it, so its start is not
/// part of this create's time.
fn pod_breakdown_header(event: &EnvironmentLog) -> &'static str {
    let warm = event
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("start_path"))
        .and_then(Value::as_str)
        == Some("warm");
    if warm {
        "Warm pool member, started before this create:"
    } else {
        "SSH access ready included:"
    }
}

/// The cold-start header line shown under "Connecting to VM" on a cold
/// create (#6291). A resume (`start_path == "resume"`) is not a cold create
/// and omits this line while still showing its pod stages indented.
fn cold_start_header(event: &EnvironmentLog, start_path: Option<&str>) -> Option<String> {
    if start_path == Some("resume") {
        return None;
    }
    match cold_start_reason(event.metadata.as_ref()) {
        Some(reason) => Some(format!("Cold start: {reason}")),
        None => Some("Cold start".to_owned()),
    }
}

fn cold_start_reason(metadata: Option<&Value>) -> Option<&'static str> {
    match metadata
        .and_then(|metadata| metadata.get("cold_reason"))
        .and_then(Value::as_str)
    {
        Some("no_ready_sandbox") => Some("no ready sandbox of this size"),
        Some("image_not_warm") => Some("this image isn't kept warm"),
        Some("warm_pool_disabled") => Some("warm pool turned off"),
        Some("source_snapshot") => Some("restoring from snapshot"),
        Some("confidential_tier") => Some("confidential sandboxes start fresh"),
        _ => None,
    }
}

/// User-facing stage label for a known `environment_logs` phase during
/// `cw create` and `cw start` (#6291). Unknown phases fall back to the
/// server's message (or a humanized phase name).
fn phase_display_label(phase: &str) -> Option<&'static str> {
    match phase {
        "create_claim" => Some(CREATE_CLAIM_LABEL),
        "confidential_capacity" => Some("Waiting for confidential capacity"),
        "confidential_storage_provision" => Some("Authorizing encrypted storage"),
        "confidential_vm_boot" => Some("Booting AMD SEV-SNP VM"),
        "confidential_attestation" => Some("Attesting hardware with Trustee KBS"),
        "confidential_storage_unlock" => Some("Unlocking encrypted workspace disk"),
        "confidential_storage_format" => Some("Formatting encrypted workspace disk"),
        "confidential_image_verify" => Some("Verifying workspace rootfs"),
        "confidential_daemon_start" => Some("Starting workspace daemon"),
        "access_ready" => Some(ACCESS_READY_LABEL),
        "setup" | "configure_environment" => Some(CONFIGURE_WORKSPACE_LABEL),
        "pod_created" => Some("Sandbox created"),
        "pod_scheduled" => Some("Placed on a node"),
        "pod_volume_provisioned" => Some("Disk provisioned"),
        "pod_volume_bound" => Some("Disk ready"),
        "pod_initialized" => Some("Sandbox initialized"),
        "pod_running" => Some("Containers started"),
        "pod_sandbox_ready" => Some("Sandbox started"),
        "pod_containers_ready" => Some("Containers ready"),
        _ => None,
    }
}

/// The Pod a completed Pod start timing row describes. The server writes
/// these rows after the fact with the Pod's UID in their metadata; no other
/// row carries one.
fn pod_timing_uid(event: &EnvironmentLog) -> Option<&str> {
    if event.status != "completed" || !event.phase.starts_with("pod_") {
        return None;
    }
    event
        .metadata
        .as_ref()?
        .get("pod_uid")?
        .as_str()
        .filter(|uid| !uid.is_empty())
}

/// Where a Pod start timing row sits under the header. The server writes
/// each condition stage before the finer stages that split it, so those
/// parts go one level further in, under their whole.
fn pod_timing_depth(phase: &str) -> usize {
    match phase {
        // Parts of `pod_scheduled`.
        "pod_volume_provisioned" | "pod_volume_bound"
        // Parts of `pod_running`.
        | "pod_sandbox_ready" | "pod_workspace_started" | "pod_dind_started" => 2,
        _ => 1,
    }
}

/// The row's label. During `cw create` and `cw start` (`!bookkeeping`), known
/// phases are worded by their phase key (#6291) so server wording changes do
/// not require a client release; `cw logs` keeps the server's message. The
/// server substitutes the raw phase name for an unknown phase with no message,
/// so that case is humanized here.
fn display_label(event: &EnvironmentLog, bookkeeping: bool) -> String {
    if !bookkeeping && let Some(label) = phase_display_label(&event.phase) {
        return label.to_owned();
    }
    let message = terminal_text(&event.message);
    if message.is_empty() || message == event.phase {
        humanize_phase(&event.phase)
    } else {
        message
    }
}

fn labelled(stage: Option<&str>, message: &str, fallback: &str) -> String {
    match stage {
        Some(stage) if !message.is_empty() && message != stage => format!("{stage}: {message}"),
        Some(stage) if message.is_empty() => stage.to_owned(),
        _ if message.is_empty() => fallback.to_owned(),
        _ => message.to_owned(),
    }
}

/// Stage duration and whether it has sub-second precision, from `duration_ms`
/// metadata else from the `started` row's server timestamp.
fn stage_duration(event: &EnvironmentLog, stage: Option<&OpenStage>) -> Option<(Duration, bool)> {
    if let Some(millis) = reported_duration_ms(event.metadata.as_ref()) {
        return Some((Duration::from_millis(millis), true));
    }
    let started = stage?.started_at?;
    let ended = parse_log_time(&event.created_at)?;
    let elapsed = Duration::try_from(ended - started).unwrap_or(Duration::ZERO);
    let precise = started.nanosecond() != 0 || ended.nanosecond() != 0;
    Some((elapsed, precise))
}

/// `67ms` (`0ms` for zero, `<1ms` for non-zero sub-millisecond durations) when
/// precise and under one second, `2.3s` when precise and under ten seconds,
/// then `21s`, `1m 05s`, `2h 03m`.
pub(crate) fn format_duration(duration: Duration, precise: bool) -> String {
    let seconds = duration.as_secs();
    if precise && duration < Duration::from_secs(1) {
        let millis = duration.as_millis();
        if millis == 0 && !duration.is_zero() {
            "<1ms".to_owned()
        } else {
            format!("{millis}ms")
        }
    } else if precise && duration < Duration::from_secs(10) {
        format!("{:.1}s", duration.as_secs_f64())
    } else if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        format!("{}m {:02}s", seconds / 60, seconds % 60)
    } else {
        format!("{}h {:02}m", seconds / 3600, (seconds % 3600) / 60)
    }
}

fn parse_log_time(value: &str) -> Option<OffsetDateTime> {
    crate::time_util::parse_rfc3339_utc(value)
}

fn humanize_phase(phase: &str) -> String {
    let text = terminal_text(&phase.replace('_', " "));
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => "Unnamed stage".to_owned(),
    }
}

/// Server-provided text with control characters (including escape sequences
/// and newlines) replaced, so a row cannot drive the terminal.
pub(crate) fn terminal_text(text: &str) -> String {
    let replaced: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    replaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A container that could not start, a front door that can't serve the
/// selection, or bound secrets its first bind refused, fails the sandbox's
/// start, whichever wait was open when it was seen.
fn fails_sandbox_start(metadata: Option<&serde_json::Value>) -> bool {
    matches!(
        metadata
            .and_then(|metadata| metadata.get("kind"))
            .and_then(|kind| kind.as_str()),
        Some(
            "container_start_failed"
                | "front_door_hosts_unserved"
                | "bound_host_reserved"
                | "bound_host_conflict"
                | "too_many_bound_hosts"
        )
    )
}
#[cfg(test)]
mod tests;
