//! Fixed platform Guest records and original-generation intake. No registry,
//! provider resolution, user configuration, daemon startup or network authority.
//! The helper borrows only strict directory/record IO from Host's helper, never
//! its network/grant/book authority or member-origin marker.
use super::*;
use anyhow::ensure;
use codewire_daemon::platform_managed::Route;
use host_control::{DirectoryPin, private_record};
use std::os::unix::fs::DirBuilderExt;

const STATE: &str = "/home/codewire/.local/state/codewire/platform-managed-agents-v1";
const ORIGIN: &str = "platform-origin.json";
const GENERATION: &str = "platform-generation.json";
mod lockdown;
const REQUEST_BYTES: u64 = 512 * 1024;
const RESPONSE_BYTES: usize = 5 * 1024 * 1024;

// Intentionally private wire, atomically identical to daemon::platform_managed.
// Pod/org correlation is authenticated by the ORIGINAL captured Pod channel;
// this helper cannot discover/prove a live Kubernetes Pod incarnation itself.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Origin {
    version: u32,
    environment_id: String,
    org_id: String,
    pod_uid: String,
    binding_generation: u64,
    projection_selection_sha256: [u8; 32],
    driver_id: String,
    agent: AgentKind,
    support_image_sha256: [u8; 32],
    support_image_size: u64,
    provider: codewire_daemon::platform_managed::ProviderIdentity,
    parent_generation: Option<u64>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Generation {
    version: u32,
    driver_id: String,
    session_id: String,
    generation: u64,
    /// Set by `adopt` (#2705): this generation continues the conversation of
    /// that earlier Pod, which the control plane proved absent. Its guardian
    /// custody ended with that Pod, so the driver's first start here has no
    /// receipt to require. Cleared by the next generation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resumed_from_pod_uid: Option<String>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    origin: Origin,
    session_id: String,
    launch_generation: u64,
    request: Request,
}
#[derive(serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Prepare {
        model: String,
        effort: Option<String>,
        working_dir: String,
        name: String,
        prompt: Option<String>,
        #[serde(default)]
        attachments: Vec<attachments::MessageAttachment>,
        parent_session_id: String,
        initial_message_id: Option<String>,
        route: Route,
        /// The client the daemon admitted for this launch, which the driver
        /// runs and opens again at every start.
        program: PathBuf,
    },
    Queue {
        driver_id: String,
        session_id: String,
        message_id: String,
        action: MessageAction,
        text: String,
        #[serde(default)]
        attachments: Vec<attachments::MessageAttachment>,
        reply_to: Option<String>,
        expected_turn_id: Option<String>,
        expected_active_message_id: Option<String>,
    },
    MarkDelivery {
        driver_id: String,
        session_id: String,
        message_id: String,
        outcome: native::DeliveryOutcome,
    },
    AdvanceGeneration {
        expected_generation: u64,
        expected_peer: guest_peer::PeerIdentity,
    },
    GenerationStatus {
        driver_id: String,
        session_id: String,
    },
    ConfirmCleanGeneration {
        expected_peer: guest_peer::PeerIdentity,
    },
    Status {
        driver_id: String,
        session_id: String,
        limit: usize,
    },
    GetMessage {
        driver_id: String,
        message_id: String,
    },
    PeerStatus {
        driver_id: String,
        session_id: String,
    },
    Shutdown {
        driver_id: String,
        session_id: String,
        operation_id: String,
        peer: guest_peer::PeerIdentity,
    },
    /// Continue this conversation, whose envelope origin names an earlier Pod
    /// at its current generation, under `origin` in this Pod (#2705). Without
    /// `commit` it only checks; with it, it moves the markers to `origin` at
    /// the next generation.
    Adopt {
        origin: Origin,
        route: Route,
        /// The client the daemon admitted for `origin`.
        program: PathBuf,
        commit: bool,
    },
    /// Undo an adoption whose agent never started in this Pod (#2769): the
    /// envelope names this Pod at the generation the adoption moved to, and
    /// `previous` is the predecessor it moves back to.
    Revert { previous: Origin },
}
fn id(value: &str) -> anyhow::Result<()> {
    canonical_uuid(value)?;
    ensure!(
        !uuid::Uuid::parse_str(value)?.is_nil(),
        "nil platform identity"
    );
    Ok(())
}
fn validate_envelope(environment: &str, request: &Envelope) -> anyhow::Result<()> {
    ensure!(
        request.version == 1 && request.launch_generation > 0,
        "platform incarnation differs"
    );
    validate_origin(environment, &request.session_id, &request.origin)
}
fn validate_origin(environment: &str, session_id: &str, origin: &Origin) -> anyhow::Result<()> {
    for value in [&origin.environment_id, &origin.driver_id, &origin.pod_uid] {
        id(value)?;
    }
    if origin.agent == AgentKind::Noel {
        anyhow::bail!("{NOEL_HOST_ONLY}");
    }
    ensure!(
        origin.version == 1
            && origin.environment_id == environment
            && session_id == format!("session-{}", origin.driver_id)
            && origin.binding_generation > 0
            && !origin.org_id.is_empty()
            && origin.org_id.len() <= 256
            && origin.org_id.trim() == origin.org_id
            && !origin.org_id.chars().any(char::is_control)
            && origin.projection_selection_sha256 != [0; 32]
            && origin.support_image_sha256 != [0; 32]
            && (4..=256 * 1024 * 1024).contains(&origin.support_image_size)
            && origin.provider.sha256 != [0; 32]
            && (4..=512 * 1024 * 1024).contains(&origin.provider.size)
            // Any version the client named: none is pinned.
            && codewire_daemon_proto::platform_managed::valid_provider_version(
                &origin.provider.version
            )
            && origin.parent_generation.is_none_or(|g| g > 0),
        "platform incarnation differs"
    );
    Ok(())
}
fn check_markers(dir: &Path, request: &Envelope) -> anyhow::Result<()> {
    // Do not adopt legacy/Host/Mesh records, including corrupt/symlink markers.
    match fs::symlink_metadata(dir.join("member-origin.json")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => anyhow::bail!("mixed managed origin refused"),
    }
    let saved: Origin = private_record(&dir.join(ORIGIN))?;
    let generation: Generation = private_record(&dir.join(GENERATION))?;
    ensure!(
        saved == request.origin
            && generation.version == 1
            && generation.driver_id == request.origin.driver_id
            && generation.session_id == request.session_id
            && generation.generation >= request.launch_generation
            && (matches!(
                request.request,
                Request::Status { .. }
                    | Request::GetMessage { .. }
                    | Request::GenerationStatus { .. }
            ) || generation.generation == request.launch_generation),
        "platform generation or origin differs"
    );
    Ok(())
}
fn optional_private(path: &Path) -> anyhow::Result<Option<Value>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(_) => private_record(path).map(Some),
    }
}
fn strict_peer_files(dir: &Path) -> anyhow::Result<()> {
    if let Some(value) = optional_private(&dir.join("peer-current.json"))? {
        let instance = value["instance_id"]
            .as_str()
            .context("invalid peer pointer")?;
        id(instance)?;
        private_record::<Value>(&dir.join(format!("peer-{instance}.json")))?;
        optional_private(&dir.join(format!("shutdown-{instance}.json")))?;
    }
    Ok(())
}
pub(super) fn refuse_native_bypass(
    environment: &DriverEnvironment,
    request: &native::ControlRequest,
) -> anyhow::Result<()> {
    use native::ControlRequest as R;
    let driver = match request {
        R::Prepare { config } => Some(config.driver_id.as_str()),
        R::Bind { driver_id, .. }
        | R::Queue { driver_id, .. }
        | R::MarkDelivery { driver_id, .. }
        | R::Status { driver_id, .. }
        | R::GetMessage { driver_id, .. }
        | R::Shutdown { driver_id, .. }
        | R::GetShutdown { driver_id, .. }
        | R::PeerStatus { driver_id, .. } => Some(driver_id.as_str()),
        _ => None,
    };
    ensure!(
        !environment.root().starts_with(STATE),
        "platform control requires the original scoped helper"
    );
    if let Some(driver) = driver {
        ensure!(
            marker(environment, driver)?.is_none(),
            "platform control requires its original generation"
        );
    }
    Ok(())
}
pub(super) fn agent(agent: AgentKind) -> codewire_daemon::platform_managed::Agent {
    match agent {
        AgentKind::Codex => codewire_daemon::platform_managed::Agent::Codex,
        AgentKind::Claude => codewire_daemon::platform_managed::Agent::Claude,
        AgentKind::Agy => codewire_daemon::platform_managed::Agent::Agy,
        AgentKind::Pi => codewire_daemon::platform_managed::Agent::Pi,
        AgentKind::Noel => unreachable!("validate_envelope refuses noel"),
    }
}
pub(super) fn marker(
    environment: &DriverEnvironment,
    driver: &str,
) -> anyhow::Result<Option<Origin>> {
    id(driver)?;
    let dir = agents_root(environment).join(driver);
    let Some(value) = optional_private(&dir.join(ORIGIN))? else {
        return Ok(None);
    };
    let origin: Origin =
        serde_json::from_value(value).map_err(|_| anyhow::anyhow!("invalid platform origin"))?;
    validate_envelope(
        environment.id(),
        &Envelope {
            version: 1,
            origin: origin.clone(),
            session_id: format!("session-{driver}"),
            launch_generation: 1,
            request: Request::PeerStatus {
                driver_id: driver.into(),
                session_id: format!("session-{driver}"),
            },
        },
    )?;
    ensure!(origin.driver_id == driver, "platform marker driver differs");
    Ok(Some(origin))
}
pub(super) fn generation(
    environment: &DriverEnvironment,
    driver: &str,
) -> anyhow::Result<Option<u64>> {
    if marker(environment, driver)?.is_none() {
        return Ok(None);
    }
    let g: Generation = private_record(&agents_root(environment).join(driver).join(GENERATION))?;
    ensure!(
        g.version == 1
            && g.driver_id == driver
            && g.session_id == format!("session-{driver}")
            && g.generation > 0,
        "invalid platform generation"
    );
    Ok(Some(g.generation))
}
pub(super) fn same_scope(a: &Origin, b: &Origin) -> bool {
    a.environment_id == b.environment_id
        && a.org_id == b.org_id
        && a.pod_uid == b.pod_uid
        && a.binding_generation == b.binding_generation
        && a.projection_selection_sha256 == b.projection_selection_sha256
        && a.support_image_sha256 == b.support_image_sha256
        && a.support_image_size == b.support_image_size
}
pub(super) fn parent_generation(
    environment: &DriverEnvironment,
    child: &str,
    parent: &str,
) -> anyhow::Result<Option<u64>> {
    let Some(child) = marker(environment, child)? else {
        ensure!(
            marker(environment, parent)?.is_none(),
            "ordinary child cannot adopt a platform parent"
        );
        return Ok(None);
    };
    let parent = marker(environment, parent)?.context("platform parent origin missing")?;
    let expected = child
        .parent_generation
        .context("platform parent generation missing")?;
    ensure!(
        same_scope(&child, &parent)
            && generation(environment, &parent.driver_id)? == Some(expected),
        "platform parent incarnation changed"
    );
    Ok(Some(expected))
}
/// A directory made below a setgid volume root (the Pod's fsGroup home)
/// inherits setgid, which owner-private admission refuses. Set the directory
/// this call just made exactly 0700 through its own nofollow descriptor.
fn set_created_private(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let made = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let m = made.metadata()?;
    ensure!(
        m.is_dir() && m.uid() == euid() && m.mode() & 0o5777 == 0o700,
        "created platform directory changed"
    );
    made.set_permissions(fs::Permissions::from_mode(0o700))?;
    Ok(())
}
fn make_directory(path: &Path) -> anyhow::Result<DirectoryPin> {
    use std::os::unix::fs::DirBuilderExt;
    ensure!(
        path.is_absolute() && path.components().count() <= 64,
        "invalid private platform root"
    );
    let mut current = PathBuf::from("/");
    for part in path.components().skip(1) {
        ensure!(
            matches!(part, std::path::Component::Normal(_)),
            "invalid private platform ancestor"
        );
        current.push(part.as_os_str());
        match fs::symlink_metadata(&current) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o700).create(&current)?;
                set_created_private(&current)?;
                fs::File::open(current.parent().context("platform parent")?)?.sync_all()?;
            }
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let m = fs::symlink_metadata(&current)?;
        ensure!(
            host_control::admitted_ancestor(&current, &m, Path::new(host_control::PLATFORM_HOME)),
            "unsafe platform ancestor"
        );
    }
    DirectoryPin::open(path)
}
fn prepare(environment: &DriverEnvironment, request: Envelope) -> anyhow::Result<Value> {
    let Request::Prepare {
        model,
        effort,
        working_dir,
        name,
        prompt,
        attachments,
        parent_session_id,
        initial_message_id,
        route,
        program,
    } = request.request
    else {
        unreachable!()
    };
    ensure!(
        request.launch_generation == 1,
        "platform preparation requires first generation"
    );
    ensure!(
        route.agent() == agent(request.origin.agent),
        "platform route serves another agent"
    );
    let provider =
        codewire_daemon::platform_managed::ProviderPin::reopen(&program, &request.origin.provider)?;
    let parent = if parent_session_id.is_empty() {
        ensure!(
            request.origin.parent_generation.is_none(),
            "unexpected platform parent generation"
        );
        None
    } else {
        let parent_driver = parent_session_id
            .strip_prefix("session-")
            .context("invalid platform parent")?;
        id(parent_driver)?;
        let saved = marker(environment, parent_driver)?.context("platform parent missing")?;
        ensure!(
            same_scope(&request.origin, &saved)
                && generation(environment, parent_driver)? == request.origin.parent_generation,
            "platform parent generation changed"
        );
        let parent_driver = parent_driver.to_owned();
        Some(ParentLink {
            session_id: parent_session_id,
            driver_id: parent_driver,
        })
    };
    let mut config = AgentConfig {
        version: 1,
        driver_id: request.origin.driver_id.clone(),
        environment_id: environment.id().into(),
        agent: request.origin.agent,
        program: PathBuf::new(),
        program_fallback: None,
        model,
        effort,
        working_dir,
        name,
        parent,
        initial_message_id,
        created_at: now(),
    };
    native::validate_launch(&config)?;
    ensure!(
        prompt.is_some() == config.initial_message_id.is_some(),
        "platform initial prompt identity differs"
    );
    if let Some(text) = &prompt {
        attachments::validate_message_input(text, &attachments)?;
    } else {
        ensure!(
            attachments.is_empty(),
            "platform launch attachments require an initial prompt"
        );
    }
    config.program = provider.path().to_owned();
    let _root = make_directory(&environment.root())?;
    let agents = agents_root(environment);
    let root = make_directory(&agents)?;
    let destination = agents.join(&request.origin.driver_id);
    ensure!(
        matches!(fs::symlink_metadata(&destination),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        "platform driver already exists; observe original request"
    );
    let stage = agents.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    set_created_private(&stage)?;
    make_directory(&stage.join("messages"))?;
    write_private_json(&stage.join("config.json"), &config)?;
    write_private_json(&stage.join(ORIGIN), &request.origin)?;
    write_private_json(
        &stage.join(GENERATION),
        &Generation {
            version: 1,
            driver_id: config.driver_id.clone(),
            session_id: request.session_id.clone(),
            generation: 1,
            resumed_from_pod_uid: None,
        },
    )?;
    lockdown::prepare(&stage, &config, route)?;
    let consumed_fork_seed = super::pi::hydrate_fork_messages(
        environment,
        &agents,
        &stage,
        &request.origin,
        &config,
        &request.session_id,
    )?;
    if let (Some(message), Some(text)) = (&config.initial_message_id, prompt) {
        let mut record = MessageRecord::new(
            &config.driver_id,
            &request.session_id,
            MessageAction::Prompt,
            text,
        );
        record.id = message.clone();
        record.attachments = attachments;
        record.platform_launch_generation = Some(1);
        write_private_json(&message_path(&stage, message), &record)?;
    }
    write_private_json(
        &stage.join("binding.json"),
        &AgentBinding {
            driver_id: config.driver_id.clone(),
            session_id: request.session_id.clone(),
            bound_at: now(),
        },
    )?;
    provider.check()?;
    root.check()?;
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        &stage,
        rustix::fs::CWD,
        &destination,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    fs::File::open(&agents)?.sync_all()?;
    if let Some(seed_path) = consumed_fork_seed {
        // Best-effort cleanup of the consumed fork seed once the child driver is committed.
        let _ = fs::remove_file(&seed_path);
    }
    root.check()?;
    Ok(
        json!({"driver_id":config.driver_id,"message_id":config.initial_message_id.unwrap_or_default()}),
    )
}
pub(super) struct DriverContext {
    origin: Origin,
    pub(super) generation: u64,
    provider: codewire_daemon::platform_managed::ProviderPin,
    /// Recorded by the private home when it was prepared; fixed for the driver.
    route: Route,
}
impl DriverContext {
    pub(super) fn admit(environment: &DriverEnvironment, driver: &str) -> anyhow::Result<Self> {
        ensure!(
            environment.host().is_none(),
            "platform driver cannot adopt a Host"
        );
        let origin = marker(environment, driver)?.context("platform origin missing")?;
        let generation = generation(environment, driver)?.context("platform generation missing")?;
        let dir = driver_dir(environment, driver)?;
        let pin = DirectoryPin::open(&dir)?;
        let config: AgentConfig = private_record(&dir.join("config.json"))?;
        config.validate(environment.id(), driver)?;
        // The client this conversation was launched or resumed with, still
        // the same bytes; a newer client on PATH serves the next launch.
        let provider = codewire_daemon::platform_managed::ProviderPin::reopen(
            &config.program,
            &origin.provider,
        )?;
        let route = lockdown::check(&dir, &config)?;
        let context = Self {
            origin,
            generation,
            provider,
            route,
        };
        context.check(environment, &config)?;
        pin.check()?;
        Ok(context)
    }
    pub(super) fn check(
        &self,
        environment: &DriverEnvironment,
        config: &AgentConfig,
    ) -> anyhow::Result<()> {
        ensure!(
            marker(environment, &config.driver_id)?.as_ref() == Some(&self.origin)
                && generation(environment, &config.driver_id)? == Some(self.generation)
                && config.agent == self.origin.agent
                && config.program == self.provider.path(),
            "platform original driver changed"
        );
        self.provider.check()?;
        ensure!(
            lockdown::check(&driver_dir(environment, &config.driver_id)?, config)? == self.route,
            "platform proxy route changed"
        );
        Ok(())
    }
    /// The managed login lockdown the provider gets over the session
    /// environment it inherits.
    pub(super) fn lockdown(&self, dir: &Path) -> anyhow::Result<Vec<(String, String)>> {
        let config: AgentConfig = private_record(&dir.join("config.json"))?;
        ensure!(
            config.agent == self.origin.agent && config.program == self.provider.path(),
            "platform provider changed"
        );
        self.provider.check()?;
        lockdown::environment(dir, &config, self.route)
    }
    pub(super) fn arguments(&self, args: &[&str]) -> Vec<String> {
        let mut fixed = lockdown::arguments(self.route);
        fixed.extend(args.iter().map(|s| (*s).to_owned()));
        fixed
    }
}
pub(crate) async fn run_platform_agent_driver(
    environment: String,
    driver_id: String,
) -> anyhow::Result<()> {
    ensure!(
        euid() == 1000 && unsafe { libc::getegid() } == 1000,
        "platform ordinary owner required"
    );
    id(&environment)?;
    id(&driver_id)?;
    run_agent_driver_inner(
        AgentDriverArgs {
            environment: environment.clone(),
            driver_id,
            registry_root: None,
            guest_root: Some(Path::new(STATE).join(environment)),
        },
        true,
    )
    .await
    .map_err(|_| anyhow::anyhow!("platform agent driver refused"))
}
pub(crate) async fn run_platform_agent_peer(
    arguments: Vec<std::ffi::OsString>,
) -> anyhow::Result<()> {
    use clap::Parser;
    #[derive(Parser)]
    struct Args {
        #[command(flatten)]
        peer: guest_peer::AgentPeerArgs,
    }
    let args = Args::try_parse_from(
        std::iter::once(std::ffi::OsString::from("__platform-agent-peer")).chain(arguments),
    )
    .map_err(|_| anyhow::anyhow!("invalid platform peer arguments"))?
    .peer;
    ensure!(
        euid() == 1000
            && unsafe { libc::getegid() } == 1000
            && !args.host_member_custody
            && args.guest_root == Path::new(STATE).join(&args.environment),
        "platform peer root differs"
    );
    let environment = DriverEnvironment::Guest {
        id: args.environment.clone(),
        root: args.guest_root.clone(),
    };
    let context = DriverContext::admit(&environment, &args.driver_id)?;
    let dir = driver_dir(&environment, &args.driver_id)?;
    let config: AgentConfig = private_record(&dir.join("config.json"))?;
    let binding: AgentBinding = private_record(&dir.join("binding.json"))?;
    ensure!(
        binding.session_id == args.session_id && args.program == context.provider.path(),
        "platform peer binding differs"
    );
    // Claude arguments name its saved conversation, which the driver keeps in
    // its state record; Codex and Antigravity ACP negotiate resume over RPC.
    let state: Option<DriverState> = match config.agent {
        AgentKind::Codex | AgentKind::Agy | AgentKind::Pi => None,
        AgentKind::Claude => Some(private_record(&dir.join("state.json"))?),
        AgentKind::Noel => anyhow::bail!("{NOEL_HOST_ONLY}"),
    };
    check_peer_arguments(&config, context.route, state.as_ref(), &args.arguments)?;
    let locked = context.lockdown(&dir)?;
    guest_peer::run_platform_peer(args, locked)
        .await
        .map_err(|_| anyhow::anyhow!("platform peer refused"))
}
/// The only provider arguments a hosted guardian starts: the login lockdown
/// of this driver's route, then exactly what its driver builds for a Sandbox
/// placement, and nothing more. A caller cannot add, drop or change one, so
/// it cannot widen the permission mode or drop the lockdown.
fn check_peer_arguments(
    config: &AgentConfig,
    route: Route,
    state: Option<&DriverState>,
    arguments: &[String],
) -> anyhow::Result<()> {
    let prefix = lockdown::arguments(route);
    ensure!(
        arguments.starts_with(&prefix),
        "platform peer lockdown arguments differ"
    );
    let native = &arguments[prefix.len()..];
    match config.agent {
        AgentKind::Codex => ensure!(
            native == codex_app_server_arguments(&config.working_dir).as_slice(),
            "platform Codex peer differs"
        ),
        AgentKind::Noel => anyhow::bail!("{NOEL_HOST_ONLY}"),
        AgentKind::Claude => {
            let state = state.context("platform Claude native thread missing")?;
            let session = state
                .native_thread_id
                .as_deref()
                .context("platform Claude native thread missing")?;
            id(session)?;
            // A hosted Sandbox is a Sandbox placement: bypass mode included.
            ensure!(
                native == claude_arguments(config, true, state.native_thread_established, session),
                "platform Claude peer differs"
            );
        }
        AgentKind::Agy => {
            // A hosted Sandbox is a Sandbox placement: auto-approve tools included.
            ensure!(native == agy_arguments(true), "platform Agy peer differs");
        }
        AgentKind::Pi => {
            ensure!(native == pi_arguments(config), "platform Pi peer differs");
        }
    }
    Ok(())
}
fn handle_fixed(environment: &DriverEnvironment, request: Envelope) -> anyhow::Result<Value> {
    validate_envelope(environment.id(), &request)?;
    if matches!(request.request, Request::Prepare { .. }) {
        return prepare(environment, request);
    }
    let dir = driver_dir(environment, &request.origin.driver_id)?;
    let pin = DirectoryPin::open(&dir)?;
    check_markers(&dir, &request)?;
    let config: AgentConfig = private_record(&dir.join("config.json"))?;
    config.validate(environment.id(), &request.origin.driver_id)?;
    let binding: AgentBinding = private_record(&dir.join("binding.json"))?;
    ensure!(
        config.agent == request.origin.agent
            && binding.driver_id == request.origin.driver_id
            && binding.session_id == request.session_id,
        "platform driver differs"
    );
    optional_private(&dir.join("state.json"))?;
    strict_peer_files(&dir)?;
    let expected_driver = &request.origin.driver_id;
    let expected_session = &request.session_id;
    if let Request::Adopt {
        origin,
        route,
        program,
        commit,
    } = &request.request
    {
        let value = adopt(
            environment,
            &dir,
            &request,
            origin,
            *route,
            program,
            *commit,
        )?;
        pin.check()?;
        return Ok(value);
    }
    if let Request::Revert { previous } = &request.request {
        let value = revert_adoption(environment, &dir, &request, previous)?;
        pin.check()?;
        return Ok(value);
    }
    let native = match &request.request {
        Request::Prepare { .. } | Request::Adopt { .. } | Request::Revert { .. } => {
            unreachable!()
        }
        Request::Queue {
            driver_id,
            session_id,
            message_id,
            action,
            text,
            attachments,
            reply_to,
            expected_turn_id,
            expected_active_message_id,
        } => {
            ensure!(
                driver_id == expected_driver && session_id == expected_session,
                "platform driver differs"
            );
            id(message_id)?;
            if matches!(action, MessageAction::Steer | MessageAction::Interrupt) {
                let state: DriverState = private_record(&dir.join("state.json"))?;
                ensure!(
                    state.active_message_id == *expected_active_message_id
                        && state.active_message_id.is_some()
                        && state.current_turn_id == *expected_turn_id,
                    "platform active turn changed"
                );
            }
            // Native intake takes an explicit turn only for a steer, as
            // `cw steer --turn-id` does; an interrupt targets the active turn
            // checked above and carries it on its record below (#2787).
            native::ControlRequest::Queue {
                driver_id: driver_id.clone(),
                session_id: session_id.clone(),
                message_id: message_id.clone(),
                action: *action,
                text: text.clone(),
                attachments: attachments.clone(),
                reply_to: reply_to.clone(),
                turn_id: matches!(action, MessageAction::Steer)
                    .then(|| expected_turn_id.clone())
                    .flatten(),
            }
        }
        Request::MarkDelivery {
            driver_id,
            session_id,
            message_id,
            outcome,
        } => {
            ensure!(
                driver_id == expected_driver && session_id == expected_session,
                "platform driver differs"
            );
            id(message_id)?;
            let record: MessageRecord = private_record(&message_path(&dir, message_id))?;
            ensure!(
                record.platform_launch_generation == Some(request.launch_generation)
                    && record.member_launch_generation.is_none(),
                "platform message generation differs"
            );
            native::ControlRequest::MarkDelivery {
                driver_id: driver_id.clone(),
                session_id: session_id.clone(),
                message_id: message_id.clone(),
                outcome: *outcome,
                error: (!matches!(outcome, native::DeliveryOutcome::Written))
                    .then(|| "platform pipe acknowledgement uncertain".into()),
            }
        }
        Request::AdvanceGeneration {
            expected_generation,
            expected_peer,
        } => {
            ensure!(
                *expected_generation == request.launch_generation,
                "platform generation differs"
            );
            return generation_control(
                &dir,
                environment.id(),
                expected_driver,
                expected_session,
                request.launch_generation,
                expected_peer,
                true,
            );
        }
        Request::ConfirmCleanGeneration { expected_peer } => {
            return generation_control(
                &dir,
                environment.id(),
                expected_driver,
                expected_session,
                request.launch_generation,
                expected_peer,
                false,
            );
        }
        Request::Status {
            driver_id,
            session_id,
            limit,
        } => {
            ensure!(
                driver_id == expected_driver
                    && session_id == expected_session
                    && *limit <= INBOX_LIMIT,
                "invalid platform read"
            );
            native::ControlRequest::Status {
                driver_id: driver_id.clone(),
                session_id: session_id.clone(),
                limit: *limit,
            }
        }
        Request::GetMessage {
            driver_id,
            message_id,
        } => {
            ensure!(driver_id == expected_driver, "platform driver differs");
            id(message_id)?;
            let record: MessageRecord = private_record(&message_path(&dir, message_id))?;
            ensure!(
                record.target_session_id == request.session_id,
                "platform message belongs to another session"
            );
            ensure!(
                record.platform_launch_generation == Some(request.launch_generation)
                    && record.member_launch_generation.is_none(),
                "platform message generation differs"
            );
            native::ControlRequest::GetMessage {
                driver_id: driver_id.clone(),
                message_id: message_id.clone(),
            }
        }
        Request::PeerStatus {
            driver_id,
            session_id,
        }
        | Request::GenerationStatus {
            driver_id,
            session_id,
        } => {
            ensure!(
                driver_id == expected_driver && session_id == expected_session,
                "platform driver differs"
            );
            native::ControlRequest::PeerStatus {
                driver_id: driver_id.clone(),
                session_id: session_id.clone(),
            }
        }
        Request::Shutdown {
            driver_id,
            session_id,
            operation_id,
            peer,
        } => {
            id(operation_id)?;
            ensure!(
                driver_id == expected_driver && session_id == expected_session,
                "platform driver differs"
            );
            native::ControlRequest::Shutdown {
                driver_id: driver_id.clone(),
                session_id: session_id.clone(),
                operation_id: operation_id.clone(),
                peer: peer.clone(),
            }
        }
    };
    // All native launch/delivery/lookup operations are absent from this enum.
    // A resolution call would be a programming error; never PATH-fallback here.
    let mut value = native::handle_platform(environment, native, &|_| {
        anyhow::bail!("platform record helper cannot resolve a provider")
    })?;
    if matches!(request.request, Request::GenerationStatus { .. }) {
        let g: Generation = private_record(&dir.join(GENERATION))?;
        value["launch_generation"] = json!(g.generation);
    }
    if let Request::Queue {
        message_id,
        action,
        expected_turn_id,
        expected_active_message_id,
        ..
    } = &request.request
    {
        let saved = update_message(&dir, message_id, |r| {
            r.platform_launch_generation = Some(request.launch_generation);
            if expected_active_message_id.is_some() {
                r.expected_active_message_id = expected_active_message_id.clone();
            }
            if matches!(action, MessageAction::Interrupt) {
                r.expected_turn_id = expected_turn_id.clone();
            }
        })?;
        value["record"] = json!(saved);
    }
    // Validate all emitted message custody before returning bytes. A running
    // driver's later update is legal; compare immutable markers/generation,
    // not a mutable driver's timestamp snapshot.
    if let Some(records) = value["messages"].as_array() {
        ensure!(
            records.len() <= INBOX_LIMIT,
            "platform inbox bound exceeded"
        );
        let mut admitted = Vec::new();
        for record in records {
            let message = record["id"].as_str().context("invalid message identity")?;
            id(message)?;
            let saved: MessageRecord = private_record(&message_path(&dir, message))?;
            ensure!(
                saved.target_session_id == request.session_id,
                "platform message belongs to another session"
            );
            ensure!(
                saved.platform_launch_generation.is_some_and(|g| g > 0)
                    && saved.member_launch_generation.is_none(),
                "missing platform message generation"
            );
            if saved.platform_launch_generation == Some(request.launch_generation) {
                admitted.push(record.clone());
            }
        }
        value["messages"] = json!(admitted);
    }
    strict_peer_files(&dir)?;
    check_markers(&dir, &request)?;
    pin.check()?;
    Ok(value)
}
/// Continue in this Pod a conversation whose markers name an earlier one
/// (#2705). The daemon calls this only for a Pod the control plane proved
/// absent, so no process of that Pod can still run: there is no per-boot
/// custody check, since runc Pods on one node share a boot ID. Everything is
/// checked first; with `commit` the driver's config names the current
/// provider, the predecessor's custody pointer is retired, and the origin
/// and then the generation move to this Pod. The driver then starts as a
/// Restart's does.
fn adopt(
    environment: &DriverEnvironment,
    dir: &Path,
    request: &Envelope,
    origin: &Origin,
    route: Route,
    program: &Path,
    commit: bool,
) -> anyhow::Result<Value> {
    let previous = &request.origin;
    validate_origin(environment.id(), &request.session_id, origin)?;
    ensure!(
        origin.environment_id == previous.environment_id
            && origin.org_id == previous.org_id
            && origin.driver_id == previous.driver_id
            && origin.agent == previous.agent
            && origin.pod_uid != previous.pod_uid
            && origin.parent_generation.is_none()
            && previous.parent_generation.is_none(),
        "platform resume differs"
    );
    ensure!(
        route.agent() == agent(origin.agent),
        "platform route serves another agent"
    );
    // A plain refusal the user can act on names its closed reason when only
    // checking, and nothing has changed. The commit checks the same again;
    // a change in between is an error, never a refusal (#2705).
    let refuse = |reason: &'static str, message: &'static str| -> anyhow::Result<Value> {
        ensure!(!commit, "{message}");
        Ok(json!({ "refused": reason }))
    };
    let _control = StateLock::acquire(&dir.join("control.lock"))?;
    let Some(_driver) = StateLock::try_acquire(&dir.join("driver.lock"))? else {
        return refuse("resume-driver-alive", "a platform driver is still alive");
    };
    let old: Generation = private_record(&dir.join(GENERATION))?;
    ensure!(
        old.version == 1
            && old.driver_id == previous.driver_id
            && old.session_id == request.session_id
            && old.generation == request.launch_generation,
        "platform generation CAS refused"
    );
    let config: AgentConfig = private_record(&dir.join("config.json"))?;
    config.validate(environment.id(), &previous.driver_id)?;
    if !fs::metadata(&config.working_dir).is_ok_and(|m| m.is_dir()) {
        return refuse(
            "resume-working-directory-missing",
            "platform working directory is gone",
        );
    }
    // The saved transcript belongs to one credential identity: a changed
    // route is the owner's decision, so the conversation ends instead.
    if lockdown::check(dir, &config)? != route {
        return refuse(
            "resume-credential-changed",
            "the agent's credential changed; start a new conversation",
        );
    }
    let Ok(provider) =
        codewire_daemon::platform_managed::ProviderPin::reopen(program, &origin.provider)
    else {
        return refuse(
            "resume-provider-not-admitted",
            "this agent's provider is not admitted here",
        );
    };
    if !commit {
        return Ok(json!({"launch_generation": request.launch_generation}));
    }
    let next = commit_adoption(dir, previous, origin, old, config, provider.path())?;
    provider.check()?;
    Ok(json!({"launch_generation": next}))
}
/// The file effects of a checked `adopt`, under its locks: the config names
/// `program`, the predecessor's custody pointer is retired, then the origin
/// and the generation move to this Pod.
fn commit_adoption(
    dir: &Path,
    previous: &Origin,
    origin: &Origin,
    old: Generation,
    mut config: AgentConfig,
    program: &Path,
) -> anyhow::Result<u64> {
    let next = old
        .generation
        .checked_add(1)
        .context("platform generation exhausted")?;
    // The program is the admitted pin's own path, as `prepare` records it.
    if config.program != program {
        config.program = program.to_owned();
        write_private_json(&dir.join("config.json"), &config)?;
    }
    match fs::remove_file(dir.join("peer-current.json")) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => fs::File::open(dir)?.sync_all()?,
    }
    write_private_json(&dir.join(ORIGIN), origin)?;
    write_private_json(
        &dir.join(GENERATION),
        &Generation {
            generation: next,
            resumed_from_pod_uid: Some(previous.pod_uid.clone()),
            ..old
        },
    )?;
    Ok(next)
}
/// Undo the adoption of `previous`'s conversation when its agent never
/// started in this Pod: the environment projection was refused before the
/// launcher ran it (#2769). The markers must name this Pod at exactly the
/// generation the adoption moved to, marked resumed from `previous`; no
/// driver may hold the lock and none may have taken custody here. The
/// generation moves back first, then the origin. Every partial state is
/// still refused by the adopt check and the driver fence, and a later adopt
/// rewrites the config's program, so it is left as the commit wrote it.
fn revert_adoption(
    environment: &DriverEnvironment,
    dir: &Path,
    request: &Envelope,
    previous: &Origin,
) -> anyhow::Result<Value> {
    let current = &request.origin;
    validate_origin(environment.id(), &request.session_id, previous)?;
    ensure!(
        previous.environment_id == current.environment_id
            && previous.org_id == current.org_id
            && previous.driver_id == current.driver_id
            && previous.agent == current.agent
            && previous.pod_uid != current.pod_uid
            && previous.parent_generation.is_none()
            && current.parent_generation.is_none(),
        "platform resume differs"
    );
    let back = request
        .launch_generation
        .checked_sub(1)
        .filter(|generation| *generation > 0)
        .context("platform generation CAS refused")?;
    let _control = StateLock::acquire(&dir.join("control.lock"))?;
    let _driver = StateLock::try_acquire(&dir.join("driver.lock"))?
        .context("a platform driver is still alive")?;
    let old: Generation = private_record(&dir.join(GENERATION))?;
    ensure!(
        old.version == 1
            && old.driver_id == current.driver_id
            && old.session_id == request.session_id
            && old.generation == request.launch_generation
            && old.resumed_from_pod_uid.as_deref() == Some(previous.pod_uid.as_str()),
        "platform generation CAS refused"
    );
    // A driver that started here took custody; its outcome is not undone.
    ensure!(
        optional_private(&dir.join("peer-current.json"))?.is_none(),
        "a platform driver started in this Pod"
    );
    write_private_json(
        &dir.join(GENERATION),
        &Generation {
            generation: back,
            resumed_from_pod_uid: None,
            ..old
        },
    )?;
    write_private_json(&dir.join(ORIGIN), previous)?;
    Ok(json!({"launch_generation": back}))
}
/// Whether this driver's current generation continues an earlier Pod's
/// conversation, whose guardian custody ended with that Pod.
pub(super) fn resumed(environment: &DriverEnvironment, driver: &str) -> anyhow::Result<bool> {
    if marker(environment, driver)?.is_none() {
        return Ok(false);
    }
    let g: Generation = private_record(&agents_root(environment).join(driver).join(GENERATION))?;
    Ok(g.resumed_from_pod_uid.is_some())
}
fn generation_control(
    dir: &Path,
    environment: &str,
    driver: &str,
    session: &str,
    generation: u64,
    expected_peer: &guest_peer::PeerIdentity,
    advance: bool,
) -> anyhow::Result<Value> {
    let pin = DirectoryPin::open(dir)?;
    let _control = StateLock::acquire(&dir.join("control.lock"))?;
    let _driver = StateLock::try_acquire(&dir.join("driver.lock"))?
        .context("old platform driver is still alive")?;
    let old: Generation = private_record(&dir.join(GENERATION))?;
    ensure!(
        old.version == 1
            && old.driver_id == driver
            && old.session_id == session
            && old.generation == generation,
        "platform generation CAS refused"
    );
    let peer = guest_peer::require_clean_previous(dir, environment, driver, session)?
        .context("original platform guardian cleanup unknown")?;
    let state: DriverState = private_record(&dir.join("state.json"))?;
    ensure!(
        peer.identity == *expected_peer
            && state.phase == DriverPhase::Stopped
            && state.started_at == expected_peer.driver_started_at
            && state.active_message_id.is_none()
            && state.current_turn_id.is_none(),
        "original platform peer or active turn changed"
    );
    let selected = if advance {
        generation
            .checked_add(1)
            .context("platform generation exhausted")?
    } else {
        generation
    };
    if advance {
        write_private_json(
            &dir.join(GENERATION),
            &Generation {
                generation: selected,
                resumed_from_pod_uid: None,
                ..old
            },
        )?;
    }
    pin.check()?;
    Ok(json!({"launch_generation":selected,"peer":peer}))
}
fn parse_envelope(input: impl std::io::Read) -> anyhow::Result<Envelope> {
    let mut bytes = Vec::new();
    input.take(REQUEST_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= REQUEST_BYTES,
        "platform request too large"
    );
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid platform request"))
}
pub(crate) async fn run_platform_agent_control(environment: String) -> anyhow::Result<()> {
    let outcome = (|| {
        ensure!(
            euid() == 1000 && unsafe { libc::getegid() } == 1000,
            "platform ordinary owner required"
        );
        id(&environment)?;
        let root = Path::new(STATE).join(&environment);
        let environment = DriverEnvironment::Guest {
            id: environment,
            root,
        };
        let request = parse_envelope(std::io::stdin().lock())?;
        let value = handle_fixed(&environment, request)?;
        let mut bytes = serde_json::to_vec(&value)?;
        bytes.push(b'\n');
        ensure!(bytes.len() <= RESPONSE_BYTES, "platform response too large");
        let mut out = std::io::stdout().lock();
        out.write_all(&bytes)?;
        out.flush()?;
        Ok(())
    })();
    // An outer CLI must not format request values, paths or provider outputs.
    outcome.map_err(|_: anyhow::Error| anyhow::anyhow!("platform record helper refused"))
}

#[cfg(test)]
#[path = "platform_control_tests.rs"]
mod tests;
