//! The bound hosted daemon's start: bind, install the binding, then serve.

use anyhow::Context as _;

#[cfg(target_os = "linux")]
use crate::{hosted_access, hosted_egress};
use crate::{hosted_binding, serve_hosted_daemon};

/// Identity-free Pod (Program #2238 B2): mark local readiness, bind, install
/// the bound credential, then prepare Codex's home and listen.
///
/// Nothing listens before an accepted binding: no TCP listener (the daemon's
/// 7777, SSH's 2222, the bridge's loopback 38081) and no UDP socket (the
/// tailnet's 31000). SSH on 2222 has `none` auth, so its NetworkPolicy is its
/// only authorization. The warm-pool template's NetworkPolicy admits
/// orchestration's identity to unbound members on TCP 7777 and 2222 from
/// birth (#3626). A listener there before the bind would hand a shell to
/// anyone holding that identity. `hosted_binding`'s `nothing_listens` tests
/// pin this.
pub(crate) async fn run_bound_hosted_daemon(
    config: codewire_daemon::WorkspaceBindingConfig,
) -> anyhow::Result<()> {
    run_bound_hosted_daemon_with(
        config,
        codewire_daemon::hosted_state::HostedStatePaths::default(),
        hosted_binding::BindTiming::default(),
    )
    .await
}

/// [`run_bound_hosted_daemon`] with its state paths and binding pacing given,
/// so a test runs it unprivileged and fast. Production passes the defaults.
pub(crate) async fn run_bound_hosted_daemon_with(
    config: codewire_daemon::WorkspaceBindingConfig,
    paths: codewire_daemon::hosted_state::HostedStatePaths,
    timing: hosted_binding::BindTiming,
) -> anyhow::Result<()> {
    // Detect an in-place daemon restart inside an already-bound Pod before
    // binding installs or refreshes the credential file (#6096).
    let daemon_restarted = paths.has_installed_binding();
    paths
        .mark_ready()
        .context("write hosted daemon readiness marker")?;
    // A confidential workspace (B2c) trusts only its measured roots for the
    // binding listener, never the host-supplied mounted ones.
    let roots = match config.measured() {
        Some(measured) => hosted_binding::BindingRoots::Measured(measured.binding_roots_pem()),
        None => hosted_binding::BindingRoots::Mounted(config.tls_roots_file()),
    };
    tracing::info!(
        measured = config.measured().is_some(),
        "hosted environment daemon waiting for its workspace binding"
    );
    // A broker-mode Pod's default route is its egress TUN (#4000): it reaches
    // the binding and its other platform peers at their configured addresses
    // by the Pod interface, and serves nothing until its first egress
    // self-check has passed.
    #[cfg(target_os = "linux")]
    if config.broker().is_some() {
        hosted_egress::prove_pod_interface()?;
    }
    // A standard Pod's guest carries the daemon's egress (#5602): its
    // platform dials keep broker mode's literal routes, with no egress loop.
    #[cfg(target_os = "linux")]
    let carried = hosted_egress::guest_carried(config.broker().is_some())?;
    // A gvisor Pod's pinned `egress-tunnel` native sidecar owns `cwegress0`
    // and the egress JWT (#6935); `workspace` keeps broker platform dials via
    // `eth0` and trusts the sidecar's read-only trust files.
    #[cfg(target_os = "linux")]
    let sidecar_egress = hosted_egress::sidecar_egress(config.broker().is_some(), carried)?;
    // Either way it carries the daemon, which only a standard guest's can
    // suspend (#5529).
    #[cfg(target_os = "linux")]
    let standard_guest = hosted_egress::standard_guest()?;
    #[cfg(target_os = "linux")]
    let egress = config
        .broker()
        .map(|broker| {
            hosted_egress::EgressSettings::from_broker(broker, config.pod_uid(), |name| {
                std::env::var(name).ok()
            })
        })
        .transpose()?;
    // What the tailnet refuses in broker mode, reported by GetHealth.
    #[cfg(target_os = "linux")]
    let refusal = config
        .broker()
        .map(|_| codewire_daemon::platform_refusal::PlatformRefusal::default());
    // The relay's certificate may chain to the deployment's own authority,
    // mounted with the coordinator's; a confidential workspace trusts the
    // WebPKI roots only.
    #[cfg(target_os = "linux")]
    let derp_extra_roots = hosted_egress::derp_extra_roots(
        config.broker().is_some(),
        config.measured().is_some(),
        std::path::Path::new(codewire_daemon_proto::COORDINATOR_EXTRA_ROOTS_MOUNT_PATH),
        "ca.crt",
    )
    .context("read the deployment's extra roots for its DERP relay")?;
    #[cfg(target_os = "linux")]
    let platform = config
        .broker()
        .zip(refusal.clone())
        .map(|(broker, refusal)| {
            hosted_egress::daemon_platform(broker, refusal, derp_extra_roots.clone())
        });
    #[cfg(target_os = "linux")]
    let route = egress
        .as_ref()
        .map(hosted_egress::EgressSettings::binding_route);
    #[cfg(not(target_os = "linux"))]
    let route = None;
    let client = std::sync::Arc::new(
        hosted_binding::BindingClient::routed(
            config.binding_url(),
            roots,
            config.token_path(),
            timing,
            route,
        )
        .context("configure workspace binding client")?,
    );
    client.set_daemon_restarted(daemon_restarted);
    // Only the Linux access server distinguishes a measured daemon.
    #[cfg(target_os = "linux")]
    let measured = config.measured().is_some();
    #[cfg(target_os = "linux")]
    let inline_binding_pubkey = std::env::var(codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    #[cfg(target_os = "linux")]
    let preboot_standby = std::env::var(codewire_daemon_proto::PREBOOT_STANDBY_ENV)
        .ok()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    #[cfg(target_os = "linux")]
    let allow_inline_activation =
        allow_inline_egress_activation(measured, inline_binding_pubkey.as_deref());
    #[cfg(target_os = "linux")]
    let (egress_activation_tx, egress_activation_rx) =
        tokio::sync::watch::channel(hosted_egress::EgressActivation::Pending);
    #[cfg(target_os = "linux")]
    let egress_self_check_passed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Start the egress check / stream alongside workspace binding so the 2 s
    // silent-UDP self-check overlaps readiness and binding on cold creates and
    // finishes before claim on warm-pool members (#6200, #5602). A failing
    // check exits while unbound, and `serve_after` never starts serving until
    // it passes. Once an unbound `standard` warm-pool guest finishes its check
    // and stays unbound past `WARM_IDLE_PAUSE_GRACE`, it drops the idle bind
    // poll and asks `pod-runtime` to pause until claimed.
    #[cfg(target_os = "linux")]
    let (check, pause_unbound) = {
        let client = client.clone();
        let health = refusal.as_ref().map(|refusal| refusal.egress());
        let prewarm_config =
            (standard_guest && prewarm_browser_enabled()).then(|| config.prewarm_config());
        let self_check_passed = std::sync::Arc::clone(&egress_self_check_passed);
        let check = async move {
            let egress_check = async {
                if carried {
                    let dns = std::env::var(codewire_daemon_proto::CLUSTER_DNS_IP_ENV).ok();
                    let passed = hosted_egress::guest_carried_self_check(
                        dns.and_then(|dns| dns.trim().parse().ok()),
                    )
                    .await?;
                    // Its host key carries the result, which orchestration checks.
                    client.set_guest_carried_self_check(passed);
                    Ok(None)
                } else if sidecar_egress {
                    Ok(None)
                } else if let Some(egress) = egress {
                    let (trust, handle) = hosted_egress::start_with_inline_activation(
                        egress,
                        health.unwrap_or_default(),
                        allow_inline_activation,
                        egress_activation_rx,
                        self_check_passed,
                    )
                    .await?;
                    Ok(Some((trust, handle)))
                } else {
                    Ok(None)
                }
            };
            let (egress_result, prewarmed_browser) =
                tokio::join!(egress_check, prewarm_browser_if_configured(prewarm_config),);
            match egress_result {
                Ok(egress_started) => Ok((egress_started, prewarmed_browser)),
                Err(error) => {
                    if let Some(browser) = prewarmed_browser {
                        browser.shutdown().await;
                    }
                    Err(error)
                }
            }
        };
        let pause_unbound: Option<UnboundPauseFn> =
            standard_guest.then_some(crate::hosted_suspend::pause_while_unbound);
        (check, pause_unbound)
    };
    #[cfg(not(target_os = "linux"))]
    let (check, pause_unbound, standard_guest) = (
        std::future::ready(anyhow::Ok(((), None::<codewire_daemon::PrewarmedBrowser>))),
        None::<UnboundPauseFn>,
        false,
    );
    #[cfg(target_os = "linux")]
    let (inline_result, check) = {
        let fallback_tx = egress_activation_tx.clone();
        // Only bind `inline-bind.sock` on pre-booted non-confidential standbys
        // carrying an immutable Ed25519 inline-binding pubkey so cold-boot
        // unbound daemons hold zero listening sockets before binding. Kept
        // bound across `bind_with_check_and_pause` so paused warm standbys and
        // post-systemd golden snapshots accept guest PID 1's push immediately on
        // wake without `ECONNREFUSED` or `inline-bind-ack.json` polling.
        let inline_socket = (!measured && preboot_standby && inline_binding_pubkey.is_some())
            .then(|| hosted_binding::InlineBindSocket::bind(&paths.state_directory))
            .flatten();
        // Keep a lazily generated `PendingHostKey` alive across
        // `bind_with_check_and_pause` idle-pause / resume retries: if
        // `WARM_IDLE_PAUSE_GRACE` or `WARM_RESUME_BIND_GRACE` drops an
        // in-flight `BindWorkspace` RPC after orchestration already recorded
        // its write-once SSH host key for this Pod, the resumed `BindWorkspace`
        // attempt must present and adopt the exact same key instead of
        // generating a conflicting replacement.
        let pending_bind_host_key = std::sync::Mutex::new(
            None::<std::sync::Arc<codewire_workspace_access::daemon_access::PendingHostKey>>,
        );
        let bound_and_check = bind_with_check_and_pause(
            || {
                let fallback_tx = fallback_tx.clone();
                let pending_bind_host_key = &pending_bind_host_key;
                hosted_binding::bind_until_accepted_with_inline(
                    &client,
                    &config,
                    inline_binding_pubkey.as_deref(),
                    preboot_standby,
                    inline_socket.as_ref(),
                    || prepare_bind_host_key(&paths, &client, pending_bind_host_key),
                    move || {
                        let _ = fallback_tx.send(hosted_egress::EgressActivation::Fallback);
                    },
                )
            },
            check,
            WARM_IDLE_PAUSE_GRACE,
            WARM_RESUME_BIND_GRACE,
            pause_unbound,
        )
        .await?;
        drop(pending_bind_host_key);
        drop(inline_socket);
        bound_and_check
    };
    #[cfg(not(target_os = "linux"))]
    let (bound, check, inline_bound) = {
        let (bound, check) = bind_with_check_and_pause(
            || hosted_binding::bind_until_accepted(&client, &config),
            check,
            WARM_IDLE_PAUSE_GRACE,
            WARM_RESUME_BIND_GRACE,
            pause_unbound,
        )
        .await?;
        (bound, check, false)
    };
    #[cfg(target_os = "linux")]
    let (config, bound, inline_bound, bind_host_key, inline_ack_stream) = {
        let mut cfg = config;
        if let Some(adopted_uid) = inline_result.adopted_pod_uid {
            cfg = cfg
                .for_restored_pod(adopted_uid, None)
                .context("adopt verified inline binding pod_uid")?;
        }
        (
            cfg,
            inline_result.bound,
            inline_result.from_inline,
            inline_result.bind_host_key,
            inline_result.ack_stream,
        )
    };
    install_bound_state(&paths, &bound.binding, !standard_guest)
        .context("install hosted daemon binding")?;
    #[cfg(target_os = "linux")]
    let (recorded_host_key, inline_ack_host_key) = if inline_bound {
        let adopted_key = adopt_inline_bind_host_key(&paths, &bound, bind_host_key);
        if let Ok(pod_uid_uuid) = uuid::Uuid::parse_str(config.pod_uid()) {
            let _ = egress_activation_tx.send(hosted_egress::EgressActivation::Inline(
                hosted_egress::InlineEgressActivation {
                    pod_uid: pod_uid_uuid,
                    skip_handshake_gate: !bound.binding.interception(),
                },
            ));
        } else {
            let _ = egress_activation_tx.send(hosted_egress::EgressActivation::Fallback);
        }
        // On pre-booted standbys, guest PID 1 returns `host_public_key_openssh`
        // in `TokensAck` so orchestration records it in TX1; on cold/golden
        // boots, `hosted_access` records it asynchronously once serving starts.
        let recorded = if preboot_standby {
            adopted_key.clone()
        } else {
            None
        };
        (recorded, adopted_key)
    } else {
        let _ = egress_activation_tx.send(hosted_egress::EgressActivation::Fallback);
        (keep_bind_host_key(&paths, &bound, bind_host_key), None)
    };
    if config.measured().is_some() {
        submit_confidential_attestation_if_present(&client).await;
    }
    // The binding was accepted for exactly this Pod.
    let pod_uid = config.pod_uid().to_owned();
    #[cfg(target_os = "linux")]
    let binding_config = config.clone();
    let daemon_config = config.into_config(&bound.binding);
    #[cfg(target_os = "linux")]
    hosted_egress::refuse_carried_interception(carried, daemon_config.interception.is_some())?;
    #[cfg(target_os = "linux")]
    codewire_daemon::login_cleanup::clear_logins_for_bound_environment(
        &daemon_config,
        bound.binding.environment_id(),
    );
    // The saved project defaults and Git author (#3684), before the access
    // task can record the host key: orchestration's access proof therefore
    // comes after this write. No defaults, as from an older server, reports
    // nothing, and setup writes them itself.
    let defaults = apply_defaults(&daemon_config, &bound).await;
    #[allow(unused_mut)]
    let mut pending_inline_ack: Option<Box<dyn FnOnce() + Send>> = None;
    #[cfg(target_os = "linux")]
    if inline_bound {
        let self_check_ok = egress_self_check_passed.load(std::sync::atomic::Ordering::Acquire);
        let defaults_generation = defaults
            .as_ref()
            .and_then(codewire_daemon::workspace_defaults::DefaultsOutcome::healthy_generation);
        // Intercepted sandboxes must never claim daemon readiness in TokensAck
        // before `check.finish()` receives and installs the per-Pod interception
        // CA from `cw-egress` (`EgressService::Admit`). Non-intercepted
        // sandboxes (both pre-booted standbys and inline-bound ColdBoot) defer
        // writing `inline-bind-ack.json` until `check.finish()`, trust
        // installation, and TCP listener bind have actually succeeded, then
        // observe the post-`check.finish()` self-check status.
        if should_defer_inline_bind_ack(
            bound.binding.interception(),
            allow_inline_activation,
            self_check_ok,
        ) {
            let ack_paths = paths.clone();
            let ack_env_id = bound.binding.environment_id().to_string();
            let ack_pod_uid = pod_uid.clone();
            let ack_generation = bound.binding.operation_generation();
            let ack_host_key = inline_ack_host_key.clone();
            let ack_stream = inline_ack_stream;
            let ack_self_check = std::sync::Arc::clone(&egress_self_check_passed);
            pending_inline_ack = Some(Box::new(move || {
                let checked = ack_self_check.load(std::sync::atomic::Ordering::Acquire);
                write_inline_bind_ack(
                    &ack_paths,
                    &ack_env_id,
                    &ack_pod_uid,
                    ack_generation,
                    ack_host_key.as_deref(),
                    checked,
                    defaults_generation,
                    checked,
                    ack_stream,
                );
            }));
        } else {
            write_inline_bind_ack(
                &paths,
                &bound.binding.environment_id().to_string(),
                &pod_uid,
                bound.binding.operation_generation(),
                inline_ack_host_key.as_deref(),
                self_check_ok,
                defaults_generation,
                false,
                inline_ack_stream,
            );
        }
    }
    // Nothing serves until the egress self-check has passed (cw-security,
    // #4000, #5602): `serve_after` never creates or polls the serving future
    // after a failed check, so nothing listens and no host key is recorded.
    serve_after(check.finish(), |(egress_started, prewarmed_browser)| {
        #[cfg(target_os = "linux")]
        let (trust, egress_handle) = match egress_started {
            Some((trust, handle)) => (Some(trust), Some(handle)),
            None => (None, None),
        };
        #[cfg(not(target_os = "linux"))]
        let _ = &egress_started;
        serve_bound(BoundServe {
            #[cfg(target_os = "linux")]
            trust,
            #[cfg(target_os = "linux")]
            sidecar_egress,
            #[cfg(target_os = "linux")]
            egress_handle,
            #[cfg(target_os = "linux")]
            refusal,
            #[cfg(target_os = "linux")]
            measured,
            #[cfg(target_os = "linux")]
            carried,
            #[cfg(target_os = "linux")]
            derp_extra_roots,
            #[cfg(target_os = "linux")]
            platform,
            #[cfg(target_os = "linux")]
            standard_guest,
            #[cfg(target_os = "linux")]
            binding_config,
            #[cfg(target_os = "linux")]
            timing,
            #[cfg(target_os = "linux")]
            recorded_host_key,
            inline_bound,
            pending_inline_ack,
            paths,
            bound,
            daemon_config,
            client,
            pod_uid,
            defaults,
            prewarmed_browser,
        })
    })
    .await
}

/// Whether inline-binding egress activation is permitted for this daemon boot.
/// Enabled on both pre-booted standbys and non-confidential ColdBoot when an
/// immutable Ed25519 inline-binding pubkey is present; strictly disabled for
/// confidential SEV-SNP (`measured == true`) boots.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn allow_inline_egress_activation(
    measured: bool,
    inline_binding_pubkey: Option<&str>,
) -> bool {
    !measured && inline_binding_pubkey.is_some_and(|v| !v.trim().is_empty())
}

/// Whether `inline-bind-ack.json` should be deferred until `check.finish()` and
/// TCP listener bind succeed so `TokensAck` reports `daemon_ready = true`.
/// Always `false` for intercepted sandboxes (which must wait for `cw-egress`
/// `Admit` CA delivery before claiming readiness).
#[cfg(any(target_os = "linux", test))]
pub(crate) const fn should_defer_inline_bind_ack(
    interception: bool,
    allow_inline_activation: bool,
    self_check_ok: bool,
) -> bool {
    !interception && (self_check_ok || allow_inline_activation)
}

#[allow(dead_code)]
fn prewarm_browser_enabled() -> bool {
    std::env::var(codewire_daemon_proto::PREWARM_BROWSER_ENV)
        .is_ok_and(|value| value.trim().eq_ignore_ascii_case("true"))
}

#[allow(dead_code)]
async fn prewarm_browser_if_configured(
    prewarm_config: Option<codewire_daemon::Config>,
) -> Option<codewire_daemon::PrewarmedBrowser> {
    let prewarm_config = prewarm_config?;
    for attempt in 1..=2u8 {
        match codewire_daemon::PrewarmedBrowser::start(&prewarm_config).await {
            Ok(browser) => {
                tracing::info!(
                    attempt,
                    "pre-warmed headless Chromium before warm-pool pause"
                );
                return Some(browser);
            }
            Err(error) => {
                let retryable = matches!(
                    error.code(),
                    tonic::Code::FailedPrecondition | tonic::Code::DeadlineExceeded
                );
                if attempt == 1 && retryable {
                    tracing::warn!(
                        attempt,
                        code = ?error.code(),
                        message = error.message(),
                        "headless Chromium pre-warm attempt failed; retrying once"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    continue;
                }
                tracing::warn!(
                    attempt,
                    code = ?error.code(),
                    message = error.message(),
                    "headless Chromium pre-warm failed; falling back to on-demand start"
                );
                return None;
            }
        }
    }
    None
}

async fn submit_confidential_attestation_if_present(client: &hosted_binding::BindingClient) {
    use codewire_proto::codewire::internal::v1::{
        RecordConfidentialAttestationRequest, SnpReportMetadata, SnpTcbVersion,
    };

    #[derive(serde::Deserialize)]
    struct WireTcb {
        fmc: Option<u8>,
        bootloader: u8,
        tee: u8,
        snp: u8,
        microcode: u8,
    }

    #[derive(serde::Deserialize)]
    struct WireMetadata {
        report_version: u32,
        vmpl: u32,
        guest_svn: u32,
        sig_algo: u32,
        policy: u64,
        plat_info: u64,
        cpuid_family: Option<u8>,
        cpuid_model: Option<u8>,
        cpuid_stepping: Option<u8>,
        firmware_current: String,
        firmware_committed: String,
        reported_tcb: WireTcb,
        current_tcb: WireTcb,
        committed_tcb: WireTcb,
    }

    #[derive(serde::Deserialize)]
    struct WireReceipt {
        ear_token: String,
        report_metadata: WireMetadata,
    }

    let raw = match std::fs::read(codewire_daemon_proto::CONFIDENTIAL_ATTESTATION_EVIDENCE_FILE) {
        Ok(bytes) => zeroize::Zeroizing::new(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            tracing::warn!(error = %err, "could not read confidential attestation receipt");
            return;
        }
    };
    let parsed: WireReceipt = match serde_json::from_slice(&raw) {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(error = %err, "could not decode confidential attestation receipt");
            return;
        }
    };
    let ear_token = zeroize::Zeroizing::new(parsed.ear_token);
    let to_proto_tcb = |tcb: &WireTcb| SnpTcbVersion {
        fmc: tcb.fmc.map(u32::from),
        bootloader: u32::from(tcb.bootloader),
        tee: u32::from(tcb.tee),
        snp: u32::from(tcb.snp),
        microcode: u32::from(tcb.microcode),
        ..Default::default()
    };
    let meta = parsed.report_metadata;
    let proto_meta = SnpReportMetadata {
        report_version: meta.report_version,
        vmpl: meta.vmpl,
        guest_svn: meta.guest_svn,
        sig_algo: meta.sig_algo,
        policy: meta.policy,
        plat_info: meta.plat_info,
        cpuid_family: meta.cpuid_family.map(u32::from),
        cpuid_model: meta.cpuid_model.map(u32::from),
        cpuid_stepping: meta.cpuid_stepping.map(u32::from),
        firmware_current: meta.firmware_current,
        firmware_committed: meta.firmware_committed,
        reported_tcb: Some(to_proto_tcb(&meta.reported_tcb)).into(),
        current_tcb: Some(to_proto_tcb(&meta.current_tcb)).into(),
        committed_tcb: Some(to_proto_tcb(&meta.committed_tcb)).into(),
        ..Default::default()
    };

    for attempt in 0..3 {
        let req = RecordConfidentialAttestationRequest {
            ear_token: ear_token.as_str().to_owned(),
            report_metadata: Some(proto_meta.clone()).into(),
            ..Default::default()
        };
        match client.record_confidential_attestation(req).await {
            Ok(recorded) => {
                tracing::info!(
                    recorded,
                    "submitted confidential SEV-SNP attestation receipt"
                );
                return;
            }
            Err(hosted_binding::AttemptError::Rejected(
                connectrpc::ErrorCode::Unavailable
                | connectrpc::ErrorCode::DeadlineExceeded
                | connectrpc::ErrorCode::ResourceExhausted,
            )) => {
                if attempt + 1 < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(250 * (attempt + 1))).await;
                } else {
                    tracing::warn!("transient failure submitting confidential attestation receipt");
                }
            }
            Err(error) => {
                tracing::warn!(
                    ?error,
                    "orchestration refused confidential attestation receipt"
                );
                return;
            }
        }
    }
}

/// A host key for the bind to record in its own round trip (#6790), sent
/// with every bind attempt. Only the private half stays here, in memory
/// until the bind is accepted; nothing listens with it before then. Reuses the
/// same pending key across idle-pause / resume retries in
/// [`bind_with_check_and_pause`] so a dropped `BindWorkspace` RPC that already
/// recorded its key in orchestration never leaves the resumed daemon serving a
/// different key. A daemon restarted in its Pod already has a key and sends
/// none.
#[cfg(target_os = "linux")]
fn prepare_bind_host_key(
    paths: &codewire_daemon::hosted_state::HostedStatePaths,
    client: &hosted_binding::BindingClient,
    cached: &std::sync::Mutex<
        Option<std::sync::Arc<codewire_workspace_access::daemon_access::PendingHostKey>>,
    >,
) -> Option<std::sync::Arc<codewire_workspace_access::daemon_access::PendingHostKey>> {
    use codewire_workspace_access::daemon_access::{HostKeyStore, PendingHostKey};
    let mut guard = cached
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = guard.as_ref() {
        client.set_bind_host_key(existing.public_key_line());
        return Some(std::sync::Arc::clone(existing));
    }
    if HostKeyStore::new(&paths.state_directory).has_any_key() {
        return None;
    }
    let key = std::sync::Arc::new(PendingHostKey::generate());
    client.set_bind_host_key(key.public_key_line());
    *guard = Some(std::sync::Arc::clone(&key));
    Some(key)
}

/// Stores the key the accepted bind recorded as its generation's key, and
/// returns its public line, so access serves exactly that key and need not
/// record it again. `None` when the bind recorded nothing.
#[cfg(target_os = "linux")]
fn keep_bind_host_key(
    paths: &codewire_daemon::hosted_state::HostedStatePaths,
    bound: &hosted_binding::BoundWorkspace,
    key: Option<std::sync::Arc<codewire_workspace_access::daemon_access::PendingHostKey>>,
) -> Option<String> {
    use codewire_workspace_access::daemon_access::HostKeyStore;
    let key = key.filter(|_| bound.host_key_recorded)?;
    match HostKeyStore::new(&paths.state_directory)
        .adopt(bound.binding.operation_generation(), key.as_ref())
    {
        Ok(()) => Some(key.public_key_line()),
        Err(error) => {
            tracing::error!(error = %error, "could not store the host key the bind recorded");
            None
        }
    }
}

/// Stores the generated SSH host key during inline vsock binding and returns
/// its OpenSSH public key line so it can be returned in `TokensAck` (#8109).
#[cfg(target_os = "linux")]
fn adopt_inline_bind_host_key(
    paths: &codewire_daemon::hosted_state::HostedStatePaths,
    bound: &hosted_binding::BoundWorkspace,
    key: Option<std::sync::Arc<codewire_workspace_access::daemon_access::PendingHostKey>>,
) -> Option<String> {
    use codewire_workspace_access::daemon_access::HostKeyStore;
    let key = key?;
    match HostKeyStore::new(&paths.state_directory)
        .adopt(bound.binding.operation_generation(), key.as_ref())
    {
        Ok(()) => Some(key.public_key_line()),
        Err(error) => {
            tracing::error!(error = %error, "could not store the inline-bound SSH host key");
            None
        }
    }
}

/// Delivers `InlineBindAckFile` directly over the in-VM `inline-bind.sock`
/// peer stream when present, or falls back to atomically publishing
/// `/codewire/run/daemon/inline-bind-ack.json` so guest PID 1 can return
/// `TokensAck` over `HostedMessage::Tokens` (#8109).
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_inline_bind_ack(
    paths: &codewire_daemon::hosted_state::HostedStatePaths,
    environment_id: &str,
    pod_uid: &str,
    operation_generation: u64,
    host_public_key_openssh: Option<&str>,
    egress_self_check_passed: bool,
    defaults_generation: Option<i64>,
    daemon_ready: bool,
    ack_stream: Option<std::os::unix::net::UnixStream>,
) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let ack = codewire_vmm_guest_probe::hosted_control::InlineBindAckFile {
        environment_id: environment_id.to_owned(),
        pod_uid: pod_uid.to_owned(),
        operation_generation,
        host_public_key_openssh: host_public_key_openssh.map(str::to_owned),
        egress_self_check_passed,
        defaults_generation,
        daemon_ready,
        async_access_supported: true,
    };
    let Ok(bytes) = serde_json::to_vec(&ack) else {
        return;
    };
    if let Some(mut stream) = ack_stream
        && let Ok(len) = u32::try_from(bytes.len())
    {
        let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
        if stream
            .write_all(&len.to_be_bytes())
            .and_then(|()| stream.write_all(&bytes))
            .and_then(|()| stream.flush())
            .is_ok()
        {
            return;
        }
    }
    let _ = std::fs::create_dir_all(&paths.state_directory);
    let tmp = paths.state_directory.join(format!(
        ".{}",
        codewire_daemon_proto::INLINE_BIND_ACK_FILE_NAME
    ));
    let dest = paths
        .state_directory
        .join(codewire_daemon_proto::INLINE_BIND_ACK_FILE_NAME);
    let write_res = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut file| file.write_all(&bytes))
        .and_then(|()| std::fs::rename(&tmp, &dest));
    if let Err(error) = write_res {
        tracing::warn!(error = %error, "could not write inline-bind-ack.json");
    }
}

/// The pre-bind egress check state returned by [`bind_with_check`].
enum PendingCheck<T> {
    Ready(Option<T>),
    Running(Option<tokio::task::JoinHandle<anyhow::Result<T>>>),
}

impl<T> Drop for PendingCheck<T> {
    fn drop(&mut self) {
        if let Self::Running(Some(handle)) = self {
            handle.abort();
        }
    }
}

impl<T> PendingCheck<T> {
    async fn finish(mut self) -> anyhow::Result<T> {
        match &mut self {
            Self::Ready(value) => value
                .take()
                .ok_or_else(|| anyhow::anyhow!("egress self-check result already consumed")),
            Self::Running(handle) => match handle.take() {
                Some(handle) => flatten_check(handle.await),
                None => anyhow::bail!("egress self-check task already consumed"),
            },
        }
    }
}

fn flatten_check<T>(
    result: Result<anyhow::Result<T>, tokio::task::JoinError>,
) -> anyhow::Result<T> {
    result.map_err(|error| anyhow::anyhow!("egress self-check panicked: {error}"))?
}

/// How long an unbound `standard` guest stays awake after its start-time
/// egress self-check passes before pausing to idle at ~0% CPU in a warm pool
/// (#5602). Cold creates bind well inside this window and never pause.
const WARM_IDLE_PAUSE_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a resumed unbound `standard` warm-pool guest keeps polling
/// `BindWorkspace` before pausing again on a spurious wake. Longer than
/// [`WARM_IDLE_PAUSE_GRACE`] so a claim-time bind under heavy concurrent
/// bursts is not dropped mid-flight and re-paused before the binding arrives.
const WARM_RESUME_BIND_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// Result of asking `pod-runtime` to pause an unbound warm-pool guest.
/// Only constructed on Linux hosted guests and in tests.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WarmPauseOutcome {
    /// The runtime accepted the pause and the guest has now resumed.
    Paused,
    /// This guest or runtime cannot pause while unbound; stay awake.
    Unavailable,
}

type UnboundPauseFn =
    fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = WarmPauseOutcome> + Send>>;

/// Runs `bind` and `check` together. If `check` fails while the daemon is
/// still unbound, returns that error at once so an unhealthy unbound Pod exits
/// instead of staying ready in a warm pool. If `check` passes first and
/// `pause` is provided, waits up to `pause_grace` for `bind`; if still
/// unbound, drops the idle bind long-poll, pauses the VM until claimed, and
/// polls for `bind` up to `resume_grace` upon each wake before pausing again.
/// If `bind` wins, returns the still-running check so post-bind setup overlaps
/// with it while [`serve_after`] still gates serving on it.
async fn bind_with_check_and_pause<B, BFut, T, P, PFut>(
    mut make_bind: B,
    check: impl std::future::Future<Output = anyhow::Result<T>> + Send + 'static,
    pause_grace: std::time::Duration,
    resume_grace: std::time::Duration,
    pause: Option<P>,
) -> anyhow::Result<(BFut::Output, PendingCheck<T>)>
where
    B: FnMut() -> BFut,
    BFut: std::future::Future,
    T: Send + 'static,
    P: FnMut() -> PFut,
    PFut: std::future::Future<Output = WarmPauseOutcome>,
{
    let mut handle = tokio::spawn(check);
    let value = {
        let mut bind = std::pin::pin!(make_bind());
        tokio::select! {
            bound = &mut bind => return Ok((bound, PendingCheck::Running(Some(handle)))),
            result = &mut handle => {
                let value = flatten_check(result)?;
                if pause.is_none() {
                    return Ok((bind.await, PendingCheck::Ready(Some(value))));
                }
                match tokio::time::timeout(pause_grace, &mut bind).await {
                    Ok(bound) => return Ok((bound, PendingCheck::Ready(Some(value)))),
                    Err(_) => value,
                }
            }
        }
    };
    // The idle `bind` future is dropped when leaving the block above so no
    // half-open HTTP/1.1 long-poll spans the pause.
    let Some(mut pause_fn) = pause else {
        return Ok((make_bind().await, PendingCheck::Ready(Some(value))));
    };
    loop {
        if pause_fn().await == WarmPauseOutcome::Unavailable {
            return Ok((make_bind().await, PendingCheck::Ready(Some(value))));
        }
        let outcome = {
            let mut bind = std::pin::pin!(make_bind());
            tokio::time::timeout(resume_grace, &mut bind).await
        };
        if let Ok(bound) = outcome {
            return Ok((bound, PendingCheck::Ready(Some(value))));
        }
    }
}

/// The bind's saved project defaults applied, or nothing when the server
/// sent none.
async fn apply_defaults(
    daemon_config: &codewire_daemon::Config,
    bound: &hosted_binding::BoundWorkspace,
) -> Option<codewire_daemon::workspace_defaults::DefaultsOutcome> {
    let defaults = bound.defaults.as_ref()?;
    Some(
        codewire_daemon::workspace_defaults::apply(
            daemon_config,
            bound.binding.operation_generation(),
            defaults,
        )
        .await,
    )
}

/// Runs `check`, then calls `serve` only once `check` has passed. After a
/// failed check `serve` is never called, so nothing in it starts.
async fn serve_after<T, Fut>(
    check: impl std::future::Future<Output = anyhow::Result<T>>,
    serve: impl FnOnce(T) -> Fut,
) -> anyhow::Result<()>
where
    Fut: std::future::Future<Output = anyhow::Result<()>>,
{
    let passed = check.await?;
    serve(passed).await
}

/// What the bound daemon serves with, once bound.
struct BoundServe {
    /// The first broker egress session's trust, ready to install before serving.
    #[cfg(target_os = "linux")]
    trust: Option<codewire_network_session::EgressTrust>,
    #[cfg(target_os = "linux")]
    sidecar_egress: bool,
    #[cfg(target_os = "linux")]
    egress_handle: Option<hosted_egress::EgressHandle>,
    #[cfg(target_os = "linux")]
    refusal: Option<codewire_daemon::platform_refusal::PlatformRefusal>,
    #[cfg(target_os = "linux")]
    measured: bool,
    #[cfg(target_os = "linux")]
    carried: bool,
    #[cfg(target_os = "linux")]
    derp_extra_roots: codewire_tailnet::platform_dial::PlatformRoots,
    #[cfg(target_os = "linux")]
    platform: Option<codewire_workspace_access::platform::DaemonPlatform>,
    /// A standard VM's guest carries this daemon, in either egress mode,
    /// which can then suspend and hibernate.
    #[cfg(target_os = "linux")]
    standard_guest: bool,
    #[cfg(target_os = "linux")]
    binding_config: codewire_daemon::WorkspaceBindingConfig,
    #[cfg(target_os = "linux")]
    timing: hosted_binding::BindTiming,
    /// The host key the bind already recorded, as its public line.
    #[cfg(target_os = "linux")]
    recorded_host_key: Option<String>,
    /// Whether this daemon bound via a signed inline vsock binding rather than
    /// `BindWorkspace` RPC.
    inline_bound: bool,
    /// Deferred `inline-bind-ack.json` writer (`daemon_ready = true`), invoked
    /// only once `serve_hosted_daemon` has bound its TCP listener.
    pending_inline_ack: Option<Box<dyn FnOnce() + Send>>,
    paths: codewire_daemon::hosted_state::HostedStatePaths,
    bound: hosted_binding::BoundWorkspace,
    daemon_config: codewire_daemon::Config,
    client: std::sync::Arc<hosted_binding::BindingClient>,
    pod_uid: String,
    defaults: Option<codewire_daemon::workspace_defaults::DefaultsOutcome>,
    prewarmed_browser: Option<codewire_daemon::PrewarmedBrowser>,
}

/// Installs the egress trust, starts workspace access and serves the bound
/// daemon until it exits.
async fn serve_bound(serve: BoundServe) -> anyhow::Result<()> {
    let BoundServe {
        #[cfg(target_os = "linux")]
        trust,
        #[cfg(target_os = "linux")]
        sidecar_egress,
        #[cfg(target_os = "linux")]
        egress_handle,
        #[cfg(target_os = "linux")]
        refusal,
        #[cfg(target_os = "linux")]
        measured,
        #[cfg(target_os = "linux")]
        carried,
        #[cfg(target_os = "linux")]
        derp_extra_roots,
        #[cfg(target_os = "linux")]
        platform,
        #[cfg(target_os = "linux")]
        standard_guest,
        #[cfg(target_os = "linux")]
        binding_config,
        #[cfg(target_os = "linux")]
        timing,
        #[cfg(target_os = "linux")]
        recorded_host_key,
        inline_bound,
        pending_inline_ack,
        paths,
        bound,
        daemon_config,
        client,
        pod_uid,
        defaults,
        prewarmed_browser,
    } = serve;
    #[cfg(target_os = "linux")]
    let mut daemon_config = daemon_config;
    #[cfg(target_os = "linux")]
    if let Some(trust) = trust {
        // The egress trust is installed here, before serving (#4001, #6072).
        hosted_egress::install_trust(&trust, &mut daemon_config.interception)?;
    } else if sidecar_egress {
        hosted_egress::verify_sidecar_trust(&mut daemon_config.interception)?;
    }
    // Workspace access (#2460): the daemon serves SSH itself, reaching its
    // own gRPC service in-process, and the environment's application ports
    // on its tailnet address.
    let (connector, local) = codewire_daemon::local_transport::local_transport();
    let (app_ports, _) = tokio::sync::watch::channel(
        bound
            .access
            .as_ref()
            .map(|grant| grant.app_ports().clone())
            .unwrap_or_default(),
    );
    let _ = &inline_bound;
    #[allow(unused_mut, unused_assignments)]
    let mut confidential = false;
    #[cfg(target_os = "linux")]
    let _cache_proxy = {
        confidential = measured || hosted_access::is_confidential_vm_env();
        // Idle stop's activity (#3384): inbound traffic through the access
        // server, and the Sandbox's CPU each minute. A daemon that starts, or
        // restarts mid-build, counts as use, so its restart never ends the
        // Sandbox before its CPU is next sampled.
        codewire_daemon::activity::touch();
        codewire_workspace_access::activity::set_hook(codewire_daemon::activity::touch);
        let _cpu_sampler = codewire_daemon::activity::spawn_cpu_sampler();
        let _metrics_sampler = codewire_daemon::metrics::spawn_default_sampler();
        let (access_shutdown, access_shutdown_rx) = tokio::sync::watch::channel(false);
        let daemon_port = daemon_config
            .listen_addr
            .parse::<std::net::SocketAddr>()
            .map(|address| address.port())
            .ok();
        let exec_shell = codewire_daemon::env::non_interactive_exec_shell();
        // One token cache for the identity socket and the token files.
        let identity_tokens = crate::hosted_identity::tokens(client.clone());
        // Held closed while the daemon suspends or hibernates, which only a
        // daemon a standard VM's guest carries does, guest-carried or broker
        // (#5529, #6647).
        let quiet = codewire_workspace_access::quiet::PlatformQuiet::new();
        let access = hosted_access::serve(
            paths.clone(),
            hosted_access::BoundAccess {
                environment_id: bound.binding.environment_id(),
                generation: bound.binding.operation_generation(),
                daemon_credential: bound.binding.daemon_credential().clone(),
                grant: hosted_access::InitialAccessGrant::from_binding(
                    bound.access.clone(),
                    inline_bound,
                ),
                daemon_port,
                exec_shell: exec_shell.clone(),
                measured,
                platform,
                identity_tokens: identity_tokens.clone(),
                recorded_host_key: recorded_host_key.clone(),
                notify_host_tailnet: true,
            },
            connector.clone(),
            client.clone(),
            app_ports.clone(),
            quiet.clone(),
            access_shutdown_rx,
        );
        let access_join = tokio::spawn(async move {
            if let Err(error) = access.await {
                tracing::error!(error = %format!("{error:#}"), "workspace access stopped");
            }
        });
        if standard_guest {
            let suspend_binding = std::sync::Arc::new(std::sync::Mutex::new(client.clone()));
            codewire_daemon::suspend::install(std::sync::Arc::new(
                crate::hosted_suspend::HostedSuspend::new(
                    quiet.clone(),
                    std::sync::Arc::clone(&suspend_binding),
                ),
            ));
            codewire_daemon::hibernate::install(std::sync::Arc::new(
                crate::hosted_hibernate::HostedHibernate::new(
                    crate::hosted_hibernate::HostedHibernateConfig {
                        binding_config,
                        paths: paths.clone(),
                        timing,
                        quiet,
                        connector,
                        app_ports: app_ports.clone(),
                        exec_shell,
                        daemon_port,
                        measured,
                        carried,
                        refusal: refusal.clone(),
                        derp_extra_roots,
                        egress: egress_handle.map(std::sync::Arc::new),
                        identity_tokens: identity_tokens.clone(),
                        home_root: daemon_config.home_root.clone(),
                        workspace_root: daemon_config.workspace_root.clone(),
                        suspend_binding,
                        inline_binding_pubkey: std::env::var(
                            codewire_daemon_proto::INLINE_BINDING_PUBKEY_ENV,
                        )
                        .ok()
                        .map(|v| v.trim().to_owned())
                        .filter(|v| !v.is_empty()),
                    },
                    crate::hosted_hibernate::AccessTask::new(access_shutdown, access_join),
                ),
            ));
        } else {
            // Keep the shutdown sender alive for the life of the daemon when
            // hibernate is not installed.
            std::mem::forget(access_shutdown);
        }
        let cache_proxy = match bound.build_cache.as_ref() {
            Some(cache) => {
                let cache_endpoint = cache.cache_endpoint.clone().or_else(|| {
                    std::env::var("CODEWIRE_CACHE_INTERNAL_ENDPOINT")
                        .ok()
                        .map(|v| v.trim().to_owned())
                        .filter(|v| !v.is_empty())
                });
                let allowed_uid = match &daemon_config.process_execution {
                    codewire_daemon::execution::ProcessExecution::Runc(runc) => Some(runc.uid),
                    _ => daemon_config
                        .credential_bridge
                        .as_ref()
                        .map(|bridge| bridge.ingress_uid),
                };
                let proxy_config = codewire_daemon::cache_proxy::CacheProxyConfig {
                    cache_origin: cache.cache_origin.clone(),
                    cache_endpoint,
                    org_id: cache.org_id.clone(),
                    read_only: cache.read_only,
                    read_scopes: None,
                    active_write_scope: cache.write_scope.clone(),
                    active_read_scopes: cache.read_scopes.clone(),
                    allowed_uid,
                };
                match codewire_daemon::cache_proxy::CacheLoopbackProxy::spawn(
                    proxy_config,
                    identity_tokens.clone(),
                )
                .await
                {
                    Ok(proxy) => {
                        daemon_config.cache_env = proxy.session_env_vars();
                        tracing::info!(
                            addr = %proxy.local_addr(),
                            read_only = cache.read_only,
                            "build cache loopback proxy started"
                        );
                        Some(proxy)
                    }
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "failed to start build cache loopback proxy; serving without cache"
                        );
                        None
                    }
                }
            }
            None => None,
        };
        crate::hosted_identity::spawn(&paths.identity_socket, identity_tokens);
        cache_proxy
    };
    // Only the Linux access server uses the connector, paths and client.
    #[cfg(not(target_os = "linux"))]
    drop((connector, paths, client));
    serve_hosted_daemon(
        daemon_config,
        true,
        confidential,
        Some(local),
        Some(app_ports),
        Some(pod_uid),
        defaults,
        #[cfg(target_os = "linux")]
        refusal,
        #[cfg(not(target_os = "linux"))]
        None,
        prewarmed_browser,
        pending_inline_ack,
    )
    .await
}

/// Persists the daemon credential file only on runtimes where local
/// `kubectl exec` (`cw __hosted-exec`) needs it. On `standard` VM Sandboxes,
/// host orchestration reaches the daemon over authenticated vsock ingress, so
/// we write only a secret-free bound marker for restart detection (#8585).
fn install_bound_state(
    paths: &codewire_daemon::hosted_state::HostedStatePaths,
    binding: &codewire_daemon::config::WorkspaceBinding,
    persist_daemon_credential: bool,
) -> std::io::Result<()> {
    if persist_daemon_credential {
        paths.install_binding(binding)
    } else {
        paths.mark_bound()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use super::{WarmPauseOutcome, bind_with_check_and_pause, serve_after};

    fn no_pause() -> Option<fn() -> std::future::Ready<WarmPauseOutcome>> {
        None
    }

    #[tokio::test]
    async fn a_failed_check_never_starts_what_it_serves() {
        let served = Arc::new(AtomicBool::new(false));
        let failed = serve_after(async { anyhow::bail!("a probe was answered") }, |()| {
            let served = served.clone();
            async move {
                served.store(true, Ordering::SeqCst);
                Ok(())
            }
        })
        .await;
        assert!(failed.is_err());
        assert!(!served.load(Ordering::SeqCst));

        serve_after(async { Ok(42_u32) }, |value| {
            let served = served.clone();
            async move {
                assert_eq!(value, 42);
                served.store(true, Ordering::SeqCst);
                Ok(())
            }
        })
        .await
        .unwrap();
        assert!(served.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn a_check_that_passes_before_bind_makes_post_bind_wait_immediate() {
        let (bind_tx, bind_rx) = tokio::sync::oneshot::channel();
        let driver = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            bind_tx.send("bound").unwrap();
        });
        let mut bind_rx = Some(bind_rx);
        let (bound, pending) = bind_with_check_and_pause(
            move || {
                let rx = bind_rx.take().unwrap();
                async move { rx.await.unwrap() }
            },
            async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Ok("trust")
            },
            Duration::from_secs(5),
            Duration::from_secs(30),
            no_pause(),
        )
        .await
        .unwrap();
        driver.await.unwrap();
        assert_eq!(bound, "bound");

        let after_bind = tokio::time::Instant::now();
        let value = pending.finish().await.unwrap();
        assert_eq!(value, "trust");
        assert_eq!(after_bind.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_check_that_fails_while_unbound_stops_before_bind_completes() {
        let paused = Arc::new(AtomicUsize::new(0));
        let paused_in_cb = Arc::clone(&paused);
        let error = bind_with_check_and_pause(
            std::future::pending::<()>,
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Err::<(), _>(anyhow::anyhow!("a probe was answered"))
            },
            Duration::from_secs(5),
            Duration::from_secs(30),
            Some(move || {
                let paused = Arc::clone(&paused_in_cb);
                async move {
                    paused.fetch_add(1, Ordering::SeqCst);
                    WarmPauseOutcome::Paused
                }
            }),
        )
        .await
        .err()
        .expect("a failing check must return an error while unbound");
        assert!(
            error.to_string().contains("a probe was answered"),
            "{error}"
        );
        assert_eq!(paused.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_bind_that_completes_first_still_gates_serving_on_the_running_check() {
        let paused = Arc::new(AtomicUsize::new(0));
        let paused_in_cb = Arc::clone(&paused);
        let (bound, pending) = bind_with_check_and_pause(
            || async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                "bound"
            },
            async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Ok("trust")
            },
            Duration::from_secs(5),
            Duration::from_secs(30),
            Some(move || {
                let paused = Arc::clone(&paused_in_cb);
                async move {
                    paused.fetch_add(1, Ordering::SeqCst);
                    WarmPauseOutcome::Paused
                }
            }),
        )
        .await
        .unwrap();
        assert_eq!(bound, "bound");
        assert_eq!(paused.load(Ordering::SeqCst), 0);
        let started = tokio::time::Instant::now();
        let served = Arc::new(AtomicBool::new(false));
        serve_after(pending.finish(), |value| {
            let served = served.clone();
            async move {
                assert_eq!(value, "trust");
                served.store(true, Ordering::SeqCst);
                Ok(())
            }
        })
        .await
        .unwrap();
        assert!(served.load(Ordering::SeqCst));
        // Overlapped with the 400 ms bind, only ~1.6 s remained after bind.
        assert!(started.elapsed() <= Duration::from_millis(1_700));

        // If the still-running check fails after bind, serving never starts.
        let (_, failing) = bind_with_check_and_pause(
            || async { "bound" },
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                anyhow::bail!("probe reached")
            },
            Duration::from_secs(5),
            Duration::from_secs(30),
            no_pause(),
        )
        .await
        .unwrap();
        let served_after_fail = Arc::new(AtomicBool::new(false));
        let err = serve_after(failing.finish(), |()| {
            let served_after_fail = served_after_fail.clone();
            async move {
                served_after_fail.store(true, Ordering::SeqCst);
                Ok(())
            }
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("probe reached"), "{err}");
        assert!(!served_after_fail.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn an_unbound_standard_guest_drops_bind_pauses_after_grace_and_rebinds_on_wake() {
        let bind_attempts = Arc::new(AtomicUsize::new(0));
        let active_binds = Arc::new(AtomicUsize::new(0));
        let pauses = Arc::new(AtomicUsize::new(0));
        let active_during_pause = Arc::new(AtomicUsize::new(99));

        struct ActiveGuard(Arc<AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let attempts = Arc::clone(&bind_attempts);
        let active = Arc::clone(&active_binds);
        let pauses_cb = Arc::clone(&pauses);
        let active_cb = Arc::clone(&active_binds);
        let active_seen = Arc::clone(&active_during_pause);

        let (bound, pending) = bind_with_check_and_pause(
            move || {
                let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                let active = Arc::clone(&active);
                async move {
                    active.fetch_add(1, Ordering::SeqCst);
                    let _guard = ActiveGuard(active);
                    if attempt == 1 {
                        // First bind stays pending past the warm grace window.
                        std::future::pending::<&'static str>().await
                    } else {
                        // After wake, claim binding is immediately available.
                        "claimed"
                    }
                }
            },
            async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Ok("trust")
            },
            Duration::from_secs(5),
            Duration::from_secs(30),
            Some(move || {
                let pauses = Arc::clone(&pauses_cb);
                let active = Arc::clone(&active_cb);
                let seen = Arc::clone(&active_seen);
                async move {
                    seen.store(active.load(Ordering::SeqCst), Ordering::SeqCst);
                    pauses.fetch_add(1, Ordering::SeqCst);
                    WarmPauseOutcome::Paused
                }
            }),
        )
        .await
        .unwrap();

        assert_eq!(bound, "claimed");
        assert_eq!(pending.finish().await.unwrap(), "trust");
        assert_eq!(pauses.load(Ordering::SeqCst), 1);
        assert_eq!(bind_attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            active_during_pause.load(Ordering::SeqCst),
            0,
            "the idle bind poll must be dropped before requesting a pause"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn unavailable_unbound_pause_stays_awake_and_completes_bind_without_looping() {
        let bind_attempts = Arc::new(AtomicUsize::new(0));
        let pauses = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::clone(&bind_attempts);
        let pauses_cb = Arc::clone(&pauses);

        let (bound, pending) = bind_with_check_and_pause(
            move || {
                let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    if attempt == 1 {
                        std::future::pending::<&'static str>().await
                    } else {
                        tokio::time::sleep(Duration::from_secs(20)).await;
                        "bound-later"
                    }
                }
            },
            async { Ok("trust") },
            Duration::from_secs(5),
            Duration::from_secs(30),
            Some(move || {
                let pauses = Arc::clone(&pauses_cb);
                async move {
                    pauses.fetch_add(1, Ordering::SeqCst);
                    WarmPauseOutcome::Unavailable
                }
            }),
        )
        .await
        .unwrap();

        assert_eq!(bound, "bound-later");
        assert_eq!(pending.finish().await.unwrap(), "trust");
        assert_eq!(pauses.load(Ordering::SeqCst), 1);
        assert_eq!(bind_attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_resumed_warm_guest_uses_resume_grace_so_slow_claim_bind_does_not_repause() {
        let bind_attempts = Arc::new(AtomicUsize::new(0));
        let pauses = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::clone(&bind_attempts);
        let pauses_cb = Arc::clone(&pauses);

        // Initial idle pause still happens at pause_grace (5 s), while the
        // post-resume bind is allowed up to resume_grace (30 s): a 12 s claim
        // bind completes without re-pausing.
        let (bound, pending) = bind_with_check_and_pause(
            move || {
                let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    if attempt == 1 {
                        std::future::pending::<&'static str>().await
                    } else {
                        tokio::time::sleep(Duration::from_secs(12)).await;
                        "claimed-under-burst"
                    }
                }
            },
            async { Ok("trust") },
            Duration::from_secs(5),
            Duration::from_secs(30),
            Some(move || {
                let pauses = Arc::clone(&pauses_cb);
                async move {
                    pauses.fetch_add(1, Ordering::SeqCst);
                    WarmPauseOutcome::Paused
                }
            }),
        )
        .await
        .unwrap();

        assert_eq!(bound, "claimed-under-burst");
        assert_eq!(pending.finish().await.unwrap(), "trust");
        assert_eq!(pauses.load(Ordering::SeqCst), 1);
        assert_eq!(bind_attempts.load(Ordering::SeqCst), 2);

        // A spurious wake that stays unbound past resume_grace still re-pauses
        // and succeeds on the next wake.
        let bind_attempts = Arc::new(AtomicUsize::new(0));
        let pauses = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::clone(&bind_attempts);
        let pauses_cb = Arc::clone(&pauses);

        let (bound, pending) = bind_with_check_and_pause(
            move || {
                let attempt = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    if attempt <= 2 {
                        std::future::pending::<&'static str>().await
                    } else {
                        "claimed-after-spurious-wake"
                    }
                }
            },
            async { Ok("trust") },
            Duration::from_secs(5),
            Duration::from_secs(30),
            Some(move || {
                let pauses = Arc::clone(&pauses_cb);
                async move {
                    pauses.fetch_add(1, Ordering::SeqCst);
                    WarmPauseOutcome::Paused
                }
            }),
        )
        .await
        .unwrap();

        assert_eq!(bound, "claimed-after-spurious-wake");
        assert_eq!(pending.finish().await.unwrap(), "trust");
        assert_eq!(pauses.load(Ordering::SeqCst), 2);
        assert_eq!(bind_attempts.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn standard_vm_binding_omits_daemon_credential_file_while_non_vm_pod_keeps_it() {
        use codewire_daemon::config::{
            BindResponseFields, HostedDaemonMode, WORKSPACE_BINDING_URL_ENV, WORKSPACE_POD_UID_ENV,
        };
        use codewire_daemon::hosted_state::HostedStatePaths;

        const POD: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";
        const ENV_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
        const TOKEN: &str = "synthetic-workspace-daemon-credential";

        let config = match HostedDaemonMode::from_lookup(|name| match name {
            WORKSPACE_BINDING_URL_ENV => Some("https://binding.test:8087".into()),
            WORKSPACE_POD_UID_ENV => Some(POD.into()),
            _ => None,
        })
        .unwrap()
        {
            HostedDaemonMode::Binding(config) => config,
            HostedDaemonMode::EnvironmentToken(_) => panic!("binding mode expected"),
        };
        let binding = config
            .validate(&BindResponseFields {
                environment_id: ENV_ID,
                pod_uid: POD,
                operation_generation: 1,
                daemon_credential: TOKEN,
                projection_selection_sha256: "",
                managed_credential_clients: "v1:none",
                working_directory: "",
                server_url: "",
            })
            .unwrap();

        let vm_root = tempfile::tempdir().unwrap();
        let vm_paths = HostedStatePaths::under(vm_root.path());
        super::install_bound_state(&vm_paths, &binding, false).unwrap();
        assert!(!vm_paths.credential_file.exists());
        assert!(vm_paths.bound_marker_file().is_file());
        assert!(vm_paths.has_installed_binding());

        let pod_root = tempfile::tempdir().unwrap();
        let pod_paths = HostedStatePaths::under(pod_root.path());
        super::install_bound_state(&pod_paths, &binding, true).unwrap();
        assert_eq!(
            std::fs::read_to_string(&pod_paths.credential_file).unwrap(),
            TOKEN
        );
        assert!(pod_paths.has_installed_binding());
    }

    #[test]
    fn inline_egress_activation_enables_cold_boot_and_excludes_confidential() {
        let pubkey = Some("a".repeat(64));
        // Standard non-confidential ColdBoot / standby with immutable pubkey enables inline egress activation.
        assert!(super::allow_inline_egress_activation(
            false,
            pubkey.as_deref()
        ));
        // Missing or blank pubkey disables inline egress activation.
        assert!(!super::allow_inline_egress_activation(false, None));
        assert!(!super::allow_inline_egress_activation(false, Some("   ")));
        // Confidential SEV-SNP (`measured = true`) strictly bypasses inline egress activation.
        assert!(!super::allow_inline_egress_activation(
            true,
            pubkey.as_deref()
        ));

        // Non-intercepted ColdBoot defers inline-bind-ack until check.finish() + listener bind,
        // even before the concurrent self-check finishes.
        assert!(super::should_defer_inline_bind_ack(false, true, false));
        // Pre-booted standby with self-check already passed also defers until listener bind.
        assert!(super::should_defer_inline_bind_ack(false, true, true));
        // Intercepted sandboxes never defer/claim daemon_ready=true before cw-egress Admit CA delivery.
        assert!(!super::should_defer_inline_bind_ack(true, true, true));
        assert!(!super::should_defer_inline_bind_ack(true, true, false));
        // Without inline activation or prior self-check, do not defer.
        assert!(!super::should_defer_inline_bind_ack(false, false, false));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn bind_host_key_is_reused_across_warm_idle_pause_and_resume() {
        use codewire_daemon::hosted_state::HostedStatePaths;
        use codewire_workspace_access::daemon_access::PendingHostKey;

        let root = tempfile::tempdir().unwrap();
        let paths = HostedStatePaths::under(root.path());
        let cert_pem = rcgen::generate_simple_self_signed(vec!["binding.test".into()])
            .unwrap()
            .cert
            .pem();
        let roots_path = root.path().join("roots.pem");
        std::fs::write(&roots_path, cert_pem).unwrap();
        let token_path = root.path().join("token");
        std::fs::write(&token_path, "synthetic-binding-token").unwrap();

        let client = crate::hosted_binding::BindingClient::new(
            "https://binding.test:8087",
            crate::hosted_binding::BindingRoots::Mounted(&roots_path),
            &token_path,
            crate::hosted_binding::BindTiming::default(),
        )
        .unwrap();

        let pending_bind_host_key = std::sync::Mutex::new(None::<Arc<PendingHostKey>>);
        let attempts = Arc::new(AtomicUsize::new(0));
        let seen_public_keys = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let attempts_cb = Arc::clone(&attempts);
        let seen_cb = Arc::clone(&seen_public_keys);

        let (final_key, pending) = bind_with_check_and_pause(
            || {
                let attempt = attempts_cb.fetch_add(1, Ordering::SeqCst);
                let key = super::prepare_bind_host_key(&paths, &client, &pending_bind_host_key)
                    .expect("fresh warm Pod must prepare a pending host key");
                seen_cb.lock().unwrap().push(key.public_key_line());
                async move {
                    if attempt == 0 {
                        // Simulate WARM_IDLE_PAUSE_GRACE expiring while the
                        // first BindWorkspace RPC (carrying key A) is in flight.
                        std::future::pending::<Arc<PendingHostKey>>().await
                    } else {
                        key
                    }
                }
            },
            async { Ok("egress-ok") },
            Duration::from_secs(5),
            Duration::from_secs(30),
            Some(|| async { WarmPauseOutcome::Paused }),
        )
        .await
        .unwrap();

        assert_eq!(pending.finish().await.unwrap(), "egress-ok");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let keys = seen_public_keys.lock().unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(
            keys[0], keys[1],
            "resumed BindWorkspace must reuse the exact same PendingHostKey instead of regenerating a conflicting key"
        );
        assert_eq!(final_key.public_key_line(), keys[0]);
    }
}
