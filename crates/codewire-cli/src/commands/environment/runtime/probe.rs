//! In-sandbox / host self-check for runtime capabilities as the current user
//! (`cw runtime probe [-o json]`).

#[cfg(any(target_os = "linux", test))]
use std::fs::{self, OpenOptions};
use std::io;
use std::net::TcpListener;
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::*;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RuntimeProbeReport {
    pub(crate) os: String,
    pub(crate) arch: String,
    pub(crate) user: ProbeUser,
    pub(crate) probes: RuntimeProbes,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ProbeUser {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) gid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) username: Option<String>,
    pub(crate) is_root: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RuntimeProbes {
    pub(crate) kvm: DeviceNodeProbe,
    pub(crate) vhost_net: DeviceNodeProbe,
    pub(crate) fuse: DeviceNodeProbe,
    pub(crate) user_namespaces: SimpleProbe,
    pub(crate) cgroup_v2_delegation: CgroupV2DelegationProbe,
    pub(crate) ipv6_loopback: SimpleProbe,
    pub(crate) memory_limit: MemoryLimitProbe,
    pub(crate) dri_render_nodes: DriRenderNodesProbe,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DeviceNodeProbe {
    pub(crate) path: String,
    pub(crate) exists: bool,
    pub(crate) available: bool,
    pub(crate) detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SimpleProbe {
    pub(crate) available: bool,
    pub(crate) detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct CgroupV2DelegationProbe {
    pub(crate) available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) cgroup_path: Option<String>,
    pub(crate) controllers: Vec<String>,
    pub(crate) subtree_control: Vec<String>,
    pub(crate) detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct MemoryLimitProbe {
    pub(crate) readable: bool,
    pub(crate) enforceable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) limit_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) current_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) path: Option<String>,
    pub(crate) detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DriRenderNodesProbe {
    pub(crate) available: bool,
    pub(crate) nodes: Vec<DriRenderNodeEntry>,
    pub(crate) detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DriRenderNodeEntry {
    pub(crate) path: String,
    pub(crate) accessible: bool,
    pub(crate) detail: String,
}

pub(super) fn handle_probe(args: EnvRuntimeProbeArgs) -> anyhow::Result<()> {
    let report = run_runtime_probe();
    match args.output {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        OutputFormat::Text => {
            print!("{}", format_probe_text(&report));
        }
    }
    Ok(())
}

pub(crate) fn run_runtime_probe() -> RuntimeProbeReport {
    let user = current_user();
    let probes = RuntimeProbes {
        kvm: probe_linux_device_node(Path::new("/dev/kvm")),
        vhost_net: probe_linux_device_node(Path::new("/dev/vhost-net")),
        fuse: probe_linux_device_node(Path::new("/dev/fuse")),
        user_namespaces: probe_user_namespaces(),
        cgroup_v2_delegation: probe_cgroup_v2_delegation(),
        ipv6_loopback: probe_ipv6_loopback(),
        memory_limit: probe_memory_limit(),
        dri_render_nodes: probe_dri_render_nodes(),
    };
    RuntimeProbeReport {
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        user,
        probes,
    }
}

fn current_user() -> ProbeUser {
    let username = std::env::var("USER")
        .ok()
        .or_else(|| std::env::var("LOGNAME").ok())
        .filter(|value| !value.trim().is_empty());
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` and `getegid` are thread-safe POSIX queries with no invariants.
        let uid = unsafe { libc::geteuid() };
        // SAFETY: `getegid` is a thread-safe POSIX query with no invariants.
        let gid = unsafe { libc::getegid() };
        ProbeUser {
            uid: Some(uid),
            gid: Some(gid),
            username,
            is_root: uid == 0,
        }
    }
    #[cfg(not(unix))]
    {
        ProbeUser {
            uid: None,
            gid: None,
            username,
            is_root: false,
        }
    }
}

fn probe_linux_device_node(path: &Path) -> DeviceNodeProbe {
    #[cfg(target_os = "linux")]
    {
        probe_device_node(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        DeviceNodeProbe {
            path: path.display().to_string(),
            exists: false,
            available: false,
            detail: format!("Linux only (running on {})", std::env::consts::OS),
        }
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn probe_device_node(path: &Path) -> DeviceNodeProbe {
    let path_str = path.display().to_string();
    match fs::metadata(path) {
        Ok(_) => match OpenOptions::new().read(true).write(true).open(path) {
            Ok(_) => DeviceNodeProbe {
                path: path_str,
                exists: true,
                available: true,
                detail: "accessible (rw)".to_owned(),
            },
            Err(err) => DeviceNodeProbe {
                path: path_str,
                exists: true,
                available: false,
                detail: format!("not accessible (rw): {}", concise_io_error(&err)),
            },
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => DeviceNodeProbe {
            path: path_str,
            exists: false,
            available: false,
            detail: "not found".to_owned(),
        },
        Err(err) => DeviceNodeProbe {
            path: path_str,
            exists: false,
            available: false,
            detail: concise_io_error(&err),
        },
    }
}

pub(crate) fn probe_ipv6_loopback() -> SimpleProbe {
    match TcpListener::bind("[::1]:0") {
        Ok(listener) => {
            let detail = match listener.local_addr() {
                Ok(addr) => format!("bind succeeded ({addr})"),
                Err(_) => "bind succeeded ([::1])".to_owned(),
            };
            SimpleProbe {
                available: true,
                detail,
            }
        }
        Err(err) => SimpleProbe {
            available: false,
            detail: format!("bind [::1]:0 failed: {}", concise_io_error(&err)),
        },
    }
}

#[cfg(target_os = "linux")]
fn probe_user_namespaces() -> SimpleProbe {
    match probe_unshare_newuser_in_child() {
        Ok(()) => SimpleProbe {
            available: true,
            detail: "unshare(CLONE_NEWUSER) succeeded".to_owned(),
        },
        Err(err) => {
            let mut detail = format!("unshare(CLONE_NEWUSER) failed: {}", concise_io_error(&err));
            if let Ok(raw) = fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
                && raw.trim() == "0"
            {
                detail.push_str(" (unprivileged_userns_clone=0)");
            }
            if let Ok(raw) = fs::read_to_string("/proc/sys/user/max_user_namespaces")
                && raw.trim() == "0"
            {
                detail.push_str(" (max_user_namespaces=0)");
            }
            SimpleProbe {
                available: false,
                detail,
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn probe_user_namespaces() -> SimpleProbe {
    SimpleProbe {
        available: false,
        detail: format!("Linux only (running on {})", std::env::consts::OS),
    }
}

/// Tests `unshare(CLONE_NEWUSER)` inside a short-lived child process spawned
/// through `crate::process::command` so the calling process (and any
/// multi-threaded Tokio runtime) is never mutated.
#[cfg(target_os = "linux")]
fn probe_unshare_newuser_in_child() -> io::Result<()> {
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;

    let mut cmd = if Path::new("/bin/true").exists() {
        crate::process::command("/bin/true", &[])
    } else {
        let exe = std::env::current_exe()?;
        let mut fallback = crate::process::command(exe, &[]);
        fallback.arg("--help");
        fallback
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: The `pre_exec` closure runs only the async-signal-safe
    // `unshare(CLONE_NEWUSER)` syscall and reads errno on failure.
    unsafe {
        cmd.pre_exec(|| {
            if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let status = cmd.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "probe child exited with {status}"
        )))
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_self_cgroup_v2(contents: &str) -> Option<String> {
    for line in contents.lines() {
        let mut parts = line.splitn(3, ':');
        let hierarchy = parts.next()?;
        let controllers = parts.next()?;
        let path = parts.next()?;
        if hierarchy == "0" && controllers.is_empty() {
            let trimmed = path.trim();
            if trimmed.is_empty() {
                return Some("/".to_owned());
            }
            return Some(trimmed.to_owned());
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn cgroup_dir_for_rel_path(cgroup_root: &Path, cgroup_rel_path: &str) -> PathBuf {
    let trimmed = cgroup_rel_path.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        cgroup_root.to_path_buf()
    } else {
        cgroup_root.join(trimmed)
    }
}

#[cfg(any(target_os = "linux", test))]
fn read_whitespace_tokens(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .ok()
        .map(|raw| raw.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn probe_cgroup_v2_delegation_in(
    cgroup_root: &Path,
    cgroup_rel_path: &str,
) -> CgroupV2DelegationProbe {
    let root_controllers = cgroup_root.join("cgroup.controllers");
    if !root_controllers.exists() {
        return CgroupV2DelegationProbe {
            available: false,
            cgroup_path: Some(cgroup_rel_path.to_owned()),
            controllers: Vec::new(),
            subtree_control: Vec::new(),
            detail: format!("cgroup v2 not mounted at {}", cgroup_root.display()),
        };
    }

    let cgroup_dir = cgroup_dir_for_rel_path(cgroup_root, cgroup_rel_path);
    if !cgroup_dir.is_dir() {
        return CgroupV2DelegationProbe {
            available: false,
            cgroup_path: Some(cgroup_rel_path.to_owned()),
            controllers: Vec::new(),
            subtree_control: Vec::new(),
            detail: format!("cgroup directory {} not found", cgroup_dir.display()),
        };
    }

    let controllers = read_whitespace_tokens(&cgroup_dir.join("cgroup.controllers"));
    let subtree_control = read_whitespace_tokens(&cgroup_dir.join("cgroup.subtree_control"));

    let probe_child = cgroup_dir.join(format!(".cw-probe-{}", std::process::id()));
    match fs::create_dir(&probe_child) {
        Ok(()) => {
            // Best-effort cleanup of the empty probe child cgroup we just created.
            let _ = fs::remove_dir(&probe_child);
            CgroupV2DelegationProbe {
                available: true,
                cgroup_path: Some(cgroup_rel_path.to_owned()),
                controllers,
                subtree_control,
                detail: "delegated (child cgroup creation succeeded)".to_owned(),
            }
        }
        Err(err) => CgroupV2DelegationProbe {
            available: false,
            cgroup_path: Some(cgroup_rel_path.to_owned()),
            controllers,
            subtree_control,
            detail: format!(
                "child cgroup creation in {} failed: {}",
                cgroup_dir.display(),
                concise_io_error(&err)
            ),
        },
    }
}

#[cfg(target_os = "linux")]
fn probe_cgroup_v2_delegation() -> CgroupV2DelegationProbe {
    let Ok(proc_cgroup) = fs::read_to_string("/proc/self/cgroup") else {
        return CgroupV2DelegationProbe {
            available: false,
            cgroup_path: None,
            controllers: Vec::new(),
            subtree_control: Vec::new(),
            detail: "unable to read /proc/self/cgroup".to_owned(),
        };
    };
    let Some(rel_path) = parse_proc_self_cgroup_v2(&proc_cgroup) else {
        return CgroupV2DelegationProbe {
            available: false,
            cgroup_path: None,
            controllers: Vec::new(),
            subtree_control: Vec::new(),
            detail: "no cgroup v2 (0::) entry in /proc/self/cgroup".to_owned(),
        };
    };
    probe_cgroup_v2_delegation_in(Path::new("/sys/fs/cgroup"), &rel_path)
}

#[cfg(not(target_os = "linux"))]
fn probe_cgroup_v2_delegation() -> CgroupV2DelegationProbe {
    CgroupV2DelegationProbe {
        available: false,
        cgroup_path: None,
        controllers: Vec::new(),
        subtree_control: Vec::new(),
        detail: format!("Linux only (running on {})", std::env::consts::OS),
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn probe_memory_limit_in(cgroup_root: &Path, cgroup_rel_path: &str) -> MemoryLimitProbe {
    let start_dir = cgroup_dir_for_rel_path(cgroup_root, cgroup_rel_path);
    let mut current_dir = start_dir.as_path();
    let mut first_readable: Option<(PathBuf, String)> = None;
    let mut effective_limit: Option<(PathBuf, u64, String)> = None;
    let mut current_bytes: Option<u64> = None;

    loop {
        if current_bytes.is_none()
            && let Ok(raw_current) = fs::read_to_string(current_dir.join("memory.current"))
            && let Ok(parsed) = raw_current.trim().parse::<u64>()
        {
            current_bytes = Some(parsed);
        }

        let memory_max_path = current_dir.join("memory.max");
        if let Ok(raw) = fs::read_to_string(&memory_max_path) {
            let trimmed = raw.trim().to_owned();
            if first_readable.is_none() {
                first_readable = Some((memory_max_path.clone(), trimmed.clone()));
            }
            if let Ok(bytes) = trimmed.parse::<u64>() {
                let replace = effective_limit
                    .as_ref()
                    .is_none_or(|(_, existing, _)| bytes < *existing);
                if replace {
                    effective_limit = Some((memory_max_path, bytes, trimmed));
                }
            }
        }

        if current_dir == cgroup_root {
            break;
        }
        let Some(parent) = current_dir.parent() else {
            break;
        };
        if !parent.starts_with(cgroup_root) {
            break;
        }
        current_dir = parent;
    }

    if let Some((path, bytes, raw)) = effective_limit {
        return MemoryLimitProbe {
            readable: true,
            enforceable: true,
            limit_bytes: Some(bytes),
            current_bytes,
            raw: Some(raw),
            path: Some(path.display().to_string()),
            detail: format!("enforced ({} bytes)", bytes),
        };
    }

    if let Some((path, raw)) = first_readable {
        let detail = if raw == "max" {
            "readable (unlimited: max)".to_owned()
        } else {
            format!("readable (unrecognized value: {raw})")
        };
        return MemoryLimitProbe {
            readable: true,
            enforceable: false,
            limit_bytes: None,
            current_bytes,
            raw: Some(raw),
            path: Some(path.display().to_string()),
            detail,
        };
    }

    MemoryLimitProbe {
        readable: false,
        enforceable: false,
        limit_bytes: None,
        current_bytes,
        raw: None,
        path: None,
        detail: format!("memory.max not readable under {}", start_dir.display()),
    }
}

#[cfg(target_os = "linux")]
fn probe_memory_limit() -> MemoryLimitProbe {
    let rel_path = fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|raw| parse_proc_self_cgroup_v2(&raw))
        .unwrap_or_else(|| "/".to_owned());
    probe_memory_limit_in(Path::new("/sys/fs/cgroup"), &rel_path)
}

#[cfg(not(target_os = "linux"))]
fn probe_memory_limit() -> MemoryLimitProbe {
    MemoryLimitProbe {
        readable: false,
        enforceable: false,
        limit_bytes: None,
        current_bytes: None,
        raw: None,
        path: None,
        detail: format!("Linux only (running on {})", std::env::consts::OS),
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn probe_dri_render_nodes_in(dri_dir: &Path) -> DriRenderNodesProbe {
    let entries = match fs::read_dir(dri_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return DriRenderNodesProbe {
                available: false,
                nodes: Vec::new(),
                detail: format!("{} not found", dri_dir.display()),
            };
        }
        Err(err) => {
            return DriRenderNodesProbe {
                available: false,
                nodes: Vec::new(),
                detail: format!(
                    "cannot read {}: {}",
                    dri_dir.display(),
                    concise_io_error(&err)
                ),
            };
        }
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name();
            let name_str = name.to_str()?;
            name_str.starts_with("renderD").then(|| entry.path())
        })
        .collect();
    paths.sort();

    if paths.is_empty() {
        return DriRenderNodesProbe {
            available: false,
            nodes: Vec::new(),
            detail: format!("no renderD* nodes in {}", dri_dir.display()),
        };
    }

    let nodes: Vec<DriRenderNodeEntry> = paths
        .into_iter()
        .map(
            |path| match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(_) => DriRenderNodeEntry {
                    path: path.display().to_string(),
                    accessible: true,
                    detail: "accessible (rw)".to_owned(),
                },
                Err(err) => DriRenderNodeEntry {
                    path: path.display().to_string(),
                    accessible: false,
                    detail: format!("not accessible (rw): {}", concise_io_error(&err)),
                },
            },
        )
        .collect();

    let accessible_count = nodes.iter().filter(|node| node.accessible).count();
    let available = accessible_count > 0;
    let detail = format!(
        "{accessible_count} of {} render node(s) accessible (rw)",
        nodes.len()
    );
    DriRenderNodesProbe {
        available,
        nodes,
        detail,
    }
}

#[cfg(target_os = "linux")]
fn probe_dri_render_nodes() -> DriRenderNodesProbe {
    probe_dri_render_nodes_in(Path::new("/dev/dri"))
}

#[cfg(not(target_os = "linux"))]
fn probe_dri_render_nodes() -> DriRenderNodesProbe {
    DriRenderNodesProbe {
        available: false,
        nodes: Vec::new(),
        detail: format!("Linux only (running on {})", std::env::consts::OS),
    }
}

fn concise_io_error(err: &io::Error) -> String {
    match err.kind() {
        io::ErrorKind::NotFound => "not found".to_owned(),
        io::ErrorKind::PermissionDenied => "permission denied".to_owned(),
        _ => err.to_string(),
    }
}

pub(crate) fn format_probe_text(report: &RuntimeProbeReport) -> String {
    let mut out = String::new();
    let user_desc = match (&report.user.username, report.user.uid, report.user.gid) {
        (Some(name), Some(uid), Some(gid)) => format!("{name} (uid={uid}, gid={gid})"),
        (None, Some(uid), Some(gid)) => format!("uid={uid}, gid={gid}"),
        (Some(name), _, _) => name.clone(),
        _ => "unknown".to_owned(),
    };
    out.push_str(&format!(
        "Runtime probe ({}/{}, {user_desc})\n\n",
        report.os, report.arch
    ));

    let rows: [(&str, bool, &str); 8] = [
        (
            "/dev/kvm",
            report.probes.kvm.available,
            &report.probes.kvm.detail,
        ),
        (
            "/dev/vhost-net",
            report.probes.vhost_net.available,
            &report.probes.vhost_net.detail,
        ),
        (
            "/dev/fuse",
            report.probes.fuse.available,
            &report.probes.fuse.detail,
        ),
        (
            "User namespaces",
            report.probes.user_namespaces.available,
            &report.probes.user_namespaces.detail,
        ),
        (
            "cgroup v2 delegation",
            report.probes.cgroup_v2_delegation.available,
            &report.probes.cgroup_v2_delegation.detail,
        ),
        (
            "IPv6 loopback (::1)",
            report.probes.ipv6_loopback.available,
            &report.probes.ipv6_loopback.detail,
        ),
        (
            "Memory limit (memory.max)",
            report.probes.memory_limit.enforceable,
            &report.probes.memory_limit.detail,
        ),
        (
            "DRI render nodes",
            report.probes.dri_render_nodes.available,
            &report.probes.dri_render_nodes.detail,
        ),
    ];

    for (label, ok, detail) in rows {
        let status = if ok { "yes" } else { "no" };
        out.push_str(&format!("  {label:<26} {status:<4} {detail}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_self_cgroup_v2_handles_unified_hybrid_and_missing() {
        assert_eq!(
            parse_proc_self_cgroup_v2("0::/user.slice/user-1000.slice\n"),
            Some("/user.slice/user-1000.slice".to_owned())
        );
        assert_eq!(
            parse_proc_self_cgroup_v2("12:memory:/kubepods\n0::/sandbox/app\n"),
            Some("/sandbox/app".to_owned())
        );
        assert_eq!(parse_proc_self_cgroup_v2("0::\n"), Some("/".to_owned()));
        assert_eq!(parse_proc_self_cgroup_v2("12:memory:/kubepods\n"), None);
    }

    #[test]
    fn probe_device_node_reports_missing_and_accessible_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = probe_device_node(&dir.path().join("kvm"));
        assert!(!missing.exists);
        assert!(!missing.available);
        assert_eq!(missing.detail, "not found");

        let present_path = dir.path().join("fuse");
        fs::write(&present_path, b"").expect("create fake device");
        let present = probe_device_node(&present_path);
        assert!(present.exists);
        assert!(present.available);
        assert_eq!(present.detail, "accessible (rw)");
    }

    #[test]
    fn probe_cgroup_v2_delegation_detects_writable_cgroup_and_controllers() {
        let root = tempfile::tempdir().expect("tempdir");
        let missing_v2 = probe_cgroup_v2_delegation_in(root.path(), "/sandbox");
        assert!(!missing_v2.available);

        fs::write(root.path().join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        let sub = root.path().join("sandbox");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        fs::write(sub.join("cgroup.subtree_control"), "memory pids\n").unwrap();

        let delegated = probe_cgroup_v2_delegation_in(root.path(), "/sandbox");
        assert!(delegated.available);
        assert_eq!(delegated.cgroup_path.as_deref(), Some("/sandbox"));
        assert_eq!(delegated.controllers, vec!["cpu", "memory", "pids"]);
        assert_eq!(delegated.subtree_control, vec!["memory", "pids"]);
        // Verify the probe cleaned up its temporary child directory.
        assert!(
            !sub.join(format!(".cw-probe-{}", std::process::id()))
                .exists()
        );
    }

    #[test]
    fn probe_memory_limit_walks_hierarchy_for_lowest_enforced_limit() {
        let root = tempfile::tempdir().expect("tempdir");
        let parent = root.path().join("pod");
        let leaf = parent.join("container");
        fs::create_dir_all(&leaf).unwrap();

        // Unlimited at leaf, enforced at parent -> picks parent limit.
        fs::write(parent.join("memory.max"), "8589934592\n").unwrap();
        fs::write(leaf.join("memory.max"), "max\n").unwrap();
        fs::write(leaf.join("memory.current"), "104857600\n").unwrap();

        let probe = probe_memory_limit_in(root.path(), "/pod/container");
        assert!(probe.readable);
        assert!(probe.enforceable);
        assert_eq!(probe.limit_bytes, Some(8_589_934_592));
        assert_eq!(probe.current_bytes, Some(104_857_600));
        assert_eq!(probe.raw.as_deref(), Some("8589934592"));

        // Tighter leaf limit overrides parent limit.
        fs::write(leaf.join("memory.max"), "4294967296\n").unwrap();
        let tighter = probe_memory_limit_in(root.path(), "/pod/container");
        assert_eq!(tighter.limit_bytes, Some(4_294_967_296));

        // All max -> readable but not enforceable.
        fs::write(parent.join("memory.max"), "max\n").unwrap();
        fs::write(leaf.join("memory.max"), "max\n").unwrap();
        let unlimited = probe_memory_limit_in(root.path(), "/pod/container");
        assert!(unlimited.readable);
        assert!(!unlimited.enforceable);
        assert_eq!(unlimited.limit_bytes, None);
        assert_eq!(unlimited.raw.as_deref(), Some("max"));
    }

    #[test]
    fn probe_dri_render_nodes_filters_and_sorts_render_nodes() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("card0"), b"").unwrap();
        fs::write(dir.path().join("renderD129"), b"").unwrap();
        fs::write(dir.path().join("renderD128"), b"").unwrap();

        let probe = probe_dri_render_nodes_in(dir.path());
        assert!(probe.available);
        assert_eq!(probe.nodes.len(), 2);
        assert!(probe.nodes[0].path.ends_with("renderD128"));
        assert!(probe.nodes[0].accessible);
        assert!(probe.nodes[1].path.ends_with("renderD129"));
        assert!(probe.nodes[1].accessible);
    }

    #[test]
    fn runtime_probe_json_schema_and_text_output_are_well_formed() {
        let report = run_runtime_probe();
        let value = serde_json::to_value(&report).expect("serialize probe report");
        assert_eq!(value["os"], std::env::consts::OS);
        assert_eq!(value["arch"], std::env::consts::ARCH);
        assert!(value["probes"]["kvm"]["path"].is_string());
        assert!(value["probes"]["vhost_net"]["path"].is_string());
        assert!(value["probes"]["fuse"]["path"].is_string());
        assert!(value["probes"]["user_namespaces"]["available"].is_boolean());
        assert!(value["probes"]["cgroup_v2_delegation"]["available"].is_boolean());
        assert!(value["probes"]["ipv6_loopback"]["available"].is_boolean());
        assert!(value["probes"]["memory_limit"]["readable"].is_boolean());
        assert!(value["probes"]["memory_limit"]["enforceable"].is_boolean());
        assert!(value["probes"]["dri_render_nodes"]["nodes"].is_array());

        let text = format_probe_text(&report);
        assert!(
            !text.contains('\x1b'),
            "text output must not contain ANSI escapes"
        );
        assert!(text.contains("/dev/kvm"));
        assert!(text.contains("/dev/vhost-net"));
        assert!(text.contains("/dev/fuse"));
        assert!(text.contains("User namespaces"));
        assert!(text.contains("cgroup v2 delegation"));
        assert!(text.contains("IPv6 loopback (::1)"));
        assert!(text.contains("Memory limit (memory.max)"));
        assert!(text.contains("DRI render nodes"));
    }
}
