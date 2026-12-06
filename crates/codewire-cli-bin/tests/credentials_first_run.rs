//! Built-CLI tests for `cw credentials` first run, empty lists, `profiles`,
//! signed-out choices and next-step lines (journey `cred-first-run`, #4937).
#![cfg(any(target_os = "linux", target_os = "macos"))]
// A test reports failure by panicking, so it may unwrap.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn cw_in(root: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cw"));
    cmd.args(args)
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .env("XDG_DATA_HOME", root.join("xdg-data"))
        .env("XDG_STATE_HOME", root.join("xdg-state"))
        .env("XDG_CACHE_HOME", root.join("xdg-cache"))
        .env("CW_CONFIG_DIR", root.join("config"))
        .env("CW_MESH_DATA_DIR", root.join("mesh"))
        .env("LANG", "C.UTF-8")
        .env("LC_ALL", "C.UTF-8")
        .env_remove("CODEWIRE_SERVER_URL")
        .env_remove("CODEWIRE_API_KEY")
        .env_remove("CODEWIRE_TOKEN")
        .env_remove("CODEWIRE_SANDBOX_SERVER_URL")
        .env_remove("NO_COLOR")
        .env_remove("TERM");
    cmd
}

fn run_cw(root: &Path, args: &[&str]) -> Output {
    cw_in(root, args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

fn run_cw_with_stdin(root: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = cw_in(root, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

struct AuthorityShutdownGuard {
    root: PathBuf,
    cred_root: PathBuf,
}

impl Drop for AuthorityShutdownGuard {
    fn drop(&mut self) {
        if self.cred_root.exists() {
            let _ = cw_in(
                &self.root,
                &[
                    "__local-credential-authority-probe",
                    "--root",
                    self.cred_root.to_str().unwrap(),
                    "--shutdown",
                ],
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        }
    }
}

#[test]
fn fresh_home_signed_out_first_run_empty_lists_and_json() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();

    let bare = run_cw(root, &["credentials"]);
    assert!(
        bare.status.success(),
        "{:?}",
        String::from_utf8_lossy(&bare.stderr)
    );
    let bare_out = String::from_utf8(bare.stdout).unwrap();
    assert_eq!(
        bare_out,
        "No credentials yet.\n\n\
         A credential is a sign-in or a key for a provider.\n\
         A profile is the set of credentials a sandbox or VM may use.\n\n\
         → cw credentials connect\n"
    );
    assert!(!bare_out.contains('\x1b'));
    assert!(
        !root.join("mesh").join("credentials-v1").exists(),
        "read-only first run must not create a local credential store"
    );

    let dumb = cw_in(root, &["credentials"])
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(dumb.status.success());
    let dumb_out = String::from_utf8(dumb.stdout).unwrap();
    assert!(
        dumb_out.ends_with("-> cw credentials connect\n"),
        "{dumb_out}"
    );
    assert!(!dumb_out.contains('\x1b'));

    let bare_local = run_cw(root, &["credentials", "--local"]);
    assert!(bare_local.status.success());
    assert_eq!(String::from_utf8(bare_local.stdout).unwrap(), bare_out);

    let bare_cloud = run_cw(root, &["credentials", "--cloud"]);
    assert!(bare_cloud.status.success());
    let bare_cloud_out = String::from_utf8(bare_cloud.stdout).unwrap();
    assert_eq!(bare_cloud_out, "Not signed in\n→ cw login\n");
    assert!(!bare_cloud_out.contains('\x1b'));

    let list = run_cw(root, &["credentials", "list"]);
    assert!(
        list.status.success(),
        "{:?}",
        String::from_utf8_lossy(&list.stderr)
    );
    let list_out = String::from_utf8(list.stdout).unwrap();
    assert_eq!(
        list_out,
        "On this computer\n\
         No credentials yet.\n\
         → cw credentials connect\n\n\
         In your Codewire account\n\
         Not signed in\n\
         → cw login\n"
    );
    assert!(!list_out.contains('\x1b'));

    let profiles = run_cw(root, &["credentials", "profiles"]);
    assert!(
        profiles.status.success(),
        "{:?}",
        String::from_utf8_lossy(&profiles.stderr)
    );
    let profiles_out = String::from_utf8(profiles.stdout).unwrap();
    assert_eq!(
        profiles_out,
        "On this computer\n\
         No profiles yet.\n\
         → cw credentials --profile NAME set PROVIDER CREDENTIAL\n\n\
         In your Codewire account\n\
         Not signed in\n\
         → cw login\n"
    );
    assert!(!profiles_out.contains('\x1b'));

    for args in [
        &["credentials", "--local", "profiles", "--output", "json"][..],
        &["credentials", "--local", "profiles", "-o", "json"][..],
        &["credentials", "--cloud", "list", "--output", "json"][..],
        &["credentials", "--cloud", "profiles", "--output", "json"][..],
    ] {
        let out = run_cw(root, args);
        assert!(
            out.status.success(),
            "{args:?}: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(!stdout.contains('\x1b'));
        let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(parsed, serde_json::json!([]), "{args:?}");
    }

    for args in [
        &["credentials", "--cloud", "list"][..],
        &["credentials", "--cloud", "profiles"][..],
        &["credentials", "--cloud", "get", "work"][..],
        &["credentials", "--cloud", "--profile", "work", "get"][..],
        &["credentials", "--cloud", "--profile", "work", "revisions"][..],
    ] {
        let out = run_cw(root, args);
        assert!(
            out.status.success(),
            "{args:?}: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert_eq!(stdout, "Not signed in\n→ cw login\n", "{args:?}");
        assert!(!stdout.contains('\x1b'));
    }

    let write_signed_out = run_cw(root, &["credentials", "--cloud", "delete", "work", "--yes"]);
    assert!(!write_signed_out.status.success());
    let err = String::from_utf8(write_signed_out.stderr).unwrap();
    assert_eq!(err, "✗ Not signed in\n→ cw login\n");
    assert!(!err.contains('\x1b'));

    let dumb_add = cw_in(root, &["credentials", "add"])
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(!dumb_add.status.success());
    let dumb_err = String::from_utf8(dumb_add.stderr).unwrap();
    assert!(dumb_err.contains("--name NAME"), "{dumb_err}");
    assert!(!dumb_err.contains('\x1b'));
}

fn write_file_store_config(mesh: &Path) {
    fs::create_dir_all(mesh).unwrap();
    fs::set_permissions(mesh, fs::Permissions::from_mode(0o700)).unwrap();
    let config = mesh.join("config.toml");
    fs::write(&config, "local_credential_store = \"file\"\n").unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn local_file_store_transitions_from_first_run_to_list_and_emits_next_steps() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mesh = root.join("mesh");
    write_file_store_config(&mesh);
    let _guard = AuthorityShutdownGuard {
        root: root.to_path_buf(),
        cred_root: mesh.join("credentials-v1"),
    };

    let added = run_cw_with_stdin(
        root,
        &["credentials", "--local", "add", "openai", "--name", "work"],
        b"sk-synthetic-4937-key\n",
    );
    assert!(
        added.status.success(),
        "{:?}",
        String::from_utf8_lossy(&added.stderr)
    );
    let added_out = String::from_utf8(added.stdout).unwrap();
    assert!(!added_out.contains('\x1b'));
    assert!(
        added_out.ends_with("→ cw credentials --local --profile PROFILE set openai work\n"),
        "{added_out}"
    );

    // Once a credential is stored, bare `cw credentials` lists rather than
    // showing the first-run explanation.
    let listed = run_cw(root, &["credentials"]);
    assert!(
        listed.status.success(),
        "{:?}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let listed_out = String::from_utf8(listed.stdout).unwrap();
    assert!(!listed_out.contains('\x1b'));
    assert!(
        !listed_out.contains("A credential is a sign-in"),
        "{listed_out}"
    );
    assert!(listed_out.contains("On this computer\n"), "{listed_out}");
    assert!(listed_out.contains("work"), "{listed_out}");
    assert!(listed_out.contains("OpenAI API key"), "{listed_out}");
    assert!(
        listed_out.contains("In your Codewire account\nNot signed in\n→ cw login\n"),
        "{listed_out}"
    );

    let set = run_cw(
        root,
        &[
            "credentials",
            "--local",
            "--profile",
            "dev",
            "set",
            "openai",
            "work",
        ],
    );
    assert!(
        set.status.success(),
        "{:?}",
        String::from_utf8_lossy(&set.stderr)
    );
    let set_out = String::from_utf8(set.stdout).unwrap();
    assert!(!set_out.contains('\x1b'));
    assert!(
        set_out.contains("Created profile \"dev\" with work"),
        "{set_out}"
    );
    assert!(
        set_out.ends_with("→ cw create --local --profile local:dev\n"),
        "{set_out}"
    );

    let profiles = run_cw(root, &["credentials", "--local", "profiles"]);
    assert!(profiles.status.success());
    let profiles_out = String::from_utf8(profiles.stdout).unwrap();
    assert!(profiles_out.contains("dev (default)"), "{profiles_out}");
    assert!(
        profiles_out.contains("OpenAI API key: work"),
        "{profiles_out}"
    );
    assert!(!profiles_out.contains('\x1b'));

    let profiles_json = run_cw(
        root,
        &["credentials", "--local", "profiles", "--output", "json"],
    );
    assert!(profiles_json.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&profiles_json.stdout).unwrap();
    assert_eq!(parsed.as_array().unwrap().len(), 1);
    assert_eq!(parsed[0]["name"], "dev");
    assert_eq!(parsed[0]["is_default"], true);

    let default_cmd = run_cw(
        root,
        &["credentials", "--local", "profiles", "default", "dev"],
    );
    assert!(
        default_cmd.status.success(),
        "{:?}",
        String::from_utf8_lossy(&default_cmd.stderr)
    );
    let default_out = String::from_utf8(default_cmd.stdout).unwrap();
    assert_eq!(default_out, "→ cw create --local\n");

    let unset = run_cw(
        root,
        &[
            "credentials",
            "--local",
            "--profile",
            "dev",
            "unset",
            "openai",
        ],
    );
    assert!(
        unset.status.success(),
        "{:?}",
        String::from_utf8_lossy(&unset.stderr)
    );
    let unset_out = String::from_utf8(unset.stdout).unwrap();
    assert!(
        unset_out.ends_with("→ cw create --local --profile local:dev\n"),
        "{unset_out}"
    );

    let generated = run_cw(
        root,
        &[
            "credentials",
            "--local",
            "generate",
            "ssh",
            "--name",
            "mykey",
        ],
    );
    assert!(
        generated.status.success(),
        "{:?}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let gen_out = String::from_utf8(generated.stdout).unwrap();
    assert!(!gen_out.contains('\x1b'));
    assert!(
        gen_out.ends_with("→ cw credentials --local --profile PROFILE set ssh mykey\n"),
        "{gen_out}"
    );
}

#[test]
fn pty_signed_out_connect_takes_local_store_without_offering_account() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mesh = root.join("mesh");
    write_file_store_config(&mesh);

    let (mut master, mut slave) = (-1, -1);
    // SAFETY: valid pointers for master/slave; null termios/winsize ask the OS for defaults.
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(opened, 0);
    // SAFETY: successful openpty returned two distinct owned descriptors.
    let (mut master, slave) =
        unsafe { (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave)) };
    // SAFETY: live descriptor, F_GETFL takes no pointer.
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    assert_ne!(flags, -1);
    // SAFETY: live descriptor, sets O_NONBLOCK on this test's PTY.
    let set = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
    assert_ne!(set, -1);

    let mut child: Child = cw_in(root, &["credentials", "connect"])
        .env("TERM", "xterm-256color")
        .env("NO_COLOR", "1")
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave))
        .spawn()
        .unwrap();

    let mut output = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mut buf = [0u8; 4096];
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => output.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(err) => panic!("read PTY: {err}"),
        }
        let text = String::from_utf8_lossy(&output);
        if text.contains("Which credential?") {
            break;
        }
        assert!(
            child.try_wait().unwrap().is_none(),
            "CLI exited early: {text}"
        );
        assert!(
            Instant::now() < deadline,
            "timed out waiting for picker: {text}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // Cancel the credential picker cleanly with Esc.
    let _ = master.write_all(&[0x1b]);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let mut buf = [0u8; 4096];
        match master.read(&mut buf) {
            Ok(0) => {}
            Ok(n) => output.extend_from_slice(&buf[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {}
        }
        if child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for exit");
        std::thread::sleep(Duration::from_millis(10));
    }

    let text = String::from_utf8_lossy(&output);
    assert!(
        text.contains("On this computer") || text.contains("On this Mac"),
        "{text}"
    );
    assert!(text.contains("for local VMs on this machine"), "{text}");
    assert!(
        !text.contains("Where should Codewire store this credential?"),
        "signed-out connect must not show store picker: {text}"
    );
    assert!(
        !text.contains("In your Codewire account"),
        "signed-out connect must not offer account store: {text}"
    );
}
