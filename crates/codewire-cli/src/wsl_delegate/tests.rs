use std::cell::RefCell;

use clap::Parser as _;

use super::*;

struct FakeWslRunner {
    readiness: WslReadiness,
    wslpath_overrides: Vec<(String, String)>,
    exit_result: Result<i32, io::ErrorKind>,
    invoked: RefCell<Vec<Vec<String>>>,
}

impl FakeWslRunner {
    fn ready(exit_code: i32) -> Self {
        Self {
            readiness: WslReadiness::Ready("/home/user/.local/bin/cw".to_owned()),
            wslpath_overrides: Vec::new(),
            exit_result: Ok(exit_code),
            invoked: RefCell::new(Vec::new()),
        }
    }
}

impl WslRunner for FakeWslRunner {
    fn probe_cw(&self, _distro: Option<&str>) -> WslReadiness {
        self.readiness.clone()
    }

    fn wslpath(&self, _distro: Option<&str>, windows_path: &str) -> Option<String> {
        self.wslpath_overrides
            .iter()
            .find(|(from, _)| from == windows_path)
            .map(|(_, to)| to.clone())
    }

    fn run(&self, wsl_args: &[String]) -> io::Result<i32> {
        self.invoked.borrow_mut().push(wsl_args.to_vec());
        self.exit_result.map_err(io::Error::from)
    }
}

#[test]
fn windows_drive_and_wsl_unc_paths_translate_deterministically() {
    assert_eq!(
        translate_windows_path(r"C:\Users\user\src\app"),
        Some("/mnt/c/Users/user/src/app".to_owned())
    );
    assert_eq!(
        translate_windows_path("D:/Work/My Repo/"),
        Some("/mnt/d/Work/My Repo".to_owned())
    );
    assert_eq!(
        translate_windows_path(r"\\?\E:\projects\demo"),
        Some("/mnt/e/projects/demo".to_owned())
    );
    assert_eq!(translate_windows_path(r"C:\"), Some("/mnt/c".to_owned()));
    assert_eq!(
        translate_windows_path(r"\\wsl.localhost\Ubuntu\home\user\repo"),
        Some("/home/user/repo".to_owned())
    );
    assert_eq!(
        translate_windows_path(r"\\wsl$\Debian\workspace\demo"),
        Some("/workspace/demo".to_owned())
    );
    assert_eq!(translate_windows_path("/workspace/app"), None);
    assert_eq!(translate_windows_path("./relative"), None);
}

#[test]
fn args_translate_host_paths_without_rewriting_remote_command_args() {
    let no_wslpath = |_: &str| None;
    let argv: Vec<String> = [
        r"C:\Program Files\Codewire\cw.exe",
        "create",
        "--local",
        "--path",
        r"C:\Users\user\repo",
        r"--file=.\codewire.yaml",
        "--spec",
        r"C:\Users\user\spec.json",
        "--mount",
        r"D:\data:/workspace/data:ro",
        "--mount",
        r"\\?\D:\extended:/workspace/extended:ro",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(
        translate_args_for_wsl(&argv, &no_wslpath),
        vec![
            "create",
            "--local",
            "--path",
            "/mnt/c/Users/user/repo",
            "--file=./codewire.yaml",
            "--spec",
            "/mnt/c/Users/user/spec.json",
            "--mount",
            "/mnt/d/data:/workspace/data:ro",
            "--mount",
            "/mnt/d/extended:/workspace/extended:ro",
        ]
    );

    // `--spec -` reads stdin and stays untouched.
    let spec_stdin: Vec<String> = ["cw.exe", "create", "--local", "--spec", "-"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        translate_args_for_wsl(&spec_stdin, &no_wslpath),
        vec!["create", "--local", "--spec", "-"]
    );

    // Everything after `--` belongs to the guest command and stays untouched.
    let exec_argv: Vec<String> = [
        "cw.exe",
        "exec",
        "--local",
        "--in",
        "dev",
        "--",
        "echo",
        r"C:\keep\literal",
        "--path",
        r"D:\keep",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(
        translate_args_for_wsl(&exec_argv, &no_wslpath),
        vec![
            "exec",
            "--local",
            "--in",
            "dev",
            "--",
            "echo",
            r"C:\keep\literal",
            "--path",
            r"D:\keep",
        ]
    );

    // `cw cp` translates only the Windows side, never `ENV:/remote`.
    let cp_argv: Vec<String> = [
        "cw.exe",
        "--local",
        "cp",
        r"C:\Users\user\notes.txt",
        "dev:/workspace/notes.txt",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(
        translate_args_for_wsl(&cp_argv, &no_wslpath),
        vec![
            "--local",
            "cp",
            "/mnt/c/Users/user/notes.txt",
            "dev:/workspace/notes.txt",
        ]
    );
}

#[test]
fn should_delegate_selects_local_and_never_cloud() {
    let parse = |args: &[&str]| {
        let cli = Cli::try_parse_from(args).unwrap();
        let placement = cli.placement().unwrap();
        should_delegate(&cli, placement)
    };
    assert!(parse(&["cw", "create", "--local"]));
    assert!(parse(&["cw", "--local", "credentials", "list"]));
    assert!(parse(&["cw", "--local", "secrets", "list"]));
    assert!(parse(&["cw", "setup", "--local"]));
    assert!(parse(&["cw", "checkpoint", "ls"]));
    assert!(parse(&["cw", "mesh", "status"]));
    assert!(parse(&["cw", "shell", "--stdio", "cw-local-app"]));
    assert!(parse(&["cw", "ssh", "known-hosts", "cw-local-app"]));

    assert!(!parse(&["cw", "create", "--cloud"]));
    assert!(!parse(&["cw", "--cloud", "credentials", "list"]));
    assert!(!parse(&["cw", "ls"]));
    assert!(!parse(&["cw", "login"]));
    assert!(!parse(&["cw", "doctor"]));
    assert!(!parse(&["cw", "shell", "--stdio", "cw-cloud-app"]));
    assert!(!parse(&["cw", "shell", "--stdio", "cw-host-build-box-app"]));
    assert!(!parse(&[
        "cw",
        "ssh",
        "known-hosts",
        "cw-host-build-box-app"
    ]));
}

#[test]
fn delegate_with_forwards_resolved_cw_path_translated_args_and_cwd_to_wsl() {
    let runner = FakeWslRunner::ready(0);
    let argv = vec![
        r"C:\Users\user\AppData\Local\Codewire\bin\cw.exe".to_owned(),
        "create".to_owned(),
        "--local".to_owned(),
        "--path".to_owned(),
        r"C:\Users\user\project".to_owned(),
    ];
    delegate_with(
        &argv,
        Some(r"C:\Users\user\project"),
        Some("Ubuntu-24.04"),
        &runner,
    )
    .unwrap();
    assert_eq!(
        *runner.invoked.borrow(),
        vec![vec![
            "-d",
            "Ubuntu-24.04",
            "--cd",
            "/mnt/c/Users/user/project",
            "--",
            "/home/user/.local/bin/cw",
            "create",
            "--local",
            "--path",
            "/mnt/c/Users/user/project",
        ]]
    );
}

#[test]
fn delegate_with_propagates_child_exit_status_and_reports_missing_setup() {
    let failing = FakeWslRunner::ready(42);
    let err = delegate_with(
        &["cw.exe".to_owned(), "ls".to_owned(), "--local".to_owned()],
        None,
        None,
        &failing,
    )
    .unwrap_err();
    assert_eq!(exit_code(&err), Some(42));

    for (readiness, distro, expected_text, expected_step) in [
        (
            WslReadiness::WslMissing,
            None,
            "`wsl.exe` was not found",
            "wsl --install",
        ),
        (
            WslReadiness::NoDistroInstalled,
            None,
            "no",
            "wsl --install -d Ubuntu",
        ),
        (
            WslReadiness::CwMissingInWsl,
            None,
            "Linux `cw` is not installed inside your default WSL2 distribution",
            WSL_INSTALL_CW_CMD,
        ),
        (
            WslReadiness::CwMissingInWsl,
            Some("Ubuntu-24.04"),
            "Linux `cw` is not installed inside WSL2 distribution `Ubuntu-24.04`",
            "wsl -d Ubuntu-24.04 -- sh -c \"curl -fsSL https://codewire.sh/install.sh | sh\"",
        ),
    ] {
        let runner = FakeWslRunner {
            readiness,
            wslpath_overrides: Vec::new(),
            exit_result: Ok(0),
            invoked: RefCell::new(Vec::new()),
        };
        let err = delegate_with(
            &["cw.exe".to_owned(), "ls".to_owned(), "--local".to_owned()],
            None,
            distro,
            &runner,
        )
        .unwrap_err();
        assert!(runner.invoked.borrow().is_empty());
        assert_eq!(exit_code(&err), None);
        let rendered = crate::error_report::render(
            &err,
            crate::output::Style::new(false, crate::output::Charset::Unicode),
        );
        assert!(rendered.contains(expected_text), "{rendered}");
        assert!(
            rendered.contains(&format!("→ {expected_step}")),
            "{rendered}"
        );
    }
}

#[test]
fn utf16le_wsl_errors_decode_and_classify_cleanly() {
    let msg = "Windows Subsystem for Linux has no installed distributions.\r\n";
    let bytes: Vec<u8> = msg.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let decoded = decode_wsl_output(&bytes);
    assert_eq!(
        classify_wsl_probe(Some(1), &decoded),
        WslReadiness::NoDistroInstalled
    );
    assert_eq!(
        classify_wsl_probe(Some(127), "sh: 1: cw: not found\n"),
        WslReadiness::CwMissingInWsl
    );
}
