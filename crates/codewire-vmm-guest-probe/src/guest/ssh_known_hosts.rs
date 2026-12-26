//! SSH `known_hosts` seeding in the workspace user's persistent home.

use super::*;

/// The largest `~/.ssh/known_hosts` the guest reads; a larger one is left
/// alone.
const MAX_KNOWN_HOSTS_BYTES: u64 = 4 * 1024 * 1024;
const SSH_DIRECTORY_MODE: u32 = 0o700;
const KNOWN_HOSTS_FILE_MODE: u32 = 0o644;

/// Seed the workspace user's `~/.ssh/known_hosts` with GitHub's published host
/// keys (while the SSH credential client is selected) and any validated
/// `repositories[].known_hosts` pins from `codewire.yaml`. A failure is
/// reported without logging key contents and never stops the boot.
pub(super) fn seed_ssh_known_hosts(
    identity: &WorkspaceIdentity,
    clients: codewire_access::ManagedCredentialClients,
    repository_known_hosts: &[String],
) {
    if let Err(error) = seed_ssh_known_hosts_at(
        Path::new(HOME_MERGED_PATH),
        identity,
        clients,
        repository_known_hosts,
    ) {
        eprintln!("SSH host keys were not recorded in the workspace home: {error:#}");
    }
}

/// Root writes in the user's home before the workspace starts, so every step
/// is relative to the mounted home, never follows a symlink and never crosses
/// a mount. Only a `~/.ssh` directory and a regular `known_hosts` file of the
/// workspace user are used; ones the guest creates get that owner and modes
/// `0700` and `0644`. Missing lines are appended, compared as whole lines;
/// existing lines are never rewritten, reordered or removed.
pub(super) fn seed_ssh_known_hosts_at(
    home: &Path,
    identity: &WorkspaceIdentity,
    clients: codewire_access::ManagedCredentialClients,
    repository_known_hosts: &[String],
) -> Result<()> {
    for line in repository_known_hosts {
        if !codewire_project::is_canonical_known_host_line(line) {
            bail!("invalid SSH known_hosts entry");
        }
    }

    let mut desired: Vec<&str> = Vec::new();
    if clients.contains(codewire_access::ManagedCredentialClient::Ssh) {
        desired.extend(codewire_access::GITHUB_SSH_KNOWN_HOSTS);
    }
    desired.extend(repository_known_hosts.iter().map(String::as_str));
    if desired.is_empty() {
        return Ok(());
    }

    let confined = ResolveFlags::BENEATH
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_XDEV;
    let uid = Some(rustix::fs::Uid::from_raw(identity.uid));
    let gid = Some(rustix::fs::Gid::from_raw(identity.gid));
    let home = rustix::fs::open(
        home,
        RustixOFlags::RDONLY
            | RustixOFlags::DIRECTORY
            | RustixOFlags::NOFOLLOW
            | RustixOFlags::CLOEXEC,
        RustixMode::empty(),
    )
    .context("open workspace home for SSH host keys")?;
    let created =
        match rustix::fs::mkdirat(&home, ".ssh", RustixMode::from_raw_mode(SSH_DIRECTORY_MODE)) {
            Ok(()) => true,
            Err(RustixErrno::EXIST) => false,
            Err(error) => return Err(error).context("create workspace ~/.ssh"),
        };
    let ssh = match rustix::fs::openat2(
        &home,
        ".ssh",
        RustixOFlags::RDONLY
            | RustixOFlags::DIRECTORY
            | RustixOFlags::NOFOLLOW
            | RustixOFlags::CLOEXEC,
        RustixMode::empty(),
        confined,
    ) {
        Ok(ssh) => ssh,
        // A symlink, a file or another mount: the user's.
        Err(RustixErrno::LOOP | RustixErrno::NOTDIR | RustixErrno::XDEV) => return Ok(()),
        Err(error) => return Err(error).context("open workspace ~/.ssh"),
    };
    if created {
        rustix::fs::fchown(&ssh, uid, gid).context("set workspace ~/.ssh ownership")?;
        rustix::fs::fchmod(&ssh, RustixMode::from_raw_mode(SSH_DIRECTORY_MODE))
            .context("set workspace ~/.ssh mode")?;
    }
    let stat = rustix::fs::fstat(&ssh).context("inspect workspace ~/.ssh")?;
    if RustixFileType::from_raw_mode(stat.st_mode) != RustixFileType::Directory
        || stat.st_uid != identity.uid
    {
        return Ok(());
    }
    let file = match rustix::fs::openat2(
        &ssh,
        "known_hosts",
        RustixOFlags::RDWR
            | RustixOFlags::CREATE
            | RustixOFlags::EXCL
            | RustixOFlags::NOFOLLOW
            | RustixOFlags::CLOEXEC,
        RustixMode::from_raw_mode(KNOWN_HOSTS_FILE_MODE),
        confined,
    ) {
        Ok(file) => {
            rustix::fs::fchown(&file, uid, gid).context("set known_hosts ownership")?;
            rustix::fs::fchmod(&file, RustixMode::from_raw_mode(KNOWN_HOSTS_FILE_MODE))
                .context("set known_hosts mode")?;
            file
        }
        Err(RustixErrno::EXIST) => match rustix::fs::openat2(
            &ssh,
            "known_hosts",
            RustixOFlags::RDWR
                | RustixOFlags::NOFOLLOW
                | RustixOFlags::NONBLOCK
                | RustixOFlags::CLOEXEC,
            RustixMode::empty(),
            confined,
        ) {
            Ok(file) => file,
            Err(RustixErrno::LOOP | RustixErrno::NXIO | RustixErrno::ISDIR | RustixErrno::XDEV) => {
                return Ok(());
            }
            Err(error) => return Err(error).context("open workspace known_hosts"),
        },
        Err(error) => return Err(error).context("create workspace known_hosts"),
    };
    let stat = rustix::fs::fstat(&file).context("inspect workspace known_hosts")?;
    if RustixFileType::from_raw_mode(stat.st_mode) != RustixFileType::RegularFile
        || stat.st_uid != identity.uid
    {
        return Ok(());
    }
    let mut file = File::from(file);
    let mut existing = Vec::new();
    (&mut file)
        .take(MAX_KNOWN_HOSTS_BYTES + 1)
        .read_to_end(&mut existing)
        .context("read workspace known_hosts")?;
    if existing.len() as u64 > MAX_KNOWN_HOSTS_BYTES {
        return Ok(());
    }
    let additions = known_hosts_additions(&existing, desired);
    if additions.is_empty() {
        return Ok(());
    }
    file.seek(SeekFrom::End(0))
        .context("seek workspace known_hosts")?;
    file.write_all(&additions)
        .context("append SSH host keys to workspace known_hosts")?;
    file.sync_all().context("sync workspace known_hosts")
}

fn known_hosts_additions<'a>(existing: &[u8], lines: impl IntoIterator<Item = &'a str>) -> Vec<u8> {
    let mut additions = Vec::new();
    let mut seen = BTreeSet::new();
    for line in lines {
        if !seen.insert(line) {
            continue;
        }
        let present = existing
            .split(|byte| *byte == b'\n')
            .any(|current| current.strip_suffix(b"\r").unwrap_or(current) == line.as_bytes());
        if present {
            continue;
        }
        if additions.is_empty() && !existing.is_empty() && !existing.ends_with(b"\n") {
            additions.push(b'\n');
        }
        additions.extend_from_slice(line.as_bytes());
        additions.push(b'\n');
    }
    additions
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const EXAMPLE_KEY: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIDAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAx";

    fn current_identity() -> WorkspaceIdentity {
        let mut identity = super::super::tests::test_workspace_plan().identity;
        identity.uid = rustix::process::geteuid().as_raw();
        identity.gid = rustix::process::getegid().as_raw();
        identity
    }

    #[test]
    fn github_host_keys_are_seeded_into_the_workspace_home_while_the_key_is_selected() {
        let ssh = codewire_access::ManagedCredentialClients::from_profile_slots(["ssh"]).unwrap();
        let github =
            codewire_access::ManagedCredentialClients::from_profile_slots(["github"]).unwrap();
        let identity = current_identity();
        let all = format!("{}\n", codewire_access::GITHUB_SSH_KNOWN_HOSTS.join("\n"));

        // Not selected and no repository pins: nothing is created.
        let temporary = TempDir::new().unwrap();
        let home = temporary.path().join("home");
        fs::create_dir(&home).unwrap();
        seed_ssh_known_hosts_at(&home, &identity, github, &[]).unwrap();
        assert!(fs::read_dir(&home).unwrap().next().is_none());

        // Created with the workspace owner and safe modes (0700 / 0644), then idempotent.
        seed_ssh_known_hosts_at(&home, &identity, ssh, &[]).unwrap();
        let known_hosts = home.join(".ssh/known_hosts");
        assert_eq!(fs::read_to_string(&known_hosts).unwrap(), all);
        let directory = fs::symlink_metadata(home.join(".ssh")).unwrap();
        assert_eq!(directory.permissions().mode() & 0o777, 0o700);
        assert_eq!(
            (directory.uid(), directory.gid()),
            (identity.uid, identity.gid)
        );
        let file = fs::symlink_metadata(&known_hosts).unwrap();
        assert_eq!(file.permissions().mode() & 0o777, 0o644);
        assert_eq!((file.uid(), file.gid()), (identity.uid, identity.gid));
        seed_ssh_known_hosts_at(&home, &identity, ssh, &[]).unwrap();
        assert_eq!(fs::read_to_string(&known_hosts).unwrap(), all);

        // The user's own lines stay, and only the missing ones are appended.
        let own = format!(
            "git.example.test ssh-ed25519 QUJDRA==\n{}\n",
            codewire_access::GITHUB_SSH_KNOWN_HOSTS[2]
        );
        fs::write(&known_hosts, &own).unwrap();
        seed_ssh_known_hosts_at(&home, &identity, ssh, &[]).unwrap();
        assert_eq!(
            fs::read_to_string(&known_hosts).unwrap(),
            format!(
                "{own}{}\n{}\n",
                codewire_access::GITHUB_SSH_KNOWN_HOSTS[0],
                codewire_access::GITHUB_SSH_KNOWN_HOSTS[1]
            )
        );

        // A symlinked `~/.ssh` or `known_hosts` is the user's and untouched.
        let outside = temporary.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let linked = temporary.path().join("linked-home");
        fs::create_dir(&linked).unwrap();
        std::os::unix::fs::symlink(&outside, linked.join(".ssh")).unwrap();
        seed_ssh_known_hosts_at(&linked, &identity, ssh, &[]).unwrap();
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
        let target = temporary.path().join("target");
        fs::write(&target, b"outside-sentinel").unwrap();
        fs::remove_file(&known_hosts).unwrap();
        std::os::unix::fs::symlink(&target, &known_hosts).unwrap();
        seed_ssh_known_hosts_at(&home, &identity, ssh, &[]).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"outside-sentinel");
    }

    #[test]
    fn repository_known_hosts_are_propagated_and_preserve_baked_in_keys() {
        let ssh = codewire_access::ManagedCredentialClients::from_profile_slots(["ssh"]).unwrap();
        let none = codewire_access::ManagedCredentialClients::default();
        let identity = current_identity();
        let pin_default = format!("git.example.test ssh-ed25519 {EXAMPLE_KEY}");
        let pin_port = format!("[git.example.test]:2222 ssh-ed25519 {EXAMPLE_KEY}");

        // Existing baked-in keys (without trailing newline) are preserved and pins appended.
        let temporary = TempDir::new().unwrap();
        let home = temporary.path().join("home");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        let known_hosts = home.join(".ssh/known_hosts");
        let baked_in = codewire_access::GITHUB_SSH_KNOWN_HOSTS[1];
        fs::write(&known_hosts, baked_in).unwrap();

        seed_ssh_known_hosts_at(
            &home,
            &identity,
            ssh,
            &[
                pin_default.clone(),
                pin_port.clone(),
                pin_default.clone(),
                codewire_access::GITHUB_SSH_KNOWN_HOSTS[1].to_owned(),
            ],
        )
        .unwrap();

        let contents = fs::read_to_string(&known_hosts).unwrap();
        assert_eq!(
            contents,
            format!(
                "{baked_in}\n{}\n{}\n{pin_default}\n{pin_port}\n",
                codewire_access::GITHUB_SSH_KNOWN_HOSTS[0],
                codewire_access::GITHUB_SSH_KNOWN_HOSTS[2],
            )
        );

        // Re-running is idempotent (no duplicate lines).
        seed_ssh_known_hosts_at(
            &home,
            &identity,
            ssh,
            &[pin_default.clone(), pin_port.clone()],
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&known_hosts).unwrap(), contents);

        // Repository pins are still written even without the SSH credential client selected.
        let home_without_ssh = temporary.path().join("home-without-ssh");
        fs::create_dir(&home_without_ssh).unwrap();
        seed_ssh_known_hosts_at(
            &home_without_ssh,
            &identity,
            none,
            std::slice::from_ref(&pin_default),
        )
        .unwrap();
        let kh_without_ssh = home_without_ssh.join(".ssh/known_hosts");
        assert_eq!(
            fs::read_to_string(&kh_without_ssh).unwrap(),
            format!("{pin_default}\n")
        );
        assert_eq!(
            fs::symlink_metadata(home_without_ssh.join(".ssh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&kh_without_ssh)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
    }

    #[test]
    fn malformed_repository_known_hosts_are_rejected_without_mutating_home() {
        let ssh = codewire_access::ManagedCredentialClients::from_profile_slots(["ssh"]).unwrap();
        let identity = current_identity();
        let temporary = TempDir::new().unwrap();
        let home = temporary.path().join("home");
        fs::create_dir(&home).unwrap();

        let malformed = [
            format!(
                "git.example.test ssh-ed25519 {EXAMPLE_KEY}\nother.invalid ssh-ed25519 {EXAMPLE_KEY}"
            ),
            format!("git.example.test ssh-ed25519 {EXAMPLE_KEY}\r"),
            format!("git.example.test ssh-ed25519 {EXAMPLE_KEY}\0"),
            format!("*.example.test ssh-ed25519 {EXAMPLE_KEY}"),
            format!("git.example.test,alias.example.test ssh-ed25519 {EXAMPLE_KEY}"),
            format!("@cert-authority git.example.test ssh-ed25519 {EXAMPLE_KEY}"),
            format!("[git.example.test]:22 ssh-ed25519 {EXAMPLE_KEY}"),
            format!("GIT.EXAMPLE.TEST ssh-ed25519 {EXAMPLE_KEY}"),
            "git.example.test ssh-ed25519 A".to_owned(),
            "git.example.test".to_owned(),
            String::new(),
        ];

        for bad in malformed {
            let error = seed_ssh_known_hosts_at(&home, &identity, ssh, std::slice::from_ref(&bad))
                .expect_err("malformed known_hosts line must be rejected");
            let message = format!("{error:#}");
            assert!(
                !message.contains("git.example.test") && !message.contains(EXAMPLE_KEY),
                "error must not echo untrusted entry contents: {message}"
            );
            assert!(
                fs::read_dir(&home).unwrap().next().is_none(),
                "rejected entry must not create ~/.ssh"
            );
        }
    }
}
