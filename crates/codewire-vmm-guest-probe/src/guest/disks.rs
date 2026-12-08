//! Finding the VM's block disks (`vd*` virtio-blk or `wd*` Wasm `kwblk`) by serial.

use super::*;

const KWBLK_SERIALS_PREFIX: &str = "codewire.kwblk_serials=";
const MAX_DISK_SERIAL_LEN: usize = 64;

pub fn find_disk_by_serial(
    sys_block_path: &Path,
    dev_path: &Path,
    expected_serial: &str,
) -> Result<PathBuf> {
    let cmdline = fs::read_to_string("/proc/cmdline").ok();
    find_disk_by_serial_with_cmdline(
        sys_block_path,
        dev_path,
        expected_serial,
        cmdline.as_deref(),
    )
}

pub(crate) fn find_disk_by_serial_with_cmdline(
    sys_block_path: &Path,
    dev_path: &Path,
    expected_serial: &str,
    cmdline: Option<&str>,
) -> Result<PathBuf> {
    ensure!(!expected_serial.is_empty(), "disk serial must not be empty");
    let kwblk_serials = cmdline.map(parse_kwblk_serials).transpose()?;
    let mut matches = Vec::new();
    for entry in fs::read_dir(sys_block_path)
        .with_context(|| format!("read block-device class {}", sys_block_path.display()))?
    {
        let entry = entry.context("read block-device class entry")?;
        let name = entry.file_name();
        if !valid_virtio_block_name(&name) {
            continue;
        }
        let serial_path = entry.path().join("serial");
        let serial = if let Ok(raw) = read_bounded(&serial_path, 64) {
            let Ok(text) = std::str::from_utf8(&raw) else {
                continue;
            };
            Some(text.trim_end_matches(['\r', '\n']).to_owned())
        } else if name.as_bytes().starts_with(b"wd") {
            let Some(name_str) = name.to_str() else {
                continue;
            };
            kwblk_serials
                .as_ref()
                .and_then(|map| map.get(name_str).cloned())
        } else {
            None
        };
        if serial.as_deref() == Some(expected_serial) {
            matches.push(dev_path.join(name));
        }
    }

    match matches.as_slice() {
        [path] => Ok(path.clone()),
        [] => bail!("virtio block disk with required serial is absent"),
        _ => bail!("multiple virtio block disks use the required serial"),
    }
}

fn parse_kwblk_serials(cmdline: &str) -> Result<std::collections::BTreeMap<String, String>> {
    let mut map = std::collections::BTreeMap::new();
    let mut seen_token = false;
    for token in cmdline.split_ascii_whitespace() {
        let Some(spec) = token.strip_prefix(KWBLK_SERIALS_PREFIX) else {
            continue;
        };
        ensure!(
            !seen_token,
            "duplicate codewire.kwblk_serials token in kernel command line"
        );
        seen_token = true;
        ensure!(!spec.is_empty(), "codewire.kwblk_serials must not be empty");
        for pair in spec.split(',') {
            let Some((device, serial)) = pair.split_once(':') else {
                bail!("malformed codewire.kwblk_serials entry");
            };
            ensure!(
                valid_kwblk_name(device.as_bytes()) && valid_disk_serial(serial),
                "invalid device or serial in codewire.kwblk_serials"
            );
            ensure!(
                map.insert(device.to_owned(), serial.to_owned()).is_none(),
                "duplicate device in codewire.kwblk_serials"
            );
        }
    }
    Ok(map)
}

fn valid_disk_serial(serial: &str) -> bool {
    !serial.is_empty()
        && serial.len() <= MAX_DISK_SERIAL_LEN
        && serial.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(super) fn wait_for_disk_by_serial(
    sys_block_path: &Path,
    dev_path: &Path,
    serial: &str,
    timeout: Duration,
) -> Result<PathBuf> {
    let deadline = Instant::now() + timeout;
    loop {
        match find_disk_by_serial(sys_block_path, dev_path, serial) {
            Ok(path) => return Ok(path),
            Err(error)
                if error.to_string().starts_with("multiple ")
                    || error.to_string().contains("codewire.kwblk_serials") =>
            {
                return Err(error);
            }
            Err(error) if Instant::now() >= deadline => {
                return Err(error).with_context(|| format!("discover required {serial} disk"));
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn valid_virtio_block_name(name: &OsStr) -> bool {
    let name = name.as_bytes();
    name.len() >= 3
        && (name.starts_with(b"vd") || name.starts_with(b"wd"))
        && name[2..].iter().all(u8::is_ascii_lowercase)
}

fn valid_kwblk_name(name: &[u8]) -> bool {
    name.len() >= 3 && name.starts_with(b"wd") && name[2..].iter().all(u8::is_ascii_lowercase)
}

pub(super) fn validate_block_device(path: &Path) -> Result<()> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("inspect guest block device {}", path.display()))?;
    ensure!(
        metadata.file_type().is_block_device(),
        "guest disk path is not a block device"
    );
    Ok(())
}

/// Verifies that no virtio/kwblk device carries `forbidden_serial`. Used in
/// unified single-disk mode so a misconfigured hybrid attachment of `CWROOT1`
/// or `CWDOCKER1` fails closed rather than being silently ignored.
pub(super) fn ensure_disk_serial_absent(
    sys_block_path: &Path,
    dev_path: &Path,
    forbidden_serial: &str,
) -> Result<()> {
    let cmdline = fs::read_to_string("/proc/cmdline").ok();
    ensure_disk_serial_absent_with_cmdline(
        sys_block_path,
        dev_path,
        forbidden_serial,
        cmdline.as_deref(),
    )
}

pub(crate) fn ensure_disk_serial_absent_with_cmdline(
    sys_block_path: &Path,
    dev_path: &Path,
    forbidden_serial: &str,
    cmdline: Option<&str>,
) -> Result<()> {
    match find_disk_by_serial_with_cmdline(sys_block_path, dev_path, forbidden_serial, cmdline) {
        Ok(path) => bail!(
            "unexpected {forbidden_serial} disk {} attached under unified disk layout",
            path.display()
        ),
        Err(error) if error.to_string().contains("is absent") => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn kwblk_disks_discover_serials_from_sysfs_or_cmdline_and_refuse_duplicates() {
        let temporary = TempDir::new().unwrap();
        let sys = temporary.path().join("sys");
        let dev = temporary.path().join("dev");
        fs::create_dir_all(&sys).unwrap();
        fs::create_dir_all(&dev).unwrap();
        for name in ["wda", "wdb", "wdc", "wda1"] {
            fs::create_dir(sys.join(name)).unwrap();
        }
        let cmdline =
            "console=hvc0 rdinit=/init codewire.kwblk_serials=wda:CWSTATE1,wdb:CWROOT1,wdc:CWSEED1";

        assert_eq!(
            find_disk_by_serial_with_cmdline(&sys, &dev, STATE_DISK_SERIAL, Some(cmdline)).unwrap(),
            dev.join("wda")
        );
        assert_eq!(
            find_disk_by_serial_with_cmdline(&sys, &dev, ROOT_DISK_SERIAL, Some(cmdline)).unwrap(),
            dev.join("wdb")
        );
        assert_eq!(
            find_disk_by_serial_with_cmdline(&sys, &dev, SEED_DISK_SERIAL, Some(cmdline)).unwrap(),
            dev.join("wdc")
        );

        // A duplicate serial across two kwblk disks is refused.
        let dup_serial = "console=hvc0 codewire.kwblk_serials=wda:CWSTATE1,wdb:CWSTATE1";
        assert!(
            find_disk_by_serial_with_cmdline(&sys, &dev, STATE_DISK_SERIAL, Some(dup_serial))
                .unwrap_err()
                .to_string()
                .contains("multiple")
        );

        // A duplicate device or non-kwblk device in codewire.kwblk_serials is refused.
        let dup_dev = "console=hvc0 codewire.kwblk_serials=wda:CWSTATE1,wda:CWROOT1";
        assert!(
            find_disk_by_serial_with_cmdline(&sys, &dev, STATE_DISK_SERIAL, Some(dup_dev))
                .unwrap_err()
                .to_string()
                .contains("duplicate device")
        );
        let bad_dev = "console=hvc0 codewire.kwblk_serials=vda:CWSTATE1";
        assert!(
            find_disk_by_serial_with_cmdline(&sys, &dev, STATE_DISK_SERIAL, Some(bad_dev))
                .unwrap_err()
                .to_string()
                .contains("invalid device")
        );

        // A duplicate codewire.kwblk_serials= token or oversized serial (>64 bytes) is refused.
        let dup_token =
            "console=hvc0 codewire.kwblk_serials=wda:CWSTATE1 codewire.kwblk_serials=wdb:CWROOT1";
        assert!(
            find_disk_by_serial_with_cmdline(&sys, &dev, STATE_DISK_SERIAL, Some(dup_token))
                .unwrap_err()
                .to_string()
                .contains("duplicate codewire.kwblk_serials token")
        );
        let oversized = format!("console=hvc0 codewire.kwblk_serials=wda:{}", "A".repeat(65));
        assert!(
            find_disk_by_serial_with_cmdline(&sys, &dev, STATE_DISK_SERIAL, Some(&oversized))
                .unwrap_err()
                .to_string()
                .contains("invalid device or serial")
        );
    }

    #[test]
    fn ensure_disk_serial_absent_rejects_unexpected_root_or_docker_disks() {
        let temporary = TempDir::new().unwrap();
        let sys = temporary.path().join("sys");
        let dev = temporary.path().join("dev");
        fs::create_dir_all(sys.join("vda")).unwrap();
        fs::create_dir_all(sys.join("vdb")).unwrap();
        fs::create_dir_all(&dev).unwrap();
        fs::write(sys.join("vda/serial"), STATE_DISK_SERIAL).unwrap();
        fs::write(sys.join("vdb/serial"), SEED_DISK_SERIAL).unwrap();

        ensure_disk_serial_absent_with_cmdline(&sys, &dev, ROOT_DISK_SERIAL, None).unwrap();
        ensure_disk_serial_absent_with_cmdline(&sys, &dev, DOCKER_DISK_SERIAL, None).unwrap();

        fs::create_dir_all(sys.join("vdc")).unwrap();
        fs::write(sys.join("vdc/serial"), ROOT_DISK_SERIAL).unwrap();
        let err =
            ensure_disk_serial_absent_with_cmdline(&sys, &dev, ROOT_DISK_SERIAL, None).unwrap_err();
        assert!(err.to_string().contains("unexpected CWROOT1 disk"));
        ensure_disk_serial_absent_with_cmdline(&sys, &dev, DOCKER_DISK_SERIAL, None).unwrap();

        fs::create_dir_all(sys.join("vdd")).unwrap();
        fs::write(sys.join("vdd/serial"), DOCKER_DISK_SERIAL).unwrap();
        let err = ensure_disk_serial_absent_with_cmdline(&sys, &dev, DOCKER_DISK_SERIAL, None)
            .unwrap_err();
        assert!(err.to_string().contains("unexpected CWDOCKER1 disk"));
    }
}
