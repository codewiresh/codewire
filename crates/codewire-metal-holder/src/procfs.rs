use std::fs;
use std::io;

/// Parse field 3 (`state`) and field 22 (`starttime`, in clock ticks since
/// boot) from a Linux `/proc/<pid>/stat` line.
///
/// Handles arbitrary process names in field 2 `(comm)` including spaces and
/// nested parentheses by locating the final `')'` before splitting fields 3..N.
pub fn parse_proc_stat_state_and_start_ticks(stat_contents: &str) -> io::Result<(char, u64)> {
    let close_paren = stat_contents.rfind(')').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed /proc/<pid>/stat: missing ')'",
        )
    })?;
    let after_comm = stat_contents
        .get(close_paren + 1..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated /proc/<pid>/stat"))?;
    let mut fields = after_comm.split_whitespace();
    let state = fields
        .next()
        .and_then(|s| s.chars().next())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed /proc/<pid>/stat: missing field 3 (state)",
            )
        })?;
    // Field 3 (`state`) was consumed above (index 0), so field 22 (`starttime`) is 18 fields further.
    let field_22 = fields.nth(18).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed /proc/<pid>/stat: missing field 22 (starttime)",
        )
    })?;
    let ticks = field_22.parse::<u64>().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid starttime in /proc/<pid>/stat ({field_22:?}): {err}"),
        )
    })?;
    Ok((state, ticks))
}

/// Parse field 22 (`starttime`, in clock ticks since boot) from a Linux
/// `/proc/<pid>/stat` line.
pub fn parse_proc_stat_start_ticks(stat_contents: &str) -> io::Result<u64> {
    parse_proc_stat_state_and_start_ticks(stat_contents).map(|(_, ticks)| ticks)
}

/// Read field 3 (`state`) and field 22 (`starttime`) from `/proc/<pid>/stat`.
pub fn read_proc_state_and_start_ticks(pid: u32) -> io::Result<(char, u64)> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    parse_proc_stat_state_and_start_ticks(&raw)
}

/// Read field 22 (`starttime`) from `/proc/<pid>/stat` to defeat PID reuse.
pub fn read_proc_start_ticks(pid: u32) -> io::Result<u64> {
    read_proc_state_and_start_ticks(pid).map(|(_, ticks)| ticks)
}

/// Return `true` when `pid` exists in `/proc`, is not a zombie or dead task,
/// and (when `expected_start_ticks > 0`) matches its recorded `starttime`.
pub fn is_proc_alive_with_start_ticks(pid: u32, expected_start_ticks: u64) -> bool {
    let Ok((state, actual_ticks)) = read_proc_state_and_start_ticks(pid) else {
        return false;
    };
    if matches!(state, 'Z' | 'X' | 'x') {
        return false;
    }
    if expected_start_ticks > 0 && actual_ticks != expected_start_ticks {
        return false;
    }
    true
}

/// Best-effort lookup of the first live direct child `(pid, start_ticks)` of
/// `parent_pid` via `/proc/<pid>/task/<pid>/children`.
pub fn find_first_child(parent_pid: u32) -> Option<(u32, u64)> {
    let raw = fs::read_to_string(format!("/proc/{parent_pid}/task/{parent_pid}/children")).ok()?;
    for token in raw.split_whitespace() {
        if let Ok(child_pid) = token.parse::<u32>()
            && let Ok((state, ticks)) = read_proc_state_and_start_ticks(child_pid)
            && !matches!(state, 'Z' | 'X' | 'x')
        {
            return Some((child_pid, ticks));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_starttime_with_spaces_and_parens_in_comm() {
        // Synthetic /proc/<pid>/stat line with nested parens and spaces in comm.
        // Fields after ')': 3=S, 4=1, ..., 22=987654
        let sample = "12345 (cloud (hyper) visor) S 1 12345 12345 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 4 0 987654 1024 50\n";
        assert_eq!(
            parse_proc_stat_state_and_start_ticks(sample).expect("parse"),
            ('S', 987654)
        );
        assert_eq!(parse_proc_stat_start_ticks(sample).expect("parse"), 987654);

        let zombie =
            "12345 (sleep) Z 1 12345 12345 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 0 0\n";
        assert_eq!(
            parse_proc_stat_state_and_start_ticks(zombie).expect("parse zombie"),
            ('Z', 987654)
        );
    }

    #[test]
    fn rejects_malformed_proc_stat() {
        assert!(parse_proc_stat_start_ticks("12345 no_parens").is_err());
        assert!(parse_proc_stat_start_ticks("12345 (short) S 1 2").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_current_process_start_ticks() {
        let ticks = read_proc_start_ticks(std::process::id()).expect("read own start ticks");
        assert!(ticks > 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_liveness_checks_state_and_start_ticks() {
        let self_pid = std::process::id();
        let self_ticks = read_proc_start_ticks(self_pid).expect("read own start ticks");
        assert!(is_proc_alive_with_start_ticks(self_pid, self_ticks));
        assert!(is_proc_alive_with_start_ticks(self_pid, 0));
        assert!(!is_proc_alive_with_start_ticks(
            self_pid,
            self_ticks.wrapping_add(1)
        ));
        assert!(!is_proc_alive_with_start_ticks(u32::MAX - 100, 12345));

        // Spawn a short-lived child without reaping it yet so it becomes a
        // zombie ('Z') and confirm liveness rejects it.
        let mut child = std::process::Command::new("/bin/true")
            .spawn()
            .expect("spawn /bin/true");
        let child_pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if matches!(read_proc_state_and_start_ticks(child_pid), Ok(('Z', _))) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            !is_proc_alive_with_start_ticks(child_pid, 0),
            "zombie process must not be treated as alive"
        );
        let _ = child.wait();
    }
}
