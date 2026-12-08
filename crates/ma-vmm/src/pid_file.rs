//! `vmm.pid` records that let orphan reaping tell a stale VMM child from a reused PID.
//!
//! The file holds `"<pid> <start_time>\n"`, with the start time in seconds since the Unix epoch.
//! A bare PID cannot be trusted at reap time: once the child exits, the OS may hand its PID to an
//! unrelated process. The recorded start time pins the record to the one process it named.

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// Smallest PID that names a single ordinary process: `kill(0, ..)` signals the caller's whole
/// process group and PID 1 is `init`.
const MIN_SIGNALABLE_PID: u32 = 2;

/// Largest PID representable as a positive `pid_t`; larger values wrap negative, and
/// `kill(-n, ..)` signals the whole process group `n`.
const MAX_SIGNALABLE_PID: u32 = i32::MAX.unsigned_abs();

/// A spawned VMM child process identified by its PID and start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PidRecord {
    pid: u32,
    start_time: u64,
}

impl PidRecord {
    fn new(pid: u32, start_time: u64) -> Self {
        Self { pid, start_time }
    }

    /// Records live process `pid` with its start time; `None` if it already exited.
    pub(crate) fn capture(pid: u32) -> Option<Self> {
        process_start_time(pid).map(|start_time| Self::new(pid, start_time))
    }

    /// The recorded PID, always within `2..=i32::MAX` so it converts to a positive `pid_t`.
    pub(crate) fn pid(self) -> u32 {
        self.pid
    }

    /// Writes the record to `path`, replacing any previous contents.
    pub(crate) fn write_to(self, path: impl AsRef<Path>) -> io::Result<()> {
        fs::write(path, self.to_string())
    }

    /// Reads the record at `path` and returns it only while its PID still names the same process.
    ///
    /// Returns `None` when the file is missing, malformed, a legacy PID-only record, or when the
    /// process exited or its PID now belongs to a process with a different start time.
    pub(crate) fn read_live(path: impl AsRef<Path>) -> Option<Self> {
        let record = Self::parse(&fs::read_to_string(path).ok()?)?;
        record
            .is_same_process(process_start_time(record.pid))
            .then_some(record)
    }

    fn parse(raw: &str) -> Option<Self> {
        let (pid, start_time) = raw.trim().split_once(' ')?;
        let pid = pid
            .parse()
            .ok()
            .filter(|pid| (MIN_SIGNALABLE_PID..=MAX_SIGNALABLE_PID).contains(pid))?;
        Some(Self::new(pid, start_time.parse().ok()?))
    }

    fn is_same_process(self, live_start_time: Option<u64>) -> bool {
        live_start_time == Some(self.start_time)
    }
}

impl fmt::Display for PidRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} {}", self.pid, self.start_time)
    }
}

/// Start time of live process `pid` in seconds since the Unix epoch, or `None` once it exited.
fn process_start_time(pid: u32) -> Option<u64> {
    let pid = Pid::from_u32(pid);
    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), ProcessRefreshKind::new());
    system.process(pid).map(sysinfo::Process::start_time)
}

#[cfg(test)]
mod tests {
    use super::PidRecord;

    #[test]
    fn round_trips_through_its_file_format() {
        let record = PidRecord::new(4242, 1_733_650_000);
        assert_eq!(record.to_string(), "4242 1733650000\n");
        assert_eq!(PidRecord::parse("4242 1733650000\n"), Some(record));
    }

    #[test]
    fn rejects_legacy_malformed_and_unsignalable_records() {
        for raw in [
            "",
            "4242",
            "4242\n",
            "abc 1733650000",
            "4242 later",
            "4242 1733650000 7",
            "0 1733650000",
            "1 1733650000",
            "-5 1733650000",
            "2147483648 1733650000",
        ] {
            assert_eq!(PidRecord::parse(raw), None, "accepted {raw:?}");
        }
        assert!(PidRecord::parse("2147483647 1").is_some());
    }

    #[test]
    fn identifies_only_a_live_process_with_the_recorded_start_time() {
        let record = PidRecord::new(4242, 1_733_650_000);
        assert!(record.is_same_process(Some(1_733_650_000)));
        assert!(
            !record.is_same_process(Some(1_733_650_901)),
            "PID reused by a later process"
        );
        assert!(!record.is_same_process(None), "process already exited");
    }

    #[test]
    fn read_live_returns_a_record_only_while_its_process_is_still_running() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vmm.pid");
        assert_eq!(PidRecord::read_live(&path), None, "missing file");

        let me = PidRecord::capture(std::process::id()).expect("own process is alive");
        me.write_to(&path).unwrap();
        assert_eq!(
            PidRecord::read_live(&path).map(PidRecord::pid),
            Some(std::process::id())
        );

        let reused = PidRecord::new(me.pid, me.start_time + 1);
        reused.write_to(&path).unwrap();
        assert_eq!(
            PidRecord::read_live(&path),
            None,
            "PID now names another process"
        );

        std::fs::write(&path, me.pid.to_string()).unwrap();
        assert_eq!(PidRecord::read_live(&path), None, "legacy PID-only file");
    }
}
