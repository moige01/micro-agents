#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};

use ma_vmm::firecracker::watchdog::ParentDeathWatchdog;

const SIGKILL: i32 = 9;
const OWNER_TARGET_ENV: &str = "MA_WATCHDOG_TEST_TARGET_PID";
const ARMED_LINE: &str = "watchdog-armed";

#[test]
fn dropping_the_watchdog_kills_a_live_target() {
    let mut target = Command::new("sleep").arg("30").spawn().unwrap();
    let watchdog = ParentDeathWatchdog::spawn(target.id()).unwrap();

    drop(watchdog);

    assert_eq!(target.wait().unwrap().signal(), Some(SIGKILL));
}

#[test]
fn dropping_the_watchdog_after_the_target_exited_is_harmless() {
    let mut target = Command::new("true").spawn().unwrap();
    let watchdog = ParentDeathWatchdog::spawn(target.id()).unwrap();
    assert!(target.wait().unwrap().success());

    drop(watchdog);
}

#[test]
fn a_crashed_owner_gets_its_target_killed() {
    let mut target = Command::new("sleep").arg("30").spawn().unwrap();
    let mut owner = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "owner_process_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(OWNER_TARGET_ENV, target.id().to_string())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = owner.stdout.take().unwrap();
    let armed = BufReader::new(stdout)
        .lines()
        .map_while(Result::ok)
        .any(|line| line.contains(ARMED_LINE));
    assert!(armed, "owner process never armed its watchdog");
    let _ = owner.wait();

    assert_eq!(target.wait().unwrap().signal(), Some(SIGKILL));
}

/// Child-process half of `a_crashed_owner_gets_its_target_killed`: arms a watchdog and aborts
/// without running destructors, the way a crashing Runtime daemon would.
#[test]
fn owner_process_entry() {
    let Ok(raw_pid) = std::env::var(OWNER_TARGET_ENV) else {
        return;
    };
    let watchdog = ParentDeathWatchdog::spawn(raw_pid.parse().unwrap()).unwrap();
    println!("{ARMED_LINE}");
    std::mem::forget(watchdog);
    std::process::abort();
}
