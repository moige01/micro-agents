use std::process::Stdio;
use std::time::Duration;

use ma_vz_helper::parent_watch::{
    ParentDeathReason, ParentWatchHandle, watch_parent_eof_async, watch_parent_eof_sync,
};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn async_parent_watch_blocks_while_pipe_open_and_triggers_immediately_on_eof() {
    let (mut parent_write, child_read) = tokio::io::duplex(64);
    let mut handle = ParentWatchHandle::from_async_reader(child_read);

    // Parent writes optional keepalive byte; watcher must stay alive.
    parent_write.write_all(b"k").await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(handle.try_reason(), None);

    // Closing parent write end simulates daemon crash or teardown -> immediate PipeEof.
    drop(parent_write);
    let reason = tokio::time::timeout(Duration::from_secs(2), handle.wait())
        .await
        .expect("watcher should complete immediately on EOF");
    assert_eq!(reason, ParentDeathReason::PipeEof);

    // Direct async function also returns PipeEof on immediate empty stream.
    let (pw2, cr2) = tokio::io::duplex(16);
    drop(pw2);
    assert_eq!(
        watch_parent_eof_async(cr2).await,
        ParentDeathReason::PipeEof
    );

    // Sync reader returns PipeEof on empty slice.
    assert_eq!(
        watch_parent_eof_sync(&b"keepalive"[..]),
        ParentDeathReason::PipeEof
    );
}

#[tokio::test]
async fn real_vz_helper_binary_exits_immediately_when_parent_pipe_closes_and_prints_entitlements() {
    let bin = env!("CARGO_BIN_EXE_micro-agents-vz-helper");

    // Verify --print-entitlements outputs valid Apple virtualization plist.
    let plist_out = tokio::process::Command::new(bin)
        .arg("--print-entitlements")
        .output()
        .await
        .unwrap();
    assert!(plist_out.status.success());
    let plist_str = String::from_utf8(plist_out.stdout).unwrap();
    assert!(ma_vz_helper::entitlements::parse_entitlements_has_virtualization(&plist_str));

    // Spawn helper in parent-death stdin watch mode and drop stdin to simulate abnormal daemon exit.
    let mut child = tokio::process::Command::new(bin)
        .arg("--watch-parent-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let mut parent_pipe = child.stdin.take().expect("piped stdin");
    parent_pipe.write_all(b"ping").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        child.try_wait().unwrap().is_none(),
        "helper must stay alive while parent pipe is open"
    );

    // Abnormal daemon exit closes the OS write end of the pipe -> helper must terminate promptly.
    drop(parent_pipe);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("helper must terminate immediately after parent pipe EOF")
        .unwrap();
    assert!(status.success());
}
