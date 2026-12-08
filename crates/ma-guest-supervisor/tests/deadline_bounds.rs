use std::time::Duration;

use ma_guest_supervisor::harvest::harvest_run_root;

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri cannot interpret `fdopendir`, used by the harvest directory walker"
)]
fn harvest_with_maximum_deadline_does_not_panic() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("artifacts")).unwrap();
    let mut sink = Vec::new();

    let report = harvest_run_root(tmp.path(), false, Duration::MAX, &mut sink).unwrap();

    assert_eq!(report.file_count, 0);
}
