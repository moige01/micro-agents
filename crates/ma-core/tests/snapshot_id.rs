use ma_core::domain::find_sentinel_tokens;
use ma_core::traits::SnapshotId;

#[test]
fn snapshot_id_parses_valid_and_rejects_invalid_values() {
    let valid = SnapshotId::parse("snap_01JABC123").expect("valid snapshot id should parse");
    assert_eq!(valid.as_str(), "snap_01JABC123");
    assert_eq!(valid.to_string(), "snap_01JABC123");

    let json = serde_json::to_string(&valid).expect("serialize snapshot id");
    assert_eq!(json, "\"snap_01JABC123\"");
    let roundtrip: SnapshotId = serde_json::from_str(&json).expect("deserialize valid snapshot id");
    assert_eq!(roundtrip, valid);

    for bad in [
        "",
        " ",
        "snap id",
        "snap\tid",
        "snap\nid",
        "snap\x00id",
        "snap\x1bid",
    ] {
        let err = SnapshotId::parse(bad).expect_err("invalid snapshot id must fail parse");
        assert!(err.is_invalid_input(), "expected invalid_input for {bad:?}");

        let raw_json = serde_json::to_string(bad).expect("encode json string");
        assert!(
            serde_json::from_str::<SnapshotId>(&raw_json).is_err(),
            "deserialization must reject invalid snapshot id {bad:?}"
        );
    }
}

#[test]
fn find_sentinel_tokens_extracts_all_matches() {
    let found = find_sentinel_tokens("Authorization: Bearer ma_sec_abc123 and ma_sec_XYZ-99_0");
    assert_eq!(found, vec!["ma_sec_abc123", "ma_sec_XYZ-99_0"]);
    assert_eq!(
        find_sentinel_tokens("no sentinels here"),
        Vec::<&str>::new()
    );
}
