use std::collections::BTreeMap;

use ma_guest_supervisor::config::{
    OPT_BIN_GUEST_PATH, PROXY_CA_GUEST_PATH, WorkspaceMountPlan, build_exec_env, merge_env_layers,
    plan_rootfs_overlay, plan_workspace_mount,
};
use ma_guest_supervisor::runtime::{
    IFF_RUNNING_FLAG, IFF_UP_FLAG, LOOPBACK_IFACE, enable_loopback_flags, encode_iface_name,
};
use ma_proto::WorkspaceMode;

#[test]
fn merges_env_with_strict_runtime_over_manifest_over_oci_precedence() {
    let oci = vec![
        ("SHARED".to_owned(), "from_oci".to_owned()),
        ("OCI_ONLY".to_owned(), "1".to_owned()),
        ("MANIFEST_WINS".to_owned(), "from_oci".to_owned()),
    ];
    let manifest = vec![
        ("SHARED".to_owned(), "from_manifest".to_owned()),
        ("MANIFEST_WINS".to_owned(), "from_manifest".to_owned()),
        ("MANIFEST_ONLY".to_owned(), "2".to_owned()),
    ];
    let runtime = vec![
        ("SHARED".to_owned(), "from_runtime".to_owned()),
        ("MICRO_AGENTS_BASE_SHA".to_owned(), "4b22777".to_owned()),
        ("ANTHROPIC_API_KEY".to_owned(), "ma_sec_tok123".to_owned()),
    ];

    let merged: BTreeMap<String, String> = merge_env_layers(&oci, &manifest, &runtime)
        .into_iter()
        .collect();

    assert_eq!(
        merged.get("SHARED").map(String::as_str),
        Some("from_runtime")
    );
    assert_eq!(
        merged.get("MANIFEST_WINS").map(String::as_str),
        Some("from_manifest")
    );
    assert_eq!(merged.get("OCI_ONLY").map(String::as_str), Some("1"));
    assert_eq!(merged.get("MANIFEST_ONLY").map(String::as_str), Some("2"));
    assert_eq!(
        merged.get("MICRO_AGENTS_BASE_SHA").map(String::as_str),
        Some("4b22777")
    );
    assert_eq!(
        merged.get("ANTHROPIC_API_KEY").map(String::as_str),
        Some("ma_sec_tok123")
    );
}

#[test]
fn build_exec_env_injects_loopback_proxy_ca_and_opt_bin_path_when_egress_enabled() {
    let oci = vec![
        ("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned()),
        (
            "HTTP_PROXY".to_owned(),
            "http://evil.invalid:9999".to_owned(),
        ),
    ];
    let host_exec = vec![
        ("MICRO_AGENTS_HEAD_SHA".to_owned(), "9f86d08".to_owned()),
        ("MICRO_AGENTS_BASE_SHA".to_owned(), "4b22777".to_owned()),
        ("ANTHROPIC_API_KEY".to_owned(), "ma_sec_sentinel".to_owned()),
    ];

    let env: BTreeMap<String, String> =
        build_exec_env(&oci, &host_exec, Some(43_210), Some(PROXY_CA_GUEST_PATH))
            .into_iter()
            .collect();

    assert_eq!(
        env.get("HTTP_PROXY").map(String::as_str),
        Some("http://127.0.0.1:43210")
    );
    assert_eq!(
        env.get("HTTPS_PROXY").map(String::as_str),
        Some("http://127.0.0.1:43210")
    );
    assert_eq!(
        env.get("http_proxy").map(String::as_str),
        Some("http://127.0.0.1:43210")
    );
    assert_eq!(
        env.get("https_proxy").map(String::as_str),
        Some("http://127.0.0.1:43210")
    );
    assert_eq!(
        env.get("NO_PROXY").map(String::as_str),
        Some("127.0.0.1,localhost")
    );
    assert_eq!(
        env.get("SSL_CERT_FILE").map(String::as_str),
        Some(PROXY_CA_GUEST_PATH)
    );
    assert_eq!(
        env.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
        Some(PROXY_CA_GUEST_PATH)
    );
    assert_eq!(
        env.get("REQUESTS_CA_BUNDLE").map(String::as_str),
        Some(PROXY_CA_GUEST_PATH)
    );
    assert_eq!(
        env.get("CURL_CA_BUNDLE").map(String::as_str),
        Some(PROXY_CA_GUEST_PATH)
    );
    assert!(
        env.get("PATH")
            .unwrap()
            .split(':')
            .any(|seg| seg == OPT_BIN_GUEST_PATH),
        "PATH must contain {OPT_BIN_GUEST_PATH}"
    );
    assert_eq!(
        env.get("MICRO_AGENTS_HEAD_SHA").map(String::as_str),
        Some("9f86d08")
    );
    assert_eq!(
        env.get("ANTHROPIC_API_KEY").map(String::as_str),
        Some("ma_sec_sentinel")
    );
}

#[test]
fn build_exec_env_strips_proxy_vars_when_air_gapped() {
    let oci = vec![
        ("HTTP_PROXY".to_owned(), "http://stale:8080".to_owned()),
        ("HTTPS_PROXY".to_owned(), "http://stale:8080".to_owned()),
    ];
    let env: BTreeMap<String, String> = build_exec_env(&oci, &[], None, None).into_iter().collect();

    assert!(!env.contains_key("HTTP_PROXY"));
    assert!(!env.contains_key("HTTPS_PROXY"));
    assert!(!env.contains_key("SSL_CERT_FILE"));
}

#[test]
fn plans_rootfs_and_workspace_mounts_for_none_read_only_and_read_write() {
    let rootfs = plan_rootfs_overlay();
    assert_eq!(
        rootfs.mount_options(),
        "lowerdir=/mnt/lower,upperdir=/mnt/scratch/upper,workdir=/mnt/scratch/work"
    );
    assert_eq!(rootfs.target, "/mnt/merged");

    assert_eq!(
        plan_workspace_mount(WorkspaceMode::None),
        WorkspaceMountPlan::None
    );

    assert_eq!(
        plan_workspace_mount(WorkspaceMode::ReadOnly),
        WorkspaceMountPlan::DirectReadOnly {
            device: "/dev/vdc".to_owned(),
            target: "/mnt/merged/workspace".to_owned(),
        }
    );

    match plan_workspace_mount(WorkspaceMode::ReadWrite) {
        WorkspaceMountPlan::OverlayReadWrite { device, overlay } => {
            assert_eq!(device, "/dev/vdc");
            assert_eq!(overlay.target, "/mnt/merged/workspace");
            assert_eq!(
                overlay.mount_options(),
                "lowerdir=/mnt/workspace_lower,upperdir=/mnt/scratch/workspace_upper,workdir=/mnt/scratch/workspace_work"
            );
        }
        other => panic!("expected OverlayReadWrite, got {other:?}"),
    }
}

#[test]
fn enable_loopback_flags_sets_up_and_running_while_preserving_existing_bits() {
    let iff_loopback: i16 = 0x0008;
    let updated = enable_loopback_flags(iff_loopback);
    assert_eq!(updated, iff_loopback | IFF_UP_FLAG | IFF_RUNNING_FLAG);
    assert_eq!(enable_loopback_flags(updated), updated);
}

#[test]
fn encode_iface_name_validates_and_nul_pads_loopback_name() {
    let encoded = encode_iface_name(LOOPBACK_IFACE).expect("lo must encode");
    assert_eq!(&encoded[..3], b"lo\0");
    assert!(encoded[2..].iter().all(|&b| b == 0));

    assert!(encode_iface_name("").is_err(), "empty name must fail");
    assert!(
        encode_iface_name("lo\0x").is_err(),
        "embedded NUL must fail"
    );
    assert!(
        encode_iface_name("0123456789abcdef").is_err(),
        "16-byte name without NUL room must fail"
    );
    let max_len = encode_iface_name("0123456789abcde").expect("15-byte name must encode");
    assert_eq!(&max_len[..15], b"0123456789abcde");
    assert_eq!(max_len[15], 0);
}
