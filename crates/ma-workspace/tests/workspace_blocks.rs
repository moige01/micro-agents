use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::any;
use ma_core::config::{CredentialProfile, WorkspacesConfig};
use ma_core::domain::SecretBytes;
use ma_core::ids::FlowRunId;
use ma_core::traits::SecretProvider;
use ma_proto::WorkspaceMode;
use ma_secrets::master_key::MasterKey;
use ma_secrets::profiles::CredentialResolver;
use ma_secrets::provider::EncryptedFileSecretProvider;
use ma_workspace::block_builder::{ArchiveBlockBuilder, extract_archive_image};
use ma_workspace::workspace::{
    GitWorkspaceRequest, LocalWorkspaceRequest, SubmodulePolicy, WorkspaceCache,
    WorkspaceCacheConfig, WorkspacePrepRequest,
};
use tempfile::TempDir;

#[derive(Clone)]
struct GitHttpState {
    project_root: PathBuf,
    expected_auth_substring: Option<String>,
    upload_pack_requests: Arc<AtomicUsize>,
    seen_auth_headers: Arc<parking_lot::Mutex<Vec<String>>>,
    delay: Duration,
}

fn find_git_http_backend() -> PathBuf {
    let out = Command::new("git")
        .arg("--exec-path")
        .output()
        .expect("git --exec-path must work");
    assert!(out.status.success());
    let exec_dir = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let exe = if cfg!(windows) {
        exec_dir.join("git-http-backend.exe")
    } else {
        exec_dir.join("git-http-backend")
    };
    assert!(
        exe.exists(),
        "git-http-backend not found at {}",
        exe.display()
    );
    exe
}

async fn start_git_http_server(state: GitHttpState) -> SocketAddr {
    let app = Router::new()
        .route("/{*path}", any(handle_git_cgi))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn handle_git_cgi(State(state): State<GitHttpState>, req: Request) -> Response {
    if !state.delay.is_zero() {
        tokio::time::sleep(state.delay).await;
    }
    let method = req.method().as_str().to_owned();
    let path_info = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let auth_header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    if let Some(auth) = &auth_header {
        state.seen_auth_headers.lock().push(auth.clone());
    }
    if let Some(expected) = &state.expected_auth_substring {
        let ok = auth_header
            .as_deref()
            .is_some_and(|h| h.contains(expected.as_str()));
        if !ok {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("www-authenticate", "Basic realm=\"git\"")
                .body(Body::from("unauthorized"))
                .unwrap();
        }
    }

    if path_info.ends_with("/git-upload-pack") {
        state.upload_pack_requests.fetch_add(1, Ordering::SeqCst);
    }

    let body_bytes = to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let project_root = state.project_root.clone();

    let cgi_out = tokio::task::spawn_blocking(move || {
        let backend = find_git_http_backend();
        let mut child = Command::new(backend)
            .env("GIT_PROJECT_ROOT", &project_root)
            .env("GIT_HTTP_EXPORT_ALL", "1")
            .env("PATH_INFO", &path_info)
            .env("QUERY_STRING", &query)
            .env("REQUEST_METHOD", &method)
            .env("CONTENT_TYPE", &content_type)
            .env("CONTENT_LENGTH", body_bytes.len().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn git-http-backend");

        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write as _;
            let _ = stdin.write_all(&body_bytes);
        }
        child.wait_with_output().expect("wait git-http-backend")
    })
    .await
    .unwrap();

    parse_cgi_response(&cgi_out.stdout)
}

fn parse_cgi_response(raw: &[u8]) -> Response {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)));
    let Some((header_end, sep_len)) = split else {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::from("malformed CGI output"))
            .unwrap();
    };
    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let body = raw[header_end + sep_len..].to_vec();

    let mut status = StatusCode::OK;
    let mut builder = Response::builder();
    for line in header_str.lines() {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("status") {
            if let Some(code_str) = val.split_whitespace().next()
                && let Ok(code) = code_str.parse::<u16>()
                && let Ok(sc) = StatusCode::from_u16(code)
            {
                status = sc;
            }
        } else if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(name.as_bytes()),
            HeaderValue::from_str(val),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder.status(status).body(Body::from(body)).unwrap()
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git must execute");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={}, stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn copy_git_dir_as_bare(work_dir: &Path, bare_dir: &Path) {
    let src_git = work_dir.join(".git");
    for entry_res in walkdir::WalkDir::new(&src_git).follow_links(false) {
        let entry = entry_res.unwrap();
        let rel = entry.path().strip_prefix(&src_git).unwrap();
        if rel.as_os_str().is_empty() {
            fs::create_dir_all(bare_dir).unwrap();
            continue;
        }
        let dst = bare_dir.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&dst).unwrap();
        } else if entry.file_type().is_file() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::copy(entry.path(), &dst).unwrap();
        }
    }
    let _ = fs::remove_file(bare_dir.join("index"));
    run_git(bare_dir, &["config", "--bool", "core.bare", "true"]);
    run_git(
        bare_dir,
        &["config", "uploadpack.allowAnySHA1InWant", "true"],
    );
    run_git(
        bare_dir,
        &["config", "uploadpack.allowReachableSHA1InWant", "true"],
    );
}

fn create_bare_repo_with_commits(project_root: &Path, name: &str) -> (String, String, String) {
    let bare = project_root.join(name);

    let work = TempDir::new().unwrap();
    run_git(work.path(), &["init", "-b", "main"]);
    fs::create_dir_all(work.path().join("src")).unwrap();
    fs::create_dir_all(work.path().join("docs")).unwrap();
    fs::write(
        work.path().join("src").join("app.rs"),
        "fn main() { println!(\"v1\"); }\n",
    )
    .unwrap();
    fs::write(work.path().join("docs").join("guide.md"), "# Guide\n").unwrap();
    run_git(work.path(), &["add", "."]);
    run_git(work.path(), &["commit", "-m", "base commit"]);
    let base_sha = run_git(work.path(), &["rev-parse", "HEAD"]);

    run_git(work.path(), &["checkout", "-b", "feat/review"]);
    let mut mid_sha = String::new();
    for i in 2..=4 {
        fs::write(
            work.path().join("src").join("app.rs"),
            format!("fn main() {{ println!(\"v{i}\"); }}\n"),
        )
        .unwrap();
        run_git(work.path(), &["add", "."]);
        run_git(work.path(), &["commit", "-m", &format!("commit {i}")]);
        if i == 3 {
            mid_sha = run_git(work.path(), &["rev-parse", "HEAD"]);
        }
    }
    let head_sha = run_git(work.path(), &["rev-parse", "HEAD"]);

    copy_git_dir_as_bare(work.path(), &bare);
    (base_sha, mid_sha, head_sha)
}

#[tokio::test]
async fn prepares_sanitized_git_snapshot_with_offline_refs_and_stripped_hooks_and_creds() {
    let server_root = TempDir::new().unwrap();
    let (base_sha, _mid_sha, head_sha) =
        create_bare_repo_with_commits(server_root.path(), "payments.git");

    let cred_tmp = TempDir::new().unwrap();
    let secret_provider = Arc::new(
        EncryptedFileSecretProvider::open_or_create(
            cred_tmp.path().join("secrets.enc"),
            MasterKey::from_bytes([0x42_u8; 32]),
        )
        .unwrap(),
    );
    secret_provider
        .set_secret(
            "gl_token",
            SecretBytes::new(b"super-secret-pat-value".to_vec()),
        )
        .await
        .unwrap();

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "gitlab-read".to_owned(),
        CredentialProfile::GitlabToken {
            secret: "gl_token".to_owned(),
            host: "127.0.0.1".to_owned(),
        },
    );
    let resolver = Arc::new(CredentialResolver::new(profiles, secret_provider));

    let state = GitHttpState {
        project_root: server_root.path().to_path_buf(),
        expected_auth_substring: Some("Basic ".to_owned()),
        upload_pack_requests: Arc::new(AtomicUsize::new(0)),
        seen_auth_headers: Arc::new(parking_lot::Mutex::new(Vec::new())),
        delay: Duration::ZERO,
    };
    let addr = start_git_http_server(state.clone()).await;

    let cache_tmp = TempDir::new().unwrap();
    let mut cfg = WorkspaceCacheConfig::from_runtime_config(
        cache_tmp.path().join("workspaces"),
        &WorkspacesConfig::default(),
    );
    cfg.allow_insecure_http_git = true;
    let cache =
        WorkspaceCache::with_dependencies(cfg, Arc::new(ArchiveBlockBuilder), Some(resolver))
            .unwrap();

    let req = WorkspacePrepRequest::Git(GitWorkspaceRequest {
        repo: "acme/payments".to_owned(),
        clone_url: format!("http://embedded_user:embedded_pass@{addr}/payments.git"),
        base_sha: base_sha.clone(),
        head_sha: head_sha.clone(),
        mode: WorkspaceMode::ReadOnly,
        depth: Some(1),
        submodules: SubmodulePolicy::None,
        lfs: false,
        sparse_paths: Vec::new(),
        credential_profile: Some("gitlab-read".to_owned()),
    });

    let lease = cache
        .prepare(&req)
        .await
        .expect("git workspace prep succeeds");
    assert!(lease.image_path().exists());
    assert_eq!(lease.mode(), WorkspaceMode::ReadOnly);
    assert!(!lease.cache_hit());
    assert!(
        !state.seen_auth_headers.lock().is_empty(),
        "host credential profile must authenticate git HTTP fetch"
    );

    let extracted = TempDir::new().unwrap();
    extract_archive_image(lease.image_path(), extracted.path()).unwrap();

    assert!(
        !extracted.path().join(".git").join("hooks").exists(),
        ".git/hooks must be stripped from sanitized snapshot"
    );

    let git_config = fs::read_to_string(extracted.path().join(".git").join("config")).unwrap();
    assert!(
        !git_config.contains("super-secret-pat-value"),
        "host secret must never be persisted in .git/config"
    );
    assert!(
        !git_config.contains("embedded_pass"),
        "embedded URL credentials must be stripped from .git/config"
    );

    let diff = run_git(extracted.path(), &["diff", &format!("{base_sha}...HEAD")]);
    assert!(
        diff.contains("v4") && diff.contains("v1"),
        "offline git diff $MICRO_AGENTS_BASE_SHA...HEAD must succeed with full diff, got: {diff}"
    );
}

#[tokio::test]
async fn coalesces_concurrent_git_preps_and_enforces_sparse_paths_size_and_submodules_policy() {
    let server_root = TempDir::new().unwrap();
    let (base_sha, _mid_sha, head_sha) =
        create_bare_repo_with_commits(server_root.path(), "core.git");

    let state = GitHttpState {
        project_root: server_root.path().to_path_buf(),
        expected_auth_substring: None,
        upload_pack_requests: Arc::new(AtomicUsize::new(0)),
        seen_auth_headers: Arc::new(parking_lot::Mutex::new(Vec::new())),
        delay: Duration::from_millis(50),
    };
    let addr = start_git_http_server(state.clone()).await;

    let cache_tmp = TempDir::new().unwrap();
    let mut cfg = WorkspaceCacheConfig::from_runtime_config(
        cache_tmp.path().join("workspaces"),
        &WorkspacesConfig::default(),
    );
    cfg.allow_insecure_http_git = true;
    let cache =
        WorkspaceCache::with_dependencies(cfg, Arc::new(ArchiveBlockBuilder), None).unwrap();

    // 4 concurrent callers with the exact same snapshot key coalesce into a single git prep!
    let req = WorkspacePrepRequest::Git(GitWorkspaceRequest {
        repo: "acme/core".to_owned(),
        clone_url: format!("http://{addr}/core.git"),
        base_sha: base_sha.clone(),
        head_sha: head_sha.clone(),
        mode: WorkspaceMode::ReadWrite,
        depth: None,
        submodules: SubmodulePolicy::None,
        lfs: false,
        sparse_paths: vec!["src".to_owned()],
        credential_profile: None,
    });

    let futs: Vec<_> = (0..4)
        .map(|_| {
            let c = cache.clone();
            let r = req.clone();
            tokio::spawn(async move { c.prepare(&r).await.unwrap() })
        })
        .collect();
    let leases: Vec<_> = futures::future::join_all(futs)
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();

    assert_eq!(state.upload_pack_requests.load(Ordering::SeqCst), 1);
    assert_eq!(leases.iter().filter(|l| !l.coalesced()).count(), 1);
    assert_eq!(leases.iter().filter(|l| l.coalesced()).count(), 3);
    assert_eq!(leases[0].ref_count(), 4);
    assert_eq!(leases[0].mode(), WorkspaceMode::ReadWrite);

    // Verify sparse_paths limited checked-out tree to src/ (omitting docs/).
    let extracted = TempDir::new().unwrap();
    extract_archive_image(leases[0].image_path(), extracted.path()).unwrap();
    assert!(extracted.path().join("src").join("app.rs").exists());
    assert!(!extracted.path().join("docs").join("guide.md").exists());

    // Cross-host submodule URL must be rejected under SubmodulePolicy::SameHostHttps.
    let evil_bare = server_root.path().join("evil-sub.git");
    let work = TempDir::new().unwrap();
    run_git(work.path(), &["init", "-b", "main"]);
    fs::write(
        work.path().join(".gitmodules"),
        "[submodule \"bad\"]\n\tpath = bad\n\turl = https://evil.example.com/pwn.git\n",
    )
    .unwrap();
    run_git(work.path(), &["add", "."]);
    run_git(work.path(), &["commit", "-m", "add evil gitmodules"]);
    let evil_sha = run_git(work.path(), &["rev-parse", "HEAD"]);
    copy_git_dir_as_bare(work.path(), &evil_bare);

    let sub_req = WorkspacePrepRequest::Git(GitWorkspaceRequest {
        repo: "acme/evil-sub".to_owned(),
        clone_url: format!("http://{addr}/evil-sub.git"),
        base_sha: evil_sha.clone(),
        head_sha: evil_sha,
        mode: WorkspaceMode::ReadOnly,
        depth: None,
        submodules: SubmodulePolicy::SameHostHttps,
        lfs: false,
        sparse_paths: Vec::new(),
        credential_profile: None,
    });
    let err = cache
        .prepare(&sub_req)
        .await
        .expect_err("cross-host submodule URL must be rejected");
    assert!(err.is_policy_violation());
}

#[tokio::test]
async fn ref_counted_lru_and_ttl_eviction_never_deletes_mounted_snapshots() {
    let server_root = TempDir::new().unwrap();
    let (base_sha, mid_sha, head_sha) =
        create_bare_repo_with_commits(server_root.path(), "lru.git");

    let state = GitHttpState {
        project_root: server_root.path().to_path_buf(),
        expected_auth_substring: None,
        upload_pack_requests: Arc::new(AtomicUsize::new(0)),
        seen_auth_headers: Arc::new(parking_lot::Mutex::new(Vec::new())),
        delay: Duration::ZERO,
    };
    let addr = start_git_http_server(state).await;

    let cache_tmp = TempDir::new().unwrap();
    let mut cfg = WorkspaceCacheConfig::from_runtime_config(
        cache_tmp.path().join("workspaces"),
        &WorkspacesConfig::default(),
    );
    cfg.allow_insecure_http_git = true;
    // Set a tiny snapshot cache ceiling (1 byte) so every unmounted snapshot triggers LRU eviction.
    cfg.max_snapshot_cache_bytes = 1;
    cfg.snapshot_idle_ttl = Duration::from_secs(60);
    let cache =
        WorkspaceCache::with_dependencies(cfg, Arc::new(ArchiveBlockBuilder), None).unwrap();

    let req1 = WorkspacePrepRequest::Git(GitWorkspaceRequest {
        repo: "acme/lru".to_owned(),
        clone_url: format!("http://{addr}/lru.git"),
        base_sha: base_sha.clone(),
        head_sha: mid_sha,
        mode: WorkspaceMode::ReadOnly,
        depth: None,
        submodules: SubmodulePolicy::None,
        lfs: false,
        sparse_paths: Vec::new(),
        credential_profile: None,
    });
    let req2 = WorkspacePrepRequest::Git(GitWorkspaceRequest {
        repo: "acme/lru".to_owned(),
        clone_url: format!("http://{addr}/lru.git"),
        base_sha,
        head_sha,
        mode: WorkspaceMode::ReadOnly,
        depth: None,
        submodules: SubmodulePolicy::None,
        lfs: false,
        sparse_paths: Vec::new(),
        credential_profile: None,
    });

    // Lease 1 stays mounted AND cloned (simulating read_only_base Consultation zero-copy sharing).
    let lease1 = cache.prepare(&req1).await.unwrap();
    let consult_lease = lease1.clone();
    assert_eq!(lease1.ref_count(), 2);
    let snap1_path = lease1.image_path().to_path_buf();

    // Preparing snapshot 2 triggers LRU eviction, but snapshot 1 MUST survive while ref_count > 0!
    let lease2 = cache.prepare(&req2).await.unwrap();
    assert!(
        snap1_path.exists(),
        "mounted snapshot must never be evicted"
    );
    assert!(lease2.image_path().exists());

    // Even far past snapshot_idle_ttl, mounted snapshots MUST NOT be evicted!
    let future = Instant::now() + Duration::from_secs(25 * 3600);
    assert_eq!(cache.evict_idle_snapshots_at(future), 0);
    assert!(snap1_path.exists());

    // Drop one clone of lease1 -> ref_count drops to 1, still mounted!
    drop(consult_lease);
    assert_eq!(lease1.ref_count(), 1);
    assert_eq!(cache.evict_idle_snapshots_at(future), 0);
    assert!(snap1_path.exists());

    // Drop remaining lease1 -> ref_count == 0 -> eviction now reclaims snap1 while keeping lease2!
    drop(lease1);
    assert_eq!(cache.evict_idle_snapshots_at(future), 1);
    assert!(!snap1_path.exists(), "unmounted snapshot must be evicted");
    assert!(
        lease2.image_path().exists(),
        "still-mounted lease2 must survive"
    );
}

#[tokio::test]
async fn ephemeral_local_path_snapshots_unlink_on_flow_run_completion() {
    let tmp = TempDir::new().unwrap();
    let local_repo = tmp.path().join("dev-project");
    fs::create_dir_all(&local_repo).unwrap();
    fs::write(local_repo.join("main.rs"), b"fn main() {}\n").unwrap();

    let cfg = WorkspaceCacheConfig::from_runtime_config(
        tmp.path().join("workspaces"),
        &WorkspacesConfig::default(),
    );
    let cache =
        WorkspaceCache::with_dependencies(cfg, Arc::new(ArchiveBlockBuilder), None).unwrap();

    let run_id = FlowRunId::new();
    let req = WorkspacePrepRequest::LocalPath(LocalWorkspaceRequest {
        path: local_repo,
        mode: WorkspaceMode::ReadWrite,
        flow_run_id: run_id.clone(),
    });

    let lease = cache.prepare(&req).await.unwrap();
    let snap_path = lease.image_path().to_path_buf();
    assert!(snap_path.exists());
    assert_eq!(lease.mode(), WorkspaceMode::ReadWrite);
    drop(lease);

    let removed = cache.cleanup_flow_run(&run_id).unwrap();
    assert_eq!(removed, 1);
    assert!(
        !snap_path.exists(),
        "ephemeral local_path snapshot must be unlinked on Flow Run completion"
    );
}

#[tokio::test]
async fn enforces_max_workspace_size_and_workspace_prep_timeout() {
    let server_root = TempDir::new().unwrap();
    let (base_sha, _mid_sha, head_sha) =
        create_bare_repo_with_commits(server_root.path(), "limits.git");

    // 1. max_workspace_size_bytes enforcement.
    let fast_state = GitHttpState {
        project_root: server_root.path().to_path_buf(),
        expected_auth_substring: None,
        upload_pack_requests: Arc::new(AtomicUsize::new(0)),
        seen_auth_headers: Arc::new(parking_lot::Mutex::new(Vec::new())),
        delay: Duration::ZERO,
    };
    let fast_addr = start_git_http_server(fast_state).await;

    let tmp = TempDir::new().unwrap();
    let mut cfg = WorkspaceCacheConfig::from_runtime_config(
        tmp.path().join("workspaces_size"),
        &WorkspacesConfig::default(),
    );
    cfg.allow_insecure_http_git = true;
    cfg.max_workspace_size_bytes = 16;
    let size_cache =
        WorkspaceCache::with_dependencies(cfg, Arc::new(ArchiveBlockBuilder), None).unwrap();

    let req = WorkspacePrepRequest::Git(GitWorkspaceRequest {
        repo: "acme/limits".to_owned(),
        clone_url: format!("http://{fast_addr}/limits.git"),
        base_sha: base_sha.clone(),
        head_sha: head_sha.clone(),
        mode: WorkspaceMode::ReadOnly,
        depth: None,
        submodules: SubmodulePolicy::None,
        lfs: false,
        sparse_paths: Vec::new(),
        credential_profile: None,
    });
    let err = size_cache
        .prepare(&req)
        .await
        .expect_err("workspace exceeding max_workspace_size must fail");
    assert!(err.is_quota_exceeded());

    // 2. workspace_prep_timeout enforcement against slow git HTTP server.
    let slow_state = GitHttpState {
        project_root: server_root.path().to_path_buf(),
        expected_auth_substring: None,
        upload_pack_requests: Arc::new(AtomicUsize::new(0)),
        seen_auth_headers: Arc::new(parking_lot::Mutex::new(Vec::new())),
        delay: Duration::from_secs(2),
    };
    let slow_addr = start_git_http_server(slow_state).await;

    let mut t_cfg = WorkspaceCacheConfig::from_runtime_config(
        tmp.path().join("workspaces_timeout"),
        &WorkspacesConfig::default(),
    );
    t_cfg.allow_insecure_http_git = true;
    t_cfg.workspace_prep_timeout = Duration::from_millis(100);
    let timeout_cache =
        WorkspaceCache::with_dependencies(t_cfg, Arc::new(ArchiveBlockBuilder), None).unwrap();

    let slow_req = WorkspacePrepRequest::Git(GitWorkspaceRequest {
        repo: "acme/limits-slow".to_owned(),
        clone_url: format!("http://{slow_addr}/limits.git"),
        base_sha,
        head_sha,
        mode: WorkspaceMode::ReadOnly,
        depth: None,
        submodules: SubmodulePolicy::None,
        lfs: false,
        sparse_paths: Vec::new(),
        credential_profile: None,
    });
    let err = timeout_cache
        .prepare(&slow_req)
        .await
        .expect_err("slow git fetch must fail with workspace_prep_timeout");
    assert!(err.is_timeout());
}
