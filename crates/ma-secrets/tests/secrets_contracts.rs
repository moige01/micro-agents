use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use ma_core::domain::{SecretBytes, contains_sentinel_token};
use ma_core::traits::SecretProvider;
use ma_secrets::sentinel::SENTINEL_PREFIX;
use ma_secrets::{EncryptedFileSecretProvider, EnvFileSecretProvider, MasterKey, SentinelToken};
use tempfile::TempDir;

#[test]
fn sentinel_token_generates_prefixed_token_and_redacts_debug() {
    let t1 = SentinelToken::generate();
    let t2 = SentinelToken::generate();

    assert_ne!(t1.expose_str(), t2.expose_str());
    assert!(t1.expose_str().starts_with(SENTINEL_PREFIX));
    assert!(contains_sentinel_token(t1.expose_str()));
    assert!(t1.expose_str().len() >= SENTINEL_PREFIX.len() + 32);

    let dbg = format!("{t1:?}");
    assert!(!dbg.contains(t1.expose_str()));
    assert!(dbg.contains("REDACTED"));

    let parsed = SentinelToken::parse(t1.expose_str()).unwrap();
    assert_eq!(parsed, t1);
    assert!(
        SentinelToken::parse("sk-ant-not-a-sentinel")
            .unwrap_err()
            .is_invalid_input()
    );
    assert!(
        SentinelToken::parse("ma_sec_short")
            .unwrap_err()
            .is_invalid_input()
    );
}

#[test]
fn master_key_loads_from_file_load_credential_and_env_and_redacts_debug() {
    let generated = MasterKey::generate();
    let hex_key = generated.to_hex();
    assert_eq!(hex_key.len(), 64);

    let dbg = format!("{generated:?}");
    assert!(!dbg.contains(hex_key.as_str()));
    assert!(dbg.contains("REDACTED"));

    let tmp = TempDir::new().unwrap();
    let key_file = tmp.path().join("explicit.key");
    fs::write(&key_file, format!("{}\n", hex_key.as_str())).unwrap();

    // 1. Explicit master_key_file takes highest precedence
    let mut env = BTreeMap::new();
    env.insert("MICRO_AGENTS_MASTER_KEY".to_owned(), "0".repeat(64));
    let from_file = MasterKey::load_from_sources(Some(&key_file), &env).unwrap();
    assert_eq!(from_file, generated);

    // 2. systemd LoadCredential (CREDENTIALS_DIRECTORY/master.key)
    let cred_dir = tmp.path().join("creds");
    fs::create_dir_all(&cred_dir).unwrap();
    fs::write(cred_dir.join("master.key"), hex_key.as_str()).unwrap();
    let mut env_cred = BTreeMap::new();
    env_cred.insert(
        "CREDENTIALS_DIRECTORY".to_owned(),
        cred_dir.display().to_string(),
    );
    let from_cred = MasterKey::load_from_sources(None, &env_cred).unwrap();
    assert_eq!(from_cred, generated);

    // 3. Env var MICRO_AGENTS_MASTER_KEY
    let mut env_only = BTreeMap::new();
    env_only.insert("MICRO_AGENTS_MASTER_KEY".to_owned(), hex_key.to_string());
    let from_env = MasterKey::load_from_sources(None, &env_only).unwrap();
    assert_eq!(from_env, generated);
}

#[tokio::test]
async fn env_file_provider_parses_quotes_comments_and_reloads_live() {
    let tmp = TempDir::new().unwrap();
    let env_path = tmp.path().join("secrets.env");
    fs::write(
        &env_path,
        "# comment line\n\nANTHROPIC_KEY=\"sk-ant-env-secret\"\nexport GITLAB_PAT='glpat-12345'\nPLAIN=raw_value\n",
    )
    .unwrap();

    let provider = EnvFileSecretProvider::open(&env_path).unwrap();
    let dbg = format!("{provider:?}");
    assert!(!dbg.contains("sk-ant-env-secret"));
    assert!(!dbg.contains("glpat-12345"));

    let val = provider.get_secret("ANTHROPIC_KEY").await.unwrap().unwrap();
    assert_eq!(val.expose_bytes(), b"sk-ant-env-secret");
    assert_eq!(
        provider
            .get_secret("GITLAB_PAT")
            .await
            .unwrap()
            .unwrap()
            .expose_bytes(),
        b"glpat-12345"
    );

    let meta = provider.list_metadata().await.unwrap();
    let names: Vec<&str> = meta.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, vec!["ANTHROPIC_KEY", "GITLAB_PAT", "PLAIN"]);

    // Read-only mutations are rejected
    let _ = provider
        .set_secret("NEW", SecretBytes::new(b"x".to_vec()))
        .await
        .unwrap_err();
    let _ = provider.delete_secret("PLAIN").await.unwrap_err();

    // Live reload reflects updated file on disk
    fs::write(&env_path, "ANTHROPIC_KEY=sk-ant-rotated\n").unwrap();
    provider.reload().await.unwrap();
    assert_eq!(
        provider
            .get_secret("ANTHROPIC_KEY")
            .await
            .unwrap()
            .unwrap()
            .expose_bytes(),
        b"sk-ant-rotated"
    );
    assert!(provider.get_secret("PLAIN").await.unwrap().is_none());
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end encrypted_file lifecycle: encrypt, reload, delete, and key rotation"
)]
async fn encrypted_file_provider_encrypts_reloads_deletes_and_rotates_key() {
    let tmp = TempDir::new().unwrap();
    let enc_path = tmp.path().join("secrets.enc");
    let key_path = tmp.path().join("master.key");

    let key1 = MasterKey::generate();
    fs::write(&key_path, key1.to_hex().as_str()).unwrap();

    let writer = EncryptedFileSecretProvider::open_or_create(&enc_path, key1.clone()).unwrap();
    let key_path_clone = key_path.clone();
    let daemon_reader = EncryptedFileSecretProvider::open_or_create(&enc_path, key1.clone())
        .unwrap()
        .with_key_reloader(Arc::new(move || MasterKey::load_from_file(&key_path_clone)));

    writer
        .set_secret(
            "anthropic_api_key",
            SecretBytes::new(b"sk-ant-super-secret-value".to_vec()),
        )
        .await
        .unwrap();
    writer
        .set_secret(
            "github_webhook",
            SecretBytes::new(b"whsec-hmac-999".to_vec()),
        )
        .await
        .unwrap();

    // Ciphertext on disk must never contain plaintext secret values or names
    let raw_disk = fs::read_to_string(&enc_path).unwrap();
    assert!(!raw_disk.contains("sk-ant-super-secret-value"));
    assert!(!raw_disk.contains("anthropic_api_key"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&enc_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Debug output must never leak raw secret values
    let dbg = format!("{writer:?}");
    assert!(!dbg.contains("sk-ant-super-secret-value"));
    assert!(!dbg.contains("whsec-hmac-999"));

    // Metadata returns names & timestamps only
    let meta = writer.list_metadata().await.unwrap();
    assert_eq!(meta.len(), 2);
    assert_eq!(meta[0].name, "anthropic_api_key");
    assert!(meta[0].updated_at.is_some());

    // Live reload into daemon_reader picks up secrets written by CLI process
    assert!(
        daemon_reader
            .get_secret("anthropic_api_key")
            .await
            .unwrap()
            .is_none()
    );
    daemon_reader.reload().await.unwrap();
    assert_eq!(
        daemon_reader
            .get_secret("anthropic_api_key")
            .await
            .unwrap()
            .unwrap()
            .expose_bytes(),
        b"sk-ant-super-secret-value"
    );

    // Delete works and missing key yields not_found
    writer.delete_secret("github_webhook").await.unwrap();
    assert!(
        writer
            .delete_secret("github_webhook")
            .await
            .unwrap_err()
            .is_not_found()
    );

    // Key rotation re-encrypts with fresh nonce; old key fails; new key succeeds & daemon reloads
    let key2 = MasterKey::generate();
    writer.rotate_key(key2.clone()).unwrap();
    fs::write(&key_path, key2.to_hex().as_str()).unwrap();

    let _ = EncryptedFileSecretProvider::open_or_create(&enc_path, key1).unwrap_err();
    let reopened = EncryptedFileSecretProvider::open_or_create(&enc_path, key2).unwrap();
    assert_eq!(
        reopened
            .get_secret("anthropic_api_key")
            .await
            .unwrap()
            .unwrap()
            .expose_bytes(),
        b"sk-ant-super-secret-value"
    );
    assert!(
        reopened
            .get_secret("github_webhook")
            .await
            .unwrap()
            .is_none()
    );

    // Daemon reloads using updated master.key file without restart
    daemon_reader.reload().await.unwrap();
    assert!(
        daemon_reader
            .get_secret("github_webhook")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        daemon_reader
            .get_secret("anthropic_api_key")
            .await
            .unwrap()
            .unwrap()
            .expose_bytes(),
        b"sk-ant-super-secret-value"
    );
}
