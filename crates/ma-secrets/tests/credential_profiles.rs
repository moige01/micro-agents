use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use ma_core::config::CredentialProfile;
use ma_core::domain::SecretBytes;
use ma_core::traits::SecretProvider;
use ma_secrets::{CredentialResolver, EncryptedFileSecretProvider, MasterKey, ResolvedProfile};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use serde_json::{Value, json};
use tempfile::TempDir;

// Throwaway test-only 2048-bit RSA PKCS#8 private key fixture (generated solely for RS256 unit testing).
const TEST_RSA_PKCS8_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDSdwYoRfmMHLx0
dmuKVNYEgOJI5hnN2cZ76yVSHWgSyeJNzlFP6g4jSMY74MsEpiYTLqiV+c/JWK+V
EDRmOJLYfdi6avlt2aAhbSw0LvPTv9vipW3tb+qW4fyLtB5RWPRaq0Vgm2LrASjD
GCw/xpF6fXjh4xKYUv2ojnZvhNnuE6do2pKvp2z4NNzRkPboVHBJ/DeXTrM+62GS
2pDtUYZpZWrvvuG9GaU9xA17yZYAume0Lw0IxCm5YaSF/+b7rTOf5fGzSWhxi93i
O6JiyD27hsRvQBDiicWydHF4lvSHz1XHB6gEggq2tyMNlC53U2TtZNUNd2sPfQ7s
zVurzfr5AgMBAAECggEAabPzuLhkO/WWxNtQ6ZnwHzTn8Xr3jMaKhGQ2S0aPpZgV
e8RaXEuOLDR5s0sUS9JynwG5FBHyRQqwrKoF1y0ku2yBNCdT/NLnNMKTB+Zo+XmL
owo46p5h8MOxRi0BaRPHLd6FKp8AEE11vn5egu1k1WM9Gh4kkbJkyYo7e4j6tzHo
me7+SpaOtw3u1v+7efYYRovB30sFThey7CvLCJIidhcvpcicOFWVnheCejzxyQsB
boicnCsrond9eKEcRg+id6zAaCgnyQBtubmLxCnLEiAKXuu+KqmK/eNi6mkvoRlN
d1CfBIzhoj11EylNS+asekJf5DJLCThsnwCrmMEVnQKBgQDkKz5V43Sor9BnYYrn
xb7KGJKjbG8BeulIFswW9WsOCG9EeL5RvZDC6NmPOSVAYQaFF98siCb1rROe9S7V
vgomU94HYPcgz7avw8FzuneM4fAZjwfqRoAafHB5R9iway9k9gEUNlchS4WcScSD
ZJBzef+htEzi7PZD65rvbjnk1wKBgQDsIvWnqFBHyCZw32cA2ZpSWmpsXHzt/pzJ
zdMjtD3V+wPvKJQcij36c9yy9p7L79pBmCaRp5rdINosu5jGFZs1P4fVQLNkOK+B
7etnpXLdIuRCxdo0U3mVYDq7sKExa4V4FnCvSETjOBIORvJQXoX+sFOFWdlg3pfj
r/8X/XxUrwKBgQCVVjBQarTaC2htoYwWsnhzMa4YREpLP7Ubt8AQbsSIxMB+okB+
o4Hx8BElCpP1FQv9ZGhvbxWAyq0C5xqmTuG5wD6bub1Fvm2lkIw3QJ4qmV5afCEE
FuyVaUj8OCf9H8o/XDvMjNxuME3cwvNZxCI/UmQb5DRGei2cusIHX6+ItQKBgB4P
iURRqf6pXTNrTTqPeRTYy8mFsKW/jwgluqZF8MVH0kVk3g4QDznN/B+QQ8DkhN1q
2CYctxtFbmDZdOZqo7qQnuMn/G5axQT+W8RzDH9YTMSvWUrmAYlhmbiBENQwwun5
uVinE5X1cl786yYOEnLM0aUdPg4V6DIlGo1cSLKjAoGAW4baFh5Q74CsvC3rppSq
YLNQnC/4OkWGHrv3ooK9Lqr6io8TJMG5Zx0bBARW/AJpa5vadlyZo0899C5g9Ule
z0p9qEGbc6hyeI59oUSgQNbEh3P6CuV6coofqZGNniUsZFbgElRM/OpAt1SL309j
8O/+aAtfGElwstYjynovgcw=
-----END PRIVATE KEY-----";

const TEST_RSA_PUBKEY_PKCS1_DER_B64: &str = "\
MIIBCgKCAQEA0ncGKEX5jBy8dHZrilTWBIDiSOYZzdnGe+slUh1oEsniTc5RT+oOI0jGO+DLBKYmEy6olfnPyVivlRA0ZjiS2H3Yumr5bdmgIW0sNC7z07/b4qVt7W/qluH8i7QeUVj0WqtFYJti6wEowxgsP8aRen144eMSmFL9qI52b4TZ7hOnaNqSr6ds+DTc0ZD26FRwSfw3l06zPuthktqQ7VGGaWVq777hvRmlPcQNe8mWALpntC8NCMQpuWGkhf/m+60zn+Xxs0locYvd4juiYsg9u4bEb0AQ4onFsnRxeJb0h89VxweoBIIKtrcjDZQud1Nk7WTVDXdrD30O7M1bq836+QIDAQAB";

#[tokio::test]
async fn resolves_static_header_hmac_static_token_and_gitlab_profiles() {
    let tmp = TempDir::new().unwrap();
    let provider = Arc::new(
        EncryptedFileSecretProvider::open_or_create(
            tmp.path().join("secrets.enc"),
            MasterKey::generate(),
        )
        .unwrap(),
    );
    provider
        .set_secret(
            "anthropic_api_key",
            SecretBytes::new(b"sk-ant-live-key".to_vec()),
        )
        .await
        .unwrap();
    provider
        .set_secret("gh_hmac", SecretBytes::new(b"hmac-shared".to_vec()))
        .await
        .unwrap();
    provider
        .set_secret("gl_webhook", SecretBytes::new(b"gl-hook-tok".to_vec()))
        .await
        .unwrap();
    provider
        .set_secret("gl_pat", SecretBytes::new(b"glpat-read-only".to_vec()))
        .await
        .unwrap();

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "anthropic-prod".to_owned(),
        CredentialProfile::StaticHeader {
            secret: "anthropic_api_key".to_owned(),
            hosts: vec!["api.anthropic.com".to_owned()],
            header: "x-api-key".to_owned(),
            prefix: None,
        },
    );
    profiles.insert(
        "github-webhook".to_owned(),
        CredentialProfile::HmacSecret {
            algorithm: "sha256".to_owned(),
            secret: "gh_hmac".to_owned(),
        },
    );
    profiles.insert(
        "gitlab-webhook".to_owned(),
        CredentialProfile::StaticToken {
            secret: "gl_webhook".to_owned(),
        },
    );
    profiles.insert(
        "gitlab-read".to_owned(),
        CredentialProfile::GitlabToken {
            secret: "gl_pat".to_owned(),
            host: "gitlab.com".to_owned(),
        },
    );

    let resolver = CredentialResolver::new(profiles, provider);

    let anth = resolver.resolve("anthropic-prod").await.unwrap();
    let anth_dbg = format!("{anth:?}");
    assert!(!anth_dbg.contains("sk-ant-live-key"));
    assert!(matches!(
        anth,
        ResolvedProfile::StaticHeader {
            ref header,
            ref secret,
            ..
        } if header == "x-api-key" && secret.expose_bytes() == b"sk-ant-live-key"
    ));

    let hmac_cred = resolver.resolve_credential("github-webhook").await.unwrap();
    assert_eq!(
        hmac_cred.extra.get("algorithm").map(String::as_str),
        Some("sha256")
    );
    assert_eq!(
        hmac_cred.secret.as_ref().unwrap().expose_bytes(),
        b"hmac-shared"
    );

    let static_tok = resolver.resolve("gitlab-webhook").await.unwrap();
    assert!(matches!(
        static_tok,
        ResolvedProfile::StaticToken { ref secret } if secret.expose_bytes() == b"gl-hook-tok"
    ));

    let gl_cred = resolver.resolve_credential("gitlab-read").await.unwrap();
    assert_eq!(
        gl_cred.extra.get("host").map(String::as_str),
        Some("gitlab.com")
    );
    assert_eq!(
        gl_cred.secret.as_ref().unwrap().expose_bytes(),
        b"glpat-read-only"
    );

    assert!(
        resolver
            .resolve("missing-profile")
            .await
            .unwrap_err()
            .is_not_found()
    );
}

#[derive(Clone)]
struct MockGithubState {
    pub_der: Vec<u8>,
    expected_app_id: u64,
    expected_installation_id: u64,
    hits: Arc<AtomicUsize>,
}

async fn mock_create_installation_token(
    State(state): State<MockGithubState>,
    Path(installation_id): Path<u64>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    state.hits.fetch_add(1, Ordering::SeqCst);
    assert_eq!(installation_id, state.expected_installation_id);

    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .expect("Authorization header must be present");
    let jwt = auth
        .strip_prefix("Bearer ")
        .expect("Authorization must use Bearer scheme");

    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 dot-separated segments");

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig = URL_SAFE_NO_PAD
        .decode(parts[2])
        .expect("JWT signature must be valid base64url");
    let pub_key = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &state.pub_der);
    pub_key
        .verify(signing_input.as_bytes(), &sig)
        .expect("JWT RS256 signature must verify against RSA public key");

    let header_json: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header_json["alg"], "RS256");

    let claims_json: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims_json["iss"], state.expected_app_id.to_string());
    assert!(claims_json["exp"].as_i64().unwrap() > claims_json["iat"].as_i64().unwrap());

    assert_eq!(body["permissions"]["pull_requests"], "write");

    let expires_at = (Utc::now() + Duration::hours(1)).to_rfc3339();
    (
        StatusCode::CREATED,
        Json(json!({
            "token": "ghs_minted_short_lived_token",
            "expires_at": expires_at,
        })),
    )
}

#[tokio::test]
async fn github_app_profile_mints_rs256_jwt_and_exchanges_installation_token_against_mock_server() {
    let pub_der = STANDARD.decode(TEST_RSA_PUBKEY_PKCS1_DER_B64).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let mock_state = MockGithubState {
        pub_der,
        expected_app_id: 123_456,
        expected_installation_id: 98_765_432,
        hits: Arc::clone(&hits),
    };

    let app = Router::new()
        .route(
            "/app/installations/{installation_id}/access_tokens",
            post(mock_create_installation_token),
        )
        .with_state(mock_state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tmp = TempDir::new().unwrap();
    let provider = Arc::new(
        EncryptedFileSecretProvider::open_or_create(
            tmp.path().join("secrets.enc"),
            MasterKey::generate(),
        )
        .unwrap(),
    );
    provider
        .set_secret(
            "github_app_private_key",
            SecretBytes::new(TEST_RSA_PKCS8_PEM.as_bytes().to_vec()),
        )
        .await
        .unwrap();

    let mut permissions = BTreeMap::new();
    permissions.insert("pull_requests".to_owned(), "write".to_owned());

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "github-write".to_owned(),
        CredentialProfile::GithubApp {
            app_id: 123_456,
            installation_id: 98_765_432,
            private_key_secret: "github_app_private_key".to_owned(),
            permissions,
        },
    );

    let resolver = CredentialResolver::new(profiles, provider)
        .with_github_api_base_url(format!("http://{addr}"));

    // First call mints RS256 JWT and exchanges installation token
    let first = resolver.resolve("github-write").await.unwrap();
    let dbg = format!("{first:?}");
    assert!(!dbg.contains("ghs_minted_short_lived_token"));
    assert!(matches!(
        first,
        ResolvedProfile::GithubApp {
            app_id: 123_456,
            installation_id: 98_765_432,
            ref token,
            ..
        } if token.expose_bytes() == b"ghs_minted_short_lived_token"
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Second call uses cached installation token without hitting mock server again
    let second = resolver.resolve_credential("github-write").await.unwrap();
    assert_eq!(
        second.secret.as_ref().unwrap().expose_bytes(),
        b"ghs_minted_short_lived_token"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    server.abort();
}

#[tokio::test]
async fn github_app_token_exchange_fails_when_github_never_responds() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            held.push(stream);
        }
    });

    let tmp = TempDir::new().unwrap();
    let provider = Arc::new(
        EncryptedFileSecretProvider::open_or_create(
            tmp.path().join("secrets.enc"),
            MasterKey::generate(),
        )
        .unwrap(),
    );
    provider
        .set_secret(
            "github_app_private_key",
            SecretBytes::new(TEST_RSA_PKCS8_PEM.as_bytes().to_vec()),
        )
        .await
        .unwrap();
    let mut profiles = BTreeMap::new();
    profiles.insert(
        "github-write".to_owned(),
        CredentialProfile::GithubApp {
            app_id: 1,
            installation_id: 2,
            private_key_secret: "github_app_private_key".to_owned(),
            permissions: BTreeMap::new(),
        },
    );

    let resolver = CredentialResolver::new(profiles, provider)
        .with_github_api_base_url(format!("http://{addr}"))
        .with_github_request_timeout(std::time::Duration::from_millis(200));

    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        resolver.resolve("github-write"),
    )
    .await
    .expect("token exchange must give up on a hung GitHub endpoint");
    outcome.expect_err("a timed-out token exchange must fail");

    server.abort();
}
