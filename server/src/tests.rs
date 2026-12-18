use super::*;
use axum::body::{Body, to_bytes};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use rivet_device::Scope;
use std::fs;
use tempfile::{TempDir, tempdir};
use tower::ServiceExt;

fn key() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap()
}

fn identity() -> Value {
    json!({"tenant":"acme","device":"demo-1"})
}

fn tpm_policy() -> Value {
    json!({
        "kind": "tpm2", "ak": hex::encode(key().public_key()),
        "pcr0": "00".repeat(32), "pcr7": "00".repeat(32)
    })
}

struct Fixture {
    _dir: TempDir,
    path: PathBuf,
    app: Router,
    key: EcdsaKeyPair,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let path = dir.path().join("policy.json");
        let app = router(path.clone());
        let f = Self {
            _dir: dir,
            path,
            app,
            key: key(),
        };
        f.save(f.policy());
        f
    }
    fn policy(&self) -> Value {
        json!({"audience":"example.org","devices":[{
            "tenant":"acme","device":"demo-1","public_key":hex::encode(self.key.public_key()),
            "allow_launch":true,"profile":"standard"
        }]})
    }
    fn save(&self, policy: Value) {
        fs::write(&self.path, policy.to_string()).unwrap();
    }
    async fn post(&self, route: &str, body: Value) -> (StatusCode, Value) {
        let request = Request::post(route)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let status = response.status();
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        if status.is_success() {
            (status, serde_json::from_slice(&body).unwrap())
        } else {
            assert!(body.is_empty());
            (status, Value::Null)
        }
    }
    async fn proof(&self) -> Value {
        let (status, result) = self.post("/v1/challenge", identity()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result.as_object().unwrap().len(), 1);
        let nonce = <[u8; 32]>::from_hex(result["nonce"].as_str().unwrap()).unwrap();
        let message = Scope::new("example.org", "acme", "demo-1", "launch")
            .unwrap()
            .message(&nonce);
        let signature = self.key.sign(&SystemRandom::new(), &message).unwrap();
        let mut proof = identity();
        proof["nonce"] = result["nonce"].clone();
        proof["signature"] = hex::encode(signature).into();
        proof
    }
}

#[tokio::test]
async fn concurrent_uses_return_the_authorized_profile_once() {
    let f = Fixture::new();
    let proof = f.proof().await;
    let (first, second) = tokio::join!(
        f.post("/v1/launch", proof.clone()),
        f.post("/v1/launch", proof.clone()),
    );
    let replies = [first, second];
    assert!(replies.contains(&(StatusCode::OK, json!({"profile":"standard"}))));
    assert!(replies.contains(&(DENIED, Value::Null)));
    assert_eq!(f.post("/v1/launch", proof).await.0, DENIED);
}

#[tokio::test]
async fn another_tenant_and_malformed_signatures_consume_the_challenge() {
    let f = Fixture::new();
    let mut policy = f.policy();
    let mut other = policy["devices"][0].clone();
    other["tenant"] = "other".into();
    policy["devices"].as_array_mut().unwrap().push(other);
    f.save(policy);
    for (field, value) in [
        ("tenant", "other"),
        ("signature", "zz"),
        ("signature", "deadbeef"),
    ] {
        let proof = f.proof().await;
        let mut bad = proof.clone();
        bad[field] = value.into();
        assert_eq!(f.post("/v1/launch", bad).await.0, DENIED);
        assert_eq!(f.post("/v1/launch", proof).await.0, DENIED);
    }
}

#[tokio::test]
async fn revocation_rotation_and_profile_changes_discard_pending_proofs() {
    let f = Fixture::new();
    for (field, value) in [
        ("allow_launch", json!(false)),
        ("public_key", json!(hex::encode(key().public_key()))),
        ("profile", json!("premium")),
        ("attestation", tpm_policy()),
    ] {
        let proof = f.proof().await;
        let mut changed = f.policy();
        changed["devices"][0][field] = value;
        f.save(changed);
        assert_eq!(f.post("/v1/launch", proof.clone()).await.0, DENIED);
        if field == "allow_launch" {
            assert_eq!(f.post("/v1/challenge", identity()).await.0, DENIED);
        }
        f.save(f.policy());
        assert_eq!(f.post("/v1/launch", proof).await.0, DENIED);
    }
    let proof = f.proof().await;
    f.save(json!({"audience":"example.org","devices":[]}));
    assert_eq!(f.post("/v1/launch", proof).await.0, DENIED);
    assert_eq!(f.post("/v1/challenge", identity()).await.0, DENIED);
}

#[tokio::test]
async fn malformed_attestation_policy_never_falls_back_to_device_only() {
    let f = Fixture::new();
    let mut settings = vec![Value::Null, json!({})];
    for (field, value) in [
        ("kind", "unknown".to_owned()),
        ("ak", hex::encode(f.key.public_key())),
        ("ak", "03".repeat(65)),
        ("pcr0", "00".repeat(31)),
        ("pcr7", "zz".repeat(32)),
        ("extra", "ignored".to_owned()),
    ] {
        let mut config = tpm_policy();
        config[field] = value.into();
        settings.push(config);
    }
    for setting in settings {
        let proof = f.proof().await;
        let mut changed = f.policy();
        changed["devices"][0]["attestation"] = setting;
        f.save(changed);
        assert_eq!(f.post("/v1/launch", proof.clone()).await.0, UNAVAILABLE);
        assert_eq!(f.post("/v1/challenge", identity()).await.0, UNAVAILABLE);
        f.save(f.policy());
        assert_eq!(f.post("/v1/launch", proof).await.0, DENIED);
    }
}

#[tokio::test]
async fn only_the_operator_can_select_attestation_keys_and_measurements() {
    let f = Fixture::new();
    let proof = f.proof().await;
    let mut unsolicited = proof.clone();
    unsolicited["attestation"] = json!({"quote":"ab","signature":"cd"});
    assert_eq!(f.post("/v1/launch", unsolicited).await.0, DENIED);
    assert_eq!(f.post("/v1/launch", proof).await.0, DENIED);

    let mut policy = f.policy();
    policy["devices"][0]["attestation"] = tpm_policy();
    f.save(policy);
    assert_eq!(f.post("/v1/launch", f.proof().await).await.0, DENIED);
    for evidence in [
        Value::Null,
        json!({"quote":"zz", "signature":"ab"}),
        json!({"quote":"ab", "signature":"cd"}),
    ] {
        let mut proof = f.proof().await;
        proof["attestation"] = evidence;
        assert_eq!(f.post("/v1/launch", proof).await.0, DENIED);
    }
    for field in ["ak", "pcr0", "pcr7", "isTrusted"] {
        let mut proof = f.proof().await;
        proof["attestation"] = json!({"quote":"ab", "signature":"cd", (field):true});
        assert_eq!(
            f.post("/v1/launch", proof).await.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}

#[tokio::test]
async fn invalid_or_missing_config_never_uses_cached_permissions() {
    let f = Fixture::new();
    let mut duplicate = f.policy();
    let row = duplicate["devices"][0].clone();
    duplicate["devices"].as_array_mut().unwrap().push(row);
    let mut unknown = f.policy();
    unknown["devices"][0]["allow"] = true.into();
    let mut malformed = f.policy();
    malformed["devices"][0]["public_key"] = "zz".into();
    let mut invalid_scope = f.policy();
    invalid_scope["audience"] = "with spaces".into();

    for bytes in [
        None,
        Some("{".to_owned()),
        Some(duplicate.to_string()),
        Some(unknown.to_string()),
        Some(malformed.to_string()),
        Some(invalid_scope.to_string()),
        Some(format!("{}{}", f.policy(), " ".repeat(1024 * 1024))),
    ] {
        let proof = f.proof().await;
        match bytes {
            Some(data) => fs::write(&f.path, data).unwrap(),
            None => fs::remove_file(&f.path).unwrap(),
        }
        assert_eq!(f.post("/v1/challenge", identity()).await.0, UNAVAILABLE);
        assert_eq!(f.post("/v1/launch", proof.clone()).await.0, UNAVAILABLE);
        f.save(f.policy());
        assert_eq!(f.post("/v1/launch", proof).await.0, DENIED);
    }
}

#[tokio::test]
async fn no_remote_policy_fields_origin_or_oversized_requests() {
    let f = Fixture::new();
    let mut proof = f.proof().await;
    proof["profile"] = "admin".into();
    assert!(f.post("/v1/launch", proof).await.0.is_client_error());
    let mut request = identity();
    request["public_key"] = hex::encode(key().public_key()).into();
    assert!(f.post("/v1/challenge", request).await.0.is_client_error());
    let big = json!({"tenant":"acme", "device":"x".repeat(4096)});
    assert_eq!(
        f.post("/v1/challenge", big).await.0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let request = Request::post("/v1/challenge")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ORIGIN, "https://untrusted.example")
        .body(Body::from(identity().to_string()))
        .unwrap();
    let response = f.app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), DENIED);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
}
