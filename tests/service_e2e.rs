use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::{any, delete, post},
    Json, Router,
};
use bitxu_backup_service::hetzner_s3::{HetznerBucketMode, HetznerS3Config};
use bitxu_backup_service::hetzner_storage_box::HetznerStorageBoxApiConfig;
use bitxu_backup_service::{
    build_router,
    plans::{
        builtin_plans, compute_min_resale_price_cents, select_keys_to_prune,
        validate_all_plans_markup, MIN_PAID_MARKUP_PERCENT,
    },
    verify_stripe_signature, BackupServiceConfig, BackupServiceState,
};
use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use reqwest::StatusCode as ReqStatus;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

type HmacSha256 = Hmac<Sha256>;

fn sign_stripe_payload(secret: &str, ts: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(ts.as_bytes());
    mac.update(b".");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("t={ts},v1={hex}")
}

#[derive(Clone, Default)]
struct MockHetznerS3State {
    buckets: Arc<Mutex<HashSet<String>>>,
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    auth_headers_seen: Arc<Mutex<Vec<String>>>,
    created_buckets_log: Arc<Mutex<Vec<String>>>,
}

fn verify_has_sigv4_headers(headers: &HeaderMap, st: &MockHetznerS3State) -> bool {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let has_date = headers.contains_key("x-amz-date");
    let has_sha = headers.contains_key("x-amz-content-sha256");
    if !auth.starts_with("AWS4-HMAC-SHA256 ") || !has_date || !has_sha {
        return false;
    }
    st.auth_headers_seen.lock().unwrap().push(auth.to_string());
    true
}

async fn mock_hetzner_bucket(
    State(st): State<MockHetznerS3State>,
    Path(bucket): Path<String>,
    method: axum::http::Method,
    headers: HeaderMap,
) -> StatusCode {
    if !verify_has_sigv4_headers(&headers, &st) {
        return StatusCode::FORBIDDEN;
    }
    match method {
        axum::http::Method::HEAD => {
            if st.buckets.lock().unwrap().contains(&bucket) {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }
        axum::http::Method::PUT => {
            if st.buckets.lock().unwrap().insert(bucket.clone()) {
                st.created_buckets_log.lock().unwrap().push(bucket);
            }
            StatusCode::OK
        }
        _ => StatusCode::METHOD_NOT_ALLOWED,
    }
}

async fn mock_hetzner_object(
    State(st): State<MockHetznerS3State>,
    Path((bucket, key)): Path<(String, String)>,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Vec<u8>) {
    if !verify_has_sigv4_headers(&headers, &st) {
        return (StatusCode::FORBIDDEN, Vec::new());
    }
    let full = format!("{bucket}/{}", key.trim_start_matches('/'));
    match method {
        axum::http::Method::PUT => {
            if !st.buckets.lock().unwrap().contains(&bucket) {
                return (StatusCode::NOT_FOUND, b"NoSuchBucket".to_vec());
            }
            st.objects.lock().unwrap().insert(full, body.to_vec());
            (StatusCode::OK, Vec::new())
        }
        axum::http::Method::GET => match st.objects.lock().unwrap().get(&full) {
            Some(data) => (StatusCode::OK, data.clone()),
            None => (StatusCode::NOT_FOUND, Vec::new()),
        },
        axum::http::Method::HEAD => match st.objects.lock().unwrap().get(&full) {
            Some(_) => (StatusCode::OK, Vec::new()),
            None => (StatusCode::NOT_FOUND, Vec::new()),
        },
        axum::http::Method::DELETE => {
            st.objects.lock().unwrap().remove(&full);
            (StatusCode::NO_CONTENT, Vec::new())
        }
        _ => (StatusCode::METHOD_NOT_ALLOWED, Vec::new()),
    }
}

async fn spawn_mock_hetzner_s3() -> (String, MockHetznerS3State) {
    let st = MockHetznerS3State::default();
    let app = Router::new()
        .route("/{bucket}", any(mock_hetzner_bucket))
        .route("/{bucket}/{*key}", any(mock_hetzner_object))
        .with_state(st.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), st)
}

#[derive(Clone, Default)]
struct MockStorageBoxState {
    server_host: String,
    created_boxes: Arc<Mutex<Vec<Value>>>,
    resized_boxes: Arc<Mutex<Vec<(u64, String)>>>,
    deleted_boxes: Arc<Mutex<Vec<u64>>>,
    webdav_dirs: Arc<Mutex<HashSet<String>>>,
    webdav_files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    basic_auth_seen: Arc<Mutex<bool>>,
}

async fn mock_sb_create(
    State(st): State<MockStorageBoxState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != "Bearer HZ_CONSOLE_TOK" {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" })));
    }
    st.created_boxes.lock().unwrap().push(body.clone());
    let btype = body["storage_box_type"].as_str().unwrap_or("bx11");
    let loc = body["location"].as_str().unwrap_or("fsn1");
    (
        StatusCode::CREATED,
        Json(json!({
            "storage_box": {
                "id": 9001,
                "name": body["name"],
                "status": "active",
                "storage_box_type": btype,
                "location": loc,
                "server": st.server_host,
                "username": "u9001"
            }
        })),
    )
}

async fn mock_sb_change_type(
    State(st): State<MockStorageBoxState>,
    Path(id): Path<u64>,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    let new_type = body["storage_box_type"].as_str().unwrap_or("").to_string();
    st.resized_boxes.lock().unwrap().push((id, new_type));
    (StatusCode::OK, Json(json!({ "action": { "status": "success" } })))
}

async fn mock_sb_delete(
    State(st): State<MockStorageBoxState>,
    Path(id): Path<u64>,
) -> StatusCode {
    st.deleted_boxes.lock().unwrap().push(id);
    StatusCode::NO_CONTENT
}

async fn mock_webdav(
    State(st): State<MockStorageBoxState>,
    Path(path): Path<String>,
    method: axum::http::Method,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Vec<u8>) {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.starts_with("Basic ") {
        return (StatusCode::UNAUTHORIZED, Vec::new());
    }
    *st.basic_auth_seen.lock().unwrap() = true;
    let clean = path.trim_matches('/').to_string();
    match method.as_str() {
        "MKCOL" => {
            st.webdav_dirs.lock().unwrap().insert(clean);
            (StatusCode::CREATED, Vec::new())
        }
        "PUT" => {
            st.webdav_files.lock().unwrap().insert(clean, body.to_vec());
            (StatusCode::CREATED, Vec::new())
        }
        "GET" => match st.webdav_files.lock().unwrap().get(&clean) {
            Some(d) => (StatusCode::OK, d.clone()),
            None => (StatusCode::NOT_FOUND, Vec::new()),
        },
        "DELETE" => {
            st.webdav_files.lock().unwrap().remove(&clean);
            (StatusCode::NO_CONTENT, Vec::new())
        }
        _ => (StatusCode::METHOD_NOT_ALLOWED, Vec::new()),
    }
}

async fn spawn_mock_hetzner_storage_box() -> (String, MockStorageBoxState) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = MockStorageBoxState {
        server_host: addr.to_string(),
        ..Default::default()
    };
    let app = Router::new()
        .route("/v1/storage_boxes", post(mock_sb_create))
        .route("/v1/storage_boxes/{id}/actions/change_type", post(mock_sb_change_type))
        .route("/v1/storage_boxes/{id}", delete(mock_sb_delete))
        .route("/{*path}", any(mock_webdav))
        .with_state(st.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), st)
}

#[test]
fn all_paid_plans_meet_minimum_100_percent_markup_over_hetzner_wholesale() {
    validate_all_plans_markup(MIN_PAID_MARKUP_PERCENT)
        .expect("Tots els plans de pagament han de garantir ≥ 100% de markup");
    let plans = builtin_plans();
    assert_eq!(plans.len(), 7);
    assert!(plans[0].is_free);
    assert_eq!(plans[0].id, "tier-free");
    for p in plans.iter().filter(|p| !p.is_free) {
        assert!(
            p.economics.markup_percent >= 100,
            "{} markup {}% < 100%",
            p.id,
            p.economics.markup_percent
        );
        assert!(
            p.price_eur_cents
                >= compute_min_resale_price_cents(p.economics.wholesale_storage_cents, 100),
            "{} price {}c below dynamic floor",
            p.id,
            p.price_eur_cents
        );
        assert!(p.unlimited_egress);
        assert_eq!(p.monthly_egress_cap_bytes, 0);
    }
}

#[tokio::test]
async fn pay_first_stripe_webhook_provisions_resizes_and_deletes_hetzner_storage_box_e2e() {
    let tmp = std::env::temp_dir().join(format!("bitxu-bksvc-payfirst-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    let (hz_base, hz_st) = spawn_mock_hetzner_storage_box().await;
    let wh_secret = "whsec_pay_first_test";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());

    let state = BackupServiceState::load_or_init(BackupServiceConfig {
        data_dir: tmp.clone(),
        public_url: base_url.clone(),
        stripe_secret_key: None,
        stripe_webhook_secret: Some(wh_secret.into()),
        allow_test_quota_override: true,
        hetzner_s3: None,
        hetzner_storage_box: Some(HetznerStorageBoxApiConfig {
            api_base_url: format!("{hz_base}/v1"),
            api_token: "HZ_CONSOLE_TOK".into(),
            default_location: "fsn1".into(),
            webdav_scheme: "http".into(),
            auto_delete_on_cancel: true,
        }),
        cors_origin: Some("https://bitxu.com".into()),
    })
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    let client = reqwest::Client::new();

    // 1. Signup requesting paid tier-1tb -> MUST activate tier-free & order ZERO Hetzner boxes!
    let inst: Value = client
        .post(format!("{base_url}/api/instances"))
        .json(&json!({
            "instance_id": "marc-salo",
            "email": "marc@bitxu.cat",
            "plan_id": "tier-1tb"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inst["plan_id"], json!("tier-free"));
    assert_eq!(inst["checkout_required_for_plan"], json!("tier-1tb"));
    assert!(hz_st.created_boxes.lock().unwrap().is_empty());
    let tok = inst["instance_token"].as_str().unwrap().to_string();
    let bucket = inst["s3_bucket"].as_str().unwrap().to_string();

    // 2. Stripe Checkout returns sandbox session pointing to bx11
    let co: Value = client
        .post(format!("{base_url}/api/billing/checkout"))
        .bearer_auth(&tok)
        .json(&json!({ "plan_id": "tier-1tb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(co["hetzner_product_type"], json!("bx11"));

    // 3. Verified Stripe webhook triggers POST /v1/storage_boxes (bx11)
    let wh_body = serde_json::to_vec(&json!({
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "client_reference_id": "marc-salo",
                "customer": "cus_marc",
                "subscription": "sub_marc",
                "status": "active",
                "metadata": { "instance_id": "marc-salo", "plan_id": "tier-1tb" }
            }
        }
    }))
    .unwrap();
    let sig = sign_stripe_payload(wh_secret, "1700000010", &wh_body);
    let wh_resp: Value = client
        .post(format!("{base_url}/api/billing/stripe/webhook"))
        .header("Stripe-Signature", sig)
        .body(wh_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wh_resp["plan_id"], json!("tier-1tb"));
    assert_eq!(wh_resp["storage_box_id"], json!(9001));
    assert_eq!(wh_resp["storage_box_type"], json!("bx11"));
    assert_eq!(wh_resp["unlimited_egress"], json!(true));
    assert_eq!(hz_st.created_boxes.lock().unwrap().len(), 1);

    // 4. PUT / GET / DELETE route via WebDAV (MKCOL + Basic Auth) to the provisioned box
    let key = "docs/context/memory.json";
    let put = client
        .put(format!("{base_url}/s3/{bucket}/{key}"))
        .bearer_auth(&tok)
        .header("Accept", "application/json")
        .body(b"{\"sovereign\":true}".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), ReqStatus::OK);
    let put_json: Value = put.json().await.unwrap();
    assert_eq!(put_json["storage_backend"], json!("hetzner_storage_box"));
    assert!(*hz_st.basic_auth_seen.lock().unwrap());
    assert!(hz_st.webdav_dirs.lock().unwrap().contains("docs/context"));
    assert!(hz_st.webdav_files.lock().unwrap().contains_key(key));

    let got = client
        .get(format!("{base_url}/s3/{bucket}/{key}"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(&got[..], b"{\"sovereign\":true}");

    // Ensure password is NEVER leaked by /api/instances/me
    let me: Value = client
        .get(format!("{base_url}/api/instances/me"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["storage_box_id"], json!(9001));
    assert!(me.get("password").is_none());
    assert!(me.get("storage_box").is_none());

    // 5. Upgrade webhook to tier-5tb calls change_type -> bx21
    let up_body = serde_json::to_vec(&json!({
        "type": "customer.subscription.updated",
        "data": {
            "object": {
                "id": "sub_marc",
                "status": "active",
                "metadata": { "instance_id": "marc-salo", "plan_id": "tier-5tb" }
            }
        }
    }))
    .unwrap();
    let up_sig = sign_stripe_payload(wh_secret, "1700000011", &up_body);
    let up_resp: Value = client
        .post(format!("{base_url}/api/billing/stripe/webhook"))
        .header("Stripe-Signature", up_sig)
        .body(up_body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(up_resp["storage_box_type"], json!("bx21"));
    assert_eq!(
        *hz_st.resized_boxes.lock().unwrap(),
        vec![(9001, "bx21".to_string())]
    );

    // 6. Cancel webhook deletes box (auto_delete_on_cancel=true) and blocks PUT with 402
    let del_body = serde_json::to_vec(&json!({
        "type": "customer.subscription.deleted",
        "data": { "object": { "id": "sub_marc", "status": "canceled" } }
    }))
    .unwrap();
    let del_sig = sign_stripe_payload(wh_secret, "1700000012", &del_body);
    client
        .post(format!("{base_url}/api/billing/stripe/webhook"))
        .header("Stripe-Signature", del_sig)
        .body(del_body)
        .send()
        .await
        .unwrap();
    assert_eq!(*hz_st.deleted_boxes.lock().unwrap(), vec![9001]);

    let blocked = client
        .put(format!("{base_url}/s3/{bucket}/docs/after-cancel.txt"))
        .bearer_auth(&tok)
        .body(b"blocked".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), ReqStatus::PAYMENT_REQUIRED);

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn stripe_webhook_hard_quota_s3_crud_and_retention_pruning() {
    let tmp = std::env::temp_dir().join(format!("bitxu-bksvc-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let wh_secret = "test_webhook_secret_12345";

    let state = BackupServiceState::load_or_init(BackupServiceConfig {
        data_dir: tmp.clone(),
        public_url: base_url.clone(),
        stripe_secret_key: None,
        stripe_webhook_secret: Some(wh_secret.into()),
        allow_test_quota_override: true,
        hetzner_s3: None,
        hetzner_storage_box: None,
        cors_origin: Some("https://bitxu.com".into()),
    })
    .await
    .unwrap();

    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let client = reqwest::Client::new();

    let plans: Value = client
        .get(format!("{base_url}/api/plans"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(plans["plans"].as_array().unwrap().len(), 7);
    assert_eq!(plans["zero_risk_pay_first"], json!(true));
    assert_eq!(plans["min_markup_percent"], json!(100));

    let prov: Value = client
        .post(format!("{base_url}/api/instances"))
        .json(&json!({
            "instance_id": "home-ctrl-01",
            "email": "eric@bitxu.local",
            "plan_id": "tier-1tb",
            "quota_bytes_override": 200
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = prov["instance_token"].as_str().unwrap().to_string();
    let bucket = prov["s3_bucket"].as_str().unwrap().to_string();
    assert_eq!(prov["quota_bytes"], json!(200));

    let key1 = "mediateca/mediateca-media/snap1.bitxubak";
    let put1 = client
        .put(format!("{base_url}/s3/{bucket}/{key1}"))
        .bearer_auth(&token)
        .header("Accept", "application/json")
        .body(vec![b'A'; 120])
        .send()
        .await
        .unwrap();
    assert_eq!(put1.status(), ReqStatus::OK);

    let key2 = "mediateca/mediateca-media/snap2.bitxubak";
    let put2 = client
        .put(format!("{base_url}/s3/{bucket}/{key2}"))
        .bearer_auth(&token)
        .header("Accept", "application/json")
        .body(vec![b'B'; 100])
        .send()
        .await
        .unwrap();
    assert_eq!(put2.status(), ReqStatus::INSUFFICIENT_STORAGE);

    let wh_body = serde_json::to_vec(&json!({
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "client_reference_id": "home-ctrl-01",
                "customer": "cus_123",
                "subscription": "sub_123",
                "status": "active",
                "metadata": { "instance_id": "home-ctrl-01", "plan_id": "tier-5tb" }
            }
        }
    }))
    .unwrap();

    let bad_wh = client
        .post(format!("{base_url}/api/billing/stripe/webhook"))
        .header("Stripe-Signature", "t=1700000000,v1=deadbeef")
        .body(wh_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_wh.status(), ReqStatus::BAD_REQUEST);

    let sig = sign_stripe_payload(wh_secret, "1700000000", &wh_body);
    assert!(verify_stripe_signature(wh_secret, &sig, &wh_body));
    let good_wh = client
        .post(format!("{base_url}/api/billing/stripe/webhook"))
        .header("Stripe-Signature", sig)
        .body(wh_body)
        .send()
        .await
        .unwrap();
    assert_eq!(good_wh.status(), ReqStatus::OK);
    let wh_json: Value = good_wh.json().await.unwrap();
    assert_eq!(wh_json["plan_id"], json!("tier-5tb"));

    let put2_ok = client
        .put(format!("{base_url}/s3/{bucket}/{key2}"))
        .bearer_auth(&token)
        .body(vec![b'B'; 100])
        .send()
        .await
        .unwrap();
    assert_eq!(put2_ok.status(), ReqStatus::OK);

    let ret_resp: Value = client
        .post(format!("{base_url}/api/retention/apply"))
        .bearer_auth(&token)
        .json(&json!({
            "app_id": "mediateca",
            "filesystem_name": "mediateca-media",
            "keep_daily": 1,
            "keep_weekly": 0,
            "keep_monthly": 0
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ret_resp["kept"], json!(1));
    assert_eq!(ret_resp["deleted"], json!(1));

    let now = Utc::now();
    let sample = vec![
        ("k0".into(), now),
        ("k1".into(), now - Duration::days(1)),
        ("k2".into(), now - Duration::days(2)),
        ("k3".into(), now - Duration::days(3)),
    ];
    assert_eq!(select_keys_to_prune(&sample, 2, 0, 0).len(), 2);

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn hetzner_s3_shared_prefix_autonomous_bucket_crud_and_retention_e2e() {
    let tmp = std::env::temp_dir().join(format!("bitxu-bksvc-hz-shared-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    let (hz_url, hz_state) = spawn_mock_hetzner_s3().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());

    let state = BackupServiceState::load_or_init(BackupServiceConfig {
        data_dir: tmp.clone(),
        public_url: base_url.clone(),
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        allow_test_quota_override: true,
        hetzner_s3: Some(HetznerS3Config {
            endpoint: hz_url,
            region: "fsn1".into(),
            access_key: "HZ_TEST_AK".into(),
            secret_key: "HZ_TEST_SK".into(),
            master_bucket: "bitxu-master-vault".into(),
            bucket_mode: HetznerBucketMode::SharedPrefix,
        }),
        hetzner_storage_box: None,
        cors_origin: Some("https://bitxu.com".into()),
    })
    .await
    .unwrap();
    assert_eq!(
        *hz_state.created_buckets_log.lock().unwrap(),
        vec!["bitxu-master-vault".to_string()]
    );

    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    let client = reqwest::Client::new();

    let inst: Value = client
        .post(format!("{base_url}/api/instances"))
        .json(&json!({ "instance_id": "alice-home", "email": "alice@bitxu.local" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inst["plan_id"], json!("tier-free"));
    let tok = inst["instance_token"].as_str().unwrap().to_string();
    let bucket = inst["s3_bucket"].as_str().unwrap().to_string();

    let k1 = "notes/context/snap1.bitxubak";
    let k2 = "notes/context/snap2.bitxubak";
    for (k, payload) in [(k1, b"v1".as_slice()), (k2, b"v2".as_slice())] {
        let r = client
            .put(format!("{base_url}/s3/{bucket}/{k}"))
            .bearer_auth(&tok)
            .body(payload.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), ReqStatus::OK);
    }
    assert!(hz_state
        .objects
        .lock()
        .unwrap()
        .contains_key(&format!("bitxu-master-vault/tenants/{bucket}/{k1}")));

    let ret: Value = client
        .post(format!("{base_url}/api/retention/apply"))
        .bearer_auth(&tok)
        .json(&json!({
            "app_id": "notes",
            "filesystem_name": "context",
            "keep_daily": 1,
            "keep_weekly": 0,
            "keep_monthly": 0
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ret["deleted"], json!(1));
    assert!(!hz_state.auth_headers_seen.lock().unwrap().is_empty());

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn hetzner_s3_per_tenant_bucket_provisioning_e2e() {
    let tmp = std::env::temp_dir().join(format!("bitxu-bksvc-hz-pt-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    let (hz_url, hz_state) = spawn_mock_hetzner_s3().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());

    let state = BackupServiceState::load_or_init(BackupServiceConfig {
        data_dir: tmp.clone(),
        public_url: base_url.clone(),
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        allow_test_quota_override: true,
        hetzner_s3: Some(HetznerS3Config {
            endpoint: hz_url,
            region: "hel1".into(),
            access_key: "HZ_PT_AK".into(),
            secret_key: "HZ_PT_SK".into(),
            master_bucket: "unused-master".into(),
            bucket_mode: HetznerBucketMode::PerTenantBucket,
        }),
        hetzner_storage_box: None,
        cors_origin: None,
    })
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    let client = reqwest::Client::new();

    let inst: Value = client
        .post(format!("{base_url}/api/instances"))
        .json(&json!({ "instance_id": "bob-vps", "email": "bob@bitxu.local" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bucket = inst["s3_bucket"].as_str().unwrap().to_string();
    assert_eq!(*hz_state.created_buckets_log.lock().unwrap(), vec![bucket]);

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn monthly_egress_hard_cap_returns_429_on_free_tier() {
    let tmp = std::env::temp_dir().join(format!("bitxu-bksvc-egress-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());

    let state = BackupServiceState::load_or_init(BackupServiceConfig {
        data_dir: tmp.clone(),
        public_url: base_url.clone(),
        stripe_secret_key: None,
        stripe_webhook_secret: None,
        allow_test_quota_override: true,
        hetzner_s3: None,
        hetzner_storage_box: None,
        cors_origin: None,
    })
    .await
    .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });
    let client = reqwest::Client::new();

    let inst: Value = client
        .post(format!("{base_url}/api/instances"))
        .json(&json!({
            "instance_id": "egress-test",
            "email": "egress@bitxu.local",
            "plan_id": "tier-free",
            "quota_bytes_override": 1000,
            "egress_cap_bytes_override": 150
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok = inst["instance_token"].as_str().unwrap().to_string();
    let bucket = inst["s3_bucket"].as_str().unwrap().to_string();

    client
        .put(format!("{base_url}/s3/{bucket}/data/blob.bin"))
        .bearer_auth(&tok)
        .body(vec![b'X'; 100])
        .send()
        .await
        .unwrap();

    assert_eq!(
        client
            .head(format!("{base_url}/s3/{bucket}/data/blob.bin"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status(),
        ReqStatus::OK
    );
    assert_eq!(
        client
            .get(format!("{base_url}/s3/{bucket}/data/blob.bin"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status(),
        ReqStatus::OK
    );
    assert_eq!(
        client
            .get(format!("{base_url}/s3/{bucket}/data/blob.bin"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status(),
        ReqStatus::TOO_MANY_REQUESTS
    );

    let _ = fs::remove_dir_all(&tmp);
}
