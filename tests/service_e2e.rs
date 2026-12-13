use bitxu_backup_service::{
    build_router,
    plans::select_keys_to_prune,
    verify_stripe_signature, BackupServiceConfig, BackupServiceState,
};
use chrono::{Duration, Utc};
use hmac::{Hmac, Mac};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sha2::Sha256;
use std::fs;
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

#[tokio::test]
async fn stripe_webhook_hard_quota_s3_crud_and_retention_pruning() {
    let tmp = std::env::temp_dir().join(format!("bitxu-bksvc-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let wh_secret = "test_webhook_secret_12345";

    let state = BackupServiceState::load_or_init(BackupServiceConfig {
        data_dir: tmp.clone(),
        public_url: base_url.clone(),
        stripe_secret_key: None,
        stripe_webhook_secret: Some(wh_secret.into()),
        allow_test_quota_override: true,
    })
    .await
    .unwrap();

    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let client = reqwest::Client::new();

    // 1. Plans catalog
    let plans: Value = client
        .get(format!("{base_url}/api/plans"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(plans["plans"].as_array().unwrap().len(), 3);

    // 2. Provision instance with hard test quota = 200 bytes
    let prov: Value = client
        .post(format!("{base_url}/api/instances"))
        .json(&json!({
            "instance_id": "home-ctrl-01",
            "email": "eric@bitxu.local",
            "plan_id": "tier-100gb",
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

    // 3. Put 120 bytes -> succeeds
    let key1 = "mediateca/mediateca-media/snap1.bitxubak";
    let put1 = client
        .put(format!("{base_url}/s3/{bucket}/{key1}"))
        .bearer_auth(&token)
        .header("Accept", "application/json")
        .body(vec![b'A'; 120])
        .send()
        .await
        .unwrap();
    assert_eq!(put1.status(), StatusCode::OK);

    // 4. Put 100 more bytes -> 220 > 200 -> 507 Insufficient Storage (quota_exceeded)
    let key2 = "mediateca/mediateca-media/snap2.bitxubak";
    let put2 = client
        .put(format!("{base_url}/s3/{bucket}/{key2}"))
        .bearer_auth(&token)
        .header("Accept", "application/json")
        .body(vec![b'B'; 100])
        .send()
        .await
        .unwrap();
    assert_eq!(put2.status(), StatusCode::INSUFFICIENT_STORAGE);
    let err_json: Value = put2.json().await.unwrap();
    assert_eq!(err_json["error"], json!("quota_exceeded"));

    // 5. Stripe Checkout (sandbox) + webhook with invalid signature rejected (400)
    let co: Value = client
        .post(format!("{base_url}/api/billing/checkout"))
        .bearer_auth(&token)
        .json(&json!({ "plan_id": "tier-500gb" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(co["plan_id"], json!("tier-500gb"));

    let wh_body = serde_json::to_vec(&json!({
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "client_reference_id": "home-ctrl-01",
                "customer": "cus_123",
                "subscription": "sub_123",
                "status": "active",
                "metadata": { "instance_id": "home-ctrl-01", "plan_id": "tier-500gb" }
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
    assert_eq!(bad_wh.status(), StatusCode::BAD_REQUEST);

    // Valid signature upgrades quota to 500 GiB
    let sig = sign_stripe_payload(wh_secret, "1700000000", &wh_body);
    assert!(verify_stripe_signature(wh_secret, &sig, &wh_body));
    let good_wh = client
        .post(format!("{base_url}/api/billing/stripe/webhook"))
        .header("Stripe-Signature", sig)
        .body(wh_body)
        .send()
        .await
        .unwrap();
    assert_eq!(good_wh.status(), StatusCode::OK);
    let wh_json: Value = good_wh.json().await.unwrap();
    assert_eq!(wh_json["plan_id"], json!("tier-500gb"));

    // 6. Now key2 + key3 uploads succeed & GET/LIST/DELETE + retention work
    let put2_ok = client
        .put(format!("{base_url}/s3/{bucket}/{key2}"))
        .bearer_auth(&token)
        .body(vec![b'B'; 100])
        .send()
        .await
        .unwrap();
    assert_eq!(put2_ok.status(), StatusCode::OK);

    let fetched = client
        .get(format!("{base_url}/s3/{bucket}/{key2}"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(fetched.len(), 100);

    let list_json: Value = client
        .get(format!("{base_url}/s3/{bucket}?list-type=2&prefix=mediateca/"))
        .bearer_auth(&token)
        .header("Accept", "application/json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_json["objects"].as_array().unwrap().len(), 2);

    // Same-day snapshots with keep_daily=1, keep_weekly=1, keep_monthly=1 keeps newest only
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

    // 7. Canceled subscription blocks PUT with 402 Payment Required
    let cancel_body = serde_json::to_vec(&json!({
        "type": "customer.subscription.deleted",
        "data": { "object": { "id": "sub_123", "status": "canceled" } }
    }))
    .unwrap();
    let cancel_sig = sign_stripe_payload(wh_secret, "1700000001", &cancel_body);
    client
        .post(format!("{base_url}/api/billing/stripe/webhook"))
        .header("Stripe-Signature", cancel_sig)
        .body(cancel_body)
        .send()
        .await
        .unwrap();

    let blocked = client
        .put(format!("{base_url}/s3/{bucket}/mediateca/mediateca-media/snap3.bitxubak"))
        .bearer_auth(&token)
        .body(b"abc".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::PAYMENT_REQUIRED);

    // Direct GFS pruning unit assertion across multi-day timestamps
    let now = Utc::now();
    let sample = vec![
        ("k0".into(), now),
        ("k1".into(), now - Duration::days(1)),
        ("k2".into(), now - Duration::days(2)),
        ("k3".into(), now - Duration::days(3)),
    ];
    let pruned = select_keys_to_prune(&sample, 2, 0, 0);
    assert_eq!(pruned.len(), 2);

    let _ = fs::remove_dir_all(&tmp);
}
