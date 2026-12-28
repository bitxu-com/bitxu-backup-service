pub mod hetzner_s3;
pub mod hetzner_storage_box;
pub mod plans;

use axum::{
    body::Bytes,
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use chrono::{DateTime, Utc};
use hetzner_s3::{HetznerS3Client, HetznerS3Config};
use hetzner_storage_box::{
    HetznerStorageBoxApiConfig, HetznerStorageBoxClient, ProvisionedStorageBox,
};
use hmac::{Hmac, Mac};
use plans::{
    builtin_plans, clamp_retention, find_plan, select_keys_to_prune, BackupPlan,
    MIN_PAID_MARKUP_PERCENT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Component, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct BackupServiceConfig {
    pub data_dir: PathBuf,
    pub public_url: String,
    pub stripe_secret_key: Option<String>,
    pub stripe_webhook_secret: Option<String>,
    pub allow_test_quota_override: bool,
    pub hetzner_s3: Option<HetznerS3Config>,
    pub hetzner_storage_box: Option<HetznerStorageBoxApiConfig>,
    pub cors_origin: Option<String>,
}

#[derive(Clone)]
pub enum ObjectBackend {
    LocalFs,
    HetznerS3(HetznerS3Client),
}

impl ObjectBackend {
    pub fn name(&self) -> &'static str {
        match self {
            Self::LocalFs => "local_fs",
            Self::HetznerS3(_) => "hetzner_object_storage",
        }
    }

    pub fn region(&self) -> Option<&str> {
        match self {
            Self::LocalFs => None,
            Self::HetznerS3(c) => Some(&c.cfg.region),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionStatus {
    Active,
    Trialing,
    PastDue,
    Canceled,
}

impl SubscriptionStatus {
    pub fn allows_uploads(self) -> bool {
        matches!(self, Self::Active | Self::Trialing)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredObjectMeta {
    pub key: String,
    pub size_bytes: u64,
    pub sha256_etag: String,
    pub last_modified: DateTime<Utc>,
}

fn current_ym() -> String {
    Utc::now().format("%Y-%m").to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceAccount {
    pub instance_id: String,
    pub email: String,
    pub plan_id: String,
    pub subscription_status: SubscriptionStatus,
    pub stripe_customer_id: Option<String>,
    pub stripe_subscription_id: Option<String>,
    pub instance_token: String,
    pub access_key: String,
    pub secret_key: String,
    pub bucket: String,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    #[serde(default)]
    pub egress_month: String,
    #[serde(default)]
    pub monthly_egress_bytes: u64,
    /// `0` means unlimited egress (for Storage Box / SX plans).
    #[serde(default)]
    pub egress_cap_bytes: u64,
    #[serde(default)]
    pub storage_box: Option<ProvisionedStorageBox>,
    #[serde(default)]
    pub pending_dedicated_provisioning: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub objects: BTreeMap<String, StoredObjectMeta>,
}

impl InstanceAccount {
    /// Returns `0` when traffic is unlimited.
    fn effective_egress_cap(&self) -> u64 {
        if self.egress_cap_bytes > 0 {
            return self.egress_cap_bytes;
        }
        match find_plan(&self.plan_id) {
            Some(p) if p.unlimited_egress => 0,
            Some(p) => p.monthly_egress_cap_bytes,
            None => 10 * 1024 * 1024 * 1024,
        }
    }

    fn normalize_egress_month(&mut self) {
        let ym = current_ym();
        if self.egress_month != ym {
            self.egress_month = ym;
            self.monthly_egress_bytes = 0;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedState {
    instances: BTreeMap<String, InstanceAccount>,
}

#[derive(Clone)]
pub struct BackupServiceState {
    pub cfg: BackupServiceConfig,
    http: reqwest::Client,
    backend: ObjectBackend,
    storage_box_client: Option<HetznerStorageBoxClient>,
    inner: Arc<RwLock<PersistedState>>,
}

impl BackupServiceState {
    pub async fn load_or_init(cfg: BackupServiceConfig) -> Result<Self, String> {
        fs::create_dir_all(cfg.data_dir.join("objects"))
            .map_err(|e| format!("No s'ha pogut crear directori '{}': {e}", cfg.data_dir.display()))?;
        let state_path = cfg.data_dir.join("state.json");
        let loaded = if state_path.exists() {
            let raw = fs::read_to_string(&state_path).map_err(|e| e.to_string())?;
            serde_json::from_str::<PersistedState>(&raw).map_err(|e| e.to_string())?
        } else {
            PersistedState::default()
        };
        let http = reqwest::Client::new();
        let backend = match cfg.hetzner_s3.clone() {
            Some(hcfg) => {
                let client = HetznerS3Client::new(hcfg.clone(), http.clone());
                if hcfg.bucket_mode == hetzner_s3::HetznerBucketMode::SharedPrefix {
                    if let Err(e) = client.ensure_bucket(&hcfg.master_bucket).await {
                        tracing::warn!(
                            "No s'ha pogut verificar/crear el bucket mestre Hetzner '{}' a l'arrencada: {e}",
                            hcfg.master_bucket
                        );
                    }
                }
                ObjectBackend::HetznerS3(client)
            }
            None => ObjectBackend::LocalFs,
        };
        let storage_box_client = cfg
            .hetzner_storage_box
            .clone()
            .map(|scfg| HetznerStorageBoxClient::new(scfg, http.clone()));
        Ok(Self {
            cfg,
            http,
            backend,
            storage_box_client,
            inner: Arc::new(RwLock::new(loaded)),
        })
    }

    async fn save(&self) -> Result<(), String> {
        let snap = {
            let g = self.inner.read().await;
            serde_json::to_vec_pretty(&*g).map_err(|e| e.to_string())?
        };
        let state_path = self.cfg.data_dir.join("state.json");
        let tmp = self.cfg.data_dir.join("state.json.tmp");
        fs::write(&tmp, snap).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &state_path).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn recompute_usage(inst: &mut InstanceAccount) {
        inst.used_bytes = inst.objects.values().map(|o| o.size_bytes).sum();
    }

    fn object_disk_path(&self, bucket: &str, key: &str) -> Result<PathBuf, String> {
        let bucket_clean = sanitize_bucket(bucket)?;
        let rel = sanitize_object_key(key)?;
        Ok(self.cfg.data_dir.join("objects").join(bucket_clean).join(rel))
    }

    fn active_backend_name(&self, sb: Option<&ProvisionedStorageBox>) -> &'static str {
        if sb.is_some() && self.storage_box_client.is_some() {
            "hetzner_storage_box"
        } else {
            self.backend.name()
        }
    }

    async fn backend_put(
        &self,
        storage_box: Option<&ProvisionedStorageBox>,
        bucket: &str,
        key: &str,
        body: Bytes,
    ) -> Result<String, String> {
        if let (Some(sb), Some(sb_client)) = (storage_box, &self.storage_box_client) {
            return sb_client.webdav_put(sb, key, body).await;
        }
        match &self.backend {
            ObjectBackend::LocalFs => {
                let disk_path = self.object_disk_path(bucket, key)?;
                if let Some(parent) = disk_path.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                let tmp = disk_path.with_extension("part");
                fs::write(&tmp, &body).map_err(|e| e.to_string())?;
                fs::rename(&tmp, &disk_path).map_err(|e| e.to_string())?;
                Ok(sha256_hex(&body))
            }
            ObjectBackend::HetznerS3(client) => {
                client
                    .put_object(bucket, key, body, "application/octet-stream")
                    .await
            }
        }
    }

    async fn backend_get(
        &self,
        storage_box: Option<&ProvisionedStorageBox>,
        bucket: &str,
        key: &str,
    ) -> Result<Option<Bytes>, String> {
        if let (Some(sb), Some(sb_client)) = (storage_box, &self.storage_box_client) {
            return sb_client.webdav_get(sb, key).await;
        }
        match &self.backend {
            ObjectBackend::LocalFs => {
                let disk_path = self.object_disk_path(bucket, key)?;
                match fs::read(&disk_path) {
                    Ok(v) => Ok(Some(Bytes::from(v))),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e.to_string()),
                }
            }
            ObjectBackend::HetznerS3(client) => client.get_object(bucket, key).await,
        }
    }

    async fn backend_delete(
        &self,
        storage_box: Option<&ProvisionedStorageBox>,
        bucket: &str,
        key: &str,
    ) -> Result<(), String> {
        if let (Some(sb), Some(sb_client)) = (storage_box, &self.storage_box_client) {
            return sb_client.webdav_delete(sb, key).await;
        }
        match &self.backend {
            ObjectBackend::LocalFs => {
                if let Ok(path) = self.object_disk_path(bucket, key) {
                    let _ = fs::remove_file(path);
                }
                Ok(())
            }
            ObjectBackend::HetznerS3(client) => client.delete_object(bucket, key).await,
        }
    }
}

async fn cors_middleware(
    State(state): State<BackupServiceState>,
    req: Request,
    next: Next,
) -> Response {
    let origin = state
        .cfg
        .cors_origin
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("https://bitxu.com");

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_cors_headers(resp.headers_mut(), origin);
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_cors_headers(resp.headers_mut(), origin);
    resp
}

fn apply_cors_headers(headers: &mut HeaderMap, origin: &str) {
    if let Ok(v) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, HEAD, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, Accept, X-Bitxu-Access-Key, X-Bitxu-Secret-Key",
        ),
    );
}

pub fn build_router(state: BackupServiceState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/api/plans", get(handle_list_plans))
        .route("/api/storage/provider", get(handle_storage_provider))
        .route("/api/instances", post(handle_provision_instance))
        .route("/api/instances/me", get(handle_instance_me))
        .route("/api/billing/checkout", post(handle_billing_checkout))
        .route("/api/billing/stripe/webhook", post(handle_stripe_webhook))
        .route("/api/retention/apply", post(handle_apply_retention))
        .route("/s3/{bucket}", get(handle_s3_list_objects))
        .route(
            "/s3/{bucket}/{*key}",
            put(handle_s3_put_object)
                .get(handle_s3_get_object)
                .head(handle_s3_head_object)
                .delete(handle_s3_delete_object),
        )
        .layer(middleware::from_fn_with_state(state.clone(), cors_middleware))
        .with_state(state)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    to_hex(&Sha256::digest(data))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn sanitize_bucket(raw: &str) -> Result<String, String> {
    let b = raw.trim().to_ascii_lowercase();
    if b.len() < 3
        || b.len() > 63
        || !b
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("Nom de bucket invàlid".into());
    }
    Ok(b)
}

fn sanitize_object_key(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err("Clau d'objecte buida".into());
    }
    let p = std::path::Path::new(trimmed);
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            _ => return Err("Clau d'objecte amb segment prohibit".into()),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("Clau d'objecte buida".into());
    }
    Ok(out)
}

fn sanitize_instance_slug(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 40 {
            break;
        }
    }
    out.trim_matches('-').to_string()
}

fn err_json(status: StatusCode, code: &str, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": code, "message": msg.into() }))).into_response()
}

async fn authenticate_headers(
    state: &BackupServiceState,
    headers: &HeaderMap,
) -> Result<String, Response> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(token) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .map(str::trim)
        {
            let guard = state.inner.read().await;
            if let Some(inst) = guard
                .instances
                .values()
                .find(|i| constant_time_eq(&i.instance_token, token) || constant_time_eq(&i.secret_key, token))
            {
                return Ok(inst.instance_id.clone());
            }
        }
        if let Some(after) = auth.strip_prefix("AWS4-HMAC-SHA256 ") {
            for part in after.split(',') {
                if let Some(cred) = part.trim().strip_prefix("Credential=") {
                    if let Some(ak) = cred.split('/').next() {
                        let guard = state.inner.read().await;
                        if let Some(inst) = guard.instances.values().find(|i| constant_time_eq(&i.access_key, ak)) {
                            return Ok(inst.instance_id.clone());
                        }
                    }
                }
            }
        }
    }

    if let (Some(ak), Some(sk)) = (
        headers.get("X-Bitxu-Access-Key").and_then(|v| v.to_str().ok()),
        headers.get("X-Bitxu-Secret-Key").and_then(|v| v.to_str().ok()),
    ) {
        let guard = state.inner.read().await;
        if let Some(inst) = guard
            .instances
            .values()
            .find(|i| constant_time_eq(&i.access_key, ak.trim()) && constant_time_eq(&i.secret_key, sk.trim()))
        {
            return Ok(inst.instance_id.clone());
        }
    }

    Err(err_json(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "Token d'instància o claus S3 requerides",
    ))
}

async fn handle_list_plans(State(state): State<BackupServiceState>) -> Json<Value> {
    let upstream = if state.storage_box_client.is_some() {
        "hetzner_storage_box"
    } else {
        state.backend.name()
    };
    let region = state
        .storage_box_client
        .as_ref()
        .map(|c| c.cfg.default_location.as_str())
        .or_else(|| state.backend.region());
    Json(json!({
        "currency": "eur",
        "billing_provider": "stripe",
        "upstream_provider": upstream,
        "eu_sovereign": true,
        "eu_region": region,
        "zero_risk_pay_first": true,
        "min_markup_percent": MIN_PAID_MARKUP_PERCENT,
        "plans": builtin_plans(),
    }))
}

async fn handle_storage_provider(State(state): State<BackupServiceState>) -> Json<Value> {
    let sb_info = match &state.storage_box_client {
        Some(c) => json!({
            "enabled": true,
            "provider": "Hetzner Storage Box API",
            "location": c.cfg.default_location,
            "auto_delete_on_cancel": c.cfg.auto_delete_on_cancel,
            "zero_risk_pay_first": true
        }),
        None => json!({
            "enabled": false,
            "zero_risk_pay_first": true
        }),
    };
    match &state.backend {
        ObjectBackend::HetznerS3(client) => Json(json!({
            "backend": "hetzner_object_storage",
            "provider": "Hetzner Object Storage",
            "region": client.cfg.region,
            "endpoint": client.cfg.endpoint,
            "bucket_mode": client.cfg.bucket_mode.as_str(),
            "master_bucket": client.cfg.master_bucket,
            "hetzner_storage_box": sb_info,
            "eu_sovereign": true,
            "zero_risk_pay_first": true,
            "min_markup_percent": MIN_PAID_MARKUP_PERCENT,
        })),
        ObjectBackend::LocalFs => Json(json!({
            "backend": "local_fs",
            "provider": "Local Filesystem (Dev/Fallback)",
            "region": Value::Null,
            "endpoint": format!("{}/s3", state.cfg.public_url.trim_end_matches('/')),
            "bucket_mode": "local_dir",
            "master_bucket": Value::Null,
            "hetzner_storage_box": sb_info,
            "eu_sovereign": true,
            "zero_risk_pay_first": true,
            "min_markup_percent": MIN_PAID_MARKUP_PERCENT,
        })),
    }
}

#[derive(Debug, Deserialize)]
struct ProvisionInstanceBody {
    instance_id: String,
    email: String,
    #[serde(default)]
    plan_id: Option<String>,
    #[serde(default)]
    quota_bytes_override: Option<u64>,
    #[serde(default)]
    egress_cap_bytes_override: Option<u64>,
}

async fn handle_provision_instance(
    State(state): State<BackupServiceState>,
    Json(body): Json<ProvisionInstanceBody>,
) -> Response {
    let instance_id = body.instance_id.trim();
    if instance_id.is_empty() || body.email.trim().is_empty() {
        return err_json(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Cal especificar instance_id i email",
        );
    }

    let requested_plan_id = body.plan_id.as_deref().unwrap_or("tier-free");
    let Some(requested_plan) = find_plan(requested_plan_id) else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "unknown_plan",
            format!("Pla desconegut: {requested_plan_id}"),
        );
    };

    // Zero-Risk Pay-First invariant:
    // Never provision paid Hetzner Storage Boxes before a verified Stripe payment webhook.
    let checkout_required_for_plan = if !requested_plan.is_free {
        Some(requested_plan.id.clone())
    } else {
        None
    };

    let active_plan = if !requested_plan.is_free && !state.cfg.allow_test_quota_override {
        find_plan("tier-free").unwrap()
    } else if !requested_plan.is_free && body.quota_bytes_override.is_none() && state.storage_box_client.is_some() {
        // Even in test mode when Storage Box API is configured, enforce pay-first on signup
        find_plan("tier-free").unwrap()
    } else {
        requested_plan.clone()
    };

    {
        let guard = state.inner.read().await;
        if let Some(existing) = guard.instances.get(instance_id).cloned() {
            let mut resp_json = instance_credentials_json(&state, &existing);
            if let Some(req_pid) = checkout_required_for_plan {
                resp_json["checkout_required_for_plan"] = json!(req_pid);
            }
            return (StatusCode::OK, Json(resp_json)).into_response();
        }
    }

    let slug = sanitize_instance_slug(instance_id);
    let bucket = if slug.is_empty() {
        format!("bitxu-{}", Uuid::new_v4().simple())
    } else {
        format!("bitxu-{slug}")
    };

    // Only ensure S3 fallback bucket if configured; never order paid Storage Boxes here.
    if let ObjectBackend::HetznerS3(ref client) = state.backend {
        if let Err(e) = client.ensure_tenant_storage(&bucket).await {
            return err_json(
                StatusCode::BAD_GATEWAY,
                "upstream_s3_provision_failed",
                format!("No s'ha pogut aprovisionar el bucket a Hetzner Object Storage: {e}"),
            );
        }
    }

    let quota_bytes = if state.cfg.allow_test_quota_override {
        body.quota_bytes_override
            .unwrap_or(active_plan.quota_bytes)
            .max(1)
    } else {
        active_plan.quota_bytes
    };
    let egress_cap_bytes = if state.cfg.allow_test_quota_override {
        body.egress_cap_bytes_override
            .unwrap_or(active_plan.monthly_egress_cap_bytes)
    } else {
        active_plan.monthly_egress_cap_bytes
    };

    let acc = InstanceAccount {
        instance_id: instance_id.to_string(),
        email: body.email.trim().to_string(),
        plan_id: active_plan.id,
        subscription_status: SubscriptionStatus::Active,
        stripe_customer_id: None,
        stripe_subscription_id: None,
        instance_token: format!("bxb_{}", Uuid::new_v4().simple()),
        access_key: format!("BXAK{}", &Uuid::new_v4().simple().to_string()[..16]).to_uppercase(),
        secret_key: format!("bxsk_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        bucket,
        quota_bytes,
        used_bytes: 0,
        egress_month: current_ym(),
        monthly_egress_bytes: 0,
        egress_cap_bytes,
        storage_box: None,
        pending_dedicated_provisioning: false,
        created_at: Utc::now(),
        objects: BTreeMap::new(),
    };

    let mut guard = state.inner.write().await;
    if let Some(existing) = guard.instances.get(instance_id).cloned() {
        return (StatusCode::OK, Json(instance_credentials_json(&state, &existing))).into_response();
    }
    guard.instances.insert(acc.instance_id.clone(), acc.clone());
    drop(guard);
    if let Err(e) = state.save().await {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "persist_failed", e);
    }

    let mut resp_json = instance_credentials_json(&state, &acc);
    if let Some(req_pid) = checkout_required_for_plan {
        resp_json["checkout_required_for_plan"] = json!(req_pid);
    }
    (StatusCode::CREATED, Json(resp_json)).into_response()
}

fn instance_credentials_json(state: &BackupServiceState, acc: &InstanceAccount) -> Value {
    let plan = find_plan(&acc.plan_id).unwrap_or_else(|| builtin_plans().remove(0));
    let remaining = acc.quota_bytes.saturating_sub(acc.used_bytes);
    let usage_percent = if acc.quota_bytes == 0 {
        100.0
    } else {
        ((acc.used_bytes as f64 / acc.quota_bytes as f64) * 10000.0).round() / 100.0
    };
    let egress_used = if acc.egress_month == current_ym() {
        acc.monthly_egress_bytes
    } else {
        0
    };
    let cap = acc.effective_egress_cap();
    json!({
        "instance_id": acc.instance_id,
        "email": acc.email,
        "plan_id": acc.plan_id,
        "plan_name": plan.name,
        "subscription_status": acc.subscription_status,
        "instance_token": acc.instance_token,
        "access_key": acc.access_key,
        "secret_key": acc.secret_key,
        "s3_bucket": acc.bucket,
        "s3_endpoint": format!("{}/s3", state.cfg.public_url.trim_end_matches('/')),
        "storage_backend": state.active_backend_name(acc.storage_box.as_ref()),
        "eu_region": acc.storage_box.as_ref().map(|b| b.location.as_str()).or_else(|| state.backend.region()),
        "storage_box_id": acc.storage_box.as_ref().map(|b| b.id),
        "storage_box_type": acc.storage_box.as_ref().map(|b| b.storage_box_type.as_str()),
        "storage_box_location": acc.storage_box.as_ref().map(|b| b.location.as_str()),
        "pending_dedicated_provisioning": acc.pending_dedicated_provisioning,
        "used_bytes": acc.used_bytes,
        "quota_bytes": acc.quota_bytes,
        "remaining_bytes": remaining,
        "usage_percent": usage_percent,
        "monthly_egress_bytes": egress_used,
        "egress_cap_bytes": cap,
        "unlimited_egress": cap == 0,
        "object_count": acc.objects.len(),
        "max_retention": plan.retention,
    })
}

async fn handle_instance_me(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let guard = state.inner.read().await;
    let Some(acc) = guard.instances.get(&inst_id) else {
        return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
    };
    let plan = find_plan(&acc.plan_id).unwrap_or_else(|| builtin_plans().remove(0));
    let remaining = acc.quota_bytes.saturating_sub(acc.used_bytes);
    let usage_percent = if acc.quota_bytes == 0 {
        100.0
    } else {
        ((acc.used_bytes as f64 / acc.quota_bytes as f64) * 10000.0).round() / 100.0
    };
    let egress_used = if acc.egress_month == current_ym() {
        acc.monthly_egress_bytes
    } else {
        0
    };
    let cap = acc.effective_egress_cap();
    Json(json!({
        "instance_id": acc.instance_id,
        "email": acc.email,
        "plan_id": acc.plan_id,
        "plan_name": plan.name,
        "subscription_status": acc.subscription_status,
        "stripe_customer_id": acc.stripe_customer_id,
        "stripe_subscription_id": acc.stripe_subscription_id,
        "storage_backend": state.active_backend_name(acc.storage_box.as_ref()),
        "eu_region": acc.storage_box.as_ref().map(|b| b.location.as_str()).or_else(|| state.backend.region()),
        "storage_box_id": acc.storage_box.as_ref().map(|b| b.id),
        "storage_box_type": acc.storage_box.as_ref().map(|b| b.storage_box_type.as_str()),
        "storage_box_location": acc.storage_box.as_ref().map(|b| b.location.as_str()),
        "pending_dedicated_provisioning": acc.pending_dedicated_provisioning,
        "used_bytes": acc.used_bytes,
        "quota_bytes": acc.quota_bytes,
        "remaining_bytes": remaining,
        "usage_percent": usage_percent,
        "monthly_egress_bytes": egress_used,
        "egress_cap_bytes": cap,
        "unlimited_egress": cap == 0,
        "object_count": acc.objects.len(),
        "max_retention": plan.retention,
        "s3_bucket": acc.bucket,
        "s3_endpoint": format!("{}/s3", state.cfg.public_url.trim_end_matches('/')),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct CheckoutBody {
    plan_id: String,
    #[serde(default)]
    success_url: Option<String>,
    #[serde(default)]
    cancel_url: Option<String>,
}

async fn handle_billing_checkout(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
    Json(body): Json<CheckoutBody>,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(plan): Option<BackupPlan> = find_plan(body.plan_id.trim()) else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "unknown_plan",
            format!("Pla desconegut: '{}'", body.plan_id),
        );
    };
    if plan.is_free {
        return err_json(
            StatusCode::BAD_REQUEST,
            "free_plan_no_checkout",
            "La capa gratuïta no requereix pagament via Stripe",
        );
    }

    let success_url = body
        .success_url
        .unwrap_or_else(|| format!("{}/billing/success", state.cfg.public_url.trim_end_matches('/')));
    let cancel_url = body
        .cancel_url
        .unwrap_or_else(|| format!("{}/billing/cancel", state.cfg.public_url.trim_end_matches('/')));

    if let Some(ref sk) = state.cfg.stripe_secret_key {
        let price_id = env::var(&plan.stripe_price_env).unwrap_or_else(|_| plan.id.clone());
        let form = [
            ("mode", "subscription"),
            ("success_url", success_url.as_str()),
            ("cancel_url", cancel_url.as_str()),
            ("client_reference_id", inst_id.as_str()),
            ("line_items[0][price]", price_id.as_str()),
            ("line_items[0][quantity]", "1"),
            ("metadata[instance_id]", inst_id.as_str()),
            ("metadata[plan_id]", plan.id.as_str()),
            ("subscription_data[metadata][instance_id]", inst_id.as_str()),
            ("subscription_data[metadata][plan_id]", plan.id.as_str()),
        ];
        match state
            .http
            .post("https://api.stripe.com/v1/checkout/sessions")
            .bearer_auth(sk)
            .form(&form)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                let data: Value = resp.json().await.unwrap_or_else(|_| json!({}));
                return (
                    StatusCode::CREATED,
                    Json(json!({
                        "mode": "stripe_live",
                        "plan_id": plan.id,
                        "quota_bytes": plan.quota_bytes,
                        "egress_cap_bytes": plan.monthly_egress_cap_bytes,
                        "unlimited_egress": plan.unlimited_egress,
                        "hetzner_product_type": plan.hetzner_product_type,
                        "provisioning_mode": plan.provisioning_mode,
                        "session_id": data.get("id").cloned().unwrap_or(Value::Null),
                        "checkout_url": data.get("url").cloned().unwrap_or(Value::Null),
                    })),
                )
                    .into_response();
            }
            Ok(resp) => {
                let status = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                return err_json(
                    StatusCode::BAD_GATEWAY,
                    "stripe_error",
                    format!("Stripe Checkout ha retornat {status}: {txt}"),
                );
            }
            Err(e) => {
                return err_json(
                    StatusCode::BAD_GATEWAY,
                    "stripe_unreachable",
                    format!("No s'ha pogut contactar amb Stripe: {e}"),
                );
            }
        }
    }

    let sid = format!("cs_test_{}", Uuid::new_v4().simple());
    (
        StatusCode::CREATED,
        Json(json!({
            "mode": "sandbox",
            "instance_id": inst_id,
            "plan_id": plan.id,
            "quota_bytes": plan.quota_bytes,
            "egress_cap_bytes": plan.monthly_egress_cap_bytes,
            "unlimited_egress": plan.unlimited_egress,
            "hetzner_product_type": plan.hetzner_product_type,
            "provisioning_mode": plan.provisioning_mode,
            "price_eur_cents": plan.price_eur_cents,
            "session_id": sid,
            "checkout_url": format!("https://checkout.stripe.com/c/pay/{sid}"),
        })),
    )
        .into_response()
}

pub fn verify_stripe_signature(secret: &str, sig_header: &str, payload: &[u8]) -> bool {
    let mut timestamp = None;
    let mut signatures = Vec::new();
    for part in sig_header.split(',') {
        let kv: Vec<&str> = part.trim().splitn(2, '=').collect();
        if kv.len() != 2 {
            continue;
        }
        match kv[0] {
            "t" => timestamp = Some(kv[1]),
            "v1" => signatures.push(kv[1]),
            _ => {}
        }
    }
    let Some(ts) = timestamp else {
        return false;
    };
    if signatures.is_empty() {
        return false;
    }
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(ts.as_bytes());
    mac.update(b".");
    mac.update(payload);
    let expected = to_hex(&mac.finalize().into_bytes());
    signatures.into_iter().any(|s| constant_time_eq(s, &expected))
}

async fn handle_stripe_webhook(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(ref secret) = state.cfg.stripe_webhook_secret {
        let sig = headers
            .get("Stripe-Signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !verify_stripe_signature(secret, sig, &body) {
            return err_json(
                StatusCode::BAD_REQUEST,
                "invalid_stripe_signature",
                "Signatura Stripe-Signature invàlida",
            );
        }
    }

    let event: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_json", e.to_string()),
    };
    let ev_type = event.get("type").and_then(Value::as_str).unwrap_or("");
    let obj = &event["data"]["object"];

    let instance_id = obj
        .get("client_reference_id")
        .and_then(Value::as_str)
        .or_else(|| obj["metadata"]["instance_id"].as_str())
        .map(str::to_string);
    let stripe_sub_id = obj
        .get("subscription")
        .and_then(Value::as_str)
        .or_else(|| obj.get("id").and_then(Value::as_str))
        .map(str::to_string);
    let stripe_cust_id = obj.get("customer").and_then(Value::as_str).map(str::to_string);
    let plan_id = obj["metadata"]["plan_id"].as_str().map(str::to_string);

    // Resolve target instance and snapshot existing Storage Box outside lock for network I/O
    let (key, existing_box) = {
        let guard = state.inner.read().await;
        let target_key = if let Some(ref iid) = instance_id {
            guard.instances.contains_key(iid).then(|| iid.clone())
        } else if let Some(ref sid) = stripe_sub_id {
            guard
                .instances
                .values()
                .find(|a| a.stripe_subscription_id.as_deref() == Some(sid.as_str()))
                .map(|a| a.instance_id.clone())
        } else {
            None
        };
        let Some(k) = target_key else {
            return err_json(
                StatusCode::NOT_FOUND,
                "instance_not_found",
                "Cap instància associada a l'esdeveniment Stripe",
            );
        };
        let sb = guard.instances.get(&k).and_then(|i| i.storage_box.clone());
        (k, sb)
    };

    let mut provisioned_box = existing_box.clone();
    let mut target_plan: Option<BackupPlan> = None;

    match ev_type {
        "checkout.session.completed" | "customer.subscription.updated" => {
            if let Some(ref pid) = plan_id {
                let Some(plan) = find_plan(pid) else {
                    return err_json(
                        StatusCode::BAD_REQUEST,
                        "unknown_plan",
                        format!("Pla desconegut '{pid}' al webhook Stripe"),
                    );
                };
                // Provision or resize Hetzner Storage Box ONLY after verified Stripe payment!
                if plan.provisioning_mode == "auto_storage_box" {
                    if let (Some(ref sb_client), Some(ref box_type)) =
                        (&state.storage_box_client, &plan.hetzner_product_type)
                    {
                        match existing_box {
                            None => match sb_client.create_box(&key, box_type).await {
                                Ok(new_box) => provisioned_box = Some(new_box),
                                Err(e) => {
                                    return err_json(
                                        StatusCode::BAD_GATEWAY,
                                        "hetzner_provision_failed",
                                        e,
                                    );
                                }
                            },
                            Some(mut sb) if sb.storage_box_type != *box_type => {
                                if let Err(e) = sb_client.change_box_type(sb.id, box_type).await {
                                    return err_json(
                                        StatusCode::BAD_GATEWAY,
                                        "hetzner_resize_failed",
                                        e,
                                    );
                                }
                                sb.storage_box_type = box_type.clone();
                                provisioned_box = Some(sb);
                            }
                            Some(_) => {}
                        }
                    }
                }
                target_plan = Some(plan);
            }
        }
        "customer.subscription.deleted" => {
            if let (Some(ref sb_client), Some(ref sb)) =
                (&state.storage_box_client, &existing_box)
            {
                if sb_client.cfg.auto_delete_on_cancel {
                    if let Err(e) = sb_client.delete_box(sb.id).await {
                        return err_json(StatusCode::BAD_GATEWAY, "hetzner_delete_failed", e);
                    }
                    provisioned_box = None;
                }
            }
        }
        _ => {}
    }

    let mut guard = state.inner.write().await;
    let Some(inst) = guard.instances.get_mut(&key) else {
        return err_json(StatusCode::NOT_FOUND, "instance_not_found", "Instància no trobada");
    };

    match ev_type {
        "checkout.session.completed" | "customer.subscription.updated" => {
            if let Some(plan) = target_plan {
                inst.pending_dedicated_provisioning =
                    plan.provisioning_mode == "dedicated_on_payment";
                inst.plan_id = plan.id;
                inst.quota_bytes = plan.quota_bytes;
                inst.egress_cap_bytes = plan.monthly_egress_cap_bytes;
            }
            inst.storage_box = provisioned_box;
            if let Some(cid) = stripe_cust_id {
                inst.stripe_customer_id = Some(cid);
            }
            if let Some(sid) = stripe_sub_id {
                inst.stripe_subscription_id = Some(sid);
            }
            let st_str = obj.get("status").and_then(Value::as_str).unwrap_or("active");
            inst.subscription_status = match st_str {
                "trialing" => SubscriptionStatus::Trialing,
                "past_due" => SubscriptionStatus::PastDue,
                "canceled" => SubscriptionStatus::Canceled,
                _ => SubscriptionStatus::Active,
            };
        }
        "customer.subscription.deleted" => {
            inst.subscription_status = SubscriptionStatus::Canceled;
            inst.storage_box = provisioned_box;
        }
        _ => {}
    }

    let summary = json!({
        "received": true,
        "event_type": ev_type,
        "instance_id": inst.instance_id,
        "plan_id": inst.plan_id,
        "quota_bytes": inst.quota_bytes,
        "egress_cap_bytes": inst.egress_cap_bytes,
        "unlimited_egress": inst.effective_egress_cap() == 0,
        "storage_box_id": inst.storage_box.as_ref().map(|b| b.id),
        "storage_box_type": inst.storage_box.as_ref().map(|b| b.storage_box_type.as_str()),
        "pending_dedicated_provisioning": inst.pending_dedicated_provisioning,
        "subscription_status": inst.subscription_status,
    });
    drop(guard);
    let _ = state.save().await;
    (StatusCode::OK, Json(summary)).into_response()
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"))
}

fn s3_xml_error(code: &str, message: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code><Message>{message}</Message></Error>"
    )
}

async fn handle_s3_put_object(
    State(state): State<BackupServiceState>,
    Path((bucket, key)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let clean_bucket = match sanitize_bucket(&bucket) {
        Ok(b) => b,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_bucket", e),
    };
    if let Err(e) = sanitize_object_key(&key) {
        return err_json(StatusCode::BAD_REQUEST, "invalid_key", e);
    }
    let norm_key = key.trim_start_matches('/').to_string();

    let (used_bytes, quota_bytes, prev_size, status, storage_box) = {
        let guard = state.inner.read().await;
        let Some(inst) = guard.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        if inst.bucket != clean_bucket {
            return err_json(StatusCode::FORBIDDEN, "access_denied", "El bucket no pertany a aquesta instància");
        }
        let prev = inst.objects.get(&norm_key).map(|o| o.size_bytes).unwrap_or(0);
        (
            inst.used_bytes,
            inst.quota_bytes,
            prev,
            inst.subscription_status,
            inst.storage_box.clone(),
        )
    };

    if !status.allows_uploads() {
        return (
            StatusCode::PAYMENT_REQUIRED,
            Json(json!({
                "error": "subscription_inactive",
                "message": "La subscripció està cancel·lada o impagada. Reactiva el pla abans de pujar nous backups.",
                "subscription_status": status,
            })),
        )
            .into_response();
    }

    let new_size = body.len() as u64;
    let projected = used_bytes.saturating_sub(prev_size).saturating_add(new_size);
    if projected > quota_bytes {
        if wants_json(&headers) {
            return (
                StatusCode::INSUFFICIENT_STORAGE,
                Json(json!({
                    "error": "quota_exceeded",
                    "message": format!("Quota superada: usats {used_bytes} B + {new_size} B > límit {quota_bytes} B"),
                    "used_bytes": used_bytes,
                    "quota_bytes": quota_bytes,
                    "needed_bytes": projected,
                    "upgrade_endpoint": "/api/billing/checkout",
                })),
            )
                .into_response();
        }
        return (
            StatusCode::INSUFFICIENT_STORAGE,
            [(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"))],
            s3_xml_error(
                "QuotaExceeded",
                &format!("Storage quota exceeded ({projected} > {quota_bytes} bytes). Upgrade plan via /api/billing/checkout."),
            ),
        )
            .into_response();
    }

    let etag = match state
        .backend_put(storage_box.as_ref(), &clean_bucket, &norm_key, body)
        .await
    {
        Ok(h) => h,
        Err(e) => return err_json(StatusCode::BAD_GATEWAY, "upstream_storage_error", e),
    };

    let backend_name = state.active_backend_name(storage_box.as_ref());
    let now = Utc::now();
    let mut guard = state.inner.write().await;
    let inst = guard.instances.get_mut(&inst_id).unwrap();
    inst.objects.insert(
        norm_key.clone(),
        StoredObjectMeta {
            key: norm_key,
            size_bytes: new_size,
            sha256_etag: etag.clone(),
            last_modified: now,
        },
    );
    BackupServiceState::recompute_usage(inst);
    let used_after = inst.used_bytes;
    let quota_after = inst.quota_bytes;
    drop(guard);
    let _ = state.save().await;

    let mut resp = if wants_json(&headers) {
        (
            StatusCode::OK,
            Json(json!({
                "uploaded": true,
                "etag": etag,
                "size_bytes": new_size,
                "used_bytes": used_after,
                "quota_bytes": quota_after,
                "storage_backend": backend_name,
            })),
        )
            .into_response()
    } else {
        StatusCode::OK.into_response()
    };
    if let Ok(hv) = HeaderValue::from_str(&format!("\"{etag}\"")) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    resp
}

async fn handle_s3_get_object(
    State(state): State<BackupServiceState>,
    Path((bucket, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    s3_read_object(&state, &bucket, &key, &headers, true).await
}

async fn handle_s3_head_object(
    State(state): State<BackupServiceState>,
    Path((bucket, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    s3_read_object(&state, &bucket, &key, &headers, false).await
}

async fn s3_read_object(
    state: &BackupServiceState,
    bucket: &str,
    key: &str,
    headers: &HeaderMap,
    include_body: bool,
) -> Response {
    let inst_id = match authenticate_headers(state, headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let clean_bucket = match sanitize_bucket(bucket) {
        Ok(b) => b,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_bucket", e),
    };
    if let Err(e) = sanitize_object_key(key) {
        return err_json(StatusCode::BAD_REQUEST, "invalid_key", e);
    }
    let norm_key = key.trim_start_matches('/').to_string();

    let (meta, storage_box) = {
        let mut guard = state.inner.write().await;
        let Some(inst) = guard.instances.get_mut(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        if inst.bucket != clean_bucket {
            return err_json(StatusCode::FORBIDDEN, "access_denied", "Bucket no autoritzat");
        }
        let Some(meta) = inst.objects.get(&norm_key).cloned() else {
            return err_json(StatusCode::NOT_FOUND, "no_such_key", "Objecte no trobat");
        };
        if include_body {
            inst.normalize_egress_month();
            let cap = inst.effective_egress_cap();
            // cap == 0 means unlimited traffic (Storage Box / SX plans)
            if cap > 0 {
                let projected_egress = inst.monthly_egress_bytes.saturating_add(meta.size_bytes);
                if projected_egress > cap {
                    return (
                        StatusCode::TOO_MANY_REQUESTS,
                        Json(json!({
                            "error": "egress_quota_exceeded",
                            "message": format!(
                                "Límit mensual de trànsit de sortida superat ({} B + {} B > {} B)",
                                inst.monthly_egress_bytes, meta.size_bytes, cap
                            ),
                            "monthly_egress_bytes": inst.monthly_egress_bytes,
                            "egress_cap_bytes": cap,
                        })),
                    )
                        .into_response();
                }
            }
        }
        (meta, inst.storage_box.clone())
    };

    let bytes = if include_body {
        match state
            .backend_get(storage_box.as_ref(), &clean_bucket, &norm_key)
            .await
        {
            Ok(Some(b)) => b,
            Ok(None) => return err_json(StatusCode::NOT_FOUND, "no_such_key", "Objecte no trobat al magatzem"),
            Err(e) => return err_json(StatusCode::BAD_GATEWAY, "upstream_storage_error", e),
        }
    } else {
        Bytes::new()
    };

    if include_body {
        let mut guard = state.inner.write().await;
        if let Some(inst) = guard.instances.get_mut(&inst_id) {
            inst.normalize_egress_month();
            inst.monthly_egress_bytes = inst.monthly_egress_bytes.saturating_add(meta.size_bytes);
        }
        drop(guard);
        let _ = state.save().await;
    }

    let mut resp = if include_body {
        (StatusCode::OK, bytes).into_response()
    } else {
        StatusCode::OK.into_response()
    };
    resp.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&meta.size_bytes.to_string()).unwrap(),
    );
    if let Ok(hv) = HeaderValue::from_str(&format!("\"{}\"", meta.sha256_etag)) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    resp
}

async fn handle_s3_delete_object(
    State(state): State<BackupServiceState>,
    Path((bucket, key)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let clean_bucket = match sanitize_bucket(&bucket) {
        Ok(b) => b,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_bucket", e),
    };
    if let Err(e) = sanitize_object_key(&key) {
        return err_json(StatusCode::BAD_REQUEST, "invalid_key", e);
    }
    let norm_key = key.trim_start_matches('/').to_string();

    let storage_box = {
        let guard = state.inner.read().await;
        let Some(inst) = guard.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        if inst.bucket != clean_bucket {
            return err_json(StatusCode::FORBIDDEN, "access_denied", "Bucket no autoritzat");
        }
        inst.storage_box.clone()
    };

    if let Err(e) = state
        .backend_delete(storage_box.as_ref(), &clean_bucket, &norm_key)
        .await
    {
        return err_json(StatusCode::BAD_GATEWAY, "upstream_storage_error", e);
    }

    let mut guard = state.inner.write().await;
    if let Some(inst) = guard.instances.get_mut(&inst_id) {
        inst.objects.remove(&norm_key);
        BackupServiceState::recompute_usage(inst);
    }
    drop(guard);
    let _ = state.save().await;
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Debug, Deserialize)]
struct ListObjectsQuery {
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    delimiter: Option<String>,
}

async fn handle_s3_list_objects(
    State(state): State<BackupServiceState>,
    Path(bucket): Path<String>,
    Query(q): Query<ListObjectsQuery>,
    headers: HeaderMap,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let clean_bucket = match sanitize_bucket(&bucket) {
        Ok(b) => b,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_bucket", e),
    };

    let objects: Vec<StoredObjectMeta> = {
        let guard = state.inner.read().await;
        let Some(inst) = guard.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        if inst.bucket != clean_bucket {
            return err_json(StatusCode::FORBIDDEN, "access_denied", "Bucket no autoritzat");
        }
        inst.objects
            .values()
            .filter(|o| o.key.starts_with(&q.prefix))
            .cloned()
            .collect()
    };

    let mut contents = Vec::new();
    let mut common_prefixes = BTreeSet::new();
    for o in objects {
        if let Some(ref delim) = q.delimiter {
            if !delim.is_empty() {
                let tail = &o.key[q.prefix.len()..];
                if let Some(idx) = tail.find(delim.as_str()) {
                    common_prefixes.insert(format!("{}{}", q.prefix, &tail[..idx + delim.len()]));
                    continue;
                }
            }
        }
        contents.push(o);
    }

    if wants_json(&headers) {
        return Json(json!({
            "bucket": clean_bucket,
            "prefix": q.prefix,
            "common_prefixes": common_prefixes.into_iter().collect::<Vec<_>>(),
            "objects": contents,
        }))
        .into_response();
    }

    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>{clean_bucket}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><IsTruncated>false</IsTruncated>",
        q.prefix,
        contents.len()
    );
    for o in &contents {
        xml.push_str(&format!(
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>\"{}\"</ETag><Size>{}</Size></Contents>",
            o.key,
            o.last_modified.to_rfc3339(),
            o.sha256_etag,
            o.size_bytes
        ));
    }
    for p in &common_prefixes {
        xml.push_str(&format!("<CommonPrefixes><Prefix>{p}</Prefix></CommonPrefixes>"));
    }
    xml.push_str("</ListBucketResult>");
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"))],
        xml,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct ApplyRetentionBody {
    app_id: String,
    filesystem_name: String,
    #[serde(default)]
    prefix: Option<String>,
    keep_daily: usize,
    keep_weekly: usize,
    keep_monthly: usize,
}

async fn handle_apply_retention(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
    Json(body): Json<ApplyRetentionBody>,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };

    let (bucket, matching, clamped, storage_box) = {
        let guard = state.inner.read().await;
        let Some(inst) = guard.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        let plan = find_plan(&inst.plan_id).unwrap_or_else(|| builtin_plans().remove(0));
        let clamped = clamp_retention(&plan, body.keep_daily, body.keep_weekly, body.keep_monthly);
        let pfx = body
            .prefix
            .as_deref()
            .map(|p| format!("{}/{}/{}/", p.trim_matches('/'), body.app_id, body.filesystem_name))
            .unwrap_or_else(|| format!("{}/{}/", body.app_id, body.filesystem_name));
        let clean_pfx = pfx.trim_start_matches('/').to_string();
        let entries: Vec<(String, DateTime<Utc>)> = inst
            .objects
            .values()
            .filter(|o| o.key.starts_with(&clean_pfx) || o.key.contains(&format!("/{}/{}/", body.app_id, body.filesystem_name)))
            .map(|o| (o.key.clone(), o.last_modified))
            .collect();
        (inst.bucket.clone(), entries, clamped, inst.storage_box.clone())
    };

    let total = matching.len();
    let to_delete = select_keys_to_prune(
        &matching,
        clamped.keep_daily,
        clamped.keep_weekly,
        clamped.keep_monthly,
    );
    let kept = total.saturating_sub(to_delete.len());

    let mut deleted_keys = Vec::new();
    for k in &to_delete {
        if let Err(e) = state
            .backend_delete(storage_box.as_ref(), &bucket, k)
            .await
        {
            tracing::warn!("Error eliminant objecte '{k}' durant retenció: {e}");
            continue;
        }
        deleted_keys.push(k.clone());
    }

    let mut reclaimed = 0u64;
    let mut guard = state.inner.write().await;
    if let Some(inst) = guard.instances.get_mut(&inst_id) {
        for k in &deleted_keys {
            if let Some(meta) = inst.objects.remove(k) {
                reclaimed = reclaimed.saturating_add(meta.size_bytes);
            }
        }
        BackupServiceState::recompute_usage(inst);
    }
    let used_after = guard.instances.get(&inst_id).map(|i| i.used_bytes).unwrap_or(0);
    drop(guard);
    let _ = state.save().await;

    Json(json!({
        "kept": kept,
        "deleted": deleted_keys.len(),
        "deleted_keys": deleted_keys,
        "reclaimed_bytes": reclaimed,
        "used_bytes": used_after,
        "clamped_retention": clamped,
    }))
    .into_response()
}
