pub mod billing;
pub mod hetzner_s3;
pub mod hetzner_storage_box;
pub mod plans;

use axum::{
    body::Bytes,
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use billing::{
    compute_next_billing_anchor, compute_next_charge_and_renewal, constant_time_eq,
    dispatch_notification_webhook, generate_minimal_invoice_pdf, invoice_from_stripe_json,
    stripe_cancel_subscription, stripe_change_subscription_plan, stripe_create_checkout_session,
    stripe_create_portal_session, stripe_list_invoices, verify_stripe_signature_with_tolerance,
    BillingNotification, EconomicAuditEntry, InvoiceRecord, ZeroRiskPolicy,
};
use chrono::{DateTime, Duration, Utc};
use hetzner_s3::{HetznerS3Client, HetznerS3Config};
use hetzner_storage_box::{
    validate_location, HetznerStorageBoxApiConfig, HetznerStorageBoxClient, ProvisionedStorageBox,
};
use plans::{
    builtin_plans, clamp_retention, find_plan, select_keys_to_prune, BackupPlan,
    MIN_PAID_MARKUP_PERCENT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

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
    pub zero_risk: ZeroRiskPolicy,
    pub admin_token: Option<String>,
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
    PastDueGrace,
    Deprovisioning,
    DeprovisionedZeroRisk,
    Canceled,
}

impl SubscriptionStatus {
    pub fn allows_uploads(self) -> bool {
        matches!(self, Self::Active | Self::Trialing | Self::PastDueGrace)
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

fn default_service_role() -> String {
    "backup_only".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceAccount {
    pub instance_id: String,
    pub email: String,
    pub plan_id: String,
    #[serde(default = "default_service_role")]
    pub service_role: String,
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
    /// `0` means unlimited egress (for Storage Box plans).
    #[serde(default)]
    pub egress_cap_bytes: u64,
    #[serde(default)]
    pub preferred_location: Option<String>,
    #[serde(default)]
    pub storage_box: Option<ProvisionedStorageBox>,
    #[serde(default)]
    pub next_charge_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub provider_renewal_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub grace_started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub grace_deadline_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub grace_notified_stages: BTreeSet<String>,
    #[serde(default)]
    pub cancel_at_period_end: bool,
    #[serde(default)]
    pub pending_provider_cancel: bool,
    #[serde(default)]
    pub last_provider_cancel_error: Option<String>,
    #[serde(default)]
    pub deprovisioned_at: Option<DateTime<Utc>>,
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
    #[serde(default)]
    invoices: BTreeMap<String, InvoiceRecord>,
    #[serde(default)]
    notifications: Vec<BillingNotification>,
    #[serde(default)]
    audit_ledger: Vec<EconomicAuditEntry>,
    #[serde(default)]
    processed_webhook_ids: BTreeSet<String>,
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

    async fn record_notification(
        &self,
        instance_id: &str,
        email: &str,
        stage: &str,
        severity: &str,
        message: String,
        grace_deadline_at: Option<DateTime<Utc>>,
        hosted_invoice_url: Option<String>,
        now: DateTime<Utc>,
    ) {
        let mut notif = BillingNotification {
            id: format!("ntf_{}", &Uuid::new_v4().simple().to_string()[..12]),
            instance_id: instance_id.to_string(),
            email: email.to_string(),
            stage: stage.to_string(),
            severity: severity.to_string(),
            message,
            grace_deadline_at,
            hosted_invoice_url,
            backup_only_notice: true,
            created_at: now,
            webhook_dispatched: false,
        };
        if let Some(ref url) = self.cfg.zero_risk.notify_webhook_url {
            notif.webhook_dispatched = dispatch_notification_webhook(&self.http, url, &notif).await;
        }
        let mut g = self.inner.write().await;
        g.notifications.insert(0, notif);
        g.notifications.truncate(500);
    }

    async fn record_audit(
        &self,
        instance_id: &str,
        action: &str,
        storage_box_id: Option<u64>,
        storage_box_type: Option<String>,
        reason: String,
        now: DateTime<Utc>,
    ) {
        let entry = EconomicAuditEntry {
            id: format!("aud_{}", &Uuid::new_v4().simple().to_string()[..12]),
            instance_id: instance_id.to_string(),
            action: action.to_string(),
            storage_box_id,
            storage_box_type,
            reason,
            timestamp: now,
        };
        let mut g = self.inner.write().await;
        g.audit_ledger.insert(0, entry);
        g.audit_ledger.truncate(1000);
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
            "Authorization, Content-Type, Accept, X-Bitxu-Access-Key, X-Bitxu-Secret-Key, X-Bitxu-Admin-Token",
        ),
    );
}

pub fn build_router(state: BackupServiceState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/api/plans", get(handle_list_plans))
        .route("/api/storage/provider", get(handle_storage_provider))
        .route("/api/storage-box/catalog", get(handle_storage_box_catalog))
        .route("/api/storage-box/status", get(handle_storage_box_status))
        .route(
            "/api/storage-box/snapshots",
            get(handle_list_snapshots).post(handle_create_snapshot),
        )
        .route(
            "/api/storage-box/snapshots/{snapshot_id}",
            delete(handle_delete_snapshot),
        )
        .route("/api/instances", post(handle_provision_instance))
        .route("/api/instances/me", get(handle_instance_me))
        .route("/api/billing/subscription", get(handle_billing_subscription))
        .route("/api/billing/checkout", post(handle_billing_checkout))
        .route("/api/billing/portal", post(handle_billing_portal))
        .route("/api/billing/invoices", get(handle_list_invoices))
        .route(
            "/api/billing/invoices/{invoice_id}/pdf",
            get(handle_download_invoice_pdf),
        )
        .route(
            "/api/billing/subscription/change-plan",
            post(handle_change_plan),
        )
        .route(
            "/api/billing/subscription/cancel",
            post(handle_cancel_subscription),
        )
        .route("/api/billing/stripe/webhook", post(handle_stripe_webhook))
        .route("/api/billing/reaper/run", post(handle_reaper_run))
        .route("/api/billing/admin/overview", get(handle_admin_overview))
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

fn check_admin_auth(state: &BackupServiceState, headers: &HeaderMap) -> Result<(), Response> {
    let Some(ref expected) = state.cfg.admin_token else {
        return Ok(());
    };
    let provided = headers
        .get("X-Bitxu-Admin-Token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        })
        .map(str::trim)
        .unwrap_or("");
    if constant_time_eq(provided, expected) {
        Ok(())
    } else {
        Err(err_json(
            StatusCode::UNAUTHORIZED,
            "unauthorized_admin",
            "Token d'administració requerit",
        ))
    }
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
        "service_role": "backup_only",
        "eu_sovereign": true,
        "eu_region": region,
        "zero_risk_pay_first": true,
        "pre_billing_anchor_day": state.cfg.zero_risk.billing_anchor_day,
        "pre_billing_lead_days": state.cfg.zero_risk.pre_billing_lead_days,
        "grace_period_days": state.cfg.zero_risk.grace_period_days,
        "min_markup_percent": MIN_PAID_MARKUP_PERCENT,
        "plans": builtin_plans(),
    }))
}

async fn handle_storage_provider(State(state): State<BackupServiceState>) -> Json<Value> {
    let sb_info = match &state.storage_box_client {
        Some(c) => json!({
            "enabled": true,
            "provider": "Hetzner Storage Box API",
            "service_role": "backup_only",
            "location": c.cfg.default_location,
            "supported_types": ["bx21", "bx31", "bx41"],
            "supported_locations": ["fsn1", "hel1"],
            "auto_delete_on_cancel": c.cfg.auto_delete_on_cancel,
            "zero_risk_pay_first": true
        }),
        None => json!({
            "enabled": false,
            "service_role": "backup_only",
            "supported_types": ["bx21", "bx31", "bx41"],
            "supported_locations": ["fsn1", "hel1"],
            "zero_risk_pay_first": true
        }),
    };
    match &state.backend {
        ObjectBackend::HetznerS3(client) => Json(json!({
            "backend": "hetzner_object_storage",
            "provider": "Hetzner Object Storage",
            "service_role": "backup_only",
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
            "service_role": "backup_only",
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

async fn handle_storage_box_catalog(State(state): State<BackupServiceState>) -> Response {
    if let Some(ref sb_client) = state.storage_box_client {
        let types = sb_client.list_storage_box_types().await;
        let locs = sb_client.list_locations().await;
        if let (Ok(storage_box_types), Ok(locations)) = (types, locs) {
            return (
                StatusCode::OK,
                Json(json!({
                    "source": "hetzner_live_api",
                    "service_role": "backup_only",
                    "storage_box_types": storage_box_types,
                    "locations": locations,
                    "plans": builtin_plans().into_iter().filter(|p| !p.is_free).collect::<Vec<_>>(),
                })),
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "source": "static_hetzner_spec",
            "service_role": "backup_only",
            "locations": [
                { "name": "fsn1", "city": "Falkenstein", "country": "DE" },
                { "name": "hel1", "city": "Helsinki", "country": "FI" }
            ],
            "plans": builtin_plans().into_iter().filter(|p| !p.is_free).collect::<Vec<_>>(),
        })),
    )
        .into_response()
}

async fn handle_storage_box_status(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let (sb_opt, plan_id, used_bytes, quota_bytes, status) = {
        let g = state.inner.read().await;
        let Some(inst) = g.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        (
            inst.storage_box.clone(),
            inst.plan_id.clone(),
            inst.used_bytes,
            inst.quota_bytes,
            inst.subscription_status,
        )
    };
    let plan = find_plan(&plan_id);
    let Some(sb) = sb_opt else {
        return Json(json!({
            "provisioned": false,
            "service_role": "backup_only",
            "plan_id": plan_id,
            "subscription_status": status,
            "used_bytes": used_bytes,
            "quota_bytes": quota_bytes,
            "hetzner_spec": plan.and_then(|p| p.hetzner_spec),
        }))
        .into_response();
    };
    let live_details = match &state.storage_box_client {
        Some(client) => client.get_box(sb.id).await.ok(),
        None => None,
    };
    Json(json!({
        "provisioned": true,
        "service_role": "backup_only",
        "plan_id": plan_id,
        "subscription_status": status,
        "storage_box_id": sb.id,
        "storage_box_type": sb.storage_box_type,
        "location": sb.location,
        "server": sb.server,
        "status": sb.status,
        "used_bytes": used_bytes,
        "quota_bytes": quota_bytes,
        "hetzner_spec": plan.and_then(|p| p.hetzner_spec),
        "live_hetzner_details": live_details,
    }))
    .into_response()
}

async fn handle_list_snapshots(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let (sb_opt, plan_id) = {
        let g = state.inner.read().await;
        let Some(inst) = g.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        (inst.storage_box.clone(), inst.plan_id.clone())
    };
    let max_snapshots = find_plan(&plan_id)
        .and_then(|p| p.hetzner_spec)
        .map(|s| s.max_snapshots)
        .unwrap_or(0);
    let (Some(sb), Some(sb_client)) = (sb_opt, &state.storage_box_client) else {
        return Json(json!({
            "snapshots": [],
            "max_snapshots": max_snapshots,
            "source": "none_provisioned"
        }))
        .into_response();
    };
    match sb_client.list_snapshots(sb.id).await {
        Ok(snapshots) => Json(json!({
            "storage_box_id": sb.id,
            "max_snapshots": max_snapshots,
            "snapshots": snapshots,
            "source": "hetzner_live_api"
        }))
        .into_response(),
        Err(e) => err_json(StatusCode::BAD_GATEWAY, "hetzner_snapshots_failed", e),
    }
}

#[derive(Debug, Deserialize)]
struct CreateSnapshotBody {
    #[serde(default)]
    description: Option<String>,
}

async fn handle_create_snapshot(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
    Json(body): Json<CreateSnapshotBody>,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let sb_opt = {
        let g = state.inner.read().await;
        g.instances.get(&inst_id).and_then(|i| i.storage_box.clone())
    };
    let (Some(sb), Some(sb_client)) = (sb_opt, &state.storage_box_client) else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "no_storage_box",
            "No tens cap Hetzner Storage Box aprovisionada",
        );
    };
    match sb_client
        .create_snapshot(sb.id, body.description.as_deref())
        .await
    {
        Ok(snap) => (StatusCode::CREATED, Json(json!({ "snapshot": snap }))).into_response(),
        Err(e) => err_json(StatusCode::BAD_GATEWAY, "hetzner_snapshot_create_failed", e),
    }
}

async fn handle_delete_snapshot(
    State(state): State<BackupServiceState>,
    Path(snapshot_id): Path<u64>,
    headers: HeaderMap,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let sb_opt = {
        let g = state.inner.read().await;
        g.instances.get(&inst_id).and_then(|i| i.storage_box.clone())
    };
    let (Some(sb), Some(sb_client)) = (sb_opt, &state.storage_box_client) else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "no_storage_box",
            "No tens cap Hetzner Storage Box aprovisionada",
        );
    };
    match sb_client.delete_snapshot(sb.id, snapshot_id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => err_json(StatusCode::BAD_GATEWAY, "hetzner_snapshot_delete_failed", e),
    }
}

#[derive(Debug, Deserialize)]
struct ProvisionInstanceBody {
    instance_id: String,
    email: String,
    #[serde(default)]
    plan_id: Option<String>,
    #[serde(default)]
    location: Option<String>,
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

    let default_loc = state
        .storage_box_client
        .as_ref()
        .map(|c| c.cfg.default_location.as_str())
        .unwrap_or("fsn1");
    let preferred_location = match validate_location(body.location.as_deref(), default_loc) {
        Ok(l) => l,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_location", e),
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
    } else if !requested_plan.is_free
        && body.quota_bytes_override.is_none()
        && state.storage_box_client.is_some()
    {
        find_plan("tier-free").unwrap()
    } else if !requested_plan.is_free && body.quota_bytes_override.is_none() {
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
        service_role: active_plan.service_role,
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
        preferred_location: Some(preferred_location),
        storage_box: None,
        next_charge_at: None,
        provider_renewal_at: None,
        grace_started_at: None,
        grace_deadline_at: None,
        grace_notified_stages: BTreeSet::new(),
        cancel_at_period_end: false,
        pending_provider_cancel: false,
        last_provider_cancel_error: None,
        deprovisioned_at: None,
        created_at: Utc::now(),
        objects: BTreeMap::new(),
    };

    let mut guard = state.inner.write().await;
    if let Some(existing) = guard.instances.get(instance_id).cloned() {
        return (
            StatusCode::OK,
            Json(instance_credentials_json(&state, &existing)),
        )
            .into_response();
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
        "service_role": acc.service_role,
        "subscription_status": acc.subscription_status,
        "instance_token": acc.instance_token,
        "access_key": acc.access_key,
        "secret_key": acc.secret_key,
        "s3_bucket": acc.bucket,
        "s3_endpoint": format!("{}/s3", state.cfg.public_url.trim_end_matches('/')),
        "storage_backend": state.active_backend_name(acc.storage_box.as_ref()),
        "eu_region": acc.storage_box.as_ref().map(|b| b.location.as_str()).or(acc.preferred_location.as_deref()).or_else(|| state.backend.region()),
        "storage_box_id": acc.storage_box.as_ref().map(|b| b.id),
        "storage_box_type": acc.storage_box.as_ref().map(|b| b.storage_box_type.as_str()),
        "storage_box_location": acc.storage_box.as_ref().map(|b| b.location.as_str()),
        "next_charge_at": acc.next_charge_at,
        "provider_renewal_at": acc.provider_renewal_at,
        "grace_deadline_at": acc.grace_deadline_at,
        "cancel_at_period_end": acc.cancel_at_period_end,
        "used_bytes": acc.used_bytes,
        "quota_bytes": acc.quota_bytes,
        "remaining_bytes": remaining,
        "usage_percent": usage_percent,
        "monthly_egress_bytes": egress_used,
        "egress_cap_bytes": cap,
        "unlimited_egress": cap == 0,
        "object_count": acc.objects.len(),
        "max_retention": plan.retention,
        "hetzner_spec": plan.hetzner_spec,
    })
}

fn instance_subscription_json(
    state: &BackupServiceState,
    acc: &InstanceAccount,
    notifications: Vec<BillingNotification>,
) -> Value {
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
        "service_role": acc.service_role,
        "subscription_status": acc.subscription_status,
        "stripe_customer_id": acc.stripe_customer_id,
        "stripe_subscription_id": acc.stripe_subscription_id,
        "storage_backend": state.active_backend_name(acc.storage_box.as_ref()),
        "eu_region": acc.storage_box.as_ref().map(|b| b.location.as_str()).or(acc.preferred_location.as_deref()).or_else(|| state.backend.region()),
        "storage_box_id": acc.storage_box.as_ref().map(|b| b.id),
        "storage_box_type": acc.storage_box.as_ref().map(|b| b.storage_box_type.as_str()),
        "storage_box_location": acc.storage_box.as_ref().map(|b| b.location.as_str()),
        "pre_billing_anchor_day": state.cfg.zero_risk.billing_anchor_day,
        "pre_billing_lead_days": state.cfg.zero_risk.pre_billing_lead_days,
        "grace_period_days": state.cfg.zero_risk.grace_period_days,
        "next_charge_at": acc.next_charge_at,
        "provider_renewal_at": acc.provider_renewal_at,
        "grace_started_at": acc.grace_started_at,
        "grace_deadline_at": acc.grace_deadline_at,
        "grace_notified_stages": acc.grace_notified_stages,
        "cancel_at_period_end": acc.cancel_at_period_end,
        "pending_provider_cancel": acc.pending_provider_cancel,
        "last_provider_cancel_error": acc.last_provider_cancel_error,
        "deprovisioned_at": acc.deprovisioned_at,
        "used_bytes": acc.used_bytes,
        "quota_bytes": acc.quota_bytes,
        "remaining_bytes": remaining,
        "usage_percent": usage_percent,
        "monthly_egress_bytes": egress_used,
        "egress_cap_bytes": cap,
        "unlimited_egress": cap == 0,
        "object_count": acc.objects.len(),
        "max_retention": plan.retention,
        "hetzner_spec": plan.hetzner_spec,
        "s3_bucket": acc.bucket,
        "s3_endpoint": format!("{}/s3", state.cfg.public_url.trim_end_matches('/')),
        "backup_only_guarantee": "If subscription ends or expires unpaid, only off-site S3 backups stop. Your live Bitxu apps and local data remain 100% online.",
        "notifications": notifications,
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
    let notifs: Vec<BillingNotification> = guard
        .notifications
        .iter()
        .filter(|n| n.instance_id == inst_id)
        .take(10)
        .cloned()
        .collect();
    Json(instance_subscription_json(&state, acc, notifs)).into_response()
}

async fn handle_billing_subscription(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
) -> Response {
    handle_instance_me(State(state), headers).await
}

#[derive(Debug, Deserialize)]
struct CheckoutBody {
    plan_id: String,
    #[serde(default)]
    location: Option<String>,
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

    let default_loc = state
        .storage_box_client
        .as_ref()
        .map(|c| c.cfg.default_location.as_str())
        .unwrap_or("fsn1");
    let location = match validate_location(body.location.as_deref(), default_loc) {
        Ok(l) => l,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_location", e),
    };

    let (email, existing_customer_id) = {
        let mut g = state.inner.write().await;
        let Some(inst) = g.instances.get_mut(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        inst.preferred_location = Some(location.clone());
        (inst.email.clone(), inst.stripe_customer_id.clone())
    };
    let _ = state.save().await;

    let success_url = body
        .success_url
        .unwrap_or_else(|| format!("{}/?billing=success", state.cfg.public_url.trim_end_matches('/')));
    let cancel_url = body
        .cancel_url
        .unwrap_or_else(|| format!("{}/?billing=canceled", state.cfg.public_url.trim_end_matches('/')));

    let now = Utc::now();
    let billing_anchor = compute_next_billing_anchor(now, state.cfg.zero_risk.billing_anchor_day);
    let (next_charge_at, provider_renewal_at) = compute_next_charge_and_renewal(
        now,
        state.cfg.zero_risk.billing_anchor_day,
        state.cfg.zero_risk.pre_billing_lead_days,
    );

    if let Some(ref sk) = state.cfg.stripe_secret_key {
        match stripe_create_checkout_session(
            &state.http,
            &state.cfg.zero_risk.stripe_api_base,
            sk,
            &inst_id,
            &email,
            &plan,
            &location,
            &success_url,
            &cancel_url,
            billing_anchor,
            existing_customer_id.as_deref(),
            state.cfg.zero_risk.stripe_automatic_tax,
        )
        .await
        {
            Ok(data) => {
                return (
                    StatusCode::CREATED,
                    Json(json!({
                        "mode": "stripe_live",
                        "service_role": "backup_only",
                        "plan_id": plan.id,
                        "location": location,
                        "quota_bytes": plan.quota_bytes,
                        "egress_cap_bytes": plan.monthly_egress_cap_bytes,
                        "unlimited_egress": plan.unlimited_egress,
                        "hetzner_product_type": plan.hetzner_product_type,
                        "provisioning_mode": plan.provisioning_mode,
                        "billing_cycle_anchor": billing_anchor,
                        "next_charge_at": next_charge_at,
                        "provider_renewal_at": provider_renewal_at,
                        "pre_billing_lead_days": state.cfg.zero_risk.pre_billing_lead_days,
                        "grace_period_days": state.cfg.zero_risk.grace_period_days,
                        "tax_behavior": "exclusive",
                        "automatic_tax": state.cfg.zero_risk.stripe_automatic_tax,
                        "session_id": data.get("id").cloned().unwrap_or(Value::Null),
                        "checkout_url": data.get("url").cloned().unwrap_or(Value::Null),
                    })),
                )
                    .into_response();
            }
            Err(e) => {
                return err_json(StatusCode::BAD_GATEWAY, "stripe_error", e);
            }
        }
    }

    let sid = format!("cs_test_{}", Uuid::new_v4().simple());
    (
        StatusCode::CREATED,
        Json(json!({
            "mode": "sandbox",
            "service_role": "backup_only",
            "instance_id": inst_id,
            "plan_id": plan.id,
            "location": location,
            "quota_bytes": plan.quota_bytes,
            "egress_cap_bytes": plan.monthly_egress_cap_bytes,
            "unlimited_egress": plan.unlimited_egress,
            "hetzner_product_type": plan.hetzner_product_type,
            "provisioning_mode": plan.provisioning_mode,
            "billing_cycle_anchor": billing_anchor,
            "next_charge_at": next_charge_at,
            "provider_renewal_at": provider_renewal_at,
            "pre_billing_lead_days": state.cfg.zero_risk.pre_billing_lead_days,
            "grace_period_days": state.cfg.zero_risk.grace_period_days,
            "tax_behavior": "exclusive",
            "automatic_tax": state.cfg.zero_risk.stripe_automatic_tax,
            "price_eur_cents": plan.price_eur_cents,
            "session_id": sid,
            "checkout_url": format!("https://checkout.stripe.com/c/pay/{sid}"),
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct PortalBody {
    #[serde(default)]
    return_url: Option<String>,
}

async fn handle_billing_portal(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
    Json(body): Json<PortalBody>,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let cust_id = {
        let g = state.inner.read().await;
        g.instances
            .get(&inst_id)
            .and_then(|i| i.stripe_customer_id.clone())
    };
    let Some(customer_id) = cust_id else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "no_stripe_customer",
            "Encara no tens cap subscripció Stripe activa associada a aquest espai",
        );
    };
    let return_url = body
        .return_url
        .unwrap_or_else(|| format!("{}/?billing=portal_return", state.cfg.public_url.trim_end_matches('/')));

    if let Some(ref sk) = state.cfg.stripe_secret_key {
        match stripe_create_portal_session(
            &state.http,
            &state.cfg.zero_risk.stripe_api_base,
            sk,
            &customer_id,
            &return_url,
            state.cfg.zero_risk.stripe_portal_configuration_id.as_deref(),
        )
        .await
        {
            Ok(data) => {
                return (
                    StatusCode::CREATED,
                    Json(json!({
                        "mode": "stripe_live",
                        "customer_id": customer_id,
                        "portal_configuration_id": state.cfg.zero_risk.stripe_portal_configuration_id,
                        "portal_url": data.get("url").cloned().unwrap_or(Value::Null),
                    })),
                )
                    .into_response();
            }
            Err(e) => return err_json(StatusCode::BAD_GATEWAY, "stripe_portal_error", e),
        }
    }

    (
        StatusCode::CREATED,
        Json(json!({
            "mode": "sandbox",
            "customer_id": customer_id,
            "portal_configuration_id": state.cfg.zero_risk.stripe_portal_configuration_id,
            "portal_url": format!("https://billing.stripe.com/p/session/test_{customer_id}"),
        })),
    )
        .into_response()
}

async fn handle_list_invoices(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let (cust_id, plan_id) = {
        let g = state.inner.read().await;
        let Some(inst) = g.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        (inst.stripe_customer_id.clone(), inst.plan_id.clone())
    };

    if let (Some(sk), Some(cid)) = (state.cfg.stripe_secret_key.as_deref(), cust_id.as_deref()) {
        if let Ok(live_items) =
            stripe_list_invoices(&state.http, &state.cfg.zero_risk.stripe_api_base, sk, cid).await
        {
            let mut g = state.inner.write().await;
            for item in &live_items {
                let rec = invoice_from_stripe_json(&inst_id, &plan_id, item);
                g.invoices.insert(rec.invoice_id.clone(), rec);
            }
            drop(g);
            let _ = state.save().await;
        }
    }

    let mut items: Vec<InvoiceRecord> = {
        let g = state.inner.read().await;
        g.invoices
            .values()
            .filter(|i| i.instance_id == inst_id)
            .cloned()
            .collect()
    };
    items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Json(json!({
        "instance_id": inst_id,
        "invoices": items,
    }))
    .into_response()
}

async fn handle_download_invoice_pdf(
    State(state): State<BackupServiceState>,
    Path(invoice_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let (inv_opt, email, plan_name) = {
        let g = state.inner.read().await;
        let Some(inst) = g.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        let inv = g
            .invoices
            .get(&invoice_id)
            .filter(|i| i.instance_id == inst_id)
            .cloned();
        let pname = inv
            .as_ref()
            .and_then(|i| find_plan(&i.plan_id))
            .map(|p| p.name)
            .unwrap_or_else(|| "Bitxu Backup S3".into());
        (inv, inst.email.clone(), pname)
    };
    let Some(inv) = inv_opt else {
        return err_json(StatusCode::NOT_FOUND, "invoice_not_found", "Factura no trobada");
    };

    if let (Some(sk), Some(ref pdf_url)) = (
        state.cfg.stripe_secret_key.as_deref(),
        inv.invoice_pdf_url.as_ref(),
    ) {
        if pdf_url.starts_with(&state.cfg.zero_risk.stripe_api_base)
            || pdf_url.starts_with("https://pay.stripe.com/")
            || pdf_url.starts_with("https://invoice.stripe.com/")
        {
            if let Ok(resp) = state.http.get(pdf_url.as_str()).bearer_auth(sk).send().await {
                if resp.status().is_success() {
                    if let Ok(bytes) = resp.bytes().await {
                        if bytes.starts_with(b"%PDF-") {
                            let filename = format!("bitxu-invoice-{}.pdf", sanitize_instance_slug(&inv.invoice_id));
                            return (
                                StatusCode::OK,
                                [
                                    (header::CONTENT_TYPE, "application/pdf".to_string()),
                                    (
                                        header::CONTENT_DISPOSITION,
                                        format!("attachment; filename=\"{filename}\""),
                                    ),
                                ],
                                bytes.to_vec(),
                            )
                                .into_response();
                        }
                    }
                }
            }
        }
    }

    let pdf_bytes = generate_minimal_invoice_pdf(&inv, &inst_id, &email, &plan_name);
    let filename = format!(
        "bitxu-invoice-{}.pdf",
        sanitize_instance_slug(inv.number.as_deref().unwrap_or(&inv.invoice_id))
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/pdf".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        pdf_bytes,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct ChangePlanBody {
    plan_id: String,
}

async fn handle_change_plan(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
    Json(body): Json<ChangePlanBody>,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let Some(new_plan) = find_plan(body.plan_id.trim()) else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "unknown_plan",
            format!("Pla desconegut: '{}'", body.plan_id),
        );
    };
    if new_plan.is_free {
        return err_json(
            StatusCode::BAD_REQUEST,
            "use_cancel_for_free",
            "Per deixar de pagar, cancel·la la subscripció via /api/billing/subscription/cancel o el Portal Stripe",
        );
    }

    let (sub_id, existing_box, used_bytes) = {
        let g = state.inner.read().await;
        let Some(inst) = g.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        (
            inst.stripe_subscription_id.clone(),
            inst.storage_box.clone(),
            inst.used_bytes,
        )
    };
    if used_bytes > new_plan.quota_bytes {
        return err_json(
            StatusCode::CONFLICT,
            "usage_exceeds_target_plan",
            format!(
                "L'ús actual ({used_bytes} B) supera la capacitat del pla '{}' ({} B). Elimina còpies antigues abans de reduir.",
                new_plan.id, new_plan.quota_bytes
            ),
        );
    }
    let Some(sid) = sub_id else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "no_active_subscription",
            "No hi ha cap subscripció Stripe activa per canviar de pla; inicia Checkout primer",
        );
    };

    if let Some(ref sk) = state.cfg.stripe_secret_key {
        if let Err(e) = stripe_change_subscription_plan(
            &state.http,
            &state.cfg.zero_risk.stripe_api_base,
            sk,
            &sid,
            &new_plan,
        )
        .await
        {
            return err_json(StatusCode::BAD_GATEWAY, "stripe_change_plan_failed", e);
        }
    }

    let mut updated_box = existing_box.clone();
    if let (Some(ref sb_client), Some(mut sb), Some(ref new_type)) = (
        &state.storage_box_client,
        existing_box,
        &new_plan.hetzner_product_type,
    ) {
        if sb.storage_box_type != *new_type {
            if let Err(e) = sb_client.change_box_type(sb.id, new_type).await {
                return err_json(StatusCode::BAD_GATEWAY, "hetzner_resize_failed", e);
            }
            sb.storage_box_type = new_type.clone();
            updated_box = Some(sb);
        }
    }

    let mut g = state.inner.write().await;
    if let Some(inst) = g.instances.get_mut(&inst_id) {
        inst.plan_id = new_plan.id.clone();
        inst.service_role = new_plan.service_role.clone();
        inst.quota_bytes = new_plan.quota_bytes;
        inst.egress_cap_bytes = new_plan.monthly_egress_cap_bytes;
        inst.storage_box = updated_box.clone();
    }
    drop(g);
    let _ = state.save().await;

    Json(json!({
        "changed": true,
        "plan_id": new_plan.id,
        "quota_bytes": new_plan.quota_bytes,
        "storage_box_type": updated_box.as_ref().map(|b| b.storage_box_type.as_str()),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
struct CancelSubscriptionBody {
    #[serde(default)]
    immediate: bool,
}

async fn handle_cancel_subscription(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
    Json(body): Json<CancelSubscriptionBody>,
) -> Response {
    let inst_id = match authenticate_headers(&state, &headers).await {
        Ok(id) => id,
        Err(r) => return r,
    };
    let (sub_id, existing_box) = {
        let g = state.inner.read().await;
        let Some(inst) = g.instances.get(&inst_id) else {
            return err_json(StatusCode::NOT_FOUND, "not_found", "Instància no trobada");
        };
        (inst.stripe_subscription_id.clone(), inst.storage_box.clone())
    };
    if let (Some(sk), Some(ref sid)) = (state.cfg.stripe_secret_key.as_deref(), sub_id.as_ref()) {
        if let Err(e) = stripe_cancel_subscription(
            &state.http,
            &state.cfg.zero_risk.stripe_api_base,
            sk,
            sid,
            body.immediate,
        )
        .await
        {
            return err_json(StatusCode::BAD_GATEWAY, "stripe_cancel_failed", e);
        }
    }

    let now = Utc::now();
    if body.immediate {
        let (new_status, new_box) =
            execute_zero_risk_deprovision(&state, &inst_id, existing_box, "user_canceled_immediate", now)
                .await;
        return Json(json!({
            "canceled": true,
            "immediate": true,
            "subscription_status": new_status,
            "storage_box_deleted": new_box.is_none(),
            "backup_only_notice": "Els teus serveis i apps locals continuen 100% operatius."
        }))
        .into_response();
    }

    let mut g = state.inner.write().await;
    let mut email = String::new();
    let mut renewal = None;
    if let Some(inst) = g.instances.get_mut(&inst_id) {
        inst.cancel_at_period_end = true;
        email = inst.email.clone();
        renewal = inst.provider_renewal_at;
    }
    drop(g);
    state
        .record_notification(
            &inst_id,
            &email,
            "cancel_scheduled",
            "info",
            "Baixa programada a final del cicle pagat. La Storage Box s'eliminarà abans de la propera renovació d'Hetzner. Les teves apps locals segueixen actives.".into(),
            renewal,
            None,
            now,
        )
        .await;
    let _ = state.save().await;

    Json(json!({
        "canceled": true,
        "immediate": false,
        "cancel_at_period_end": true,
        "provider_renewal_at": renewal,
        "backup_only_notice": "Els teus serveis i apps locals continuen 100% operatius."
    }))
    .into_response()
}

pub fn verify_stripe_signature(secret: &str, sig_header: &str, payload: &[u8]) -> bool {
    verify_stripe_signature_with_tolerance(secret, sig_header, payload, Utc::now().timestamp(), 0)
}

async fn execute_zero_risk_deprovision(
    state: &BackupServiceState,
    inst_id: &str,
    existing_box: Option<ProvisionedStorageBox>,
    reason: &str,
    now: DateTime<Utc>,
) -> (SubscriptionStatus, Option<ProvisionedStorageBox>) {
    let mut remaining_box = existing_box.clone();
    let mut cancel_error: Option<String> = None;
    let mut deleted_box_meta: Option<(u64, String)> = None;

    if let (Some(ref sb_client), Some(ref sb)) = (&state.storage_box_client, &existing_box) {
        if sb_client.cfg.auto_delete_on_cancel {
            match sb_client.delete_box(sb.id).await {
                Ok(()) => {
                    deleted_box_meta = Some((sb.id, sb.storage_box_type.clone()));
                    remaining_box = None;
                }
                Err(e) => {
                    cancel_error = Some(e);
                }
            }
        }
    }

    let (new_status, email) = {
        let mut g = state.inner.write().await;
        let Some(inst) = g.instances.get_mut(inst_id) else {
            return (SubscriptionStatus::DeprovisionedZeroRisk, remaining_box);
        };
        if let Some(err) = cancel_error.clone() {
            inst.subscription_status = SubscriptionStatus::Deprovisioning;
            inst.pending_provider_cancel = true;
            inst.last_provider_cancel_error = Some(err);
            inst.storage_box = remaining_box.clone();
            (SubscriptionStatus::Deprovisioning, inst.email.clone())
        } else {
            inst.subscription_status = SubscriptionStatus::DeprovisionedZeroRisk;
            inst.pending_provider_cancel = false;
            inst.last_provider_cancel_error = None;
            inst.storage_box = remaining_box.clone();
            inst.quota_bytes = 0;
            inst.deprovisioned_at = Some(now);
            inst.cancel_at_period_end = false;
            inst.grace_started_at = None;
            inst.grace_deadline_at = None;
            (SubscriptionStatus::DeprovisionedZeroRisk, inst.email.clone())
        }
    };

    if new_status == SubscriptionStatus::Deprovisioning {
        state
            .record_audit(
                inst_id,
                "hetzner_delete_retry_scheduled",
                existing_box.as_ref().map(|b| b.id),
                existing_box.as_ref().map(|b| b.storage_box_type.clone()),
                format!(
                    "{reason}: error eliminant Storage Box ({})",
                    cancel_error.unwrap_or_default()
                ),
                now,
            )
            .await;
    } else {
        state
            .record_audit(
                inst_id,
                "deprovisioned_zero_risk",
                deleted_box_meta.as_ref().map(|(id, _)| *id),
                deleted_box_meta.as_ref().map(|(_, t)| t.clone()),
                format!("{reason}: Storage Box donada de baixa i pujades S3 bloquejades (402)"),
                now,
            )
            .await;
        state
            .record_notification(
                inst_id,
                &email,
                "deprovisioned_zero_risk",
                "critical",
                "El servei extern de backups S3 (Hetzner Storage Box) s'ha donat de baixa per risc zero. Les teves apps i dades locals de Bitxu continuen 100% operatives.".into(),
                None,
                None,
                now,
            )
            .await;
    }

    let _ = state.save().await;
    (new_status, remaining_box)
}

async fn handle_stripe_webhook(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let now = Utc::now();
    if let Some(ref secret) = state.cfg.stripe_webhook_secret {
        let sig = headers
            .get("Stripe-Signature")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !verify_stripe_signature_with_tolerance(
            secret,
            sig,
            &body,
            now.timestamp(),
            state.cfg.zero_risk.webhook_tolerance_secs,
        ) {
            return err_json(
                StatusCode::BAD_REQUEST,
                "invalid_stripe_signature",
                "Signatura Stripe-Signature invàlida o caducada",
            );
        }
    }

    let event: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return err_json(StatusCode::BAD_REQUEST, "invalid_json", e.to_string()),
    };
    let ev_id = event.get("id").and_then(Value::as_str).map(str::to_string);
    if let Some(ref eid) = ev_id {
        if state.inner.read().await.processed_webhook_ids.contains(eid) {
            return Json(json!({ "received": true, "duplicate": true, "event_id": eid }))
                .into_response();
        }
    }

    let ev_type = event.get("type").and_then(Value::as_str).unwrap_or("");
    let obj = &event["data"]["object"];

    let instance_id = obj
        .get("client_reference_id")
        .and_then(Value::as_str)
        .or_else(|| obj.pointer("/metadata/instance_id").and_then(Value::as_str))
        .or_else(|| {
            obj.pointer("/subscription_details/metadata/instance_id")
                .and_then(Value::as_str)
        })
        .map(str::to_string);
    let stripe_sub_id = obj
        .get("subscription")
        .and_then(Value::as_str)
        .or_else(|| {
            if ev_type.starts_with("customer.subscription.") {
                obj.get("id").and_then(Value::as_str)
            } else {
                None
            }
        })
        .map(str::to_string);
    let stripe_cust_id = obj.get("customer").and_then(Value::as_str).map(str::to_string);
    let plan_id = obj
        .pointer("/metadata/plan_id")
        .or_else(|| obj.pointer("/subscription_details/metadata/plan_id"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let meta_location = obj
        .pointer("/metadata/location")
        .or_else(|| obj.pointer("/subscription_details/metadata/location"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let (key, existing_box, current_plan_id, current_loc, prev_status) = {
        let guard = state.inner.read().await;
        let target_key = if let Some(ref iid) = instance_id {
            guard.instances.contains_key(iid).then(|| iid.clone())
        } else if let Some(ref sid) = stripe_sub_id {
            guard
                .instances
                .values()
                .find(|a| a.stripe_subscription_id.as_deref() == Some(sid.as_str()))
                .map(|a| a.instance_id.clone())
        } else if let Some(ref cid) = stripe_cust_id {
            guard
                .instances
                .values()
                .find(|a| a.stripe_customer_id.as_deref() == Some(cid.as_str()))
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
        let inst = &guard.instances[&k];
        (
            k,
            inst.storage_box.clone(),
            inst.plan_id.clone(),
            inst.preferred_location.clone(),
            inst.subscription_status,
        )
    };

    let mut provisioned_box = existing_box.clone();
    let mut target_plan: Option<BackupPlan> = None;

    match ev_type {
        "checkout.session.completed" => {
            // Strictly require confirmed payment before provisioning Hetzner Storage Box!
            let payment_confirmed = match obj.get("payment_status").and_then(Value::as_str) {
                Some("paid") | Some("no_payment_required") => true,
                Some(_) => false,
                None => matches!(
                    obj.get("status").and_then(Value::as_str),
                    Some("active") | Some("complete") | Some("paid") | Some("trialing")
                ),
            };
            if !payment_confirmed {
                return Json(json!({
                    "received": true,
                    "event_type": ev_type,
                    "provisioned": false,
                    "reason": "payment_not_confirmed_zero_risk"
                }))
                .into_response();
            }
            if let Some(ref pid) = plan_id {
                let Some(plan) = find_plan(pid) else {
                    return err_json(
                        StatusCode::BAD_REQUEST,
                        "unknown_plan",
                        format!("Pla desconegut '{pid}' al webhook Stripe"),
                    );
                };
                if plan.provisioning_mode == "auto_storage_box" {
                    if let (Some(ref sb_client), Some(ref box_type)) =
                        (&state.storage_box_client, &plan.hetzner_product_type)
                    {
                        let loc = meta_location.as_deref().or(current_loc.as_deref());
                        match existing_box.clone() {
                            None => match sb_client.create_box(&key, box_type, loc).await {
                                Ok(new_box) => {
                                    state
                                        .record_audit(
                                            &key,
                                            "storage_box_provisioned",
                                            Some(new_box.id),
                                            Some(new_box.storage_box_type.clone()),
                                            format!("Hetzner Storage Box creada després de cobrament verificat ({ev_type})"),
                                            now,
                                        )
                                        .await;
                                    provisioned_box = Some(new_box);
                                }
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
        "customer.subscription.updated" => {
            if let Some(ref pid) = plan_id {
                let Some(plan) = find_plan(pid) else {
                    return err_json(
                        StatusCode::BAD_REQUEST,
                        "unknown_plan",
                        format!("Pla desconegut '{pid}' al webhook Stripe"),
                    );
                };
                if plan.provisioning_mode == "auto_storage_box" {
                    if let (Some(ref sb_client), Some(ref box_type)) =
                        (&state.storage_box_client, &plan.hetzner_product_type)
                    {
                        let loc = meta_location.as_deref().or(current_loc.as_deref());
                        match existing_box.clone() {
                            None => {
                                let sub_active = matches!(
                                    obj.get("status").and_then(Value::as_str),
                                    Some("active") | Some("trialing")
                                );
                                if sub_active {
                                    match sb_client.create_box(&key, box_type, loc).await {
                                        Ok(new_box) => provisioned_box = Some(new_box),
                                        Err(e) => {
                                            return err_json(
                                                StatusCode::BAD_GATEWAY,
                                                "hetzner_provision_failed",
                                                e,
                                            );
                                        }
                                    }
                                }
                            }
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
        "invoice.paid" => {
            let eff_pid = plan_id.clone().unwrap_or_else(|| current_plan_id.clone());
            if let Some(plan) = find_plan(&eff_pid) {
                if existing_box.is_none() && plan.provisioning_mode == "auto_storage_box" {
                    if let (Some(ref sb_client), Some(ref box_type)) =
                        (&state.storage_box_client, &plan.hetzner_product_type)
                    {
                        let loc = meta_location.as_deref().or(current_loc.as_deref());
                        match sb_client.create_box(&key, box_type, loc).await {
                            Ok(new_box) => {
                                state
                                    .record_audit(
                                        &key,
                                        "storage_box_provisioned",
                                        Some(new_box.id),
                                        Some(new_box.storage_box_type.clone()),
                                        "Hetzner Storage Box creada via invoice.paid".into(),
                                        now,
                                    )
                                    .await;
                                provisioned_box = Some(new_box);
                            }
                            Err(e) => {
                                return err_json(
                                    StatusCode::BAD_GATEWAY,
                                    "hetzner_provision_failed",
                                    e,
                                );
                            }
                        }
                    }
                }
                target_plan = Some(plan);
            }
            let mut inv = invoice_from_stripe_json(&key, &eff_pid, obj);
            inv.status = "paid".into();
            if inv.paid_at.is_none() {
                inv.paid_at = Some(now);
            }
            if inv.amount_paid_cents == 0 {
                inv.amount_paid_cents = inv.amount_due_cents;
            }
            state.inner.write().await.invoices.insert(inv.invoice_id.clone(), inv);
        }
        "invoice.payment_failed" => {
            let eff_pid = plan_id.clone().unwrap_or_else(|| current_plan_id.clone());
            let mut inv = invoice_from_stripe_json(&key, &eff_pid, obj);
            inv.status = "open".into();
            let hosted_url = inv.hosted_invoice_url.clone();
            state.inner.write().await.invoices.insert(inv.invoice_id.clone(), inv);

            let (email, deadline) = {
                let mut g = state.inner.write().await;
                let inst = g.instances.get_mut(&key).unwrap();
                let grace_days = state.cfg.zero_risk.grace_period_days as i64;
                let raw_deadline = now + Duration::days(grace_days);
                let deadline = match inst.provider_renewal_at {
                    Some(ren) if ren > now => raw_deadline.min(ren),
                    _ => raw_deadline,
                };
                inst.subscription_status = SubscriptionStatus::PastDueGrace;
                inst.grace_started_at = Some(now);
                inst.grace_deadline_at = Some(deadline);
                inst.grace_notified_stages.clear();
                inst.grace_notified_stages.insert("payment_failed_day0".into());
                if let Some(cid) = stripe_cust_id.clone() {
                    inst.stripe_customer_id = Some(cid);
                }
                if let Some(sid) = stripe_sub_id.clone() {
                    inst.stripe_subscription_id = Some(sid);
                }
                (inst.email.clone(), deadline)
            };
            state
                .record_notification(
                    &key,
                    &email,
                    "payment_failed_day0",
                    "warning",
                    format!(
                        "No s'ha pogut cobrar la factura anticipada del dia {}. Tens {} dies (fins {}) per regularitzar-la abans de la baixa automàtica del backup S3. Les teves apps locals segueixen 100% operatives.",
                        state.cfg.zero_risk.billing_anchor_day,
                        state.cfg.zero_risk.grace_period_days,
                        deadline.format("%Y-%m-%d %H:%M UTC")
                    ),
                    Some(deadline),
                    hosted_url,
                    now,
                )
                .await;
            if let Some(eid) = ev_id {
                state.inner.write().await.processed_webhook_ids.insert(eid);
            }
            let _ = state.save().await;
            let g = state.inner.read().await;
            let inst = &g.instances[&key];
            return (
                StatusCode::OK,
                Json(json!({
                    "received": true,
                    "event_type": ev_type,
                    "instance_id": inst.instance_id,
                    "subscription_status": inst.subscription_status,
                    "grace_deadline_at": inst.grace_deadline_at,
                })),
            )
                .into_response();
        }
        "customer.subscription.deleted" | "invoice.marked_uncollectible" => {
            let (final_status, _) =
                execute_zero_risk_deprovision(&state, &key, existing_box, ev_type, now).await;
            if let Some(eid) = ev_id {
                state.inner.write().await.processed_webhook_ids.insert(eid);
                let _ = state.save().await;
            }
            return (
                StatusCode::OK,
                Json(json!({
                    "received": true,
                    "event_type": ev_type,
                    "instance_id": key,
                    "subscription_status": final_status,
                })),
            )
                .into_response();
        }
        _ => {}
    }

    let (next_charge_at, provider_renewal_at) = compute_next_charge_and_renewal(
        now,
        state.cfg.zero_risk.billing_anchor_day,
        state.cfg.zero_risk.pre_billing_lead_days,
    );

    let mut recovered_email: Option<String> = None;
    let summary = {
        let mut guard = state.inner.write().await;
        let Some(inst) = guard.instances.get_mut(&key) else {
            return err_json(StatusCode::NOT_FOUND, "instance_not_found", "Instància no trobada");
        };

        if let Some(plan) = target_plan {
            inst.plan_id = plan.id;
            inst.service_role = plan.service_role;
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
        if let Some(cap) = obj.get("cancel_at_period_end").and_then(Value::as_bool) {
            inst.cancel_at_period_end = cap;
        }

        let st_str = obj.get("status").and_then(Value::as_str).unwrap_or("active");
        if ev_type == "invoice.paid" || ev_type == "checkout.session.completed" {
            inst.subscription_status = SubscriptionStatus::Active;
            inst.next_charge_at = Some(next_charge_at);
            inst.provider_renewal_at = Some(provider_renewal_at);
            inst.grace_started_at = None;
            inst.grace_deadline_at = None;
            inst.grace_notified_stages.clear();
            inst.pending_provider_cancel = false;
            inst.last_provider_cancel_error = None;
            if matches!(
                prev_status,
                SubscriptionStatus::PastDueGrace | SubscriptionStatus::PastDue
            ) {
                recovered_email = Some(inst.email.clone());
            }
        } else if ev_type == "customer.subscription.updated" {
            inst.subscription_status = match st_str {
                "trialing" => SubscriptionStatus::Trialing,
                "past_due" => SubscriptionStatus::PastDueGrace,
                "canceled" => SubscriptionStatus::Canceled,
                _ => SubscriptionStatus::Active,
            };
        }

        let mut checkout_inv_to_insert: Option<(String, InvoiceRecord)> = None;
        if ev_type == "checkout.session.completed" {
            let eff_pid = inst.plan_id.clone();
            let inv_id = obj
                .get("invoice")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    format!(
                        "in_co_{}",
                        obj.get("id")
                            .and_then(Value::as_str)
                            .unwrap_or(&Uuid::new_v4().simple().to_string()[..10])
                    )
                });
            let amount_cents = obj
                .get("amount_total")
                .and_then(Value::as_u64)
                .or_else(|| find_plan(&eff_pid).map(|p| p.price_eur_cents))
                .unwrap_or(0);
            if amount_cents > 0 {
                checkout_inv_to_insert = Some((
                    inv_id.clone(),
                    InvoiceRecord {
                        invoice_id: inv_id,
                        instance_id: inst.instance_id.clone(),
                        stripe_invoice_id: obj.get("invoice").and_then(Value::as_str).map(str::to_string),
                        number: None,
                        plan_id: eff_pid,
                        status: "paid".into(),
                        amount_due_cents: amount_cents,
                        amount_paid_cents: amount_cents,
                        currency: "eur".into(),
                        created_at: now,
                        period_start: Some(now),
                        period_end: Some(provider_renewal_at),
                        paid_at: Some(now),
                        due_at: Some(now),
                        hosted_invoice_url: None,
                        invoice_pdf_url: None,
                    },
                ));
            }
        }

        let summary_val = json!({
            "received": true,
            "event_type": ev_type,
            "instance_id": inst.instance_id,
            "plan_id": inst.plan_id,
            "service_role": inst.service_role,
            "quota_bytes": inst.quota_bytes,
            "egress_cap_bytes": inst.egress_cap_bytes,
            "unlimited_egress": inst.effective_egress_cap() == 0,
            "storage_box_id": inst.storage_box.as_ref().map(|b| b.id),
            "storage_box_type": inst.storage_box.as_ref().map(|b| b.storage_box_type.as_str()),
            "storage_box_location": inst.storage_box.as_ref().map(|b| b.location.as_str()),
            "next_charge_at": inst.next_charge_at,
            "provider_renewal_at": inst.provider_renewal_at,
            "subscription_status": inst.subscription_status,
        });

        if let Some((inv_id, mut inv_rec)) = checkout_inv_to_insert {
            if !guard.invoices.contains_key(&inv_id) {
                inv_rec.number = Some(format!("BITXU-{}-{}", now.format("%Y%m"), guard.invoices.len() + 1));
                guard.invoices.insert(inv_id, inv_rec);
            }
        }
        if let Some(eid) = ev_id {
            guard.processed_webhook_ids.insert(eid);
        }

        summary_val
    };

    if let Some(email) = recovered_email {
        state
            .record_notification(
                &key,
                &email,
                "payment_recovered",
                "info",
                "Pagament rebut correctament. La teva subscripció i la Storage Box de backups segueixen actives sense interrupció.".into(),
                None,
                None,
                now,
            )
            .await;
    }

    let _ = state.save().await;
    (StatusCode::OK, Json(summary)).into_response()
}

/// Swiss-Watch Zero-Risk Reaper:
/// - Sends Day-2 and Day-4 (final 24h) notifications during the 5-day grace window
/// - Automatically cancels Stripe subscription and deletes Hetzner Storage Box when grace expires
/// - Retries any pending Hetzner Storage Box deletion that failed transiently
/// - Deprovisions `cancel_at_period_end` accounts before Hetzner renewal cutoff
pub async fn run_zero_risk_sweep(state: &BackupServiceState, now: DateTime<Utc>) -> Value {
    let snapshot: Vec<InstanceAccount> = state.inner.read().await.instances.values().cloned().collect();

    let mut reminders_sent = 0usize;
    let mut deprovisioned = 0usize;
    let mut retry_pending = 0usize;

    for inst in snapshot {
        match inst.subscription_status {
            SubscriptionStatus::PastDueGrace => {
                let Some(deadline) = inst.grace_deadline_at else {
                    continue;
                };
                if now >= deadline {
                    if let (Some(sk), Some(ref sid)) = (
                        state.cfg.stripe_secret_key.as_deref(),
                        inst.stripe_subscription_id.as_ref(),
                    ) {
                        let _ = stripe_cancel_subscription(
                            &state.http,
                            &state.cfg.zero_risk.stripe_api_base,
                            sk,
                            sid,
                            true,
                        )
                        .await;
                    }
                    let (st, _) = execute_zero_risk_deprovision(
                        state,
                        &inst.instance_id,
                        inst.storage_box.clone(),
                        "grace_period_expired_zero_risk",
                        now,
                    )
                    .await;
                    if st == SubscriptionStatus::Deprovisioning {
                        retry_pending += 1;
                    } else {
                        deprovisioned += 1;
                    }
                    continue;
                }

                let started = inst.grace_started_at.unwrap_or(deadline - Duration::days(5));
                let elapsed = now - started;
                let remaining = deadline - now;

                if elapsed >= Duration::hours(48)
                    && !inst.grace_notified_stages.contains("grace_reminder_day2")
                {
                    {
                        let mut g = state.inner.write().await;
                        if let Some(a) = g.instances.get_mut(&inst.instance_id) {
                            a.grace_notified_stages.insert("grace_reminder_day2".into());
                        }
                    }
                    state
                        .record_notification(
                            &inst.instance_id,
                            &inst.email,
                            "grace_reminder_day2",
                            "warning",
                            format!(
                                "Recordatori (dia 2): la factura del backup S3 segueix pendent. Data límit: {}. Les teves apps locals segueixen 100% operatives.",
                                deadline.format("%Y-%m-%d %H:%M UTC")
                            ),
                            Some(deadline),
                            None,
                            now,
                        )
                        .await;
                    reminders_sent += 1;
                }

                if remaining <= Duration::hours(24)
                    && !inst.grace_notified_stages.contains("grace_final_24h_day4")
                {
                    {
                        let mut g = state.inner.write().await;
                        if let Some(a) = g.instances.get_mut(&inst.instance_id) {
                            a.grace_notified_stages.insert("grace_final_24h_day4".into());
                        }
                    }
                    state
                        .record_notification(
                            &inst.instance_id,
                            &inst.email,
                            "grace_final_24h_day4",
                            "critical",
                            format!(
                                "ÚLTIM AVÍS (menys de 24h): la Storage Box de backups S3 es donarà de baixa automàticament a {} per risc zero. Les teves apps locals no es veuran afectades.",
                                deadline.format("%Y-%m-%d %H:%M UTC")
                            ),
                            Some(deadline),
                            None,
                            now,
                        )
                        .await;
                    reminders_sent += 1;
                }
            }
            SubscriptionStatus::Deprovisioning if inst.pending_provider_cancel => {
                let (st, _) = execute_zero_risk_deprovision(
                    state,
                    &inst.instance_id,
                    inst.storage_box.clone(),
                    "retry_pending_provider_cancel",
                    now,
                )
                .await;
                if st == SubscriptionStatus::Deprovisioning {
                    retry_pending += 1;
                } else {
                    deprovisioned += 1;
                }
            }
            SubscriptionStatus::Active | SubscriptionStatus::Canceled
                if inst.cancel_at_period_end
                    && inst.provider_renewal_at.is_some_and(|r| now >= r) =>
            {
                let (st, _) = execute_zero_risk_deprovision(
                    state,
                    &inst.instance_id,
                    inst.storage_box.clone(),
                    "scheduled_cancel_before_hetzner_renewal",
                    now,
                )
                .await;
                if st == SubscriptionStatus::Deprovisioning {
                    retry_pending += 1;
                } else {
                    deprovisioned += 1;
                }
            }
            _ => {}
        }
    }

    let _ = state.save().await;
    json!({
        "swept_at": now,
        "reminders_sent": reminders_sent,
        "deprovisioned": deprovisioned,
        "retry_pending": retry_pending,
    })
}

#[derive(Debug, Deserialize, Default)]
struct ReaperRunBody {
    #[serde(default)]
    now_override: Option<DateTime<Utc>>,
}

async fn handle_reaper_run(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
    body: Option<Json<ReaperRunBody>>,
) -> Response {
    if let Err(r) = check_admin_auth(&state, &headers) {
        return r;
    }
    let now = body
        .and_then(|Json(b)| b.now_override)
        .unwrap_or_else(Utc::now);
    Json(run_zero_risk_sweep(&state, now).await).into_response()
}

async fn handle_admin_overview(
    State(state): State<BackupServiceState>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_admin_auth(&state, &headers) {
        return r;
    }
    let g = state.inner.read().await;
    let total_instances = g.instances.len();
    let active_paid_boxes = g
        .instances
        .values()
        .filter(|i| i.storage_box.is_some() && matches!(i.subscription_status, SubscriptionStatus::Active | SubscriptionStatus::Trialing))
        .count();
    let grace_boxes = g
        .instances
        .values()
        .filter(|i| i.subscription_status == SubscriptionStatus::PastDueGrace)
        .count();
    let pending_cancels = g
        .instances
        .values()
        .filter(|i| i.pending_provider_cancel)
        .count();
    let unpaid_active_provider_boxes = g
        .instances
        .values()
        .filter(|i| {
            i.storage_box.is_some()
                && matches!(
                    i.subscription_status,
                    SubscriptionStatus::Canceled
                        | SubscriptionStatus::DeprovisionedZeroRisk
                )
        })
        .count();
    let total_mrr_cents: u64 = g
        .instances
        .values()
        .filter(|i| matches!(i.subscription_status, SubscriptionStatus::Active | SubscriptionStatus::Trialing))
        .filter_map(|i| find_plan(&i.plan_id).map(|p| p.price_eur_cents))
        .sum();
    let total_hetzner_cost_cents: u64 = g
        .instances
        .values()
        .filter(|i| i.storage_box.is_some())
        .filter_map(|i| find_plan(&i.plan_id).map(|p| p.economics.wholesale_storage_cents))
        .sum();
    Json(json!({
        "total_instances": total_instances,
        "active_paid_boxes": active_paid_boxes,
        "grace_boxes": grace_boxes,
        "pending_provider_cancels": pending_cancels,
        "unpaid_active_provider_boxes": unpaid_active_provider_boxes,
        "total_mrr_cents": total_mrr_cents,
        "total_hetzner_cost_cents": total_hetzner_cost_cents,
        "zero_risk_policy": state.cfg.zero_risk,
        "recent_audit": g.audit_ledger.iter().take(30).cloned().collect::<Vec<_>>(),
        "recent_notifications": g.notifications.iter().take(30).cloned().collect::<Vec<_>>(),
    }))
    .into_response()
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
                "service_role": "backup_only",
                "message": "Només s'han aturat les còpies de seguretat externes (Bitxu Backup S3) per subscripció cancel·lada o impagada. Les teves apps i dades locals segueixen 100% operatives.",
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
