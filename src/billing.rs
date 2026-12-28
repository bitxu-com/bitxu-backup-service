use crate::plans::BackupPlan;
use chrono::{DateTime, Datelike, Duration, TimeZone, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::env;
use std::fmt::Write as _;
use std::time::Duration as StdDuration;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_STRIPE_API_BASE: &str = "https://api.stripe.com/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroRiskPolicy {
    /// Charge lead window before provider renewal (default: 5 days -> day 25 of month).
    pub pre_billing_lead_days: u32,
    /// Grace window after a failed charge before automatic zero-risk Hetzner deletion (clamped <= pre_billing_lead_days).
    pub grace_period_days: u32,
    /// Day of month used as Stripe billing cycle anchor (1..=28, default: 25).
    pub billing_anchor_day: u32,
    /// Stripe webhook replay-protection window in seconds (default: 300s).
    pub webhook_tolerance_secs: i64,
    /// Base URL for Stripe REST API v1 (overridable in tests).
    pub stripe_api_base: String,
    /// Optional outbound webhook URL for email/Telegram/Slack dunning notifications.
    pub notify_webhook_url: Option<String>,
    /// Optional dedicated Stripe Billing Portal configuration ID (`bpc_...`) to avoid touching other apps on the same account.
    pub stripe_portal_configuration_id: Option<String>,
    /// Enables `automatic_tax[enabled]=true` on Stripe Checkout sessions (enable once tax registration is active in Stripe Tax).
    pub stripe_automatic_tax: bool,
}

impl Default for ZeroRiskPolicy {
    fn default() -> Self {
        Self {
            pre_billing_lead_days: 5,
            grace_period_days: 5,
            billing_anchor_day: 25,
            webhook_tolerance_secs: 300,
            stripe_api_base: DEFAULT_STRIPE_API_BASE.to_string(),
            notify_webhook_url: None,
            stripe_portal_configuration_id: None,
            stripe_automatic_tax: false,
        }
    }
}

impl ZeroRiskPolicy {
    pub fn from_env() -> Self {
        let pre_billing_lead_days = env::var("BITXU_BILLING_PRE_CHARGE_DAYS")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&d| d >= 1 && d <= 20)
            .unwrap_or(5);
        let raw_grace = env::var("BITXU_BILLING_GRACE_DAYS")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(5);
        // Zero-Risk invariant: grace window can NEVER exceed pre-billing lead window.
        let grace_period_days = raw_grace.min(pre_billing_lead_days).max(1);
        let billing_anchor_day = env::var("BITXU_BILLING_ANCHOR_DAY")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&d| (1..=28).contains(&d))
            .unwrap_or(25);
        let webhook_tolerance_secs = env::var("BITXU_STRIPE_WEBHOOK_TOLERANCE_SECS")
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(300);
        let stripe_api_base = env::var("STRIPE_API_BASE")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_STRIPE_API_BASE.to_string());
        let notify_webhook_url = env::var("BITXU_BILLING_NOTIFY_WEBHOOK_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let stripe_portal_configuration_id = env::var("STRIPE_PORTAL_CONFIGURATION")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let stripe_automatic_tax = env::var("STRIPE_AUTOMATIC_TAX")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        Self {
            pre_billing_lead_days,
            grace_period_days,
            billing_anchor_day,
            webhook_tolerance_secs,
            stripe_api_base,
            notify_webhook_url,
            stripe_portal_configuration_id,
            stripe_automatic_tax,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvoiceRecord {
    pub invoice_id: String,
    pub instance_id: String,
    #[serde(default)]
    pub stripe_invoice_id: Option<String>,
    #[serde(default)]
    pub number: Option<String>,
    pub plan_id: String,
    pub status: String,
    pub amount_due_cents: u64,
    pub amount_paid_cents: u64,
    pub currency: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub period_start: Option<DateTime<Utc>>,
    #[serde(default)]
    pub period_end: Option<DateTime<Utc>>,
    #[serde(default)]
    pub paid_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub due_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub hosted_invoice_url: Option<String>,
    #[serde(default)]
    pub invoice_pdf_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingNotification {
    pub id: String,
    pub instance_id: String,
    pub email: String,
    pub stage: String,
    pub severity: String,
    pub message: String,
    #[serde(default)]
    pub grace_deadline_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub hosted_invoice_url: Option<String>,
    pub backup_only_notice: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub webhook_dispatched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EconomicAuditEntry {
    pub id: String,
    pub instance_id: String,
    pub action: String,
    #[serde(default)]
    pub storage_box_id: Option<u64>,
    #[serde(default)]
    pub storage_box_type: Option<String>,
    pub reason: String,
    pub timestamp: DateTime<Utc>,
}

fn next_month_year(year: i32, month: u32) -> (i32, u32) {
    if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    }
}

fn anchor_dt(year: i32, month: u32, anchor_day: u32) -> DateTime<Utc> {
    let day = anchor_day.clamp(1, 28);
    Utc.with_ymd_and_hms(year, month, day, 9, 0, 0)
        .single()
        .expect("Valid UTC anchor timestamp (day <= 28)")
}

/// Computes the next `anchor_day` at `09:00:00Z` strictly within `(now + 24h, now + 1 calendar month)`.
/// Returns `None` if `now` is already on `anchor_day` or within 24h before `anchor_day`, so Stripe
/// naturally sets the monthly renewal cycle on `anchor_day` without an awkward 1-day proration.
pub fn compute_next_billing_anchor(now: DateTime<Utc>, anchor_day: u32) -> Option<i64> {
    let day = anchor_day.clamp(1, 28);
    let this_month = anchor_dt(now.year(), now.month(), day);
    let candidate = if this_month > now + Duration::hours(24) {
        this_month
    } else {
        let (ny, nm) = next_month_year(now.year(), now.month());
        let next = anchor_dt(ny, nm, day);
        if next > now + Duration::hours(24) {
            next
        } else {
            return None;
        }
    };
    // If today IS already the anchor day (UTC), natural monthly cycle matches anchor day.
    if now.day() == day {
        return None;
    }
    Some(candidate.timestamp())
}

/// Computes the next scheduled pre-billing charge date (e.g. 25th of month) and the corresponding
/// provider renewal cutoff (`next_charge_at + lead_days`).
pub fn compute_next_charge_and_renewal(
    now: DateTime<Utc>,
    anchor_day: u32,
    lead_days: u32,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let day = anchor_day.clamp(1, 28);
    let this_month = anchor_dt(now.year(), now.month(), day);
    let next_charge = if this_month > now {
        this_month
    } else {
        let (ny, nm) = next_month_year(now.year(), now.month());
        anchor_dt(ny, nm, day)
    };
    let renewal = next_charge + Duration::days(lead_days as i64);
    (next_charge, renewal)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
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

pub fn verify_stripe_signature_with_tolerance(
    secret: &str,
    sig_header: &str,
    payload: &[u8],
    now_ts: i64,
    tolerance_secs: i64,
) -> bool {
    let mut timestamp: Option<&str> = None;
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
    if tolerance_secs > 0 {
        let Ok(parsed_ts) = ts.parse::<i64>() else {
            return false;
        };
        if (now_ts - parsed_ts).abs() > tolerance_secs {
            return false;
        }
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

fn pdf_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if c.is_ascii() && (c >= ' ' || c == '\t') => out.push(c),
            '€' => out.push_str("EUR "),
            '·' | '—' | '–' => out.push('-'),
            'à' | 'á' | 'À' | 'Á' => out.push('a'),
            'è' | 'é' | 'È' | 'É' => out.push('e'),
            'í' | 'ï' | 'Í' | 'Ï' => out.push('i'),
            'ò' | 'ó' | 'Ò' | 'Ó' => out.push('o'),
            'ú' | 'ü' | 'Ú' | 'Ü' => out.push('u'),
            'ç' | 'Ç' => out.push('c'),
            'ñ' | 'Ñ' => out.push('n'),
            _ => out.push(' '),
        }
    }
    out
}

/// Generates a minimal, valid `%PDF-1.4` single-page invoice document with exact byte offsets.
pub fn generate_minimal_invoice_pdf(
    inv: &InvoiceRecord,
    instance_id: &str,
    email: &str,
    plan_name: &str,
) -> Vec<u8> {
    let eur_due = format!("{:.2} {}", inv.amount_due_cents as f64 / 100.0, inv.currency.to_ascii_uppercase());
    let eur_paid = format!("{:.2} {}", inv.amount_paid_cents as f64 / 100.0, inv.currency.to_ascii_uppercase());
    let num = inv.number.as_deref().unwrap_or(&inv.invoice_id);
    let created = inv.created_at.format("%Y-%m-%d %H:%M UTC").to_string();
    let paid_line = inv
        .paid_at
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "Pending".into());

    let lines = [
        ("Helvetica-Bold", 18, 50, 770, "bitXu.com - S3 Backup Storage Invoice".to_string()),
        ("Helvetica", 10, 50, 748, "Service: External Backup Storage ONLY (Hetzner Storage Box EU, Zero-Knowledge)".to_string()),
        ("Helvetica", 10, 50, 730, format!("Invoice Number: {}", pdf_escape(num))),
        ("Helvetica", 10, 50, 714, format!("Invoice ID: {}", pdf_escape(&inv.invoice_id))),
        ("Helvetica", 10, 50, 698, format!("Status: {}", pdf_escape(&inv.status.to_ascii_uppercase()))),
        ("Helvetica", 10, 50, 682, format!("Issued At: {created}")),
        ("Helvetica", 10, 50, 666, format!("Paid At: {paid_line}")),
        ("Helvetica-Bold", 12, 50, 634, "Customer".to_string()),
        ("Helvetica", 10, 50, 616, format!("Space / Instance: {}.is.bitxu.com", pdf_escape(instance_id))),
        ("Helvetica", 10, 50, 600, format!("Email: {}", pdf_escape(email))),
        ("Helvetica-Bold", 12, 50, 568, "Line Item".to_string()),
        ("Helvetica", 10, 50, 550, format!("Plan: {} ({})", pdf_escape(plan_name), pdf_escape(&inv.plan_id))),
        ("Helvetica", 10, 50, 534, format!("Amount Due: {eur_due}")),
        ("Helvetica-Bold", 11, 50, 514, format!("Amount Paid: {eur_paid}")),
        ("Helvetica", 9, 50, 470, "Billing Policy: Pre-billed on day 25 of each month (5 days before month-end).".to_string()),
        ("Helvetica", 9, 50, 456, "If payment fails, a 5-day grace window applies before automatic Hetzner deletion.".to_string()),
        ("Helvetica", 9, 50, 442, "Your live Bitxu apps and local data are unaffected if off-site backups stop.".to_string()),
    ];

    let mut stream = String::from("BT\n");
    for (font, size, x, y, text) in lines {
        let f_id = if font == "Helvetica-Bold" { "/F2" } else { "/F1" };
        let _ = writeln!(stream, "{f_id} {size} Tf 1 0 0 1 {x} {y} Tm ({}) Tj", pdf_escape(&text));
    }
    stream.push_str("ET\n");
    let stream_bytes = stream.as_bytes();

    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets: Vec<usize> = vec![0];

    let push_obj = |pdf: &mut Vec<u8>, offsets: &mut Vec<usize>, num: usize, body: &[u8]| {
        offsets.push(pdf.len());
        let header = format!("{num} 0 obj\n");
        pdf.extend_from_slice(header.as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    };

    push_obj(
        &mut pdf,
        &mut offsets,
        1,
        b"<< /Type /Catalog /Pages 2 0 R >>",
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        2,
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>",
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        4,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
    );
    let mut content_obj = format!("<< /Length {} >>\nstream\n", stream_bytes.len()).into_bytes();
    content_obj.extend_from_slice(stream_bytes);
    content_obj.extend_from_slice(b"endstream");
    push_obj(&mut pdf, &mut offsets, 6, &content_obj);

    let xref_offset = pdf.len();
    let xref_head = format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len());
    pdf.extend_from_slice(xref_head.as_bytes());
    for off in offsets.iter().skip(1) {
        let entry = format!("{off:010} 00000 n \n");
        pdf.extend_from_slice(entry.as_bytes());
    }
    let trailer = format!(
        "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
        offsets.len()
    );
    pdf.extend_from_slice(trailer.as_bytes());
    pdf
}

#[allow(clippy::too_many_arguments)]
pub async fn stripe_create_checkout_session(
    http: &reqwest::Client,
    api_base: &str,
    secret_key: &str,
    instance_id: &str,
    email: &str,
    plan: &BackupPlan,
    location: &str,
    success_url: &str,
    cancel_url: &str,
    billing_cycle_anchor: Option<i64>,
    existing_customer_id: Option<&str>,
    automatic_tax_enabled: bool,
) -> Result<Value, String> {
    let url = format!("{}/checkout/sessions", api_base.trim_end_matches('/'));
    let env_price = env::var(&plan.stripe_price_env)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut form: Vec<(String, String)> = vec![
        ("mode".into(), "subscription".into()),
        ("success_url".into(), success_url.into()),
        ("cancel_url".into(), cancel_url.into()),
        ("client_reference_id".into(), instance_id.into()),
        ("tax_id_collection[enabled]".into(), "true".into()),
        ("billing_address_collection".into(), "auto".into()),
        ("allow_promotion_codes".into(), "true".into()),
        ("line_items[0][quantity]".into(), "1".into()),
        ("metadata[instance_id]".into(), instance_id.into()),
        ("metadata[plan_id]".into(), plan.id.clone()),
        ("metadata[location]".into(), location.into()),
        ("metadata[service_role]".into(), "backup_only".into()),
        ("subscription_data[proration_behavior]".into(), "create_prorations".into()),
        ("subscription_data[metadata][instance_id]".into(), instance_id.into()),
        ("subscription_data[metadata][plan_id]".into(), plan.id.clone()),
        ("subscription_data[metadata][location]".into(), location.into()),
        ("subscription_data[metadata][service_role]".into(), "backup_only".into()),
    ];

    if let Some(cid) = existing_customer_id.filter(|s| !s.trim().is_empty()) {
        form.push(("customer".into(), cid.to_string()));
        form.push(("customer_update[address]".into(), "auto".into()));
        form.push(("customer_update[name]".into(), "auto".into()));
    } else if !email.trim().is_empty() {
        form.push(("customer_email".into(), email.trim().to_string()));
    }

    if let Some(anchor) = billing_cycle_anchor {
        form.push(("subscription_data[billing_cycle_anchor]".into(), anchor.to_string()));
    }

    if automatic_tax_enabled {
        form.push(("automatic_tax[enabled]".into(), "true".into()));
    }

    if let Some(pid) = env_price {
        form.push(("line_items[0][price]".into(), pid));
    } else {
        form.push(("line_items[0][price_data][currency]".into(), "eur".into()));
        form.push((
            "line_items[0][price_data][unit_amount]".into(),
            plan.price_eur_cents.to_string(),
        ));
        form.push(("line_items[0][price_data][recurring][interval]".into(), "month".into()));
        form.push(("line_items[0][price_data][tax_behavior]".into(), "exclusive".into()));
        form.push((
            "line_items[0][price_data][product_data][name]".into(),
            plan.name.clone(),
        ));
    }

    let resp = http
        .post(&url)
        .bearer_auth(secret_key)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("No s'ha pogut contactar amb Stripe: {e}"))?;
    let st = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    if !st.is_success() {
        return Err(format!("Stripe Checkout ha retornat {st}: {txt}"));
    }
    serde_json::from_str(&txt).map_err(|e| format!("JSON invàlid de Stripe Checkout: {e}"))
}

pub async fn stripe_create_portal_session(
    http: &reqwest::Client,
    api_base: &str,
    secret_key: &str,
    customer_id: &str,
    return_url: &str,
    portal_configuration_id: Option<&str>,
) -> Result<Value, String> {
    let url = format!("{}/billing_portal/sessions", api_base.trim_end_matches('/'));
    let mut form: Vec<(&str, &str)> = vec![("customer", customer_id), ("return_url", return_url)];
    if let Some(cfg_id) = portal_configuration_id.filter(|s| !s.trim().is_empty()) {
        form.push(("configuration", cfg_id));
    }
    let resp = http
        .post(&url)
        .bearer_auth(secret_key)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("Error contactant Stripe Billing Portal: {e}"))?;
    let st = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    if !st.is_success() {
        return Err(format!("Stripe Billing Portal ha retornat {st}: {txt}"));
    }
    serde_json::from_str(&txt).map_err(|e| format!("JSON invàlid de Stripe Portal: {e}"))
}

pub async fn stripe_list_invoices(
    http: &reqwest::Client,
    api_base: &str,
    secret_key: &str,
    customer_id: &str,
) -> Result<Vec<Value>, String> {
    let url = format!(
        "{}/invoices?customer={customer_id}&limit=24",
        api_base.trim_end_matches('/')
    );
    let resp = http
        .get(&url)
        .bearer_auth(secret_key)
        .send()
        .await
        .map_err(|e| format!("Error consultant factures a Stripe: {e}"))?;
    let st = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    if !st.is_success() {
        return Err(format!("Stripe GET /invoices ha retornat {st}: {txt}"));
    }
    let val: Value =
        serde_json::from_str(&txt).map_err(|e| format!("JSON invàlid de Stripe /invoices: {e}"))?;
    Ok(val
        .get("data")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

pub async fn stripe_cancel_subscription(
    http: &reqwest::Client,
    api_base: &str,
    secret_key: &str,
    subscription_id: &str,
    immediately: bool,
) -> Result<Value, String> {
    let url = format!(
        "{}/subscriptions/{subscription_id}",
        api_base.trim_end_matches('/')
    );
    let resp = if immediately {
        http.delete(&url).bearer_auth(secret_key).send().await
    } else {
        http.post(&url)
            .bearer_auth(secret_key)
            .form(&[("cancel_at_period_end", "true")])
            .send()
            .await
    }
    .map_err(|e| format!("Error cancel·lant subscripció Stripe {subscription_id}: {e}"))?;

    let st = resp.status();
    if st == reqwest::StatusCode::NOT_FOUND && immediately {
        return Ok(serde_json::json!({ "id": subscription_id, "status": "canceled" }));
    }
    let txt = resp.text().await.unwrap_or_default();
    if !st.is_success() {
        return Err(format!("Stripe cancel subscripció HTTP {st}: {txt}"));
    }
    serde_json::from_str(&txt).map_err(|e| format!("JSON invàlid cancel·lant subscripció Stripe: {e}"))
}

pub async fn stripe_change_subscription_plan(
    http: &reqwest::Client,
    api_base: &str,
    secret_key: &str,
    subscription_id: &str,
    new_plan: &BackupPlan,
) -> Result<Value, String> {
    let url = format!(
        "{}/subscriptions/{subscription_id}",
        api_base.trim_end_matches('/')
    );
    let get_resp = http
        .get(&url)
        .bearer_auth(secret_key)
        .send()
        .await
        .map_err(|e| format!("Error llegint subscripció Stripe {subscription_id}: {e}"))?;
    let get_st = get_resp.status();
    let get_txt = get_resp.text().await.unwrap_or_default();
    if !get_st.is_success() {
        return Err(format!("Stripe GET /subscriptions/{subscription_id} HTTP {get_st}: {get_txt}"));
    }
    let sub_val: Value = serde_json::from_str(&get_txt)
        .map_err(|e| format!("JSON invàlid GET subscripció Stripe: {e}"))?;
    let item_id = sub_val
        .pointer("/items/data/0/id")
        .and_then(Value::as_str)
        .ok_or_else(|| "No s'ha trobat cap item a la subscripció Stripe".to_string())?;

    let env_price = env::var(&new_plan.stripe_price_env)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut form: Vec<(String, String)> = vec![
        ("items[0][id]".into(), item_id.to_string()),
        ("proration_behavior".into(), "always_invoice".into()),
        ("payment_behavior".into(), "error_if_incomplete".into()),
        ("metadata[plan_id]".into(), new_plan.id.clone()),
    ];
    if let Some(pid) = env_price {
        form.push(("items[0][price]".into(), pid));
    } else {
        form.push(("items[0][price_data][currency]".into(), "eur".into()));
        form.push((
            "items[0][price_data][unit_amount]".into(),
            new_plan.price_eur_cents.to_string(),
        ));
        form.push(("items[0][price_data][recurring][interval]".into(), "month".into()));
        form.push(("items[0][price_data][tax_behavior]".into(), "exclusive".into()));
        form.push((
            "items[0][price_data][product_data][name]".into(),
            new_plan.name.clone(),
        ));
    }

    let resp = http
        .post(&url)
        .bearer_auth(secret_key)
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("Error canviant pla a Stripe: {e}"))?;
    let st = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    if !st.is_success() {
        return Err(format!("Stripe canvi de pla HTTP {st}: {txt}"));
    }
    serde_json::from_str(&txt).map_err(|e| format!("JSON invàlid canviant pla Stripe: {e}"))
}

pub async fn dispatch_notification_webhook(
    http: &reqwest::Client,
    url: &str,
    notif: &BillingNotification,
) -> bool {
    http.post(url)
        .timeout(StdDuration::from_secs(5))
        .json(notif)
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

pub fn invoice_from_stripe_json(instance_id: &str, default_plan_id: &str, v: &Value) -> InvoiceRecord {
    let stripe_id = v.get("id").and_then(Value::as_str).unwrap_or("in_unknown").to_string();
    let ts_to_dt = |field: &str| -> Option<DateTime<Utc>> {
        v.get(field)
            .and_then(Value::as_i64)
            .and_then(|s| Utc.timestamp_opt(s, 0).single())
    };
    let plan_id = v
        .pointer("/metadata/plan_id")
        .or_else(|| v.pointer("/subscription_details/metadata/plan_id"))
        .and_then(Value::as_str)
        .unwrap_or(default_plan_id)
        .to_string();
    let paid_at = v
        .pointer("/status_transitions/paid_at")
        .and_then(Value::as_i64)
        .and_then(|s| Utc.timestamp_opt(s, 0).single());
    InvoiceRecord {
        invoice_id: stripe_id.clone(),
        instance_id: instance_id.to_string(),
        stripe_invoice_id: Some(stripe_id),
        number: v.get("number").and_then(Value::as_str).map(str::to_string),
        plan_id,
        status: v.get("status").and_then(Value::as_str).unwrap_or("open").to_string(),
        amount_due_cents: v.get("amount_due").and_then(Value::as_u64).unwrap_or(0),
        amount_paid_cents: v.get("amount_paid").and_then(Value::as_u64).unwrap_or(0),
        currency: v.get("currency").and_then(Value::as_str).unwrap_or("eur").to_string(),
        created_at: ts_to_dt("created").unwrap_or_else(Utc::now),
        period_start: ts_to_dt("period_start"),
        period_end: ts_to_dt("period_end"),
        paid_at,
        due_at: ts_to_dt("due_date"),
        hosted_invoice_url: v.get("hosted_invoice_url").and_then(Value::as_str).map(str::to_string),
        invoice_pdf_url: v.get("invoice_pdf").and_then(Value::as_str).map(str::to_string),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day25_billing_anchor_edge_cases() {
        let jan10 = Utc.with_ymd_and_hms(2026, 1, 10, 12, 0, 0).unwrap();
        let a1 = compute_next_billing_anchor(jan10, 25).unwrap();
        assert_eq!(a1, Utc.with_ymd_and_hms(2026, 1, 25, 9, 0, 0).unwrap().timestamp());

        // On day 25 itself -> None (natural cycle starts on day 25)
        let jan25 = Utc.with_ymd_and_hms(2026, 1, 25, 8, 0, 0).unwrap();
        assert!(compute_next_billing_anchor(jan25, 25).is_none());

        // Within 24h before day 25 -> moves to next month's 25th
        let jan24_late = Utc.with_ymd_and_hms(2026, 1, 24, 15, 0, 0).unwrap();
        let a2 = compute_next_billing_anchor(jan24_late, 25).unwrap();
        assert_eq!(a2, Utc.with_ymd_and_hms(2026, 2, 25, 9, 0, 0).unwrap().timestamp());

        // Day 26 -> next month's 25th
        let jan26 = Utc.with_ymd_and_hms(2026, 1, 26, 10, 0, 0).unwrap();
        let a3 = compute_next_billing_anchor(jan26, 25).unwrap();
        assert_eq!(a3, Utc.with_ymd_and_hms(2026, 2, 25, 9, 0, 0).unwrap().timestamp());

        // Dec 26 -> Jan 25 next year
        let dec26 = Utc.with_ymd_and_hms(2026, 12, 26, 10, 0, 0).unwrap();
        let a4 = compute_next_billing_anchor(dec26, 25).unwrap();
        assert_eq!(a4, Utc.with_ymd_and_hms(2027, 1, 25, 9, 0, 0).unwrap().timestamp());

        // Feb 28 (non-leap) -> Mar 25
        let feb28 = Utc.with_ymd_and_hms(2026, 2, 28, 12, 0, 0).unwrap();
        let a5 = compute_next_billing_anchor(feb28, 25).unwrap();
        assert_eq!(a5, Utc.with_ymd_and_hms(2026, 3, 25, 9, 0, 0).unwrap().timestamp());

        // Leap year Feb 29 -> Mar 25
        let feb29 = Utc.with_ymd_and_hms(2024, 2, 29, 12, 0, 0).unwrap();
        let a6 = compute_next_billing_anchor(feb29, 25).unwrap();
        assert_eq!(a6, Utc.with_ymd_and_hms(2024, 3, 25, 9, 0, 0).unwrap().timestamp());

        let (charge, renewal) = compute_next_charge_and_renewal(jan10, 25, 5);
        assert_eq!(charge, Utc.with_ymd_and_hms(2026, 1, 25, 9, 0, 0).unwrap());
        assert_eq!(renewal, Utc.with_ymd_and_hms(2026, 1, 30, 9, 0, 0).unwrap());
    }

    #[test]
    fn generates_valid_minimal_pdf_structure() {
        let inv = InvoiceRecord {
            invoice_id: "in_test_01".into(),
            instance_id: "marc-salo".into(),
            stripe_invoice_id: Some("in_test_01".into()),
            number: Some("BITXU-2026-0001".into()),
            plan_id: "tier-5tb".into(),
            status: "paid".into(),
            amount_due_cents: 2400,
            amount_paid_cents: 2400,
            currency: "eur".into(),
            created_at: Utc::now(),
            period_start: None,
            period_end: None,
            paid_at: Some(Utc::now()),
            due_at: None,
            hosted_invoice_url: None,
            invoice_pdf_url: None,
        };
        let bytes = generate_minimal_invoice_pdf(&inv, "marc-salo", "marc@bitxu.cat", "Bitxu Backup S3 5 TB");
        assert!(bytes.starts_with(b"%PDF-1.4\n"));
        assert!(bytes.ends_with(b"%%EOF\n"));
        let txt = String::from_utf8_lossy(&bytes);
        assert!(txt.contains("BITXU-2026-0001"));
        assert!(txt.contains("24.00 EUR"));
    }

    #[test]
    fn verifies_stripe_signature_with_replay_tolerance() {
        let secret = "whsec_unit_test";
        let payload = br#"{"id":"evt_1"}"#;
        let now = 1_766_900_000i64;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(now.to_string().as_bytes());
        mac.update(b".");
        mac.update(payload);
        let sig_hex = to_hex(&mac.finalize().into_bytes());
        let hdr = format!("t={now},v1={sig_hex}");

        assert!(verify_stripe_signature_with_tolerance(secret, &hdr, payload, now + 100, 300));
        assert!(!verify_stripe_signature_with_tolerance(secret, &hdr, payload, now + 600, 300));
        assert!(verify_stripe_signature_with_tolerance(secret, &hdr, payload, now + 600, 0));
        assert!(!verify_stripe_signature_with_tolerance(secret, "t=1,v1=bad", payload, 1, 300));
    }
}
