use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const MIN_PAID_MARKUP_PERCENT: u64 = 100;
pub const FREE_TIER_EGRESS_CAP_GIB: u64 = 10;
pub const STRIPE_PERCENT_FEE: f64 = 0.015;
pub const STRIPE_FIXED_FEE_CENTS: f64 = 25.0;

pub const ALLOWED_HETZNER_LOCATIONS: &[&str] = &["fsn1", "hel1"];
pub const ALLOWED_HETZNER_BOX_TYPES: &[&str] = &["bx21", "bx31", "bx41"];

const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HetznerBoxSpec {
    pub product_type: String,
    pub capacity_tb: u64,
    pub max_snapshots: u32,
    pub max_subaccounts: u32,
    pub max_simultaneous_connections: u32,
    pub locations: Vec<String>,
    pub data_protection: String,
    pub traffic: String,
    pub cancellation: String,
    pub api_capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionCap {
    pub max_keep_daily: usize,
    pub max_keep_weekly: usize,
    pub max_keep_monthly: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanEconomics {
    pub wholesale_storage_cents: u64,
    pub worst_case_egress_cents: u64,
    pub estimated_stripe_fee_cents: u64,
    pub total_direct_cost_cents: u64,
    pub markup_percent: u64,
    pub gross_margin_percent: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPlan {
    pub id: String,
    pub name: String,
    pub service_role: String,
    pub quota_gb: u64,
    pub quota_bytes: u64,
    /// `0` means unlimited traffic (included on Hetzner Storage Boxes).
    pub monthly_egress_cap_bytes: u64,
    pub unlimited_egress: bool,
    pub price_eur_cents: u64,
    pub is_free: bool,
    pub eu_sovereign: bool,
    pub provider_hint: String,
    #[serde(default)]
    pub hetzner_product_type: Option<String>,
    #[serde(default)]
    pub hetzner_spec: Option<HetznerBoxSpec>,
    /// `"free_local"` | `"auto_storage_box"`
    pub provisioning_mode: String,
    pub stripe_price_env: String,
    pub retention: RetentionCap,
    pub economics: PlanEconomics,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClampedRetention {
    pub keep_daily: usize,
    pub keep_weekly: usize,
    pub keep_monthly: usize,
}

/// Computes unit economics against direct Hetzner Storage Box wholesale cost
/// (unlimited traffic -> €0 extra egress) plus estimated Stripe fee.
pub fn compute_plan_economics(wholesale_storage_cents: u64, price_eur_cents: u64) -> PlanEconomics {
    let worst_case_egress_cents = 0;
    let estimated_stripe_fee_cents = if price_eur_cents == 0 {
        0
    } else {
        (price_eur_cents as f64 * STRIPE_PERCENT_FEE + STRIPE_FIXED_FEE_CENTS).ceil() as u64
    };
    let total_direct_cost_cents =
        wholesale_storage_cents + worst_case_egress_cents + estimated_stripe_fee_cents;

    let (markup_percent, gross_margin_percent) =
        if price_eur_cents == 0 || total_direct_cost_cents == 0 {
            (0, 0)
        } else {
            let profit = price_eur_cents.saturating_sub(total_direct_cost_cents);
            let markup = (profit * 100) / total_direct_cost_cents;
            let margin = (profit * 100) / price_eur_cents;
            (markup, margin)
        };

    PlanEconomics {
        wholesale_storage_cents,
        worst_case_egress_cents,
        estimated_stripe_fee_cents,
        total_direct_cost_cents,
        markup_percent,
        gross_margin_percent,
    }
}

/// Computes the minimum resale price (EUR cents) guaranteeing at least `min_markup_pct`%
/// markup above Hetzner wholesale cost + Stripe fee.
pub fn compute_min_resale_price_cents(wholesale_storage_cents: u64, min_markup_pct: u64) -> u64 {
    let mult = 1.0 + (min_markup_pct as f64 / 100.0);
    let c_base = wholesale_storage_cents as f64 + STRIPE_FIXED_FEE_CENTS;
    let denom = 1.0 - mult * STRIPE_PERCENT_FEE;
    if denom <= 0.05 {
        return (c_base * mult * 2.0).ceil() as u64;
    }
    ((mult * c_base) / denom).ceil() as u64
}

fn hetzner_spec(product_type: &str, capacity_tb: u64, max_snapshots: u32) -> HetznerBoxSpec {
    HetznerBoxSpec {
        product_type: product_type.into(),
        capacity_tb,
        max_snapshots,
        max_subaccounts: 100,
        max_simultaneous_connections: 10,
        locations: ALLOWED_HETZNER_LOCATIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        data_protection: "Local RAID with block checksums on a single EU host (not geo-replicated); backups encrypted client-side (Zero-Knowledge)".into(),
        traffic: "Unlimited inbound/outbound traffic (Hetzner fair use)".into(),
        cancellation: "No minimum term; immediate cancellation and deletion via Hetzner API (pre-billed on day 25 with 5-day grace window)".into(),
        api_capabilities: vec![
            "create".into(),
            "delete".into(),
            "change_type".into(),
            "get_details_and_stats".into(),
            "list_snapshots".into(),
            "create_snapshot".into(),
            "delete_snapshot".into(),
            "list_storage_box_types".into(),
            "list_locations".into(),
        ],
    }
}

#[allow(clippy::too_many_arguments)]
fn make_plan(
    id: &str,
    name: &str,
    service_role: &str,
    quota_gb: u64,
    monthly_egress_cap_gib: u64,
    unlimited_egress: bool,
    price_eur_cents: u64,
    wholesale_storage_cents: u64,
    is_free: bool,
    hetzner_product_type: Option<&str>,
    hetzner_box_spec: Option<HetznerBoxSpec>,
    provisioning_mode: &str,
    stripe_price_env: &str,
    retention: RetentionCap,
    description: &str,
) -> BackupPlan {
    BackupPlan {
        id: id.into(),
        name: name.into(),
        service_role: service_role.into(),
        quota_gb,
        quota_bytes: quota_gb * GIB,
        monthly_egress_cap_bytes: if unlimited_egress {
            0
        } else {
            monthly_egress_cap_gib * GIB
        },
        unlimited_egress,
        price_eur_cents,
        is_free,
        eu_sovereign: true,
        provider_hint: match hetzner_product_type {
            Some(_) => "hetzner_storage_box".into(),
            None => "bitxu_local_context".into(),
        },
        hetzner_product_type: hetzner_product_type.map(str::to_string),
        hetzner_spec: hetzner_box_spec,
        provisioning_mode: provisioning_mode.into(),
        stripe_price_env: stripe_price_env.into(),
        retention,
        economics: compute_plan_economics(wholesale_storage_cents, price_eur_cents),
        description: description.into(),
    }
}

/// Exact 1:1 Hetzner Storage Box resale catalog (5 / 10 / 20 TB) plus the 2 GiB free local trial.
/// Paid tiers expose strictly backup-only S3 storage and real Hetzner Storage Box API capabilities.
pub fn builtin_plans() -> Vec<BackupPlan> {
    vec![
        make_plan(
            "tier-free",
            "Bitxu Context Gratuït (2 GB)",
            "free_trial_context",
            2,
            FREE_TIER_EGRESS_CAP_GIB,
            false,
            0,
            0,
            true,
            None,
            None,
            "free_local",
            "",
            RetentionCap {
                max_keep_daily: 7,
                max_keep_weekly: 4,
                max_keep_monthly: 3,
            },
            "2 GiB locals de prova al servidor Bitxu (sense targeta i sense caixa Hetzner). Ideal per provar o fer de pont amb el teu Bitxu domèstic.",
        ),
        make_plan(
            "tier-5tb",
            "Bitxu Backup S3 · 5 TB (BX21)",
            "backup_only",
            5120,
            0,
            true,
            2400,
            1090,
            false,
            Some("bx21"),
            Some(hetzner_spec("bx21", 5, 20)),
            "auto_storage_box",
            "STRIPE_PRICE_5TB",
            RetentionCap {
                max_keep_daily: 10,
                max_keep_weekly: 6,
                max_keep_monthly: 4,
            },
            "Només backup extern S3 sobre Hetzner Storage Box BX21 (5 TiB, fsn1/hel1). Fins a 20 snapshots, 100 subcomptes, 10 connexions simultànies, trànsit il·limitat, RAID local amb checksums (host únic UE, no georeplicat). Cobrament anticipat dia 25.",
        ),
        make_plan(
            "tier-10tb",
            "Bitxu Backup S3 · 10 TB (BX31)",
            "backup_only",
            10240,
            0,
            true,
            4500,
            2080,
            false,
            Some("bx31"),
            Some(hetzner_spec("bx31", 10, 30)),
            "auto_storage_box",
            "STRIPE_PRICE_10TB",
            RetentionCap {
                max_keep_daily: 14,
                max_keep_weekly: 10,
                max_keep_monthly: 6,
            },
            "Només backup extern S3 sobre Hetzner Storage Box BX31 (10 TiB, fsn1/hel1). Fins a 30 snapshots, 100 subcomptes, 10 connexions simultànies, trànsit il·limitat, RAID local amb checksums (host únic UE, no georeplicat). Cobrament anticipat dia 25.",
        ),
        make_plan(
            "tier-20tb",
            "Bitxu Backup S3 · 20 TB (BX41)",
            "backup_only",
            20480,
            0,
            true,
            8900,
            4060,
            false,
            Some("bx41"),
            Some(hetzner_spec("bx41", 20, 40)),
            "auto_storage_box",
            "STRIPE_PRICE_20TB",
            RetentionCap {
                max_keep_daily: 20,
                max_keep_weekly: 12,
                max_keep_monthly: 8,
            },
            "Només backup extern S3 sobre Hetzner Storage Box BX41 (20 TiB, fsn1/hel1). Fins a 40 snapshots, 100 subcomptes, 10 connexions simultànies, trànsit il·limitat, RAID local amb checksums (host únic UE, no georeplicat). Cobrament anticipat dia 25.",
        ),
    ]
}

pub fn validate_all_plans_markup(min_markup_pct: u64) -> Result<(), String> {
    for p in builtin_plans() {
        if p.is_free {
            continue;
        }
        if p.economics.markup_percent < min_markup_pct {
            return Err(format!(
                "El pla '{}' només té {}% de marge (< {}% requerit): preu {}c vs cost {}c",
                p.id,
                p.economics.markup_percent,
                min_markup_pct,
                p.price_eur_cents,
                p.economics.total_direct_cost_cents
            ));
        }
    }
    Ok(())
}

pub fn find_plan(plan_id: &str) -> Option<BackupPlan> {
    builtin_plans().into_iter().find(|p| p.id == plan_id)
}

pub fn clamp_retention(
    plan: &BackupPlan,
    keep_daily: usize,
    keep_weekly: usize,
    keep_monthly: usize,
) -> ClampedRetention {
    ClampedRetention {
        keep_daily: keep_daily.min(plan.retention.max_keep_daily),
        keep_weekly: keep_weekly.min(plan.retention.max_keep_weekly),
        keep_monthly: keep_monthly.min(plan.retention.max_keep_monthly),
    }
}

/// Selects object keys to delete according to Grandfather-Father-Son (daily/weekly/monthly) buckets.
/// Always keeps the newest snapshot if at least one bucket allows > 0 items.
pub fn select_keys_to_prune(
    entries: &[(String, DateTime<Utc>)],
    keep_daily: usize,
    keep_weekly: usize,
    keep_monthly: usize,
) -> Vec<String> {
    if entries.is_empty() {
        return Vec::new();
    }
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));

    let mut kept = HashSet::new();

    let mut days: BTreeMap<(i32, u32, u32), String> = BTreeMap::new();
    for (k, ts) in &sorted {
        let key = (ts.year(), ts.month(), ts.day());
        days.entry(key).or_insert_with(|| k.clone());
    }
    for (_, k) in days.into_iter().rev().take(keep_daily) {
        kept.insert(k);
    }

    let mut weeks: BTreeMap<(i32, u32), String> = BTreeMap::new();
    for (k, ts) in &sorted {
        let iso = ts.iso_week();
        weeks.entry((iso.year(), iso.week())).or_insert_with(|| k.clone());
    }
    for (_, k) in weeks.into_iter().rev().take(keep_weekly) {
        kept.insert(k);
    }

    let mut months: BTreeMap<(i32, u32), String> = BTreeMap::new();
    for (k, ts) in &sorted {
        months.entry((ts.year(), ts.month())).or_insert_with(|| k.clone());
    }
    for (_, k) in months.into_iter().rev().take(keep_monthly) {
        kept.insert(k);
    }

    sorted
        .into_iter()
        .filter(|(k, _)| !kept.contains(k))
        .map(|(k, _)| k)
        .collect()
}
