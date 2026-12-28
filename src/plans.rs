use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

pub const MIN_PAID_MARKUP_PERCENT: u64 = 100;
pub const FREE_TIER_EGRESS_CAP_GIB: u64 = 10;
pub const STRIPE_PERCENT_FEE: f64 = 0.015;
pub const STRIPE_FIXED_FEE_CENTS: f64 = 25.0;

const GIB: u64 = 1024 * 1024 * 1024;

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
    pub quota_gb: u64,
    pub quota_bytes: u64,
    /// `0` means unlimited traffic (included on Hetzner Storage Boxes & SX dedicated servers).
    pub monthly_egress_cap_bytes: u64,
    pub unlimited_egress: bool,
    pub price_eur_cents: u64,
    pub is_free: bool,
    pub eu_sovereign: bool,
    pub provider_hint: String,
    #[serde(default)]
    pub hetzner_product_type: Option<String>,
    /// `"free_local"` | `"auto_storage_box"` | `"dedicated_on_payment"`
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

/// Computes unit economics against direct Hetzner Storage Box / SX wholesale cost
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

#[allow(clippy::too_many_arguments)]
fn make_plan(
    id: &str,
    name: &str,
    quota_gb: u64,
    monthly_egress_cap_gib: u64,
    unlimited_egress: bool,
    price_eur_cents: u64,
    wholesale_storage_cents: u64,
    is_free: bool,
    hetzner_product_type: Option<&str>,
    provisioning_mode: &str,
    stripe_price_env: &str,
    retention: RetentionCap,
    description: &str,
) -> BackupPlan {
    BackupPlan {
        id: id.into(),
        name: name.into(),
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
        provisioning_mode: provisioning_mode.into(),
        stripe_price_env: stripe_price_env.into(),
        retention,
        economics: compute_plan_economics(wholesale_storage_cents, price_eur_cents),
        description: description.into(),
    }
}

pub fn builtin_plans() -> Vec<BackupPlan> {
    vec![
        make_plan(
            "tier-free",
            "Bitxu Context Gratuït (2 GB)",
            2,
            FREE_TIER_EGRESS_CAP_GIB,
            false,
            0,
            0,
            true,
            None,
            "free_local",
            "",
            RetentionCap {
                max_keep_daily: 7,
                max_keep_weekly: 4,
                max_keep_monthly: 3,
            },
            "2 GiB sempre connectats per al teu context d'agents o pont gratuït quan t'instal·les un Bitxu al saló.",
        ),
        make_plan(
            "tier-1tb",
            "Bitxu Box 1 TB",
            1024,
            0,
            true,
            790,
            320,
            false,
            Some("bx11"),
            "auto_storage_box",
            "STRIPE_PRICE_1TB",
            RetentionCap {
                max_keep_daily: 60,
                max_keep_weekly: 16,
                max_keep_monthly: 18,
            },
            "1 TiB dedicat a Hetzner UE (bx11), trànsit il·limitat, aprovisionat automàticament després de cobrar.",
        ),
        make_plan(
            "tier-5tb",
            "Bitxu Box 5 TB",
            5120,
            0,
            true,
            2400,
            1090,
            false,
            Some("bx21"),
            "auto_storage_box",
            "STRIPE_PRICE_5TB",
            RetentionCap {
                max_keep_daily: 90,
                max_keep_weekly: 26,
                max_keep_monthly: 24,
            },
            "5 TiB dedicats a Hetzner UE (bx21) a 4,80 €/TB, trànsit il·limitat i usuaris il·limitats.",
        ),
        make_plan(
            "tier-10tb",
            "Bitxu Box 10 TB",
            10240,
            0,
            true,
            4500,
            2080,
            false,
            Some("bx31"),
            "auto_storage_box",
            "STRIPE_PRICE_10TB",
            RetentionCap {
                max_keep_daily: 365,
                max_keep_weekly: 52,
                max_keep_monthly: 60,
            },
            "10 TiB dedicats a Hetzner UE (bx31) per a equips, famílies i backups de llarg termini.",
        ),
        make_plan(
            "tier-20tb",
            "Bitxu Box 20 TB",
            20480,
            0,
            true,
            8900,
            4060,
            false,
            Some("bx41"),
            "auto_storage_box",
            "STRIPE_PRICE_20TB",
            RetentionCap {
                max_keep_daily: 365,
                max_keep_weekly: 52,
                max_keep_monthly: 60,
            },
            "20 TiB dedicats a Hetzner UE (bx41), trànsit il·limitat i quota garantida.",
        ),
        make_plan(
            "tier-66tb",
            "Bitxu Enterprise 66 TB",
            67584,
            0,
            true,
            59000,
            27400,
            false,
            Some("sx65"),
            "dedicated_on_payment",
            "STRIPE_PRICE_66TB",
            RetentionCap {
                max_keep_daily: 365,
                max_keep_weekly: 52,
                max_keep_monthly: 60,
            },
            "Servidor dedicat Hetzner SX65 (4×22 TB RAID-5, ~66 TB útils), activat un cop cobrat per Stripe.",
        ),
        make_plan(
            "tier-154tb",
            "Bitxu Enterprise 154 TB",
            157696,
            0,
            true,
            95000,
            44900,
            false,
            Some("sx135"),
            "dedicated_on_payment",
            "STRIPE_PRICE_154TB",
            RetentionCap {
                max_keep_daily: 365,
                max_keep_weekly: 52,
                max_keep_monthly: 60,
            },
            "Servidor dedicat Hetzner SX135 (8×22 TB RAID-5, ~154 TB útils), activat un cop cobrat per Stripe.",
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
