use chrono::{DateTime, Datelike, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionCap {
    pub max_keep_daily: usize,
    pub max_keep_weekly: usize,
    pub max_keep_monthly: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupPlan {
    pub id: String,
    pub name: String,
    pub quota_gb: u64,
    pub quota_bytes: u64,
    pub price_eur_cents: u64,
    pub stripe_price_env: String,
    pub retention: RetentionCap,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClampedRetention {
    pub keep_daily: usize,
    pub keep_weekly: usize,
    pub keep_monthly: usize,
}

pub fn builtin_plans() -> Vec<BackupPlan> {
    const GIB: u64 = 1024 * 1024 * 1024;
    vec![
        BackupPlan {
            id: "tier-100gb".into(),
            name: "Bitxu Vault 100 GB".into(),
            quota_gb: 100,
            quota_bytes: 100 * GIB,
            price_eur_cents: 499,
            stripe_price_env: "STRIPE_PRICE_100GB".into(),
            retention: RetentionCap {
                max_keep_daily: 30,
                max_keep_weekly: 12,
                max_keep_monthly: 12,
            },
            description: "100 GiB xifratge Zero-Knowledge + retenció fins a 30d/12s/12m".into(),
        },
        BackupPlan {
            id: "tier-500gb".into(),
            name: "Bitxu Vault 500 GB".into(),
            quota_gb: 500,
            quota_bytes: 500 * GIB,
            price_eur_cents: 1499,
            stripe_price_env: "STRIPE_PRICE_500GB".into(),
            retention: RetentionCap {
                max_keep_daily: 90,
                max_keep_weekly: 26,
                max_keep_monthly: 24,
            },
            description: "500 GiB per a fotos, mediateca i múltiples apps familiars".into(),
        },
        BackupPlan {
            id: "tier-1tb".into(),
            name: "Bitxu Vault 1 TB".into(),
            quota_gb: 1024,
            quota_bytes: 1024 * GIB,
            price_eur_cents: 2499,
            stripe_price_env: "STRIPE_PRICE_1TB".into(),
            retention: RetentionCap {
                max_keep_daily: 365,
                max_keep_weekly: 52,
                max_keep_monthly: 60,
            },
            description: "1 TiB de còpia sobirana amb retenció de llarg termini".into(),
        },
    ]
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

    // Daily buckets (YYYY-MM-DD)
    let mut days: BTreeMap<(i32, u32, u32), String> = BTreeMap::new();
    for (k, ts) in &sorted {
        let key = (ts.year(), ts.month(), ts.day());
        days.entry(key).or_insert_with(|| k.clone());
    }
    for (_, k) in days.into_iter().rev().take(keep_daily) {
        kept.insert(k);
    }

    // Weekly buckets (ISO year, ISO week)
    let mut weeks: BTreeMap<(i32, u32), String> = BTreeMap::new();
    for (k, ts) in &sorted {
        let iso = ts.iso_week();
        weeks.entry((iso.year(), iso.week())).or_insert_with(|| k.clone());
    }
    for (_, k) in weeks.into_iter().rev().take(keep_weekly) {
        kept.insert(k);
    }

    // Monthly buckets (year, month)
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
