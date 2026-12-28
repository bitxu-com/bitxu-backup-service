use bitxu_backup_service::billing::ZeroRiskPolicy;
use bitxu_backup_service::hetzner_s3::HetznerS3Config;
use bitxu_backup_service::hetzner_storage_box::HetznerStorageBoxApiConfig;
use bitxu_backup_service::{
    build_router, run_zero_risk_sweep, BackupServiceConfig, BackupServiceState,
};
use chrono::Utc;
use std::env;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("bitxu_backup_service=info")),
        )
        .init();

    let port: u16 = env::var("BITXU_BACKUP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8090);
    let data_dir = PathBuf::from(
        env::var("BITXU_BACKUP_DATA_DIR").unwrap_or_else(|_| "/var/lib/bitxu-backup-service".into()),
    );
    let public_url = env::var("BITXU_PUBLIC_URL")
        .unwrap_or_else(|_| format!("http://127.0.0.1:{port}"));
    let hetzner_s3 = HetznerS3Config::from_env();
    let hetzner_storage_box = HetznerStorageBoxApiConfig::from_env();
    let zero_risk = ZeroRiskPolicy::from_env();
    let admin_token = env::var("BITXU_ADMIN_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cors_origin = env::var("BITXU_CORS_ORIGIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some("https://bitxu.com".into()));

    if let Some(ref sb) = hetzner_storage_box {
        tracing::info!(
            "Mode risc zero backup-only actiu: Hetzner Storage Box API (ubicació={}, auto_delete_on_cancel={})",
            sb.default_location,
            sb.auto_delete_on_cancel
        );
    }
    tracing::info!(
        "Rellotge suís econòmic actiu: dia de cobrament={}, pre-billing={}d, gràcia={}d",
        zero_risk.billing_anchor_day,
        zero_risk.pre_billing_lead_days,
        zero_risk.grace_period_days
    );
    if let Some(ref h) = hetzner_s3 {
        tracing::info!(
            "Backend S3 fallback actiu: Hetzner Object Storage (regió={}, mode={})",
            h.region,
            h.bucket_mode.as_str()
        );
    } else if hetzner_storage_box.is_none() {
        tracing::info!(
            "Backend local actiu per a proves/capa gratuïta ({})",
            data_dir.display()
        );
    }

    let cfg = BackupServiceConfig {
        data_dir,
        public_url,
        stripe_secret_key: env::var("STRIPE_SECRET_KEY").ok().filter(|s| !s.trim().is_empty()),
        stripe_webhook_secret: env::var("STRIPE_WEBHOOK_SECRET").ok().filter(|s| !s.trim().is_empty()),
        allow_test_quota_override: env::var("BITXU_ALLOW_TEST_QUOTA_OVERRIDE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false),
        hetzner_s3,
        hetzner_storage_box,
        cors_origin,
        zero_risk,
        admin_token,
    };

    let state = BackupServiceState::load_or_init(cfg)
        .await
        .expect("No s'ha pogut inicialitzar bitxu-backup-service");

    // Swiss-watch zero-risk background reaper (every 5 minutes)
    let reaper_state = state.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            tick.tick().await;
            let report = run_zero_risk_sweep(&reaper_state, Utc::now()).await;
            let deprov = report["deprovisioned"].as_u64().unwrap_or(0);
            let rem = report["reminders_sent"].as_u64().unwrap_or(0);
            let ret = report["retry_pending"].as_u64().unwrap_or(0);
            if deprov > 0 || rem > 0 || ret > 0 {
                tracing::info!(%report, "Zero-risk billing sweep executat");
            }
        }
    });

    let addr = format!("0.0.0.0:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("No s'ha pogut obrir el port de bitxu-backup-service");
    tracing::info!("bitxu-backup-service escoltant a {addr}");
    axum::serve(listener, build_router(state))
        .await
        .expect("Error al servidor bitxu-backup-service");
}
