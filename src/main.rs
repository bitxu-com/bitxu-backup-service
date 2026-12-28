use bitxu_backup_service::hetzner_s3::HetznerS3Config;
use bitxu_backup_service::hetzner_storage_box::HetznerStorageBoxApiConfig;
use bitxu_backup_service::{build_router, BackupServiceConfig, BackupServiceState};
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
    let cors_origin = env::var("BITXU_CORS_ORIGIN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some("https://bitxu.com".into()));

    if let Some(ref sb) = hetzner_storage_box {
        tracing::info!(
            "Mode risc zero actiu: Hetzner Storage Box API (ubicació={}, auto_delete_on_cancel={})",
            sb.default_location,
            sb.auto_delete_on_cancel
        );
    }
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
    };

    let state = BackupServiceState::load_or_init(cfg)
        .await
        .expect("No s'ha pogut inicialitzar bitxu-backup-service");

    let addr = format!("0.0.0.0:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("No s'ha pogut obrir el port de bitxu-backup-service");
    tracing::info!("bitxu-backup-service escoltant a {addr}");
    axum::serve(listener, build_router(state))
        .await
        .expect("Error al servidor bitxu-backup-service");
}
