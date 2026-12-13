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

    let cfg = BackupServiceConfig {
        data_dir,
        public_url,
        stripe_secret_key: env::var("STRIPE_SECRET_KEY").ok().filter(|s| !s.trim().is_empty()),
        stripe_webhook_secret: env::var("STRIPE_WEBHOOK_SECRET").ok().filter(|s| !s.trim().is_empty()),
        allow_test_quota_override: env::var("BITXU_ALLOW_TEST_QUOTA_OVERRIDE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false),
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
