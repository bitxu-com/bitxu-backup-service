use crate::plans::{ALLOWED_HETZNER_BOX_TYPES, ALLOWED_HETZNER_LOCATIONS};
use axum::body::Bytes;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

pub const DEFAULT_HETZNER_API_URL: &str = "https://api.hetzner.com/v1";
pub const DEFAULT_HETZNER_LOCATION: &str = "fsn1";
pub const DEFAULT_WEBDAV_SCHEME: &str = "https";

#[derive(Debug, Clone)]
pub struct HetznerStorageBoxApiConfig {
    pub api_base_url: String,
    pub api_token: String,
    pub default_location: String,
    pub webdav_scheme: String,
    pub auto_delete_on_cancel: bool,
}

impl HetznerStorageBoxApiConfig {
    pub fn from_env() -> Option<Self> {
        let api_token = std::env::var("BITXU_HETZNER_API_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let api_base_url = std::env::var("BITXU_HETZNER_API_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_HETZNER_API_URL.to_string());
        let default_location = std::env::var("BITXU_HETZNER_LOCATION")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| ALLOWED_HETZNER_LOCATIONS.contains(&s.as_str()))
            .unwrap_or_else(|| DEFAULT_HETZNER_LOCATION.to_string());
        let webdav_scheme = std::env::var("BITXU_HETZNER_WEBDAV_SCHEME")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s == "http" || s == "https")
            .unwrap_or_else(|| DEFAULT_WEBDAV_SCHEME.to_string());
        // Zero-Risk default: automatically delete the Storage Box when subscription is canceled or expires unpaid.
        let auto_delete_on_cancel = std::env::var("BITXU_HETZNER_AUTO_DELETE_ON_CANCEL")
            .map(|v| !(v == "0" || v.eq_ignore_ascii_case("false")))
            .unwrap_or(true);
        Some(Self {
            api_base_url,
            api_token,
            default_location,
            webdav_scheme,
            auto_delete_on_cancel,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionedStorageBox {
    pub id: u64,
    pub name: String,
    pub storage_box_type: String,
    pub location: String,
    pub server: String,
    pub username: String,
    pub password: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct HetznerStorageBoxClient {
    pub cfg: HetznerStorageBoxApiConfig,
    http: reqwest::Client,
    created_dirs: Arc<RwLock<HashSet<String>>>,
}

pub fn validate_location(loc: Option<&str>, fallback: &str) -> Result<String, String> {
    match loc.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        None => Ok(fallback.to_string()),
        Some(l) if ALLOWED_HETZNER_LOCATIONS.contains(&l.as_str()) => Ok(l),
        Some(other) => Err(format!(
            "Ubicació Hetzner no suportada '{other}'. Només disponibles: {}",
            ALLOWED_HETZNER_LOCATIONS.join(", ")
        )),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(bytes) {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn encode_path_segments(path: &str) -> String {
    let mut out = String::new();
    for b in path.trim_start_matches('/').bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if safe {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn sanitize_box_name(instance_id: &str) -> String {
    let mut slug = String::new();
    for c in instance_id.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        format!("bitxu-{}", &Uuid::new_v4().simple().to_string()[..12])
    } else {
        format!("bitxu-{trimmed}")
    }
}

/// Generates a 40-char password guaranteed to satisfy Hetzner's complexity rules
/// (12–128 chars, uppercase, lowercase, digits, and special characters).
pub fn generate_compliant_password() -> String {
    format!("Bx!9{}aZ#", Uuid::new_v4().simple())
}

/// Extracts progressive parent directory paths for WebDAV MKCOL before uploading `key`.
/// Example: `"a/b/c.bin"` -> `["a", "a/b"]`.
pub fn parent_dir_prefixes(key: &str) -> Vec<String> {
    let clean = key.trim_start_matches('/');
    let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 1 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(parts.len() - 1);
    let mut acc = String::new();
    for seg in &parts[..parts.len() - 1] {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        out.push(acc.clone());
    }
    out
}

impl HetznerStorageBoxClient {
    pub fn new(cfg: HetznerStorageBoxApiConfig, http: reqwest::Client) -> Self {
        Self {
            cfg,
            http,
            created_dirs: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    pub fn webdav_url(&self, sb: &ProvisionedStorageBox, rel_path: &str) -> String {
        let server = sb.server.trim().trim_end_matches('/');
        let encoded = encode_path_segments(rel_path);
        format!("{}://{}/{}", self.cfg.webdav_scheme, server, encoded)
    }

    fn api_url(&self, path: &str) -> String {
        format!(
            "{}/{}",
            self.cfg.api_base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }

    pub async fn create_box(
        &self,
        instance_id: &str,
        box_type: &str,
        location_override: Option<&str>,
    ) -> Result<ProvisionedStorageBox, String> {
        if !ALLOWED_HETZNER_BOX_TYPES.contains(&box_type) {
            return Err(format!(
                "Tipus de Storage Box no suportat '{box_type}'. Només: {}",
                ALLOWED_HETZNER_BOX_TYPES.join(", ")
            ));
        }
        let target_location = validate_location(location_override, &self.cfg.default_location)?;
        let url = self.api_url("/storage_boxes");
        let name = sanitize_box_name(instance_id);
        let password = generate_compliant_password();
        let payload = json!({
            "name": name,
            "storage_box_type": box_type,
            "location": target_location,
            "password": password,
            "access_settings": {
                "webdav_enabled": true,
                "ssh_enabled": true,
                "samba_enabled": false,
                "zfs_enabled": true,
                "reachable_externally": true
            },
            "labels": {
                "bitxu_instance": instance_id,
                "service_role": "backup_only",
                "managed_by": "bitxu-backup-service"
            }
        });

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.cfg.api_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("Error creant Storage Box Hetzner: {e}"))?;

        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            return Err(format!("Hetzner POST /storage_boxes HTTP {st}: {text}"));
        }

        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("Resposta JSON invàlida de Hetzner /storage_boxes: {e}"))?;
        let sb = val.get("storage_box").unwrap_or(&val);
        let id = sb
            .get("id")
            .and_then(Value::as_u64)
            .ok_or_else(|| "Falta camp 'storage_box.id' a la resposta d'Hetzner".to_string())?;
        let server = sb
            .get("server")
            .and_then(Value::as_str)
            .ok_or_else(|| "Falta camp 'storage_box.server' a la resposta d'Hetzner".to_string())?
            .to_string();
        let username = sb
            .get("username")
            .and_then(Value::as_str)
            .ok_or_else(|| "Falta camp 'storage_box.username' a la resposta d'Hetzner".to_string())?
            .to_string();
        let location = sb
            .get("location")
            .and_then(|v| v.as_str().or_else(|| v.get("name").and_then(Value::as_str)))
            .unwrap_or(&target_location)
            .to_string();
        let status = sb
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("active")
            .to_string();
        let returned_type = sb
            .get("storage_box_type")
            .and_then(|v| v.as_str().or_else(|| v.get("name").and_then(Value::as_str)))
            .unwrap_or(box_type)
            .to_string();

        Ok(ProvisionedStorageBox {
            id,
            name: sb
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&name)
                .to_string(),
            storage_box_type: returned_type,
            location,
            server,
            username,
            password,
            status,
        })
    }

    pub async fn get_box(&self, box_id: u64) -> Result<Value, String> {
        let url = self.api_url(&format!("/storage_boxes/{box_id}"));
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.cfg.api_token)
            .send()
            .await
            .map_err(|e| format!("Error consultant Storage Box {box_id}: {e}"))?;
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            return Err(format!("Hetzner GET /storage_boxes/{box_id} HTTP {st}: {text}"));
        }
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("JSON invàlid de Hetzner GET /storage_boxes/{box_id}: {e}"))?;
        Ok(val.get("storage_box").cloned().unwrap_or(val))
    }

    pub async fn change_box_type(&self, box_id: u64, new_type: &str) -> Result<(), String> {
        if !ALLOWED_HETZNER_BOX_TYPES.contains(&new_type) {
            return Err(format!(
                "Tipus de Storage Box no suportat '{new_type}'. Només: {}",
                ALLOWED_HETZNER_BOX_TYPES.join(", ")
            ));
        }
        let url = self.api_url(&format!("/storage_boxes/{box_id}/actions/change_type"));
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.cfg.api_token)
            .json(&json!({ "storage_box_type": new_type }))
            .send()
            .await
            .map_err(|e| format!("Error redimensionant Storage Box {box_id}: {e}"))?;
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!("Hetzner change_type ({box_id} -> {new_type}) HTTP {st}: {txt}"));
        }
        Ok(())
    }

    pub async fn delete_box(&self, box_id: u64) -> Result<(), String> {
        let url = self.api_url(&format!("/storage_boxes/{box_id}"));
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&self.cfg.api_token)
            .send()
            .await
            .map_err(|e| format!("Error eliminant Storage Box {box_id}: {e}"))?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        Err(format!("Hetzner DELETE /storage_boxes/{box_id} HTTP {st}: {txt}"))
    }

    pub async fn list_snapshots(&self, box_id: u64) -> Result<Vec<Value>, String> {
        let url = self.api_url(&format!("/storage_boxes/{box_id}/snapshots"));
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.cfg.api_token)
            .send()
            .await
            .map_err(|e| format!("Error llistant snapshots de Storage Box {box_id}: {e}"))?;
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            return Err(format!("Hetzner GET /storage_boxes/{box_id}/snapshots HTTP {st}: {text}"));
        }
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("JSON invàlid llistant snapshots Hetzner: {e}"))?;
        Ok(val
            .get("snapshots")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }

    pub async fn create_snapshot(
        &self,
        box_id: u64,
        description: Option<&str>,
    ) -> Result<Value, String> {
        let url = self.api_url(&format!("/storage_boxes/{box_id}/snapshots"));
        let payload = match description.map(str::trim).filter(|s| !s.is_empty()) {
            Some(d) => json!({ "description": d }),
            None => json!({}),
        };
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.cfg.api_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("Error creant snapshot a Storage Box {box_id}: {e}"))?;
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            return Err(format!("Hetzner POST /storage_boxes/{box_id}/snapshots HTTP {st}: {text}"));
        }
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("JSON invàlid creant snapshot Hetzner: {e}"))?;
        Ok(val.get("snapshot").cloned().unwrap_or(val))
    }

    pub async fn delete_snapshot(&self, box_id: u64, snapshot_id: u64) -> Result<(), String> {
        let url = self.api_url(&format!("/storage_boxes/{box_id}/snapshots/{snapshot_id}"));
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&self.cfg.api_token)
            .send()
            .await
            .map_err(|e| format!("Error eliminant snapshot {snapshot_id} de Storage Box {box_id}: {e}"))?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        Err(format!(
            "Hetzner DELETE /storage_boxes/{box_id}/snapshots/{snapshot_id} HTTP {st}: {txt}"
        ))
    }

    pub async fn list_storage_box_types(&self) -> Result<Vec<Value>, String> {
        let url = self.api_url("/storage_box_types");
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.cfg.api_token)
            .send()
            .await
            .map_err(|e| format!("Error consultant /storage_box_types a Hetzner: {e}"))?;
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            return Err(format!("Hetzner GET /storage_box_types HTTP {st}: {text}"));
        }
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("JSON invàlid de Hetzner /storage_box_types: {e}"))?;
        let all = val
            .get("storage_box_types")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(all
            .into_iter()
            .filter(|t| {
                t.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| ALLOWED_HETZNER_BOX_TYPES.contains(&n.to_ascii_lowercase().as_str()))
            })
            .collect())
    }

    pub async fn list_locations(&self) -> Result<Vec<Value>, String> {
        let url = self.api_url("/locations");
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.cfg.api_token)
            .send()
            .await
            .map_err(|e| format!("Error consultant /locations a Hetzner: {e}"))?;
        let st = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !st.is_success() {
            return Err(format!("Hetzner GET /locations HTTP {st}: {text}"));
        }
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("JSON invàlid de Hetzner /locations: {e}"))?;
        let all = val
            .get("locations")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(all
            .into_iter()
            .filter(|l| {
                l.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| ALLOWED_HETZNER_LOCATIONS.contains(&n.to_ascii_lowercase().as_str()))
            })
            .collect())
    }

    pub async fn ensure_parent_dirs(
        &self,
        sb: &ProvisionedStorageBox,
        key: &str,
    ) -> Result<(), String> {
        let mkcol = Method::from_bytes(b"MKCOL").expect("MKCOL is a valid HTTP method");
        for dir in parent_dir_prefixes(key) {
            let cache_key = format!("{}:{dir}", sb.id);
            if self.created_dirs.read().await.contains(&cache_key) {
                continue;
            }
            let url = format!("{}/", self.webdav_url(sb, &dir));
            let resp = self
                .http
                .request(mkcol.clone(), &url)
                .basic_auth(&sb.username, Some(&sb.password))
                .send()
                .await
                .map_err(|e| format!("Error WebDAV MKCOL '{dir}': {e}"))?;
            let st = resp.status();
            if st.is_success() || st == reqwest::StatusCode::METHOD_NOT_ALLOWED {
                self.created_dirs.write().await.insert(cache_key);
                continue;
            }
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!("WebDAV MKCOL '{dir}' HTTP {st}: {txt}"));
        }
        Ok(())
    }

    pub async fn webdav_put(
        &self,
        sb: &ProvisionedStorageBox,
        key: &str,
        body: Bytes,
    ) -> Result<String, String> {
        self.ensure_parent_dirs(sb, key).await?;
        let etag = sha256_hex(&body);
        let url = self.webdav_url(sb, key);
        let resp = self
            .http
            .put(&url)
            .basic_auth(&sb.username, Some(&sb.password))
            .header("Content-Type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("Error WebDAV PUT '{key}': {e}"))?;
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!("WebDAV PUT '{key}' HTTP {st}: {txt}"));
        }
        Ok(etag)
    }

    pub async fn webdav_get(
        &self,
        sb: &ProvisionedStorageBox,
        key: &str,
    ) -> Result<Option<Bytes>, String> {
        let url = self.webdav_url(sb, key);
        let resp = self
            .http
            .get(&url)
            .basic_auth(&sb.username, Some(&sb.password))
            .send()
            .await
            .map_err(|e| format!("Error WebDAV GET '{key}': {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!("WebDAV GET '{key}' HTTP {st}: {txt}"));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Error llegint cos WebDAV '{key}': {e}"))?;
        Ok(Some(bytes))
    }

    pub async fn webdav_delete(&self, sb: &ProvisionedStorageBox, key: &str) -> Result<(), String> {
        let url = self.webdav_url(sb, key);
        let resp = self
            .http
            .delete(&url)
            .basic_auth(&sb.username, Some(&sb.password))
            .send()
            .await
            .map_err(|e| format!("Error WebDAV DELETE '{key}': {e}"))?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        Err(format!("WebDAV DELETE '{key}' HTTP {st}: {txt}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_hetzner_compliant_password() {
        let p = generate_compliant_password();
        assert!((12..=128).contains(&p.len()));
        assert!(p.chars().any(|c| c.is_ascii_uppercase()));
        assert!(p.chars().any(|c| c.is_ascii_lowercase()));
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()));
    }

    #[test]
    fn extracts_parent_dir_prefixes_and_builds_webdav_url() {
        assert_eq!(parent_dir_prefixes("file.bin"), Vec::<String>::new());
        assert_eq!(
            parent_dir_prefixes("/apps/notes/context/snap1.bitxubak"),
            vec![
                "apps".to_string(),
                "apps/notes".to_string(),
                "apps/notes/context".to_string()
            ]
        );

        let cfg = HetznerStorageBoxApiConfig {
            api_base_url: "https://api.hetzner.com/v1".into(),
            api_token: "tok".into(),
            default_location: "fsn1".into(),
            webdav_scheme: "https".into(),
            auto_delete_on_cancel: true,
        };
        let client = HetznerStorageBoxClient::new(cfg, reqwest::Client::new());
        let sb = ProvisionedStorageBox {
            id: 42,
            name: "bitxu-test".into(),
            storage_box_type: "bx21".into(),
            location: "fsn1".into(),
            server: "u12345.your-storagebox.de".into(),
            username: "u12345".into(),
            password: "pw".into(),
            status: "active".into(),
        };
        assert_eq!(
            client.webdav_url(&sb, "/docs/my file.txt"),
            "https://u12345.your-storagebox.de/docs/my%20file.txt"
        );
    }

    #[test]
    fn validates_only_real_eu_hetzner_locations() {
        assert_eq!(validate_location(None, "fsn1").unwrap(), "fsn1");
        assert_eq!(validate_location(Some("HEL1"), "fsn1").unwrap(), "hel1");
        assert!(validate_location(Some("us-east"), "fsn1").is_err());
    }
}
