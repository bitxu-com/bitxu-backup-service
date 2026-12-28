use axum::body::Bytes;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Arc;
use tokio::sync::RwLock;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_HETZNER_REGION: &str = "fsn1";
pub const DEFAULT_HETZNER_MASTER_BUCKET: &str = "bitxu-sovereign-vault";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HetznerBucketMode {
    SharedPrefix,
    PerTenantBucket,
}

impl HetznerBucketMode {
    pub fn from_env_str(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("per_tenant") | Some("per_tenant_bucket") => Self::PerTenantBucket,
            _ => Self::SharedPrefix,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::SharedPrefix => "shared_prefix",
            Self::PerTenantBucket => "per_tenant",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HetznerS3Config {
    pub endpoint: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    pub master_bucket: String,
    pub bucket_mode: HetznerBucketMode,
}

impl HetznerS3Config {
    pub fn default_endpoint(region: &str) -> String {
        format!("https://{region}.your-objectstorage.com")
    }

    pub fn from_env() -> Option<Self> {
        let access_key = std::env::var("BITXU_HETZNER_S3_ACCESS_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let secret_key = std::env::var("BITXU_HETZNER_S3_SECRET_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let region = std::env::var("BITXU_HETZNER_S3_REGION")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_HETZNER_REGION.to_string());
        let endpoint = std::env::var("BITXU_HETZNER_S3_ENDPOINT")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| Self::default_endpoint(&region));
        let master_bucket = std::env::var("BITXU_HETZNER_S3_BUCKET")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_HETZNER_MASTER_BUCKET.to_string());
        let bucket_mode = HetznerBucketMode::from_env_str(
            std::env::var("BITXU_HETZNER_S3_BUCKET_MODE").ok().as_deref(),
        );
        Some(Self {
            endpoint,
            region,
            access_key,
            secret_key,
            master_bucket,
            bucket_mode,
        })
    }
}

#[derive(Debug, Clone)]
pub struct SignedV4Headers {
    pub host: String,
    pub x_amz_date: String,
    pub x_amz_content_sha256: String,
    pub authorization: String,
}

#[derive(Debug, Clone)]
pub struct HetznerS3Client {
    pub cfg: HetznerS3Config,
    http: reqwest::Client,
    verified_buckets: Arc<RwLock<HashSet<String>>>,
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&Sha256::digest(data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn rfc3986_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if is_unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Parses `(host_header, raw_path)` from an HTTP(S) URL without query string or fragment.
fn parse_url_host_and_path(raw_url: &str) -> Result<(String, String), String> {
    let (scheme, rest) = if let Some(r) = raw_url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = raw_url.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(format!("Esquema URL invàlid per S3 SigV4: {raw_url}"));
    };

    let without_frag = rest.split('#').next().unwrap_or(rest);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let (authority, path) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, "/"),
    };
    if authority.is_empty() {
        return Err(format!("Host buit a URL S3: {raw_url}"));
    }

    let host_header = if let Some((h, p)) = authority.rsplit_once(':') {
        let is_ipv6_bracketed = authority.starts_with('[') && authority.ends_with(']');
        if is_ipv6_bracketed {
            authority.to_string()
        } else if (scheme == "https" && p == "443") || (scheme == "http" && p == "80") {
            h.to_string()
        } else {
            format!("{h}:{p}")
        }
    } else {
        authority.to_string()
    };

    let norm_path = if path.is_empty() { "/" } else { path };
    Ok((host_header, norm_path.to_string()))
}

pub fn sign_v4_headers(
    method: &str,
    url_without_query: &str,
    query_params: &[(&str, &str)],
    payload_sha256: &str,
    region: &str,
    access_key: &str,
    secret_key: &str,
    now: DateTime<Utc>,
) -> Result<SignedV4Headers, String> {
    let (host, raw_path) = parse_url_host_and_path(url_without_query)?;
    let canonical_uri = rfc3986_encode(&raw_path, false);

    let mut enc_params: Vec<(String, String)> = query_params
        .iter()
        .map(|(k, v)| (rfc3986_encode(k, true), rfc3986_encode(v, true)))
        .collect();
    enc_params.sort();
    let canonical_query = enc_params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_sha256}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_sha256
    );
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = to_hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    Ok(SignedV4Headers {
        host,
        x_amz_date: amz_date,
        x_amz_content_sha256: payload_sha256.to_string(),
        authorization,
    })
}

fn build_query_string(query_params: &[(&str, &str)]) -> String {
    if query_params.is_empty() {
        return String::new();
    }
    let mut enc_params: Vec<(String, String)> = query_params
        .iter()
        .map(|(k, v)| (rfc3986_encode(k, true), rfc3986_encode(v, true)))
        .collect();
    enc_params.sort();
    enc_params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Lightweight parser for `<Key>...</Key>` elements in S3 `ListBucketResult` XML.
pub fn parse_list_bucket_xml_keys(xml: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Key>") {
        let after = &rest[start + 5..];
        let Some(end) = after.find("</Key>") else {
            break;
        };
        let raw_key = &after[..end];
        let unescaped = raw_key
            .replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'");
        keys.push(unescaped);
        rest = &after[end + 6..];
    }
    keys
}

impl HetznerS3Client {
    pub fn new(cfg: HetznerS3Config, http: reqwest::Client) -> Self {
        Self {
            cfg,
            http,
            verified_buckets: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    pub fn resolve_target(&self, tenant_bucket: &str, object_key: &str) -> (String, String) {
        let clean_key = object_key.trim_start_matches('/');
        match self.cfg.bucket_mode {
            HetznerBucketMode::SharedPrefix => (
                self.cfg.master_bucket.clone(),
                format!("tenants/{tenant_bucket}/{clean_key}"),
            ),
            HetznerBucketMode::PerTenantBucket => (tenant_bucket.to_string(), clean_key.to_string()),
        }
    }

    fn bucket_url(&self, bucket: &str) -> String {
        format!("{}/{}", self.cfg.endpoint.trim_end_matches('/'), bucket)
    }

    fn object_url(&self, bucket: &str, key: &str) -> String {
        let encoded_key = rfc3986_encode(key.trim_start_matches('/'), false);
        format!("{}/{}/{}", self.cfg.endpoint.trim_end_matches('/'), bucket, encoded_key)
    }

    fn apply_signed_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        method: &str,
        url_no_query: &str,
        query: &[(&str, &str)],
        payload_hash: &str,
    ) -> Result<reqwest::RequestBuilder, String> {
        let signed = sign_v4_headers(
            method,
            url_no_query,
            query,
            payload_hash,
            &self.cfg.region,
            &self.cfg.access_key,
            &self.cfg.secret_key,
            Utc::now(),
        )?;
        req = req
            .header("Host", signed.host)
            .header("x-amz-date", signed.x_amz_date)
            .header("x-amz-content-sha256", signed.x_amz_content_sha256)
            .header("Authorization", signed.authorization);
        Ok(req)
    }

    /// Checks whether `bucket` exists via signed `HEAD`, creating it via signed `PUT` if 404.
    /// Returns `Ok(true)` if newly created, `Ok(false)` if it already existed.
    pub async fn ensure_bucket(&self, bucket: &str) -> Result<bool, String> {
        if self.verified_buckets.read().await.contains(bucket) {
            return Ok(false);
        }

        let url = self.bucket_url(bucket);
        let empty_hash = sha256_hex(b"");

        let head_req = self.apply_signed_headers(self.http.head(&url), "HEAD", &url, &[], &empty_hash)?;
        let head_resp = head_req
            .send()
            .await
            .map_err(|e| format!("Error consultant bucket Hetzner '{bucket}': {e}"))?;

        if head_resp.status().is_success() {
            self.verified_buckets.write().await.insert(bucket.to_string());
            return Ok(false);
        }
        if head_resp.status() != reqwest::StatusCode::NOT_FOUND {
            let st = head_resp.status();
            let txt = head_resp.text().await.unwrap_or_default();
            return Err(format!("Hetzner HEAD bucket '{bucket}' HTTP {st}: {txt}"));
        }

        let put_req = self
            .apply_signed_headers(self.http.put(&url), "PUT", &url, &[], &empty_hash)?
            .body(Vec::<u8>::new());
        let put_resp = put_req
            .send()
            .await
            .map_err(|e| format!("Error creant bucket Hetzner '{bucket}': {e}"))?;

        let st = put_resp.status();
        if st.is_success() || st == reqwest::StatusCode::CONFLICT {
            self.verified_buckets.write().await.insert(bucket.to_string());
            return Ok(st.is_success());
        }
        let txt = put_resp.text().await.unwrap_or_default();
        Err(format!("Hetzner PUT bucket '{bucket}' HTTP {st}: {txt}"))
    }

    pub async fn ensure_tenant_storage(&self, tenant_bucket: &str) -> Result<(), String> {
        match self.cfg.bucket_mode {
            HetznerBucketMode::SharedPrefix => {
                self.ensure_bucket(&self.cfg.master_bucket).await?;
            }
            HetznerBucketMode::PerTenantBucket => {
                self.ensure_bucket(tenant_bucket).await?;
            }
        }
        Ok(())
    }

    pub async fn put_object(
        &self,
        tenant_bucket: &str,
        key: &str,
        body: Bytes,
        content_type: &str,
    ) -> Result<String, String> {
        self.ensure_tenant_storage(tenant_bucket).await?;
        let (bucket, resolved_key) = self.resolve_target(tenant_bucket, key);
        let url = self.object_url(&bucket, &resolved_key);
        let payload_hash = sha256_hex(&body);
        let req = self
            .apply_signed_headers(self.http.put(&url), "PUT", &url, &[], &payload_hash)?
            .header("Content-Type", content_type)
            .body(body);
        let resp = req
            .send()
            .await
            .map_err(|e| format!("Error pujant objecte a Hetzner S3: {e}"))?;
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!("Hetzner PUT objecte HTTP {st}: {txt}"));
        }
        Ok(payload_hash)
    }

    pub async fn get_object(&self, tenant_bucket: &str, key: &str) -> Result<Option<Bytes>, String> {
        let (bucket, resolved_key) = self.resolve_target(tenant_bucket, key);
        let url = self.object_url(&bucket, &resolved_key);
        let empty_hash = sha256_hex(b"");
        let req = self.apply_signed_headers(self.http.get(&url), "GET", &url, &[], &empty_hash)?;
        let resp = req
            .send()
            .await
            .map_err(|e| format!("Error llegint objecte de Hetzner S3: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!("Hetzner GET objecte HTTP {st}: {txt}"));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("Error llegint cos de Hetzner S3: {e}"))?;
        Ok(Some(bytes))
    }

    pub async fn head_object(&self, tenant_bucket: &str, key: &str) -> Result<Option<u64>, String> {
        let (bucket, resolved_key) = self.resolve_target(tenant_bucket, key);
        let url = self.object_url(&bucket, &resolved_key);
        let empty_hash = sha256_hex(b"");
        let req = self.apply_signed_headers(self.http.head(&url), "HEAD", &url, &[], &empty_hash)?;
        let resp = req
            .send()
            .await
            .map_err(|e| format!("Error consultant objecte de Hetzner S3: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let st = resp.status();
            return Err(format!("Hetzner HEAD objecte HTTP {st}"));
        }
        let len = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(Some(len))
    }

    pub async fn delete_object(&self, tenant_bucket: &str, key: &str) -> Result<(), String> {
        let (bucket, resolved_key) = self.resolve_target(tenant_bucket, key);
        let url = self.object_url(&bucket, &resolved_key);
        let empty_hash = sha256_hex(b"");
        let req =
            self.apply_signed_headers(self.http.delete(&url), "DELETE", &url, &[], &empty_hash)?;
        let resp = req
            .send()
            .await
            .map_err(|e| format!("Error eliminant objecte a Hetzner S3: {e}"))?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        let st = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        Err(format!("Hetzner DELETE objecte HTTP {st}: {txt}"))
    }

    pub async fn list_objects_v2(
        &self,
        tenant_bucket: &str,
        prefix: &str,
    ) -> Result<Vec<String>, String> {
        self.ensure_tenant_storage(tenant_bucket).await?;
        let (bucket, resolved_prefix) = self.resolve_target(tenant_bucket, prefix);
        let url_no_query = self.bucket_url(&bucket);
        let query = [("list-type", "2"), ("prefix", resolved_prefix.as_str())];
        let full_url = format!("{url_no_query}?{}", build_query_string(&query));
        let empty_hash = sha256_hex(b"");
        let req = self.apply_signed_headers(
            self.http.get(&full_url),
            "GET",
            &url_no_query,
            &query,
            &empty_hash,
        )?;
        let resp = req
            .send()
            .await
            .map_err(|e| format!("Error llistant objectes a Hetzner S3: {e}"))?;
        if !resp.status().is_success() {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!("Hetzner LIST objectes HTTP {st}: {txt}"));
        }
        let xml = resp
            .text()
            .await
            .map_err(|e| format!("Error llegint resposta XML de Hetzner S3: {e}"))?;
        let keys = parse_list_bucket_xml_keys(&xml);
        if self.cfg.bucket_mode == HetznerBucketMode::SharedPrefix {
            let strip = format!("tenants/{tenant_bucket}/");
            Ok(keys
                .into_iter()
                .map(|k| k.strip_prefix(&strip).unwrap_or(&k).to_string())
                .collect())
        } else {
            Ok(keys)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn canonical_uri_and_query_encoding_match_sigv4_rules() {
        assert_eq!(rfc3986_encode("/bucket/a b/c~d-1_2.bak", false), "/bucket/a%20b/c~d-1_2.bak");
        assert_eq!(rfc3986_encode("a/b c", true), "a%2Fb%20c");
        assert_eq!(
            build_query_string(&[("prefix", "tenants/a b/"), ("list-type", "2")]),
            "list-type=2&prefix=tenants%2Fa%20b%2F"
        );
    }

    #[test]
    fn sigv4_signature_is_deterministic_and_handles_ports() {
        let ts = Utc.with_ymd_and_hms(2026, 12, 27, 12, 0, 0).unwrap();
        let h1 = sign_v4_headers(
            "PUT",
            "https://fsn1.your-objectstorage.com/bitxu-sovereign-vault/tenants/u1/test.bitxubak",
            &[],
            &sha256_hex(b"hello"),
            "fsn1",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            ts,
        )
        .unwrap();
        let h2 = sign_v4_headers(
            "PUT",
            "https://fsn1.your-objectstorage.com:443/bitxu-sovereign-vault/tenants/u1/test.bitxubak",
            &[],
            &sha256_hex(b"hello"),
            "fsn1",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            ts,
        )
        .unwrap();
        assert_eq!(h1.host, "fsn1.your-objectstorage.com");
        assert_eq!(h1.authorization, h2.authorization);
        assert!(h1
            .authorization
            .starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261227/fsn1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));

        let local = sign_v4_headers(
            "GET",
            "http://127.0.0.1:9000/bitxu-sovereign-vault",
            &[("list-type", "2"), ("prefix", "tenants/u1/")],
            &sha256_hex(b""),
            "fsn1",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
            ts,
        )
        .unwrap();
        assert_eq!(local.host, "127.0.0.1:9000");
        assert!(local.authorization.contains("Signature="));
    }

    #[test]
    fn resolve_target_supports_shared_prefix_and_per_tenant_modes() {
        let base_cfg = HetznerS3Config {
            endpoint: "https://fsn1.your-objectstorage.com".into(),
            region: "fsn1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            master_bucket: "bitxu-sovereign-vault".into(),
            bucket_mode: HetznerBucketMode::SharedPrefix,
        };
        let shared = HetznerS3Client::new(base_cfg.clone(), reqwest::Client::new());
        assert_eq!(
            shared.resolve_target("bitxu-alice", "/docs/context.json"),
            (
                "bitxu-sovereign-vault".into(),
                "tenants/bitxu-alice/docs/context.json".into()
            )
        );

        let mut pt_cfg = base_cfg;
        pt_cfg.bucket_mode = HetznerBucketMode::PerTenantBucket;
        let per_tenant = HetznerS3Client::new(pt_cfg, reqwest::Client::new());
        assert_eq!(
            per_tenant.resolve_target("bitxu-alice", "/docs/context.json"),
            ("bitxu-alice".into(), "docs/context.json".into())
        );
    }

    #[test]
    fn xml_list_parser_extracts_unescaped_keys() {
        let xml = r#"<?xml version="1.0"?><ListBucketResult><Contents><Key>tenants/u1/a&amp;b.bak</Key></Contents><Contents><Key>tenants/u1/c.bak</Key></Contents></ListBucketResult>"#;
        assert_eq!(
            parse_list_bucket_xml_keys(xml),
            vec!["tenants/u1/a&b.bak".to_string(), "tenants/u1/c.bak".to_string()]
        );
    }
}
