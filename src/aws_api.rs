use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::aws_time::sigv4_timestamps_now;
use crate::xml_parsing::{child_tag_texts, first_child_tag_text, first_tag_text};
use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::{Client, Method, StatusCode};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::time::{sleep, Duration};
use tracing::info;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const CLOUDFRONT_API_VERSION: &str = "2020-05-31";

#[derive(Clone)]
struct AwsCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

pub struct AwsApi {
    client: Client,
    creds: AwsCredentials,
    s3_region: String,
    sign_payload: bool,
}

impl AwsApi {
    pub fn from_env(sign_payload: bool) -> Result<Self> {
        let access_key_id = std::env::var("AWS_ACCESS_KEY_ID")
            .context("missing AWS_ACCESS_KEY_ID for native AWS API calls")?;
        let secret_access_key = std::env::var("AWS_SECRET_ACCESS_KEY")
            .context("missing AWS_SECRET_ACCESS_KEY for native AWS API calls")?;
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok();
        let s3_region = std::env::var("AWS_REGION")
            .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|_| "us-east-1".to_string());

        Ok(Self {
            client: Client::new(),
            creds: AwsCredentials {
                access_key_id,
                secret_access_key,
                session_token,
            },
            s3_region,
            sign_payload,
        })
    }

    pub async fn delete_prefix_from_uri(&self, s3_uri: &str) -> Result<()> {
        let (bucket, prefix) = parse_s3_uri(s3_uri)?;
        let keys = self.list_object_keys(&bucket, &prefix).await?;
        for key in keys {
            self.delete_object(&bucket, &key).await?;
        }
        Ok(())
    }

    pub async fn bucket_has_owner_tag(&self, bucket_name: &str, key_prefix: &str) -> bool {
        let tag_prefix = if key_prefix.is_empty() {
            "aws-cdk:cr-owned".to_string()
        } else {
            format!("aws-cdk:cr-owned:{key_prefix}")
        };

        let response = match self
            .s3_request(
                Method::GET,
                bucket_name,
                None,
                vec![("tagging".to_string(), String::new())],
                Vec::new(),
                Vec::new(),
            )
            .await
        {
            Ok(resp) => resp,
            Err(_) => {
                info!("| error getting tags from bucket");
                return false;
            }
        };

        if response.status() == StatusCode::NOT_FOUND {
            return false;
        }
        if !response.status().is_success() {
            info!("| error getting tags from bucket");
            return false;
        }

        let body = match response.text().await {
            Ok(text) => text,
            Err(_) => return false,
        };

        child_tag_texts(&body, "Tag", "Key")
            .iter()
            .any(|key| key.starts_with(&tag_prefix))
    }

    pub async fn download_s3_uri_to_file(&self, s3_uri: &str, output: &Path) -> Result<()> {
        let (bucket, key) = parse_s3_uri(s3_uri)?;
        let bytes = self.get_object(&bucket, &key).await?;
        if let Some(parent) = output.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(output, bytes)?;
        Ok(())
    }

    pub async fn download_s3_uri_to_dir(&self, s3_uri: &str, output_dir: &Path) -> Result<PathBuf> {
        let (_, key) = parse_s3_uri(s3_uri)?;
        let file_name = Path::new(&key)
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| anyhow!("unable to infer file name from source key '{key}'"))?;
        let destination = output_dir.join(file_name);
        self.download_s3_uri_to_file(s3_uri, &destination).await?;
        Ok(destination)
    }

    pub async fn sync_directory_to_s3_uri(
        &self,
        source_dir: &Path,
        s3_dest_uri: &str,
        prune: bool,
        exclude: &[String],
        include: &[String],
        user_metadata: &HashMap<String, Value>,
        system_metadata: &HashMap<String, Value>,
    ) -> Result<()> {
        let (bucket, prefix) = parse_s3_uri(s3_dest_uri)?;
        let mut files = Vec::new();
        collect_files(source_dir, source_dir, &mut files)?;
        files.sort_by(|a, b| a.0.cmp(&b.0));

        let metadata_headers = build_metadata_headers(user_metadata, system_metadata);
        let mut uploaded = HashSet::new();

        for (relative, path) in files {
            if !should_sync_path(&relative, exclude, include) {
                continue;
            }
            let bytes = fs::read(&path)
                .with_context(|| format!("unable to read source file '{}'", path.display()))?;
            let key = join_s3_key(&prefix, &relative);
            self.put_object(&bucket, &key, bytes, metadata_headers.clone())
                .await?;
            uploaded.insert(key);
        }

        if prune {
            let existing = self.list_object_keys(&bucket, &prefix).await?;
            for key in existing {
                if !is_key_in_filter_scope(&key, &prefix, exclude, include) {
                    continue;
                }
                if uploaded.contains(&key) {
                    continue;
                }
                self.delete_object(&bucket, &key).await?;
            }
        }

        Ok(())
    }

    pub async fn create_cloudfront_invalidation(
        &self,
        distribution_id: &str,
        paths: &[String],
    ) -> Result<String> {
        let mut body = String::new();
        body.push_str(&format!(
            "<InvalidationBatch xmlns=\"http://cloudfront.amazonaws.com/doc/{CLOUDFRONT_API_VERSION}/\">"
        ));
        body.push_str("<Paths>");
        body.push_str(&format!("<Quantity>{}</Quantity>", paths.len()));
        body.push_str("<Items>");
        for path in paths {
            body.push_str("<Path>");
            body.push_str(&xml_escape(path));
            body.push_str("</Path>");
        }
        body.push_str("</Items>");
        body.push_str("</Paths>");
        body.push_str("<CallerReference>");
        body.push_str(&Uuid::new_v4().to_string());
        body.push_str("</CallerReference>");
        body.push_str("</InvalidationBatch>");

        let request_path = format!(
            "/{CLOUDFRONT_API_VERSION}/distribution/{}/invalidation",
            encode_path_segment(distribution_id)
        );
        let response = self
            .signed_request(
                Method::POST,
                "cloudfront",
                "us-east-1",
                "cloudfront.amazonaws.com",
                &request_path,
                Vec::new(),
                vec![("content-type".to_string(), "application/xml".to_string())],
                body.into_bytes(),
                false,
            )
            .await?;
        let status = response.status();
        let response_body = response.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!(
                "CloudFront create-invalidation failed: {} {}",
                status,
                response_body
            );
        }

        first_child_tag_text(&response_body, "Invalidation", "Id")
            .ok_or_else(|| anyhow!("missing invalidation id in create-invalidation response"))
    }

    pub async fn wait_for_cloudfront_invalidation(
        &self,
        distribution_id: &str,
        invalidation_id: &str,
    ) -> Result<()> {
        let request_path = format!(
            "/{CLOUDFRONT_API_VERSION}/distribution/{}/invalidation/{}",
            encode_path_segment(distribution_id),
            encode_path_segment(invalidation_id)
        );

        for _ in 0..60 {
            let response = self
                .signed_request(
                    Method::GET,
                    "cloudfront",
                    "us-east-1",
                    "cloudfront.amazonaws.com",
                    &request_path,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    false,
                )
                .await?;
            let status = response.status();
            let response_body = response.text().await.unwrap_or_default();
            if !status.is_success() {
                bail!(
                    "CloudFront get-invalidation failed: {} {}",
                    status,
                    response_body
                );
            }

            let status_text = first_child_tag_text(&response_body, "Invalidation", "Status")
                .ok_or_else(|| {
                    anyhow!("missing invalidation status in get-invalidation response")
                })?;
            if status_text.eq_ignore_ascii_case("completed") {
                return Ok(());
            }

            sleep(Duration::from_secs(5)).await;
        }

        bail!("timed out waiting for CloudFront invalidation completion")
    }

    async fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>> {
        let response = self
            .s3_request(
                Method::GET,
                bucket,
                Some(key),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("S3 get-object failed: {} {}", status, body);
        }
        let bytes = response.bytes().await?;
        Ok(bytes.to_vec())
    }

    async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        bytes: Vec<u8>,
        extra_headers: Vec<(String, String)>,
    ) -> Result<()> {
        let response = self
            .s3_request(
                Method::PUT,
                bucket,
                Some(key),
                Vec::new(),
                extra_headers,
                bytes,
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("S3 put-object failed: {} {}", status, body);
        }
        Ok(())
    }

    async fn delete_object(&self, bucket: &str, key: &str) -> Result<()> {
        let response = self
            .s3_request(
                Method::DELETE,
                bucket,
                Some(key),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("S3 delete-object failed: {} {}", status, body);
        }
        Ok(())
    }

    async fn list_object_keys(&self, bucket: &str, prefix: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let mut continuation_token: Option<String> = None;
        loop {
            let mut query = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), prefix.to_string()),
            ];
            if let Some(token) = &continuation_token {
                query.push(("continuation-token".to_string(), token.clone()));
            }

            let response = self
                .s3_request(Method::GET, bucket, None, query, Vec::new(), Vec::new())
                .await?;
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            if !status.is_success() {
                bail!("S3 list-objects failed: {} {}", status, body);
            }

            out.extend(child_tag_texts(&body, "Contents", "Key"));
            let is_truncated = first_tag_text(&body, "IsTruncated")
                .map(|value| value.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            if is_truncated {
                continuation_token = first_tag_text(&body, "NextContinuationToken");
                if continuation_token.is_none() {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(out)
    }

    async fn s3_request(
        &self,
        method: Method,
        bucket: &str,
        key: Option<&str>,
        query: Vec<(String, String)>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<reqwest::Response> {
        let host = format!("s3.{}.amazonaws.com", self.s3_region);
        let path = build_s3_path(bucket, key);
        self.signed_request(
            method,
            "s3",
            &self.s3_region,
            &host,
            &path,
            query,
            headers,
            body,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn signed_request(
        &self,
        method: Method,
        service: &str,
        region: &str,
        host: &str,
        canonical_uri: &str,
        query_params: Vec<(String, String)>,
        extra_headers: Vec<(String, String)>,
        body: Vec<u8>,
        allow_unsigned_payload: bool,
    ) -> Result<reqwest::Response> {
        let now = sigv4_timestamps_now()?;
        let amz_date = now.amz_date;
        let date_stamp = now.date_stamp;

        let payload_hash = if allow_unsigned_payload && !self.sign_payload {
            "UNSIGNED-PAYLOAD".to_string()
        } else if body.is_empty() {
            EMPTY_SHA256.to_string()
        } else {
            sha256_hex(&body)
        };

        let canonical_query = canonical_query_string(&query_params);

        let mut headers = BTreeMap::new();
        headers.insert("host".to_string(), host.to_string());
        headers.insert("x-amz-date".to_string(), amz_date.clone());
        headers.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
        if let Some(token) = &self.creds.session_token {
            headers.insert("x-amz-security-token".to_string(), token.clone());
        }
        for (key, value) in extra_headers {
            headers.insert(
                key.to_ascii_lowercase(),
                normalize_header_value(&value).to_string(),
            );
        }

        let canonical_headers = headers
            .iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect::<String>();
        let signed_headers = headers.keys().cloned().collect::<Vec<_>>().join(";");
        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.as_str(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash
        );

        let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date,
            credential_scope,
            sha256_hex(canonical_request.as_bytes())
        );

        let signing_key =
            derive_signing_key(&self.creds.secret_access_key, &date_stamp, region, service)?;
        let signature = hmac_sha256(&signing_key, &string_to_sign)?;
        let authorization_header = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.creds.access_key_id,
            credential_scope,
            signed_headers,
            hex_encode(&signature)
        );

        let url = if canonical_query.is_empty() {
            format!("https://{host}{canonical_uri}")
        } else {
            format!("https://{host}{canonical_uri}?{canonical_query}")
        };

        let mut request = self.client.request(method, url);
        for (key, value) in &headers {
            request = request.header(key, value);
        }
        request = request.header("Authorization", authorization_header);
        request = request.body(body);

        request
            .send()
            .await
            .context("unable to send signed AWS request")
    }
}

fn parse_s3_uri(s3_uri: &str) -> Result<(String, String)> {
    let trimmed = s3_uri
        .strip_prefix("s3://")
        .ok_or_else(|| anyhow!("invalid s3 uri: '{s3_uri}'"))?;
    let mut parts = trimmed.splitn(2, '/');
    let bucket = parts.next().unwrap_or_default();
    let key = parts.next().unwrap_or_default();
    if bucket.is_empty() {
        bail!("invalid s3 uri: '{s3_uri}'");
    }
    Ok((bucket.to_string(), key.to_string()))
}

fn build_s3_path(bucket: &str, key: Option<&str>) -> String {
    let mut out = format!("/{}", encode_path_segment(bucket));
    if let Some(key) = key {
        if !key.is_empty() {
            out.push('/');
            out.push_str(&encode_s3_key(key));
        }
    }
    out
}

fn join_s3_key(prefix: &str, relative_path: &str) -> String {
    if prefix.is_empty() {
        relative_path.to_string()
    } else if prefix.ends_with('/') {
        format!("{prefix}{relative_path}")
    } else {
        format!("{prefix}/{relative_path}")
    }
}

fn key_relative_to_prefix<'a>(key: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix.is_empty() {
        return Some(key);
    }
    if key == prefix {
        return Some("");
    }
    if prefix.ends_with('/') {
        key.strip_prefix(prefix)
    } else {
        key.strip_prefix(&format!("{prefix}/"))
    }
}

fn is_key_in_filter_scope(key: &str, prefix: &str, exclude: &[String], include: &[String]) -> bool {
    match key_relative_to_prefix(key, prefix) {
        Some(relative) => should_sync_path(relative, exclude, include),
        None => false,
    }
}

fn collect_files(base: &Path, current: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    let mut entries = fs::read_dir(current)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("unable to enumerate source directory")?;
    entries.sort_by_key(|entry| entry.path());

    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_files(base, &path, out)?;
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let relative = path
            .strip_prefix(base)
            .with_context(|| format!("unable to relativize path '{}'", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        out.push((relative, path));
    }
    Ok(())
}

fn should_sync_path(relative_path: &str, exclude: &[String], include: &[String]) -> bool {
    let normalized = relative_path.replace('\\', "/");
    let with_root = format!("/{normalized}");
    let mut selected = true;

    for pattern in exclude {
        if filter_matches(pattern, &normalized, &with_root) {
            selected = false;
        }
    }
    for pattern in include {
        if filter_matches(pattern, &normalized, &with_root) {
            selected = true;
        }
    }

    selected
}

fn filter_matches(pattern: &str, normalized: &str, with_root: &str) -> bool {
    let normalized_pattern = pattern.replace('\\', "/");
    wildcard_match(&normalized_pattern, normalized)
        || wildcard_match(&normalized_pattern, with_root)
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    let p = pattern.as_bytes();
    let v = value.as_bytes();
    let mut dp = vec![vec![false; v.len() + 1]; p.len() + 1];
    dp[0][0] = true;

    for i in 1..=p.len() {
        if p[i - 1] == b'*' {
            dp[i][0] = dp[i - 1][0];
        }
    }

    for i in 1..=p.len() {
        for j in 1..=v.len() {
            dp[i][j] = match p[i - 1] {
                b'*' => dp[i - 1][j] || dp[i][j - 1],
                b'?' => dp[i - 1][j - 1],
                c => c == v[j - 1] && dp[i - 1][j - 1],
            };
        }
    }

    dp[p.len()][v.len()]
}

fn build_metadata_headers(
    user_metadata: &HashMap<String, Value>,
    system_metadata: &HashMap<String, Value>,
) -> Vec<(String, String)> {
    let mut headers = Vec::new();

    for (key, value) in system_metadata {
        let normalized = key.to_ascii_lowercase();
        let header_name = map_system_metadata_header(&normalized);
        headers.push((header_name, value_to_plain_string(value)));
    }

    for (key, value) in user_metadata {
        headers.push((
            format!("x-amz-meta-{}", key.to_ascii_lowercase()),
            value_to_plain_string(value),
        ));
    }

    headers
}

fn map_system_metadata_header(key: &str) -> String {
    match key {
        "acl" => "x-amz-acl".to_string(),
        "cache-control" => "cache-control".to_string(),
        "content-disposition" => "content-disposition".to_string(),
        "content-encoding" => "content-encoding".to_string(),
        "content-language" => "content-language".to_string(),
        "content-type" => "content-type".to_string(),
        "expires" => "expires".to_string(),
        "storage-class" => "x-amz-storage-class".to_string(),
        "website-redirect" => "x-amz-website-redirect-location".to_string(),
        "server-side-encryption" => "x-amz-server-side-encryption".to_string(),
        "sse-kms-key-id" => "x-amz-server-side-encryption-aws-kms-key-id".to_string(),
        "sse-c" => "x-amz-server-side-encryption-customer-algorithm".to_string(),
        "sse-c-key" => "x-amz-server-side-encryption-customer-key".to_string(),
        "sse-c-key-md5" => "x-amz-server-side-encryption-customer-key-md5".to_string(),
        other => other.to_string(),
    }
}

fn value_to_plain_string(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        s.to_string()
    } else {
        v.to_string()
    }
}

fn canonical_query_string(params: &[(String, String)]) -> String {
    let mut encoded = params
        .iter()
        .map(|(k, v)| (encode_query_component(k), encode_query_component(v)))
        .collect::<Vec<_>>();
    encoded.sort();

    let mut out = String::new();
    for (idx, (k, v)) in encoded.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

fn normalize_header_value(value: &str) -> String {
    value
        .split_ascii_whitespace()
        .filter(|piece| !piece.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn derive_signing_key(secret: &str, date: &str, region: &str, service: &str) -> Result<Vec<u8>> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date)?;
    let k_region = hmac_sha256(&k_date, region)?;
    let k_service = hmac_sha256(&k_region, service)?;
    hmac_sha256(&k_service, "aws4_request")
}

fn hmac_sha256(key: &[u8], data: &str) -> Result<Vec<u8>> {
    let mut hmac =
        HmacSha256::new_from_slice(key).map_err(|_| anyhow!("unable to initialize HMAC-SHA256"))?;
    hmac.update(data.as_bytes());
    Ok(hmac.finalize().into_bytes().to_vec())
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn encode_query_component(value: &str) -> String {
    encode_component(value.as_bytes(), false)
}

fn encode_s3_key(key: &str) -> String {
    encode_component(key.as_bytes(), true)
}

fn encode_path_segment(value: &str) -> String {
    encode_component(value.as_bytes(), false)
}

fn encode_component(bytes: &[u8], preserve_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for byte in bytes {
        if is_unreserved(*byte) || (preserve_slash && *byte == b'/') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
