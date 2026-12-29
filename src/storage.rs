use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};
use reqwest::{Client, RequestBuilder};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct S3Auth {
    pub region: String,
    pub endpoint: Option<String>,
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

impl S3Auth {
    pub fn from_env() -> Result<Self> {
        let access_key = std::env::var("AWS_ACCESS_KEY_ID")
            .context("AWS_ACCESS_KEY_ID required for s3:// access")?;
        let secret_key = std::env::var("AWS_SECRET_ACCESS_KEY")
            .context("AWS_SECRET_ACCESS_KEY required for s3:// access")?;
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok();
        let endpoint = std::env::var("AWS_ENDPOINT_URL").ok();
        let region = std::env::var("AWS_REGION")
            .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|_| {
                if endpoint.is_some() {
                    "auto".to_string()
                } else {
                    "us-east-1".to_string()
                }
            });

        Ok(Self {
            region,
            endpoint,
            access_key,
            secret_key,
            session_token,
        })
    }

    pub fn from_env_opt() -> Option<Self> {
        Self::from_env().ok()
    }
}

pub fn parse_s3_uri(uri: &str) -> Result<(&str, &str)> {
    let rest = uri
        .strip_prefix("s3://")
        .ok_or_else(|| anyhow!("not an s3:// URI: {}", uri))?;
    let (bucket, key) = rest
        .split_once('/')
        .ok_or_else(|| anyhow!("invalid s3:// object URI (missing key): {}", uri))?;
    let key = key.trim_start_matches('/');
    if bucket.is_empty() || key.is_empty() {
        bail!("invalid s3:// object URI: {}", uri);
    }
    Ok((bucket, key))
}

#[derive(Clone)]
pub struct ObjectReader {
    client: Client,
    s3_auth: Option<Arc<S3Auth>>,
}

impl ObjectReader {
    pub fn new(client: Client) -> Self {
        Self {
            client,
            s3_auth: S3Auth::from_env_opt().map(Arc::new),
        }
    }

    fn prepare_get(&self, url: &str, range: Option<(u64, u64)>) -> Result<RequestBuilder> {
        let mut req = if url.starts_with("s3://") {
            let (bucket, key) = parse_s3_uri(url)?;
            let auth = self.s3_auth.as_ref().context(
                "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set to read s3:// URLs",
            )?;
            let http_url = s3_object_url(auth.endpoint.as_deref(), bucket, &auth.region, key);
            let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let sig = sign_s3_request(
                "GET",
                &http_url,
                b"",
                &auth.region,
                &auth.access_key,
                &auth.secret_key,
                auth.session_token.as_deref(),
                now_secs,
            )?;

            let mut rb = self
                .client
                .get(&http_url)
                .header("x-amz-date", sig.amz_date)
                .header("x-amz-content-sha256", sig.payload_hash)
                .header("Authorization", sig.authorization);
            if let Some(tok) = &auth.session_token {
                rb = rb.header("x-amz-security-token", tok);
            }
            rb
        } else {
            self.client.get(url)
        };

        if let Some((start, end)) = range {
            req = req.header("Range", format!("bytes={}-{}", start, end));
        }
        Ok(req)
    }

    pub async fn get_json<T: DeserializeOwned>(&self, url: &str) -> Result<T> {
        let req = self.prepare_get(url, None)?;
        let val = req
            .send()
            .await
            .with_context(|| format!("GET failed for {}", url))?
            .error_for_status()
            .with_context(|| format!("GET rejected for {}", url))?
            .json()
            .await?;
        Ok(val)
    }

    pub async fn get_range(&self, url: &str, start: u64, end: u64) -> Result<Vec<u8>> {
        let req = self.prepare_get(url, Some((start, end)))?;
        let bytes = req
            .send()
            .await
            .with_context(|| format!("Range GET {}-{} failed for {}", start, end, url))?
            .error_for_status()
            .with_context(|| format!("Range GET {}-{} rejected for {}", start, end, url))?
            .bytes()
            .await?;
        Ok(bytes.to_vec())
    }
}

pub enum StorageTarget {
    Local {
        dir: PathBuf,
        base_url: String,
    },
    HttpPut {
        put_base: String,
        public_base: String,
    },
    S3 {
        bucket: String,
        prefix: String,
        auth: S3Auth,
        public_base: Option<String>,
    },
}

impl StorageTarget {
    pub fn parse(dest: &str, explicit_base_url: Option<&str>) -> Result<Self> {
        if let Some(rest) = dest.strip_prefix("s3://") {
            let trimmed = rest.trim_end_matches('/');
            let (bucket, prefix) = match trimmed.split_once('/') {
                Some((b, p)) => (b.to_string(), p.trim_matches('/').to_string()),
                None => (trimmed.to_string(), String::new()),
            };
            if bucket.is_empty() {
                bail!("invalid s3:// destination (missing bucket): {}", dest);
            }
            let auth = S3Auth::from_env()?;
            let public_base = explicit_base_url
                .map(|s| s.trim_end_matches('/').to_string())
                .or_else(|| {
                    std::env::var("FORKWEB_PUBLIC_BASE_URL")
                        .ok()
                        .map(|s| s.trim_end_matches('/').to_string())
                });

            return Ok(Self::S3 {
                bucket,
                prefix,
                auth,
                public_base,
            });
        }

        if dest.starts_with("http://") || dest.starts_with("https://") {
            let put_base = dest.trim_end_matches('/').to_string();
            let public_base = explicit_base_url
                .map(|s| s.trim_end_matches('/').to_string())
                .unwrap_or_else(|| put_base.clone());
            return Ok(Self::HttpPut {
                put_base,
                public_base,
            });
        }

        let base_url = explicit_base_url
            .context("--base-url is required when --out is a local directory")?
            .trim_end_matches('/')
            .to_string();
        Ok(Self::Local {
            dir: PathBuf::from(dest),
            base_url,
        })
    }

    pub fn public_url(&self, filename: &str) -> String {
        match self {
            Self::Local { base_url, .. } => format!("{}/{}", base_url, filename),
            Self::HttpPut { public_base, .. } => format!("{}/{}", public_base, filename),
            Self::S3 {
                bucket,
                prefix,
                public_base,
                ..
            } => {
                if let Some(pb) = public_base {
                    return format!("{}/{}", pb, filename);
                }
                let key = s3_key(prefix, filename);
                format!("s3://{}/{}", bucket, key)
            }
        }
    }

    pub async fn put_bytes(
        &self,
        client: &Client,
        filename: &str,
        data: Vec<u8>,
        content_type: &str,
    ) -> Result<()> {
        match self {
            Self::Local { dir, .. } => {
                fs::create_dir_all(dir)?;
                fs::write(dir.join(filename), &data)?;
                Ok(())
            }
            Self::HttpPut { put_base, .. } => {
                let url = format!("{}/{}", put_base, filename);
                client
                    .put(&url)
                    .header("Content-Type", content_type)
                    .body(data)
                    .send()
                    .await
                    .with_context(|| format!("HTTP PUT failed for {}", url))?
                    .error_for_status()
                    .with_context(|| format!("HTTP PUT rejected for {}", url))?;
                Ok(())
            }
            Self::S3 {
                bucket,
                prefix,
                auth,
                ..
            } => {
                let key = s3_key(prefix, filename);
                let url_str = s3_object_url(auth.endpoint.as_deref(), bucket, &auth.region, &key);
                let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
                let sig = sign_s3_request(
                    "PUT",
                    &url_str,
                    &data,
                    &auth.region,
                    &auth.access_key,
                    &auth.secret_key,
                    auth.session_token.as_deref(),
                    now_secs,
                )?;

                let mut req = client
                    .put(&url_str)
                    .header("Content-Type", content_type)
                    .header("x-amz-date", sig.amz_date)
                    .header("x-amz-content-sha256", sig.payload_hash)
                    .header("Authorization", sig.authorization);
                if let Some(tok) = &auth.session_token {
                    req = req.header("x-amz-security-token", tok);
                }
                req.body(data)
                    .send()
                    .await
                    .with_context(|| format!("S3 PUT failed for {}", url_str))?
                    .error_for_status()
                    .with_context(|| format!("S3 PUT rejected for {}", url_str))?;
                Ok(())
            }
        }
    }

    pub async fn put_file(
        &self,
        client: &Client,
        filename: &str,
        src_path: &Path,
        content_type: &str,
    ) -> Result<()> {
        if let Self::Local { dir, .. } = self {
            fs::create_dir_all(dir)?;
            let dst = dir.join(filename);
            if dst != src_path {
                fs::copy(src_path, &dst)?;
            }
            return Ok(());
        }
        let data = fs::read(src_path)?;
        self.put_bytes(client, filename, data, content_type).await
    }
}

fn s3_key(prefix: &str, filename: &str) -> String {
    if prefix.is_empty() {
        filename.to_string()
    } else {
        format!("{}/{}", prefix, filename)
    }
}

fn s3_object_url(endpoint: Option<&str>, bucket: &str, region: &str, key: &str) -> String {
    if let Some(ep) = endpoint {
        format!("{}/{}/{}", ep.trim_end_matches('/'), bucket, key)
    } else {
        format!("https://{}.s3.{}.amazonaws.com/{}", bucket, region, key)
    }
}

pub struct SigV4Headers {
    pub amz_date: String,
    pub payload_hash: String,
    pub authorization: String,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn aws_uri_encode(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn unix_secs_to_ymd_hms(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = (rem / 3600) as u32;
    let min = ((rem % 3600) / 60) as u32;
    let sec = (rem % 60) as u32;

    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32, hour, min, sec)
}

#[allow(clippy::too_many_arguments)]
pub fn sign_s3_request(
    method: &str,
    url_str: &str,
    body: &[u8],
    region: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    unix_secs: u64,
) -> Result<SigV4Headers> {
    let parsed = Url::parse(url_str)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("missing host in S3 URL"))?;
    let host_header = match parsed.port() {
        Some(p) => format!("{}:{}", host, p),
        None => host.to_string(),
    };

    let (y, m, d, hh, mm, ss) = unix_secs_to_ymd_hms(unix_secs);
    let date_stamp = format!("{:04}{:02}{:02}", y, m, d);
    let amz_date = format!("{}T{:02}{:02}{:02}Z", date_stamp, hh, mm, ss);
    let payload_hash = hex::encode(Sha256::digest(body));
    let canonical_uri = aws_uri_encode(parsed.path());

    let (canonical_headers, signed_headers) = match session_token {
        Some(tok) => (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\nx-amz-security-token:{}\n",
                host_header, payload_hash, amz_date, tok
            ),
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        ),
        None => (
            format!(
                "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
                host_header, payload_hash, amz_date
            ),
            "host;x-amz-content-sha256;x-amz-date",
        ),
    };

    let canonical_request = format!(
        "{}\n{}\n\n{}\n{}\n{}",
        method, canonical_uri, canonical_headers, signed_headers, payload_hash
    );
    let canonical_req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let scope = format!("{}/{}/s3/aws4_request", date_stamp, region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date, scope, canonical_req_hash
    );

    let k_date = hmac_sha256(
        format!("AWS4{}", secret_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, scope, signed_headers, signature
    );

    Ok(SigV4Headers {
        amz_date,
        payload_hash,
        authorization,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_matches_epoch_and_aws_vector_date() {
        assert_eq!(unix_secs_to_ymd_hms(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(unix_secs_to_ymd_hms(1369353600), (2013, 5, 24, 0, 0, 0));
    }

    #[test]
    fn parses_s3_uris_strictly() {
        assert_eq!(
            parse_s3_uri("s3://my-bucket/runs/pr-1/base.fw.json").unwrap(),
            ("my-bucket", "runs/pr-1/base.fw.json")
        );
        assert_eq!(
            parse_s3_uri("s3://my-bucket/base.fw.json").unwrap(),
            ("my-bucket", "base.fw.json")
        );
        assert!(parse_s3_uri("s3://my-bucket").is_err());
        assert!(parse_s3_uri("s3://my-bucket/").is_err());
        assert!(parse_s3_uri("https://example.com/a").is_err());
    }

    #[test]
    fn sigv4_get_signs_empty_payload_deterministically() {
        let sig = sign_s3_request(
            "GET",
            "https://examplebucket.s3.us-east-1.amazonaws.com/test.txt",
            b"",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            1369353600,
        )
        .unwrap();
        assert_eq!(sig.amz_date, "20130524T000000Z");
        assert_eq!(
            sig.payload_hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(sig.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        assert_eq!(sig.authorization.rsplit('=').next().unwrap().len(), 64);
    }

    #[test]
    fn s3_target_emits_private_s3_url_unless_public_base_given() {
        let auth = S3Auth {
            region: "auto".into(),
            endpoint: Some("https://acct.r2.cloudflarestorage.com".into()),
            access_key: "k".into(),
            secret_key: "s".into(),
            session_token: None,
        };
        let priv_target = StorageTarget::S3 {
            bucket: "forkweb-priv".into(),
            prefix: "runs".into(),
            auth: auth.clone(),
            public_base: None,
        };
        assert_eq!(
            priv_target.public_url("base.fw.json"),
            "s3://forkweb-priv/runs/base.fw.json"
        );

        let pub_target = StorageTarget::S3 {
            bucket: "forkweb-pub".into(),
            prefix: "runs".into(),
            auth,
            public_base: Some("https://pub.example.com/runs".into()),
        };
        assert_eq!(
            pub_target.public_url("base.fw.json"),
            "https://pub.example.com/runs/base.fw.json"
        );
    }
}
