use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};
use reqwest::{Body, Client, Method, RequestBuilder};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_MULTIPART_PART_SIZE: usize = 8 * 1024 * 1024;
const MIN_TEST_PART_SIZE: usize = 64 * 1024;

fn multipart_part_size() -> usize {
    env_non_empty("FORKWEB_PART_SIZE_BYTES")
        .and_then(|v| v.parse::<usize>().ok())
        .map(|v| v.max(MIN_TEST_PART_SIZE))
        .unwrap_or(DEFAULT_MULTIPART_PART_SIZE)
}

fn non_empty(value: Option<String>) -> Option<String> {
    let value = value?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn env_non_empty(name: &str) -> Option<String> {
    non_empty(std::env::var(name).ok())
}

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
        Self::from_lookup(env_non_empty)
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let get = |name: &str| non_empty(get(name));
        let access_key =
            get("AWS_ACCESS_KEY_ID").context("AWS_ACCESS_KEY_ID required for s3:// access")?;
        let secret_key = get("AWS_SECRET_ACCESS_KEY")
            .context("AWS_SECRET_ACCESS_KEY required for s3:// access")?;
        let session_token = get("AWS_SESSION_TOKEN");
        let endpoint = get("AWS_ENDPOINT_URL");
        let region = get("AWS_REGION")
            .or_else(|| get("AWS_DEFAULT_REGION"))
            .unwrap_or_else(|| {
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
            signed_s3_builder(&self.client, Method::GET, &http_url, b"", auth)?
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
            let public_base =
                resolve_public_base(explicit_base_url, env_non_empty("FORKWEB_PUBLIC_BASE_URL"));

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
                signed_s3_builder(client, Method::PUT, &url_str, &data, auth)?
                    .header("Content-Type", content_type)
                    .body(data)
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
        match self {
            Self::Local { dir, .. } => {
                fs::create_dir_all(dir)?;
                let dst = dir.join(filename);
                if dst != src_path {
                    fs::copy(src_path, &dst)?;
                }
                Ok(())
            }
            Self::HttpPut { put_base, .. } => {
                let url = format!("{}/{}", put_base, filename);
                let file = tokio::fs::File::open(src_path).await?;
                let len = file.metadata().await?.len();
                client
                    .put(&url)
                    .header("Content-Type", content_type)
                    .header("Content-Length", len)
                    .body(Body::from(file))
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
                let part_size = multipart_part_size();
                let file_len = fs::metadata(src_path)?.len();
                if file_len <= part_size as u64 {
                    let data = fs::read(src_path)?;
                    return self.put_bytes(client, filename, data, content_type).await;
                }
                let key = s3_key(prefix, filename);
                let url_str = s3_object_url(auth.endpoint.as_deref(), bucket, &auth.region, &key);
                s3_multipart_upload(client, &url_str, src_path, content_type, auth, part_size).await
            }
        }
    }
}

fn signed_s3_builder(
    client: &Client,
    method: Method,
    url_str: &str,
    body: &[u8],
    auth: &S3Auth,
) -> Result<RequestBuilder> {
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let sig = sign_s3_request(
        method.as_str(),
        url_str,
        body,
        &auth.region,
        &auth.access_key,
        &auth.secret_key,
        auth.session_token.as_deref(),
        now_secs,
    )?;
    let mut req = client
        .request(method, url_str)
        .header("x-amz-date", sig.amz_date)
        .header("x-amz-content-sha256", sig.payload_hash)
        .header("Authorization", sig.authorization);
    if let Some(tok) = &auth.session_token {
        req = req.header("x-amz-security-token", tok);
    }
    Ok(req)
}

fn read_chunk(file: &mut File, max_len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; max_len];
    let mut filled = 0;
    while filled < max_len {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

fn build_complete_multipart_xml(parts: &[(u32, String)]) -> String {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (num, etag) in parts {
        xml.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
            num, etag
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml
}

async fn s3_multipart_upload(
    client: &Client,
    base_url: &str,
    src_path: &Path,
    content_type: &str,
    auth: &S3Auth,
    part_size: usize,
) -> Result<()> {
    let init_url = format!("{}?uploads=", base_url);
    let init_resp = signed_s3_builder(client, Method::POST, &init_url, b"", auth)?
        .header("Content-Type", content_type)
        .send()
        .await
        .with_context(|| format!("S3 CreateMultipartUpload failed for {}", base_url))?
        .error_for_status()
        .with_context(|| format!("S3 CreateMultipartUpload rejected for {}", base_url))?
        .text()
        .await?;

    let upload_id = extract_xml_tag(&init_resp, "UploadId")
        .ok_or_else(|| anyhow!("missing <UploadId> in CreateMultipartUpload response"))?;
    let enc_uid = aws_uri_encode_component(&upload_id);

    let upload_result: Result<Vec<(u32, String)>> = async {
        let mut file = File::open(src_path)?;
        let mut part_num: u32 = 1;
        let mut completed_parts = Vec::new();

        loop {
            let chunk = read_chunk(&mut file, part_size)?;
            if chunk.is_empty() {
                break;
            }
            let part_url = format!("{}?partNumber={}&uploadId={}", base_url, part_num, enc_uid);
            let resp = signed_s3_builder(client, Method::PUT, &part_url, &chunk, auth)?
                .body(chunk)
                .send()
                .await
                .with_context(|| format!("S3 UploadPart {} failed for {}", part_num, base_url))?
                .error_for_status()
                .with_context(|| format!("S3 UploadPart {} rejected for {}", part_num, base_url))?;

            let etag = resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("missing ETag on UploadPart {}", part_num))?
                .trim()
                .to_string();
            completed_parts.push((part_num, etag));
            part_num += 1;
        }
        Ok(completed_parts)
    }
    .await;

    let completed_parts = match upload_result {
        Ok(parts) => parts,
        Err(err) => {
            let abort_url = format!("{}?uploadId={}", base_url, enc_uid);
            if let Ok(req) = signed_s3_builder(client, Method::DELETE, &abort_url, b"", auth) {
                let _ = req.send().await;
            }
            return Err(err);
        }
    };

    let complete_url = format!("{}?uploadId={}", base_url, enc_uid);
    let complete_body = build_complete_multipart_xml(&completed_parts).into_bytes();
    let complete_resp =
        signed_s3_builder(client, Method::POST, &complete_url, &complete_body, auth)?
            .header("Content-Type", "application/xml")
            .body(complete_body)
            .send()
            .await
            .with_context(|| format!("S3 CompleteMultipartUpload failed for {}", base_url))?
            .error_for_status()
            .with_context(|| format!("S3 CompleteMultipartUpload rejected for {}", base_url))?
            .text()
            .await?;

    if complete_resp.contains("<Error>") {
        bail!(
            "S3 CompleteMultipartUpload returned XML error: {}",
            complete_resp
        );
    }
    Ok(())
}

fn resolve_public_base(explicit: Option<&str>, from_env: Option<String>) -> Option<String> {
    explicit
        .map(|s| s.trim_end_matches('/').to_string())
        .or_else(|| from_env.map(|s| s.trim_end_matches('/').to_string()))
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

fn aws_uri_encode_path(path: &str) -> String {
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

fn aws_uri_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn canonical_query_string(parsed: &Url) -> String {
    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (aws_uri_encode_component(&k), aws_uri_encode_component(&v)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&")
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
    let canonical_uri = aws_uri_encode_path(parsed.path());
    let canonical_query = canonical_query_string(&parsed);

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
        "{}\n{}\n{}\n{}\n{}\n{}",
        method, canonical_uri, canonical_query, canonical_headers, signed_headers, payload_hash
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
    fn canonicalizes_multipart_query_strings_in_lexicographic_order() {
        let u1 = Url::parse("https://b.s3.us-east-1.amazonaws.com/k?uploads=").unwrap();
        assert_eq!(canonical_query_string(&u1), "uploads=");

        let u2 =
            Url::parse("https://b.s3.us-east-1.amazonaws.com/k?uploadId=a%2Fb%2Bc&partNumber=2")
                .unwrap();
        assert_eq!(
            canonical_query_string(&u2),
            "partNumber=2&uploadId=a%2Fb%2Bc"
        );
    }

    #[test]
    fn extracts_upload_id_and_builds_complete_xml() {
        let xml = "<InitiateMultipartUploadResult><UploadId>up-123</UploadId></InitiateMultipartUploadResult>";
        assert_eq!(extract_xml_tag(xml, "UploadId").as_deref(), Some("up-123"));
        let complete =
            build_complete_multipart_xml(&[(1, "\"aaa\"".into()), (2, "\"bbb\"".into())]);
        assert_eq!(
            complete,
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"aaa\"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>\"bbb\"</ETag></Part></CompleteMultipartUpload>"
        );
    }

    fn lookup<'a>(values: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            values
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    const KEYS: &[(&str, &str)] = &[("AWS_ACCESS_KEY_ID", "k"), ("AWS_SECRET_ACCESS_KEY", "s")];

    #[test]
    fn blank_aws_session_token_behaves_like_unset() {
        let unset = S3Auth::from_lookup(lookup(KEYS)).unwrap();
        let blank = S3Auth::from_lookup(lookup(&[
            ("AWS_ACCESS_KEY_ID", "k"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
            ("AWS_SESSION_TOKEN", " \t "),
        ]))
        .unwrap();
        assert_eq!(unset.session_token, None);
        assert_eq!(blank.session_token, None);
        assert_eq!(blank.region, unset.region);
        assert_eq!(blank.endpoint, unset.endpoint);
    }

    #[test]
    fn blank_aws_endpoint_url_behaves_like_unset() {
        let unset = S3Auth::from_lookup(lookup(KEYS)).unwrap();
        let empty = S3Auth::from_lookup(lookup(&[
            ("AWS_ACCESS_KEY_ID", "k"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
            ("AWS_ENDPOINT_URL", ""),
        ]))
        .unwrap();
        assert_eq!(empty.endpoint, None);
        assert_eq!(empty.endpoint, unset.endpoint);
        assert_eq!(empty.region, "us-east-1");
        assert_eq!(empty.region, unset.region);
    }

    #[test]
    fn blank_aws_region_behaves_like_unset() {
        let with_endpoint = [
            ("AWS_ACCESS_KEY_ID", "k"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
            ("AWS_ENDPOINT_URL", "https://acct.r2.cloudflarestorage.com"),
        ];
        let unset = S3Auth::from_lookup(lookup(&with_endpoint)).unwrap();
        let blank = S3Auth::from_lookup(lookup(&[
            ("AWS_ACCESS_KEY_ID", "k"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
            ("AWS_ENDPOINT_URL", "https://acct.r2.cloudflarestorage.com"),
            ("AWS_REGION", "   "),
        ]))
        .unwrap();
        assert_eq!(blank.region, "auto");
        assert_eq!(blank.region, unset.region);
        assert_eq!(blank.endpoint, unset.endpoint);

        let explicit = S3Auth::from_lookup(lookup(&[
            ("AWS_ACCESS_KEY_ID", "k"),
            ("AWS_SECRET_ACCESS_KEY", "s"),
            ("AWS_REGION", "eu-west-2"),
        ]))
        .unwrap();
        assert_eq!(explicit.region, "eu-west-2");
    }

    #[test]
    fn blank_forkweb_public_base_url_behaves_like_unset() {
        let unset = resolve_public_base(None, None);
        let blank = resolve_public_base(None, non_empty(Some("  \n".to_string())));
        let empty = resolve_public_base(None, non_empty(Some(String::new())));
        assert_eq!(blank, None);
        assert_eq!(empty, None);
        assert_eq!(blank, unset);
        assert_eq!(empty, unset);

        let trailing_slash = resolve_public_base(
            None,
            non_empty(Some(" https://pub.example.com/runs/ ".to_string())),
        );
        assert_eq!(
            trailing_slash,
            Some("https://pub.example.com/runs".to_string())
        );
    }

    #[test]
    fn blank_required_aws_keys_are_rejected_like_unset() {
        assert!(S3Auth::from_lookup(lookup(&[
            ("AWS_ACCESS_KEY_ID", ""),
            ("AWS_SECRET_ACCESS_KEY", "s"),
        ]))
        .is_err());
        assert!(S3Auth::from_lookup(lookup(&[
            ("AWS_ACCESS_KEY_ID", "k"),
            ("AWS_SECRET_ACCESS_KEY", "  "),
        ]))
        .is_err());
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
