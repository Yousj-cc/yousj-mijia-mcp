//! Xiaomi account QR-code login + cloud session for the Mi Home (xiaomiio)
//! service, plus a signed/encrypted API call helper.
//!
//! Flow (reverse-engineered; Xiaomi publishes no official documentation):
//!   1. GET  account.xiaomi.com/pass/serviceLogin?sid=xiaomiio&_json=true
//!           -> _sign / qs / callback / serviceParam
//!   2. GET  account.xiaomi.com/longPolling/loginUrl (params from step 1,
//!           _json=False) -> loginUrl (render as QR), lp (long-poll URL),
//!           timeout, qrTips
//!   3. GET  lp (blocks until the user scans with the Mi Home app, or the
//!           timeout passes) -> sets passToken / userId cookies
//!   4. GET  account.xiaomi.com/pass/serviceLogin?sid=xiaomiio&_json=true
//!           with the passToken cookies -> nonce / ssecurity / location
//!   5. GET  location + "&clientSign=" + quote(base64(SHA1(
//!           "nonce={nonce}&{ssecurity}"))) following redirects manually
//!           -> serviceToken cookie
//!
//! The resulting [`Session`] (ssecurity + serviceToken + userId) is what
//! [`crate::crypto`] needs to sign api.io.mi.com calls. Persist it securely;
//! these are credential-grade secrets and must never be logged.

use crate::crypto;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

const ACCOUNT_BASE: &str = "https://account.xiaomi.com";
const SID: &str = "xiaomiio";

#[derive(Debug)]
pub enum AuthError {
    Http(reqwest::Error),
    Json(serde_json::Error),
    Crypto(crypto::CryptoError),
    /// Server answered, but not with what the flow requires.
    Unexpected(String),
    /// QR code was not scanned within the server-provided timeout.
    QrTimeout,
    /// No passToken available before exchange; distinct from a server
    /// rejection such as code 70016.
    MissingPassToken,
    /// Cloud API throttled the call; wait this many seconds before retrying.
    RateLimited { wait_second: u64 },
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::Http(e) => write!(f, "http error: {e}"),
            AuthError::Json(e) => write!(f, "json error: {e}"),
            AuthError::Crypto(e) => write!(f, "crypto error: {e}"),
            AuthError::Unexpected(m) => write!(f, "unexpected response: {m}"),
            AuthError::QrTimeout => write!(f, "qr login timed out"),
            AuthError::MissingPassToken => {
                write!(f, "missing passToken before exchange (lp did not provide one)")
            }
            AuthError::RateLimited { wait_second } => {
                write!(f, "rate limited, wait {wait_second}s")
            }
        }
    }
}

impl std::error::Error for AuthError {}

impl From<reqwest::Error> for AuthError {
    fn from(e: reqwest::Error) -> Self {
        AuthError::Http(e)
    }
}
impl From<serde_json::Error> for AuthError {
    fn from(e: serde_json::Error) -> Self {
        AuthError::Json(e)
    }
}
impl From<crypto::CryptoError> for AuthError {
    fn from(e: crypto::CryptoError) -> Self {
        AuthError::Crypto(e)
    }
}

pub type Result<T> = std::result::Result<T, AuthError>;

/// A logged-in cloud session. Serialize and store it somewhere private
/// (file mode 0600 or an OS keychain); never log its fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub user_id: String,
    pub c_user_id: Option<String>,
    pub ssecurity: String,
    pub service_token: String,
    /// Long-lived account token; can mint a fresh session via
    /// [`AuthClient::session_from_pass_token`] without re-scanning.
    pub pass_token: Option<String>,
    pub device_id: String,
}

/// A pending QR login. Render `login_url` as a QR code for the user to scan
/// with the Mi Home app, then call [`AuthClient::wait_qr_login`].
#[derive(Debug, Clone)]
pub struct QrLogin {
    pub login_url: String,
    pub qr_tips: Option<String>,
    pub timeout_secs: u64,
    poll_url: String,
}

pub struct AuthClient {
    http: reqwest::Client,
    cookies: HashMap<String, String>,
    device_id: String,
    user_agent: String,
}

fn random_device_id() -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..16)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

fn random_agent_id() -> String {
    let mut rng = rand::thread_rng();
    (0..13)
        .map(|_| (b'A' + rng.gen_range(0..5)) as char)
        .collect()
}

/// Strip Xiaomi's `&&&START&&&` JSON guard prefix if present.
fn parse_xiaomi_json(body: &str) -> Result<serde_json::Value> {
    let start = body.find('{').unwrap_or(0);
    Ok(serde_json::from_str(&body[start..])?)
}

fn json_str(v: &serde_json::Value, key: &str) -> Option<String> {
    match v.get(key) {
        Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

/// Desensitized step log: step name, HTTP status, server code/description
/// and JSON key names only. Never log values of token/cookie/url fields.
fn log_step(step: &str, status: Option<u16>, v: &serde_json::Value) {
    let keys: Vec<&str> = match v.as_object() {
        Some(map) => map.keys().map(|k| k.as_str()).collect(),
        None => Vec::new(),
    };
    let code = v.get("code").map(|c| c.to_string()).unwrap_or_default();
    let desc_full = v
        .get("description")
        .and_then(|d| d.as_str())
        .unwrap_or("");
    let desc: String = desc_full.chars().take(80).collect();
    eprintln!(
        "yousj-mijia: step={step} status={} code={code} desc={desc} keys={keys:?}",
        status.map(|s| s.to_string()).unwrap_or_default()
    );
}

fn json_keys(v: &serde_json::Value) -> Vec<String> {
    match v.as_object() {
        Some(map) => map.keys().cloned().collect(),
        None => Vec::new(),
    }
}

/// clientSign value: full percent-encoding of the base64 SHA1, so
/// '+', '/' and '=' are all encoded.
fn encode_client_sign(sign_raw: &str) -> String {
    url::form_urlencoded::byte_serialize(sign_raw.as_bytes()).collect()
}

impl AuthClient {
    /// `device_id` should be stable per installation (persist it alongside
    /// the session); pass `None` to generate a fresh one.
    pub fn new(device_id: Option<String>) -> Result<Self> {
        let http = reqwest::Client::builder()
            // Redirects are followed manually so cookies set at every hop
            // (notably serviceToken) can be collected.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(130))
            .build()?;
        let device_id = device_id.unwrap_or_else(random_device_id);
        let user_agent = format!(
            "Android-7.1.1-1.0.0-ONEPLUS A3010-136-{} APP/xiaomi.smarthome APPV/62830",
            random_agent_id()
        );
        let mut cookies = HashMap::new();
        cookies.insert("sdkVersion".to_string(), "accountsdk-18.8.15".to_string());
        cookies.insert("deviceId".to_string(), device_id.clone());
        Ok(Self {
            http,
            cookies,
            device_id,
            user_agent,
        })
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    fn cookie_header(&self) -> String {
        self.cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Cookie header with exactly the named cookies that are present;
    /// nothing outside the list is sent (no sdkVersion, no process cookies).
    fn cookie_header_subset(&self, names: &[&str]) -> String {
        names
            .iter()
            .filter_map(|name| {
                self.cookies
                    .get(*name)
                    .map(|v| format!("{name}={v}"))
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// The three cookies the exchange / sts requests are allowed to carry.
    fn exchange_cookie_header(&self) -> String {
        self.cookie_header_subset(&["deviceId", "passToken", "userId"])
    }

    fn assert_pass_token(&self) -> Result<()> {
        match self.cookies.get("passToken") {
            Some(v) if !v.is_empty() => Ok(()),
            _ => Err(AuthError::MissingPassToken),
        }
    }

    fn absorb_cookies(&mut self, headers: &reqwest::header::HeaderMap) {
        for value in headers.get_all(reqwest::header::SET_COOKIE) {
            if let Ok(s) = value.to_str() {
                if let Some(pair) = s.split(';').next() {
                    if let Some((k, v)) = pair.split_once('=') {
                        let (k, v) = (k.trim(), v.trim());
                        if !k.is_empty() && !v.is_empty() {
                            self.cookies.insert(k.to_string(), v.to_string());
                        }
                    }
                }
            }
        }
    }

    /// GET without following redirects; returns (status, body).
    async fn get_once(&mut self, url: &str) -> Result<(reqwest::StatusCode, String)> {
        let cookie = self.cookie_header();
        self.get_once_with_cookie(url, &cookie).await
    }

    async fn get_once_with_cookie(
        &mut self,
        url: &str,
        cookie: &str,
    ) -> Result<(reqwest::StatusCode, String)> {
        let resp = self
            .http
            .get(url)
            .header(reqwest::header::USER_AGENT, &self.user_agent)
            .header(reqwest::header::COOKIE, cookie)
            .send()
            .await?;
        let status = resp.status();
        self.absorb_cookies(resp.headers());
        Ok((status, resp.text().await?))
    }

    /// GET following redirects manually (max 10), collecting cookies at
    /// every hop. Returns the final body. A `confirmUrl` query parameter
    /// on the final URL is followed once (loop-guarded). Only host/path
    /// of each hop is logged, never the query string.
    async fn get_follow(&mut self, url: &str) -> Result<String> {
        let cookie = self.cookie_header();
        self.get_follow_with_cookie(url, &cookie).await
    }

    async fn get_follow_with_cookie(&mut self, url: &str, cookie: &str) -> Result<String> {
        let mut current = url.to_string();
        let mut followed_confirm = false;
        for _ in 0..10 {
            if let Ok(parsed) = reqwest::Url::parse(&current) {
                eprintln!(
                    "yousj-mijia: sts hop host={} path={}",
                    parsed.host_str().unwrap_or(""),
                    parsed.path()
                );
            }
            let resp = self
                .http
                .get(&current)
                .header(reqwest::header::USER_AGENT, &self.user_agent)
                .header(reqwest::header::COOKIE, cookie)
                .send()
                .await?;
            let status = resp.status();
            self.absorb_cookies(resp.headers());
            if status.is_redirection() {
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| AuthError::Unexpected("redirect without Location".into()))?
                    .to_string();
                let base = reqwest::Url::parse(&current)
                    .map_err(|e| AuthError::Unexpected(format!("bad url: {e}")))?;
                current = base
                    .join(&location)
                    .map_err(|e| AuthError::Unexpected(format!("bad redirect: {e}")))?
                    .to_string();
                continue;
            }
            if !followed_confirm {
                if let Ok(parsed) = reqwest::Url::parse(&current) {
                    let confirm = parsed
                        .query_pairs()
                        .find(|(k, _)| k == "confirmUrl")
                        .map(|(_, v)| v.into_owned());
                    if let Some(confirm_url) = confirm {
                        followed_confirm = true;
                        current = parsed
                            .join(&confirm_url)
                            .map(|u| u.to_string())
                            .unwrap_or(confirm_url);
                        continue;
                    }
                }
            }
            return Ok(resp.text().await?);
        }
        Err(AuthError::Unexpected("too many redirects".into()))
    }

    /// Step 1+2: fetch login parameters and create a QR login.
    pub async fn begin_qr_login(&mut self) -> Result<QrLogin> {
        let step1_url = format!("{ACCOUNT_BASE}/pass/serviceLogin?sid={SID}&_json=true");
        let (status, body) = self.get_once(&step1_url).await?;
        let step1 = parse_xiaomi_json(&body)?;
        log_step("begin_service_login", Some(status.as_u16()), &step1);

        let mut params: Vec<(String, String)> = vec![("sid".to_string(), SID.to_string())];
        for key in ["qs", "callback", "_sign", "serviceParam"] {
            if let Some(v) = json_str(&step1, key) {
                params.push((key.to_string(), v));
            }
        }
        params.push(("_json".to_string(), "False".to_string()));

        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .finish();
        let qr_url = format!("{ACCOUNT_BASE}/longPolling/loginUrl?{query}");
        let (status, body) = self.get_once(&qr_url).await?;
        let qr = parse_xiaomi_json(&body)?;
        log_step("begin_login_url", Some(status.as_u16()), &qr);

        let login_url = json_str(&qr, "loginUrl").ok_or_else(|| {
            AuthError::Unexpected(format!("no loginUrl, keys={:?}", json_keys(&qr)))
        })?;
        let poll_url = json_str(&qr, "lp").ok_or_else(|| {
            AuthError::Unexpected(format!("no lp, keys={:?}", json_keys(&qr)))
        })?;
        let timeout_secs = qr
            .get("timeout")
            .and_then(|v| v.as_u64())
            .filter(|t| *t > 0)
            .unwrap_or(120);

        Ok(QrLogin {
            login_url,
            qr_tips: json_str(&qr, "qrTips"),
            timeout_secs,
            poll_url,
        })
    }

    /// Step 3+4+5: long-poll until the QR code is scanned, then exchange
    /// the resulting passToken for a cloud session.
    ///
    /// The long poll is a single blocking GET (the server holds it open);
    /// do not retry it in a tight loop. On [`AuthError::QrTimeout`] the
    /// caller should start over with a fresh [`AuthClient::begin_qr_login`].
    pub async fn wait_qr_login(&mut self, qr: &QrLogin) -> Result<Session> {
        // The lp response on a successful scan is a complete login
        // payload (passToken + nonce + ssecurity + location): exchange
        // it directly. Do NOT follow `location` bare and do NOT re-run
        // serviceLogin afterwards on the QR path. The lp endpoint may
        // answer early with a fresh lp URL; continue polling only on an
        // explicit new lp, bounded, and never retry on network errors
        // or a single-request timeout.
        let deadline = std::time::Instant::now() + Duration::from_secs(qr.timeout_secs);
        let mut poll_url = qr.poll_url.clone();
        let mut continues = 0u32;
        loop {
            if std::time::Instant::now() >= deadline {
                return Err(AuthError::QrTimeout);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            let resp = self
                .http
                .get(&poll_url)
                .header(reqwest::header::USER_AGENT, &self.user_agent)
                .header(reqwest::header::COOKIE, self.cookie_header())
                .timeout(remaining)
                .send()
                .await;
            let resp = match resp {
                Ok(r) => r,
                Err(e) if e.is_timeout() => return Err(AuthError::QrTimeout),
                Err(e) => return Err(AuthError::Http(e)),
            };
            let status = resp.status();
            self.absorb_cookies(resp.headers());
            let body = resp.text().await?;
            let parsed = parse_xiaomi_json(&body)?;
            log_step("lp_poll", Some(status.as_u16()), &parsed);
            if let Some(pt) = json_str(&parsed, "passToken") {
                self.cookies.insert("passToken".to_string(), pt);
                if let Some(uid) = json_str(&parsed, "userId") {
                    self.cookies.insert("userId".to_string(), uid);
                }
                if let Some(cuid) = json_str(&parsed, "cUserId") {
                    self.cookies.insert("cUserId".to_string(), cuid);
                }
                if let Some(ss) = json_str(&parsed, "ssecurity") {
                    self.cookies.insert("ssecurity".to_string(), ss);
                }
                return self.finish_exchange(&parsed).await;
            }
            match json_str(&parsed, "lp") {
                Some(lp) if continues < 10 && std::time::Instant::now() < deadline => {
                    continues += 1;
                    poll_url = lp;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                _ => return Err(AuthError::QrTimeout),
            }
        }
    }

    /// Mint a fresh session from a previously saved passToken, without
    /// showing a QR code again.
    pub async fn session_from_pass_token(
        &mut self,
        pass_token: &str,
        user_id: &str,
    ) -> Result<Session> {
        if pass_token.is_empty() {
            return Err(AuthError::MissingPassToken);
        }
        self.cookies
            .insert("passToken".to_string(), pass_token.to_string());
        self.cookies
            .insert("userId".to_string(), user_id.to_string());
        self.exchange_service().await
    }

    /// Steps 4+5: passToken cookies -> ssecurity + serviceToken.
    async fn exchange_service(&mut self) -> Result<Session> {
        self.assert_pass_token()?;
        let url = format!("{ACCOUNT_BASE}/pass/serviceLogin?sid={SID}&_json=True");
        let cookie = self.exchange_cookie_header();
        let (status, body) = self.get_once_with_cookie(&url, &cookie).await?;
        let resp = parse_xiaomi_json(&body)?;
        log_step("exchange_service_login", Some(status.as_u16()), &resp);
        self.finish_exchange_inner(&resp, false).await
    }

    /// nonce + ssecurity + location (from lp or serviceLogin) ->
    /// serviceToken cookie via sts clientSign.
    async fn finish_exchange(&mut self, resp: &serde_json::Value) -> Result<Session> {
        self.finish_exchange_inner(resp, true).await
    }

    async fn finish_exchange_inner(
        &mut self,
        resp: &serde_json::Value,
        allow_fallback: bool,
    ) -> Result<Session> {
        log_step("finish_exchange", None, resp);
        let nonce = json_str(resp, "nonce");
        let ssecurity = json_str(resp, "ssecurity")
            .or_else(|| self.cookies.get("ssecurity").cloned());
        let location = json_str(resp, "location");
        let (nonce, ssecurity, location) = match (nonce, ssecurity, location) {
            (Some(n), Some(s), Some(l)) => {
                if self.assert_pass_token().is_err() {
                    eprintln!(
                        "yousj-mijia: warning: direct exchange without passToken,                          session will not be silently refreshable"
                    );
                }
                (n, s, l)
            }
            _ if allow_fallback => {
                // lp payload incomplete: one serviceLogin round with the
                // three-cookie subset. This path needs passToken.
                self.assert_pass_token()?;
                return Box::pin(self.exchange_service()).await;
            }
            _ => {
                return Err(AuthError::Unexpected(format!(
                    "incomplete exchange response, keys={:?}",
                    json_keys(resp)
                )))
            }
        };

        // clientSign = quote(base64(SHA1("nonce={nonce}&{ssecurity}")))
        let sign_raw = B64.encode(Sha1::digest(
            format!("nonce={nonce}&{ssecurity}").as_bytes(),
        ));
        let client_sign = encode_client_sign(&sign_raw);
        let sep = if location.contains('?') { '&' } else { '?' };
        let sts_url = format!("{location}{sep}clientSign={client_sign}");
        let cookie = self.exchange_cookie_header();
        let _ = self.get_follow_with_cookie(&sts_url, &cookie).await?;

        let service_token = self
            .cookies
            .get("serviceToken")
            .cloned()
            .ok_or_else(|| AuthError::Unexpected("no serviceToken cookie after sts".into()))?;
        let user_id = json_str(resp, "userId")
            .or_else(|| self.cookies.get("userId").cloned())
            .ok_or_else(|| AuthError::Unexpected("no userId".into()))?;

        Ok(Session {
            user_id,
            c_user_id: json_str(resp, "cUserId")
                .or_else(|| self.cookies.get("cUserId").cloned()),
            ssecurity,
            service_token,
            pass_token: self.cookies.get("passToken").cloned(),
            device_id: self.device_id.clone(),
        })
    }

    /// One signed + encrypted cloud API call.
    ///
    /// * `region` - "cn" for api.io.mi.com, otherwise e.g. "de", "sg", "us"
    ///   (host becomes `{region}.api.io.mi.com`)
    /// * `path` - API path without `/app`, e.g. `/home/device_list`,
    ///   `/miotspec/prop/set`
    /// * `data_json` - compact JSON for the `data` parameter
    ///
    /// Returns the decrypted JSON. A `wait_second` field in the response is
    /// surfaced as [`AuthError::RateLimited`]; honour it instead of
    /// retrying immediately.
    pub async fn api_call(
        &self,
        session: &Session,
        region: &str,
        path: &str,
        data_json: &str,
    ) -> Result<serde_json::Value> {
        let host = if region.eq_ignore_ascii_case("cn") {
            "api.io.mi.com".to_string()
        } else {
            format!("{}.api.io.mi.com", region.to_ascii_lowercase())
        };
        let url = format!("https://{host}/app{path}");
        let form = crypto::build_encrypted_form(path, data_json, &session.ssecurity)?;

        let mut cookie = format!(
            "userId={}; serviceToken={}; yetAnotherServiceToken={}; locale=zh_CN; timezone=GMT+08:00",
            session.user_id, session.service_token, session.service_token
        );
        if let Some(cuid) = &session.c_user_id {
            cookie.push_str(&format!("; cUserId={cuid}"));
        }

        let body = self
            .http
            .post(&url)
            .header(reqwest::header::USER_AGENT, &self.user_agent)
            .header(reqwest::header::COOKIE, cookie)
            .header("MIOT-ENCRYPT-ALGORITHM", "ENCRYPT-RC4")
            .header("x-xiaomi-protocal-flag-cli", "PROTOCAL-HTTP2")
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .form(&form.fields)
            .send()
            .await?
            .text()
            .await?;

        // Encrypted responses are base64 ciphertext; plain JSON means an
        // error envelope (or an endpoint that answered unencrypted).
        let value: serde_json::Value = if body.trim_start().starts_with('{') {
            serde_json::from_str(&body)?
        } else {
            let plain = crypto::decrypt_response(&session.ssecurity, &form.nonce, &body)?;
            serde_json::from_slice(&plain)?
        };

        if let Some(wait) = value.get("wait_second").and_then(|v| v.as_u64()) {
            if wait > 0 {
                return Err(AuthError::RateLimited { wait_second: wait });
            }
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_cookie_subset_is_exactly_three() {
        let mut client = AuthClient::new(Some("dev123".to_string())).unwrap();
        client
            .cookies
            .insert("passToken".to_string(), "pt".to_string());
        client
            .cookies
            .insert("userId".to_string(), "42".to_string());
        client
            .cookies
            .insert("cUserId".to_string(), "c42".to_string());
        let header = client.exchange_cookie_header();
        let keys: std::collections::HashSet<&str> = header
            .split("; ")
            .filter_map(|pair| pair.split_once('=').map(|(k, _)| k))
            .collect();
        assert_eq!(
            keys,
            ["deviceId", "passToken", "userId"].into_iter().collect()
        );
        assert!(!header.contains("sdkVersion"));
    }

    #[test]
    fn client_sign_encoding_covers_plus_slash_equals() {
        assert_eq!(encode_client_sign("ab+cd/ef="), "ab%2Bcd%2Fef%3D");
    }

    #[test]
    fn missing_pass_token_is_distinct_error() {
        let client = AuthClient::new(Some("dev123".to_string())).unwrap();
        assert!(matches!(
            client.assert_pass_token(),
            Err(AuthError::MissingPassToken)
        ));
    }
}
