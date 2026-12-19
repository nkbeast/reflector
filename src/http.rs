//! HTTP engine.
//!
//! Two clients are built from one recipe: one for TCP (HTTP/1.1 and HTTP/2, chosen
//! by ALPN) and one for HTTP/3 over QUIC. Requests are routed per origin:
//!
//! * `auto` (default, like a browser): start on TCP; when the server advertises
//!   HTTP/3 with `Alt-Svc`, switch that origin over for the rest of the scan.
//! * `prefer`: try HTTP/3 first for every origin.
//! * `only`: HTTP/3 only, no fallback.
//! * `off`: TCP only.
//!
//! When an HTTP/3 attempt fails in `auto`/`prefer`, the origin is marked as
//! TCP-only and the request is resent, and after three such origins HTTP/3 is
//! dropped for the whole scan (UDP/443 is usually blocked in that case) so the
//! rest of the run is not slowed down.
//!
//! Both clients share one cookie store, so switching protocols mid-scan keeps
//! the same session. Redirects are followed manually so that every hop's headers
//! are kept (a `Location` that carries the value is a reflection too) and
//! `Alt-Svc` is seen on intermediate responses.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use encoding_rs::Encoding;
use futures::{Stream, StreamExt};
use http::{HeaderMap, HeaderValue, Method, Version};
use reqwest::Url;
use serde::Serialize;

use crate::context::{self, DocKind};
use crate::probe::ResponseParts;
use crate::ratelimit::RateLimiter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Http3Mode {
    Auto,
    Prefer,
    Only,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    Http1,
    Http2,
    Http3,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Proto::Http1 => "HTTP/1.1",
            Proto::Http2 => "HTTP/2",
            Proto::Http3 => "HTTP/3",
        }
    }
}

/// Time allowed for an HTTP/3 attempt to an origin that has not answered over
/// QUIC yet, so a blocked UDP path costs seconds rather than the full timeout.
const H3_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// HTTP/3 origins that may fail before it is given up for the whole scan.
const H3_MAX_STRIKES: u32 = 3;
/// How often a request is repeated when HTTP/3 reports a spurious stream reset.
const H3_SPURIOUS_RETRIES: u32 = 2;
/// Upper bound for honouring `Retry-After`.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(15);
const RETRYABLE_STATUSES: &[u16] = &[429, 502, 503, 504];

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub retries: u32,
    pub max_body: usize,
    pub max_redirects: usize,
    pub http1_only: bool,
    pub http3: Http3Mode,
    pub verify_tls: bool,
    /// PEM file with certificate authorities to trust besides the system ones.
    pub ca_bundle: Option<PathBuf>,
    pub proxy: Option<String>,
    pub cookies: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            retries: 2,
            max_body: 5 * 1024 * 1024,
            max_redirects: 10,
            http1_only: false,
            http3: Http3Mode::Auto,
            verify_tls: false,
            ca_bundle: None,
            proxy: None,
            cookies: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Timeout,
    Connect,
    /// TLS handshake failure (deterministic for the scan).
    Tls,
    /// Connection dropped or reset (usually transient).
    Protocol,
    /// The response could not be parsed — repeating the request cannot help.
    BadResponse,
    Body,
    Redirect,
    Invalid,
    Other,
}

#[derive(Debug, Clone)]
pub struct FetchError {
    pub kind: ErrorKind,
    pub message: String,
}

impl FetchError {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        FetchError { kind, message: message.into() }
    }

    fn from_reqwest(e: &reqwest::Error) -> Self {
        let kind = if e.is_timeout() {
            ErrorKind::Timeout
        } else if e.is_connect() {
            ErrorKind::Connect
        } else if e.is_body() || e.is_decode() {
            ErrorKind::Body
        } else if e.is_redirect() {
            ErrorKind::Redirect
        } else if e.is_builder() {
            ErrorKind::Invalid
        } else if e.is_request() {
            // Mostly dropped/reset connections and protocol errors: transient.
            ErrorKind::Protocol
        } else {
            ErrorKind::Other
        };
        // Walk the error chain: the root cause ("connection reset", "certificate
        // verify failed", QUIC errors…) is what explains a failure.
        let mut message = e.to_string();
        let mut causes = String::new();
        let mut source = std::error::Error::source(e);
        let mut depth = 0;
        while let Some(err) = source {
            if depth < 4 {
                let text = err.to_string();
                if !message.contains(&text) {
                    message.push_str(": ");
                    message.push_str(&text);
                }
                causes.push_str(&text);
                causes.push('\n');
            }
            source = err.source();
            depth += 1;
        }
        // reqwest reports TLS failures as connect errors and unparsable responses
        // as request errors; neither can succeed on a retry, so tell them apart.
        // Only the causes are read: the message itself names the URL, and a URL
        // of the target's choosing (`?sslmode=require`) says nothing about the error.
        let causes = causes.to_ascii_lowercase();
        let kind = if ["tls", "certificate", "ssl", "alpn"].iter().any(|w| causes.contains(w)) {
            ErrorKind::Tls
        } else if ["invalid http header", "invalid header", "invalid content-length", "invalid http version", "invalid character in header"].iter().any(|w| causes.contains(w)) {
            ErrorKind::BadResponse
        } else {
            kind
        };
        FetchError { kind, message }
    }

    /// Transient failures worth another attempt.
    pub fn is_retryable(&self) -> bool {
        matches!(self.kind, ErrorKind::Timeout | ErrorKind::Connect | ErrorKind::Protocol | ErrorKind::Body)
    }

    pub fn label(&self) -> &'static str {
        match self.kind {
            ErrorKind::Timeout => "timeout",
            ErrorKind::Connect => "connect error",
            ErrorKind::Tls => "TLS error",
            ErrorKind::Protocol => "connection dropped",
            ErrorKind::BadResponse => "malformed response",
            ErrorKind::Body => "read error",
            ErrorKind::Redirect => "redirect error",
            ErrorKind::Invalid => "invalid request",
            ErrorKind::Other => "error",
        }
    }
}

/// A request to send. The URL is already fully encoded for the wire.
#[derive(Debug, Clone)]
pub struct RequestSpec {
    pub method: Method,
    pub url: String,
    pub headers: HeaderMap,
    pub body: Option<bytes::Bytes>,
    /// Retries for this request; `None` uses the engine's setting.
    pub retries: Option<u32>,
}

impl RequestSpec {
    pub fn get(url: impl Into<String>) -> Self {
        RequestSpec { method: Method::GET, url: url.into(), headers: HeaderMap::new(), body: None, retries: None }
    }
}

/// A fully read response.
#[derive(Debug, Clone, Serialize)]
pub struct Fetched {
    pub status: u16,
    /// Headers of every response in the redirect chain, in order.
    pub headers: Vec<(String, String)>,
    pub final_url: String,
    /// Decoded body text; empty for binary responses.
    pub body: String,
    /// How the body is interpreted; `None` for binary.
    pub doc: Option<DocKind>,
    pub content_type: Option<String>,
    pub charset: String,
    pub proto: Proto,
    pub redirects: u8,
    /// Decoded bytes actually read.
    pub body_bytes: usize,
    /// The body was cut off at the configured limit.
    pub truncated: bool,
    /// Where the headers of the final response start in `headers` (the earlier
    /// ones belong to the redirects).
    #[serde(skip)]
    pub final_header_start: usize,
}

/// Statuses that say the server is busy rather than anything about the request.
pub fn is_busy(status: u16) -> bool {
    matches!(status, 429 | 502 | 503 | 504)
}

impl Fetched {
    /// No answer but "busy": nothing can be read from such a response.
    pub fn is_busy(&self) -> bool {
        is_busy(self.status)
    }

    pub fn parts(&self) -> ResponseParts<'_> {
        ResponseParts {
            status: self.status,
            headers: &self.headers,
            final_url: &self.final_url,
            body: &self.body,
            doc: self.doc,
        }
    }

    /// Headers in wire format (`Name: value` per line) for pattern matching.
    pub fn header_block(&self) -> String {
        let mut out = String::new();
        for (name, value) in &self.headers {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push('\n');
        }
        out
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct StatsSnapshot {
    pub requests: u64,
    pub retries: u64,
    pub errors: u64,
    pub bytes: u64,
    pub http1: u64,
    pub http2: u64,
    pub http3: u64,
    pub h3_fallbacks: u64,
}

#[derive(Default)]
struct Stats {
    requests: AtomicU64,
    retries: AtomicU64,
    errors: AtomicU64,
    bytes: AtomicU64,
    http1: AtomicU64,
    http2: AtomicU64,
    http3: AtomicU64,
    h3_fallbacks: AtomicU64,
}

impl Stats {
    fn snapshot(&self) -> StatsSnapshot {
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        StatsSnapshot {
            requests: get(&self.requests),
            retries: get(&self.retries),
            errors: get(&self.errors),
            bytes: get(&self.bytes),
            http1: get(&self.http1),
            http2: get(&self.http2),
            http3: get(&self.http3),
            h3_fallbacks: get(&self.h3_fallbacks),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum H3State {
    #[default]
    Unknown,
    /// The server advertised HTTP/3, or an HTTP/3 request already succeeded.
    Available,
    Failed,
}

#[derive(Debug, Clone, Copy, Default)]
struct Origin {
    h3: H3State,
    /// Port advertised in `Alt-Svc` when it differs from the origin's.
    alt_port: Option<u16>,
}

pub struct Engine {
    tcp: reqwest::Client,
    h3: Option<reqwest::Client>,
    cfg: EngineConfig,
    limiter: Arc<RateLimiter>,
    origins: Mutex<HashMap<String, Origin>>,
    h3_strikes: AtomicU32,
    h3_disabled: AtomicBool,
    h3_notice_pending: AtomicBool,
    stats: Stats,
}

impl Engine {
    /// Must be called from inside the tokio runtime: the HTTP/3 endpoint binds
    /// its UDP socket right away.
    pub fn new(cfg: EngineConfig, limiter: Arc<RateLimiter>) -> Result<Engine, FetchError> {
        // One crypto provider for the process, shared by TLS and QUIC.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // One jar shared by both clients, so switching protocols keeps the session.
        let store = cfg.cookies.then(|| Arc::new(reqwest::cookie::Jar::default()));
        // HTTP/3 cannot go through an HTTP proxy.
        let want_h3 = !matches!(cfg.http3, Http3Mode::Off) && cfg.proxy.is_none() && !cfg.http1_only;
        let h3 = if want_h3 { Some(build_client(&cfg, store.clone(), true)?) } else { None };
        let tcp = build_client(&cfg, store, false)?;
        Ok(Engine {
            tcp,
            h3,
            cfg,
            limiter,
            origins: Mutex::new(HashMap::new()),
            h3_strikes: AtomicU32::new(0),
            h3_disabled: AtomicBool::new(false),
            h3_notice_pending: AtomicBool::new(false),
            stats: Stats::default(),
        })
    }

    pub fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    pub fn stats(&self) -> StatsSnapshot {
        self.stats.snapshot()
    }

    /// Whether HTTP/3 is available at all in this configuration.
    pub fn h3_enabled(&self) -> bool {
        self.h3.is_some()
    }

    /// HTTP/3 was given up for the rest of the scan since the last call.
    pub fn take_h3_disabled_notice(&self) -> bool {
        self.h3_notice_pending.swap(false, Ordering::Relaxed)
    }

    /// Origins currently known to speak HTTP/3.
    pub fn h3_origins(&self) -> usize {
        self.origins.lock().map(|o| o.values().filter(|o| o.h3 == H3State::Available).count()).unwrap_or(0)
    }

    pub async fn fetch(&self, spec: &RequestSpec) -> Result<Fetched, FetchError> {
        let mut url: Url = spec.url.parse().map_err(|_| FetchError::new(ErrorKind::Invalid, "malformed URL"))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(FetchError::new(ErrorKind::Invalid, format!("unsupported scheme '{}'", url.scheme())));
        }
        let mut method = spec.method.clone();
        let mut body = spec.body.clone();
        // Credentials written in the URL (`https://user:pass@host/`) are sent as
        // a browser sends them, on every hop that stays on the site; an
        // `Authorization` header given explicitly wins over them. They are taken
        // out of the URL itself, so that no request line and no report shows them.
        let mut headers_map = spec.headers.clone();
        let credentials = basic_auth(&url).filter(|_| !headers_map.contains_key("authorization"));
        let _ = url.set_username("");
        let _ = url.set_password(None);
        if let Some(value) = credentials {
            headers_map.insert(http::header::AUTHORIZATION, value);
        }
        let retries = spec.retries.unwrap_or(self.cfg.retries);
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut redirects = 0usize;

        loop {
            let hop = self.with_retries(&url, &method, body.as_ref(), &headers_map, retries).await?;
            self.note_alt_svc(&url, &hop.headers);
            let status = hop.status;

            if is_redirect(status) {
                let location = hop.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("location")).map(|(_, v)| v.clone());
                if let Some(location) = location {
                    if redirects >= self.cfg.max_redirects {
                        return Err(FetchError::new(ErrorKind::Redirect, format!("more than {} redirects", self.cfg.max_redirects)));
                    }
                    let mut next = url
                        .join(&location)
                        .map_err(|e| FetchError::new(ErrorKind::Redirect, format!("bad redirect target {location:?}: {e}")))?;
                    if !matches!(next.scheme(), "http" | "https") {
                        return Err(FetchError::new(ErrorKind::Redirect, format!("redirect to unsupported scheme '{}'", next.scheme())));
                    }
                    // As browsers do: 303 turns anything but HEAD into GET, and 301/302 only POST.
                    if (status == 303 && method != Method::GET && method != Method::HEAD) || (matches!(status, 301 | 302) && method == Method::POST) {
                        method = Method::GET;
                        body = None;
                        for name in ["content-type", "content-length", "transfer-encoding", "content-encoding"] {
                            headers_map.remove(name);
                        }
                    }
                    // A redirect to another site is followed without what belongs to this one …
                    if !same_site(&url, &next) {
                        headers_map = public_headers(&headers_map);
                    }
                    // … and without the credentials the target itself may name: those are the server's, not the user's.
                    let _ = next.set_username("");
                    let _ = next.set_password(None);
                    headers.extend(hop.headers);
                    redirects += 1;
                    url = next;
                    continue;
                }
            }

            let (text, charset) = decode_body(&hop.raw, hop.content_type.as_deref(), hop.doc);
            let final_header_start = headers.len();
            headers.extend(hop.headers);
            let fetched = Fetched {
                status,
                headers,
                final_url: url.to_string(),
                body: text,
                doc: hop.doc,
                content_type: hop.content_type,
                charset,
                proto: hop.proto,
                redirects: redirects.min(u8::MAX as usize) as u8,
                body_bytes: hop.raw.len(),
                truncated: hop.truncated,
                final_header_start,
            };
            return Ok(fetched);
        }
    }

    /// Sends one request, repeating it on transient failures.
    async fn with_retries(&self, url: &Url, method: &Method, body: Option<&bytes::Bytes>, headers: &HeaderMap, retries: u32) -> Result<Hop, FetchError> {
        // A request with a body may change something on the server every time it
        // arrives. It is repeated only when it certainly never arrived: a
        // connection that could not be opened, or a "busy" answer.
        let replayable = body.is_none() || matches!(*method, Method::GET | Method::HEAD);
        let mut attempt: u32 = 0;
        loop {
            self.limiter.acquire().await;
            self.stats.requests.fetch_add(1, Ordering::Relaxed);
            let outcome = self.attempt(url, method, body, headers, replayable).await;
            let wait = match &outcome {
                // Retryable statuses come back without a body, so nothing is read twice.
                Ok(hop) if RETRYABLE_STATUSES.contains(&hop.status) => Some(retry_after(&hop.headers, attempt)),
                Err(e) if e.is_retryable() && (replayable || e.kind == ErrorKind::Connect) => None,
                _ => return outcome,
            };
            if attempt >= retries {
                // Out of attempts: the request failed for good.
                self.stats.errors.fetch_add(1, Ordering::Relaxed);
                return outcome;
            }
            attempt += 1;
            self.stats.retries.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = &outcome {
                trace(format_args!("{method} {url} attempt {attempt}: {e:?}; trying again"));
            }
            // Dropped connections are usually momentary: start with a short pause.
            let wait = wait.unwrap_or_else(|| Duration::from_millis(250u64 << attempt.min(3)));
            tokio::time::sleep(wait).await;
        }
    }

    /// One attempt: chooses the transport and falls back from HTTP/3 to TCP.
    async fn attempt(&self, url: &Url, method: &Method, body: Option<&bytes::Bytes>, headers: &HeaderMap, replayable: bool) -> Result<Hop, FetchError> {
        let key = origin_key(url);
        let (use_h3, probing) = self.wants_h3(url, &key);
        if use_h3 {
            let mut h3_url = url.clone();
            let alt_port = self.origins.lock().ok().and_then(|o| o.get(&key).and_then(|o| o.alt_port)).filter(|p| *p != port_of(url));
            if let Some(port) = alt_port {
                let _ = h3_url.set_port(Some(port));
            }
            let timeout = if probing && self.cfg.http3 != Http3Mode::Only { self.cfg.timeout.min(H3_PROBE_TIMEOUT) } else { self.cfg.timeout };
            let client = self.h3.as_ref().expect("checked by wants_h3");
            let outcome = {
                // A server that answers without reading the request to its end makes
                // QUIC stop our side of the stream (STOP_SENDING 0). When that arrives
                // while the last bytes of the request are still being written, the HTTP/3
                // client cancels the request and reports it as an error on a response
                // that is in fact intact. Nothing was wrong with the request: send it again.
                let mut repeats = 0u32;
                loop {
                    let outcome = self.roundtrip(client, true, method, h3_url.clone(), headers, body, timeout).await;
                    if let Err(e) = &outcome {
                        trace(format_args!("{method} {url} over HTTP/3: {e:?}"));
                    }
                    if !replayable || repeats >= H3_SPURIOUS_RETRIES || !outcome.as_ref().err().is_some_and(is_spurious_h3_reset) {
                        break outcome;
                    }
                    repeats += 1;
                    self.stats.retries.fetch_add(1, Ordering::Relaxed);
                    self.limiter.acquire().await;
                    self.stats.requests.fetch_add(1, Ordering::Relaxed);
                }
            };
            match outcome {
                Ok(hop) => {
                    self.set_h3_state(&key, H3State::Available);
                    self.h3_strikes.store(0, Ordering::Relaxed);
                    return Ok(hop);
                }
                Err(e) => {
                    if self.cfg.http3 == Http3Mode::Only {
                        return Err(e);
                    }
                    self.h3_failed(&key);
                    // Over TCP the request is sent again. That is harmless only
                    // for what may be repeated, or when it never reached the
                    // server over QUIC.
                    if !replayable && e.kind != ErrorKind::Connect {
                        return Err(e);
                    }
                }
            }
            // The resend is a request of its own: it waits for its turn and is counted.
            self.limiter.acquire().await;
            self.stats.requests.fetch_add(1, Ordering::Relaxed);
        }
        self.roundtrip(&self.tcp, false, method, url.clone(), headers, body, self.cfg.timeout).await
    }

    /// Sends the request and reads the body, all within `timeout`.
    ///
    /// `quic` selects the HTTP/3 client's connector: reqwest routes a request to
    /// it only when the request itself is marked `HTTP_3`; without that mark the
    /// very same client would quietly fall back to TCP without any ALPN.
    #[allow(clippy::too_many_arguments)]
    async fn roundtrip(
        &self,
        client: &reqwest::Client,
        quic: bool,
        method: &Method,
        url: Url,
        headers: &HeaderMap,
        body: Option<&bytes::Bytes>,
        timeout: Duration,
    ) -> Result<Hop, FetchError> {
        let max_body = self.cfg.max_body;
        let work = async {
            let mut request = client.request(method.clone(), url).headers(headers.clone());
            if quic {
                request = request.version(Version::HTTP_3);
            }
            if let Some(body) = body {
                request = request.body(body.clone());
            }
            let resp = request.send().await.map_err(|e| FetchError::from_reqwest(&e))?;
            let status = resp.status().as_u16();
            let headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
                .collect();
            let proto = match resp.version() {
                Version::HTTP_3 => Proto::Http3,
                Version::HTTP_2 => Proto::Http2,
                _ => Proto::Http1,
            };
            match proto {
                Proto::Http1 => &self.stats.http1,
                Proto::Http2 => &self.stats.http2,
                Proto::Http3 => &self.stats.http3,
            }
            .fetch_add(1, Ordering::Relaxed);
            // 429/5xx pages are retried; their body is of no use.
            if RETRYABLE_STATUSES.contains(&status) {
                return Ok(Hop { status, headers, proto, raw: Vec::new(), doc: None, content_type: None, truncated: false });
            }
            // Only the headers of a redirect are of use: its body is not waited
            // for beyond the first bytes, and a broken one does not stop the redirect.
            if is_redirect(status) && headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("location")) {
                let _ = read_body(resp, 64 << 10, quic).await;
                return Ok(Hop { status, headers, proto, raw: Vec::new(), doc: None, content_type: None, truncated: false });
            }
            let length = resp.headers().get(reqwest::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok()).filter(|_| !resp.headers().contains_key(reqwest::header::CONTENT_ENCODING));
            let (raw, doc, content_type, truncated) = read_body(resp, max_body, quic).await?;
            self.stats.bytes.fetch_add(raw.len() as u64, Ordering::Relaxed);
            // Over HTTP/3 nothing notices a response that ends before its
            // Content-Length is reached; a page cut short would be read as whole.
            if !truncated && *method != Method::HEAD && !matches!(status, 100..=199 | 204 | 304) && length.is_some_and(|length| length != raw.len()) {
                return Err(FetchError::new(ErrorKind::Body, format!("response ended after {} of the {} bytes its Content-Length announces", raw.len(), length.unwrap_or(0))));
            }
            Ok(Hop { status, headers, proto, raw, doc, content_type, truncated })
        };
        tokio::time::timeout(timeout, work)
            .await
            .unwrap_or_else(|_| Err(FetchError::new(ErrorKind::Timeout, format!("no complete response within {}s", timeout.as_secs_f32()))))
    }

    /// `(use HTTP/3, origin not confirmed yet)`.
    fn wants_h3(&self, url: &Url, key: &str) -> (bool, bool) {
        if self.h3.is_none() || url.scheme() != "https" {
            return (false, false);
        }
        let only = self.cfg.http3 == Http3Mode::Only;
        if !only && self.h3_disabled.load(Ordering::Relaxed) {
            return (false, false);
        }
        let state = self.origins.lock().ok().and_then(|o| o.get(key).map(|o| o.h3)).unwrap_or_default();
        match self.cfg.http3 {
            Http3Mode::Off => (false, false),
            Http3Mode::Only => (true, state != H3State::Available),
            // `prefer` keeps trying origins that have not failed yet.
            Http3Mode::Prefer => (state != H3State::Failed, state != H3State::Available),
            Http3Mode::Auto => (state == H3State::Available, false),
        }
    }

    fn set_h3_state(&self, key: &str, state: H3State) {
        if let Ok(mut origins) = self.origins.lock() {
            origins.entry(key.to_string()).or_default().h3 = state;
        }
    }

    /// Records that HTTP/3 did not work for an origin, and trips the breaker
    /// once too many origins have failed. Every request of an origin that is
    /// already known to fail lands here too: they are not counted again.
    fn h3_failed(&self, key: &str) {
        let newly = match self.origins.lock() {
            Ok(mut origins) => {
                let origin = origins.entry(key.to_string()).or_default();
                let newly = origin.h3 != H3State::Failed;
                origin.h3 = H3State::Failed;
                newly
            }
            Err(_) => true,
        };
        self.stats.h3_fallbacks.fetch_add(1, Ordering::Relaxed);
        if newly {
            let strikes = self.h3_strikes.fetch_add(1, Ordering::Relaxed) + 1;
            if strikes >= H3_MAX_STRIKES && !self.h3_disabled.swap(true, Ordering::Relaxed) {
                self.h3_notice_pending.store(true, Ordering::Relaxed);
            }
        }
    }

    /// Learns from `Alt-Svc` which origins speak HTTP/3.
    fn note_alt_svc(&self, url: &Url, headers: &[(String, String)]) {
        if self.h3.is_none() || !matches!(self.cfg.http3, Http3Mode::Auto) || url.scheme() != "https" {
            return;
        }
        let Some(host) = url.host_str() else { return };
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("alt-svc") {
                continue;
            }
            let Some(alt) = parse_alt_svc(value) else { continue };
            // A different alternative host would need its own certificate/SNI; ignore it.
            if alt.host.as_deref().is_some_and(|h| !h.eq_ignore_ascii_case(host)) {
                continue;
            }
            if let Ok(mut origins) = self.origins.lock() {
                let entry = origins.entry(origin_key(url)).or_default();
                if entry.h3 == H3State::Unknown {
                    entry.h3 = H3State::Available;
                }
                entry.alt_port = (alt.port != port_of(url)).then_some(alt.port);
            }
        }
    }
}

/// Whether `REFLECTOR_TRACE` is set: the engine then says on stderr what it does
/// with each request that goes wrong, for targets whose problems are all timing.
static TRACING: LazyLock<bool> = LazyLock::new(|| std::env::var_os("REFLECTOR_TRACE").is_some());

fn trace(what: std::fmt::Arguments<'_>) {
    static START: LazyLock<std::time::Instant> = LazyLock::new(std::time::Instant::now);
    if *TRACING {
        eprintln!("[trace {:>9.3}s] {what}", START.elapsed().as_secs_f32());
    }
}

struct Hop {
    status: u16,
    headers: Vec<(String, String)>,
    proto: Proto,
    raw: Vec<u8>,
    doc: Option<DocKind>,
    content_type: Option<String>,
    truncated: bool,
}

fn build_client(cfg: &EngineConfig, store: Option<Arc<reqwest::cookie::Jar>>, http3: bool) -> Result<reqwest::Client, FetchError> {
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        // v5 ran with `ssl=False`; self-signed targets are common in testing.
        .danger_accept_invalid_certs(!cfg.verify_tls)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(cfg.connect_timeout)
        .tcp_keepalive(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(usize::MAX)
        // v5 (aiohttp) ignored system proxies; only an explicit `--proxy` is used.
        .no_proxy()
        // Keep multiplexed connections alive through rate-limited scans.
        .http2_keep_alive_interval(Duration::from_secs(30))
        .http2_keep_alive_timeout(Duration::from_secs(15))
        .http2_keep_alive_while_idle(true);
    if let Some(store) = store {
        builder = builder.cookie_provider(store);
    }
    // Both clients are built from this recipe, and the HTTP/3 connector shares
    // the TLS configuration, so a private CA is trusted over QUIC as well.
    if let Some(path) = &cfg.ca_bundle {
        let pem = std::fs::read(path).map_err(|e| FetchError::new(ErrorKind::Invalid, format!("cannot read CA bundle {}: {e}", path.display())))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| FetchError::new(ErrorKind::Invalid, format!("bad CA bundle {}: {e}", path.display())))?;
        if certs.is_empty() {
            return Err(FetchError::new(ErrorKind::Invalid, format!("CA bundle {} contains no certificate", path.display())));
        }
        // Verified with rustls's own verifier on every platform, against the
        // system's roots and this bundle. Left to reqwest's default, the bundle
        // would go to the operating system's verifier on Windows, which judges
        // certificates by its own rules.
        builder = builder.tls_certs_only(system_roots().chain(certs));
    }
    if let Some(proxy) = &cfg.proxy {
        let proxy = reqwest::Proxy::all(proxy).map_err(|e| FetchError::new(ErrorKind::Invalid, format!("bad proxy {proxy:?}: {e}")))?;
        builder = builder.proxy(proxy);
    }
    if http3 {
        builder = builder.http3_prior_knowledge().http3_max_idle_timeout(Duration::from_secs(30));
    } else {
        // HTTP/2 refuses a response whose headers exceed 16 KiB by default (many
        // cookies, echoed tokens), which neither of the other versions does.
        builder = builder.http2_max_header_list_size(256 * 1024);
        if cfg.http1_only {
            builder = builder.http1_only();
        }
    }
    builder.build().map_err(|e| FetchError::from_reqwest(&e))
}

/// The system's root certificates, as reqwest takes them.
fn system_roots() -> impl Iterator<Item = reqwest::Certificate> {
    rustls_native_certs::load_native_certs().certs.into_iter().filter_map(|der| reqwest::Certificate::from_der(der.as_ref()).ok())
}

/// Reads the body up to the limit, deciding as early as possible whether it is
/// text at all. Returns `(raw bytes, document kind, content type, truncated)`.
///
/// v5 used `resp.content.read(N)`, which returns whatever arrived first — often
/// a single TCP chunk — so reflections further down a page were never seen.
async fn read_body(resp: reqwest::Response, cap: usize, quic: bool) -> Result<(Vec<u8>, Option<DocKind>, Option<String>, bool), FetchError> {
    let content_type = resp.headers().get(reqwest::header::CONTENT_TYPE).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let doc = match context::classify_content_type(content_type.as_deref()) {
        context::ContentTypeClass::Binary => return Ok((Vec::new(), None, content_type, false)),
        context::ContentTypeClass::Doc(kind) => Some(kind),
        // Unknown until enough bytes have arrived to sniff.
        context::ContentTypeClass::Unknown => None,
    };

    read_stream(content_type, doc, resp.bytes_stream(), cap, quic).await
}

/// How a body stream's errors become the engine's.
trait StreamError {
    fn fetch_error(&self) -> FetchError;
}

impl StreamError for reqwest::Error {
    fn fetch_error(&self) -> FetchError {
        FetchError::from_reqwest(self)
    }
}

impl StreamError for FetchError {
    fn fetch_error(&self) -> FetchError {
        self.clone()
    }
}

/// Reads the stream to its end or to the limit, deciding as early as possible
/// whether it is text at all. Returns `(raw bytes, document kind, content type,
/// truncated)`.
async fn read_stream<S, E>(
    content_type: Option<String>,
    mut doc: Option<DocKind>,
    mut stream: S,
    cap: usize,
    quic: bool,
) -> Result<(Vec<u8>, Option<DocKind>, Option<String>, bool), FetchError>
where
    S: Stream<Item = Result<bytes::Bytes, E>> + Unpin,
    E: StreamError,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut stops = 0u8;
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(chunk) => chunk,
            // Over HTTP/3 a server that answers before our request is written to
            // its end stops our side of the stream with code 0. reqwest reports
            // that once on the response, although the response itself is whole
            // and goes on after it: read on.
            Err(e) if quic && is_spurious_h3_reset(&e.fetch_error()) && stops < 4 => {
                stops += 1;
                trace(format_args!("body after {} bytes: the request was stopped, not the response; reading on", buf.len()));
                continue;
            }
            Err(e) => return Err(e.fetch_error()),
        };
        if !truncated {
            let room = cap - buf.len();
            if chunk.len() > room {
                buf.extend_from_slice(&chunk[..room]);
                truncated = true;
            } else {
                buf.extend_from_slice(&chunk);
            }
        }
        if doc.is_none() {
            if buf.len() < 4096 {
                continue;
            }
            if context::looks_binary(&buf) {
                return Ok((Vec::new(), None, content_type, false));
            }
            doc = Some(context::sniff_doc_kind(&String::from_utf8_lossy(&buf)));
        }
        if truncated {
            break;
        }
    }
    if doc.is_none() {
        // Fewer than 4096 bytes in the whole body.
        if context::looks_binary(&buf) {
            return Ok((Vec::new(), None, content_type, false));
        }
        doc = Some(context::sniff_doc_kind(&String::from_utf8_lossy(&buf)));
    }
    Ok((buf, doc, content_type, truncated))
}

/// Decodes the body to text following the BOM, the `charset` parameter, the
/// `<meta charset>` and finally UTF-8 (with a legacy 8-bit fallback).
fn decode_body(bytes: &[u8], content_type: Option<&str>, doc: Option<DocKind>) -> (String, String) {
    let (encoding, bom_len) = match Encoding::for_bom(bytes) {
        Some((encoding, len)) => (encoding, len),
        None => {
            // Browsers only honour `<meta charset>` in HTML.
            let meta = || {
                if !matches!(doc, Some(DocKind::Html) | None) {
                    return None;
                }
                let head = String::from_utf8_lossy(&bytes[..bytes.len().min(8192)]);
                context::meta_charset(&head).and_then(|label| Encoding::for_label(label.as_bytes()))
            };
            let picked = context::charset_param(content_type)
                .and_then(|label| Encoding::for_label(label.as_bytes()))
                .or_else(meta)
                .unwrap_or(if std::str::from_utf8(bytes).is_err() { encoding_rs::WINDOWS_1252 } else { encoding_rs::UTF_8 });
            (picked, 0)
        }
    };
    let (text, _, _) = encoding.decode(&bytes[bom_len..]);
    (text.into_owned(), encoding.name().to_string())
}

/// The error reqwest's HTTP/3 client produces when the request stream was stopped
/// by the server with code 0 (see `Engine::attempt`). Code 0 is not an HTTP/3 error
/// code, so nothing was actually refused or cut short.
fn is_spurious_h3_reset(error: &FetchError) -> bool {
    error.message.contains("Remote reset: 0x0")
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Whether a redirect stays where the credentials of the request belong: the
/// same host on the same scheme and port, or upgraded from `http` to `https`.
fn same_site(from: &Url, to: &Url) -> bool {
    let host = |u: &Url| u.host_str().unwrap_or_default().to_ascii_lowercase();
    let same = from.scheme() == to.scheme() && port_of(from) == port_of(to);
    host(from) == host(to) && (same || (from.scheme() == "http" && to.scheme() == "https"))
}

/// What a request keeps when a redirect takes it to another site: what a
/// browser sends there too, and none of the credentials, cookies and private
/// headers that were given for the first one.
fn public_headers(headers: &HeaderMap) -> HeaderMap {
    const PUBLIC: &[&str] = &["accept", "accept-language", "user-agent", "cache-control", "pragma", "dnt", "upgrade-insecure-requests"];
    headers.iter().filter(|(name, _)| PUBLIC.contains(&name.as_str())).map(|(name, value)| (name.clone(), value.clone())).collect()
}

/// The `Authorization` header for credentials written in a URL, when there are any.
fn basic_auth(url: &Url) -> Option<HeaderValue> {
    let password = url.password().unwrap_or("");
    (!url.username().is_empty() || !password.is_empty()).then(|| {
        let mut value = http::HeaderValue::from_str(&format!("Basic {}", crate::encoding::base64(format!("{}:{password}", url.username()).as_bytes()))).expect("base64 is a valid header value");
        value.set_sensitive(true);
        value
    })
}

/// Back-off before the next attempt: `Retry-After` when present, else 2^attempt seconds (as v5).
fn retry_after(headers: &[(String, String)], attempt: u32) -> Duration {
    let backoff = Duration::from_secs(1u64 << attempt.min(4));
    let header = headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("retry-after")).map(|(_, v)| v.trim().to_string());
    match header.as_deref().and_then(|v| v.parse::<u64>().ok()) {
        Some(secs) => backoff.max(Duration::from_secs(secs)).min(MAX_RETRY_WAIT),
        None => backoff,
    }
}

fn port_of(url: &Url) -> u16 {
    url.port_or_known_default().unwrap_or(if url.scheme() == "https" { 443 } else { 80 })
}

/// `scheme://host:port` with default ports normalized — the key HTTP/3 state is cached by.
fn origin_key(url: &Url) -> String {
    format!("{}://{}:{}", url.scheme(), url.host_str().unwrap_or(""), port_of(url))
}

struct AltSvc {
    host: Option<String>,
    port: u16,
}

/// The first `h3` alternative of an `Alt-Svc` header (`h3=":443"; ma=86400, …`).
fn parse_alt_svc(value: &str) -> Option<AltSvc> {
    for alternative in value.split(',') {
        let mut parts = alternative.split(';');
        let (proto, target) = parts.next()?.split_once('=')?;
        if !proto.trim().eq_ignore_ascii_case("h3") {
            continue;
        }
        let target = target.trim().trim_matches('"');
        let (host, port) = match target.rsplit_once(':') {
            Some(("", port)) => (None, port),
            Some((host, port)) if !host.contains(':') => (Some(host.to_string()), port),
            // Bare IPv6 literal in brackets.
            _ => (Some(target.to_string()), "443"),
        };
        return port.parse().ok().map(|port| AltSvc { host, port });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alt(value: &str) -> Option<(Option<String>, u16)> {
        parse_alt_svc(value).map(|a| (a.host, a.port))
    }

    #[test]
    fn alt_svc_parsing() {
        assert_eq!(alt("h3=\":443\"; ma=86400"), Some((None, 443)));
        assert_eq!(alt("h3=\":8443\"; ma=86400, h3-29=\":8443\""), Some((None, 8443)));
        assert_eq!(alt(r#"h3="alt.example:443""#), Some((Some("alt.example".into()), 443)));
        assert_eq!(alt("h3-29=\":443\""), None);
        assert_eq!(alt("hq=\":443\""), None);
        assert_eq!(alt("h3=\"[::1]:443\""), Some((Some("[::1]:443".into()), 443)));
    }

    #[test]
    fn retry_after_is_honoured_but_capped() {
        let h = |v: &str| vec![("Retry-After".to_string(), v.to_string())];
        assert_eq!(retry_after(&h("7"), 0), Duration::from_secs(7));
        assert_eq!(retry_after(&h("600"), 0), MAX_RETRY_WAIT);
        assert_eq!(retry_after(&h("0"), 2), Duration::from_secs(4));
        assert_eq!(retry_after(&[], 0), Duration::from_secs(1));
        assert_eq!(retry_after(&[], 3), Duration::from_secs(8));
    }

    #[test]
    fn body_decoding_follows_bom_charset_and_meta() {
        let (text, cs) = decode_body("<p>café</p>".as_bytes(), Some("text/html; charset=utf-8"), Some(DocKind::Html));
        assert_eq!((text.as_str(), cs.as_str()), ("<p>café</p>", "UTF-8"));
        // Latin-1 bytes announced in the header.
        let (text, cs) = decode_body(b"<p>caf\xe9</p>", Some("text/html; charset=iso-8859-1"), Some(DocKind::Html));
        assert_eq!((text.as_str(), cs.as_str()), ("<p>café</p>", "windows-1252"));
        // Only the meta tag says so.
        let (text, cs) = decode_body(b"<html><head><meta charset=\"iso-8859-1\"></head><p>caf\xe9</p></html>", None, None);
        assert_eq!(text.trim_end(), "<html><head><meta charset=\"iso-8859-1\"></head><p>café</p></html>");
        assert_eq!(cs, "windows-1252");
        // No hint at all and invalid UTF-8: assume a legacy 8-bit encoding instead of U+FFFD soup.
        let (text, _) = decode_body(b"caf\xe9", None, Some(DocKind::Text));
        assert_eq!(text, "café");
        // UTF-16 with BOM.
        let (text, cs) = decode_body(b"\xff\xfeh\x00i\x00", None, None);
        assert_eq!((text.as_str(), cs.as_str()), ("hi", "UTF-16LE"));
        // Unknown charset label falls back to UTF-8.
        let (text, _) = decode_body(b"plain", Some("text/plain; charset=nope-charset"), Some(DocKind::Text));
        assert_eq!(text, "plain");
    }

    #[tokio::test]
    async fn a_stopped_request_is_read_past_over_http3() {
        use bytes::Bytes;
        let stopped = || FetchError::new(ErrorKind::Body, "request or response body error: Remote reset: 0x0");
        let read = |results: Vec<Result<Bytes, FetchError>>, quic: bool| {
            read_stream(Some("text/html".into()), Some(DocKind::Html), futures::stream::iter(results), 1 << 20, quic)
        };
        let page = Bytes::from_static(b"<input value=\"x\">");
        // Over HTTP/3 the one report of the stop is skipped and the response read.
        let (raw, doc, _, truncated) = read(vec![Err(stopped()), Ok(page.clone()), Ok(page.clone())], true).await.expect("the response is whole");
        assert_eq!((raw.len(), truncated, doc), (page.len() * 2, false, Some(DocKind::Html)));
        // Anywhere else such a report is a failure ...
        assert!(read(vec![Err(stopped()), Ok(page.clone())], false).await.is_err());
        // ... and a response that does nothing but report errors is not read as an empty page.
        assert!(read((0..10).map(|_| Err(stopped())).collect(), true).await.is_err());
    }

    #[test]
    fn only_the_code_zero_reset_of_http3_is_spurious() {
        let reset = |text: &str| is_spurious_h3_reset(&FetchError::new(ErrorKind::Protocol, text));
        assert!(reset("error sending request for url (https://h/): Remote reset: 0x0"));
        assert!(reset("error decoding response body: request or response body error: Remote reset: 0x0"));
        // Any other code is a real refusal, and so is the same text outside HTTP/3 errors.
        assert!(!reset("Remote reset: 0x10c"));
        assert!(!reset("Remote reset: 0x100"));
        assert!(!reset("connection closed before message completed"));
    }

    #[test]
    fn error_classification() {
        let e = FetchError::new(ErrorKind::Redirect, "loop");
        assert!(!e.is_retryable());
        assert!(FetchError::new(ErrorKind::Timeout, "t").is_retryable());
    }

    #[test]
    fn a_redirect_keeps_credentials_only_where_they_belong() {
        let site = |a: &str, b: &str| same_site(&a.parse().unwrap(), &b.parse().unwrap());
        assert!(site("https://app.example.com/a", "https://app.example.com/b?x=1"));
        assert!(site("http://app.example.com/a", "https://app.example.com/a"), "upgraded, same host");
        assert!(site("http://app.example.com:8080/a", "http://app.example.com:8080/a"));
        assert!(!site("https://app.example.com/a", "http://app.example.com/a"), "downgraded");
        assert!(!site("https://app.example.com/a", "https://app.example.com:8443/a"));
        assert!(!site("https://app.example.com/a", "https://evil.example.net/a"));
        assert!(!site("https://app.example.com/a", "https://app.example.com.evil.net/a"));
        assert!(!site("https://app.example.com/a", "https://other.example.com/a"));

        let mut headers = HeaderMap::new();
        for (name, value) in [("authorization", "Bearer t"), ("cookie", "sid=1"), ("x-api-key", "k"), ("accept", "text/html"), ("user-agent", "ua"), ("accept-language", "en"), ("content-type", "text/plain"), ("referer", "https://app/") ] {
            headers.insert(name, value.parse().unwrap());
        }
        let public = public_headers(&headers);
        assert_eq!(public.len(), 3);
        for name in ["authorization", "cookie", "x-api-key", "content-type", "referer"] {
            assert!(!public.contains_key(name), "{name} left the site");
        }

        let auth = |url: &str| basic_auth(&url.parse().unwrap()).map(|v| v.to_str().unwrap().to_string());
        assert_eq!(auth("https://alice:secret@app.example.com/").as_deref(), Some("Basic YWxpY2U6c2VjcmV0"));
        assert_eq!(auth("https://app.example.com/"), None);
        assert_eq!(auth("https://:@app.example.com/"), None);
        assert_eq!(auth("https://alice@app.example.com/").as_deref(), Some("Basic YWxpY2U6"));
    }

    #[tokio::test]
    async fn engine_builds_with_and_without_http3() {
        for (mode, proxy, http1) in [(Http3Mode::Auto, None, false), (Http3Mode::Off, None, false), (Http3Mode::Auto, Some("http://127.0.0.1:9"), false), (Http3Mode::Auto, None, true)] {
            let cfg = EngineConfig { http3: mode, proxy: proxy.map(str::to_string), http1_only: http1, ..EngineConfig::default() };
            let engine = Engine::new(cfg, Arc::new(RateLimiter::new(0.0))).unwrap_or_else(|e| panic!("engine for {mode:?} proxy={proxy:?} http1={http1}: {}", e.message));
            assert_eq!(engine.h3_enabled(), matches!(mode, Http3Mode::Auto) && proxy.is_none() && !http1);
        }
    }

    #[tokio::test]
    async fn malformed_requests_are_rejected_without_network() {
        let engine = Engine::new(EngineConfig::default(), Arc::new(RateLimiter::new(0.0))).unwrap();
        let err = engine.fetch(&RequestSpec::get("not a url")).await.err().unwrap();
        assert_eq!(err.kind, ErrorKind::Invalid);
        let err = engine.fetch(&RequestSpec::get("ftp://h/x")).await.err().unwrap();
        assert_eq!(err.kind, ErrorKind::Invalid);
    }

    #[tokio::test]
    async fn timeouts_and_connection_failures_are_reported_cleanly() {
        let cfg = EngineConfig { retries: 0, timeout: Duration::from_millis(800), connect_timeout: Duration::from_millis(400), ..EngineConfig::default() };
        let engine = Engine::new(cfg, Arc::new(RateLimiter::new(0.0))).unwrap();
        // A listener that accepts and never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent_port = listener.local_addr().unwrap().port();
        // Keep the accepted sockets open so the client has to time out.
        let hold = tokio::spawn(async move {
            let mut kept = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                kept.push(stream);
            }
        });
        let err = engine.fetch(&RequestSpec::get(format!("http://127.0.0.1:{silent_port}/"))).await.err().unwrap();
        assert_eq!(err.kind, ErrorKind::Timeout, "{}", err.message);
        hold.abort();
        // A closed port. Windows takes its time to refuse a connection, so there
        // the connect timeout may run out first: either way it is no other kind
        // of failure.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = probe.local_addr().unwrap().port();
        drop(probe);
        let err = engine.fetch(&RequestSpec::get(format!("http://127.0.0.1:{closed_port}/"))).await.err().unwrap();
        assert!(matches!(err.kind, ErrorKind::Connect | ErrorKind::Timeout), "{}", err.message);
        if !cfg!(windows) {
            assert_eq!(err.kind, ErrorKind::Connect, "{}", err.message);
        }
        // The target's own URL text ("ssl", "tls") does not make a connection error a TLS error.
        let err = engine.fetch(&RequestSpec::get(format!("http://127.0.0.1:{closed_port}/tls/sslmode=require"))).await.err().unwrap();
        assert!(matches!(err.kind, ErrorKind::Connect | ErrorKind::Timeout), "{}", err.message);
        if !cfg!(windows) {
            assert_eq!(err.kind, ErrorKind::Connect, "{}", err.message);
        }
        let stats = engine.stats();
        assert_eq!((stats.requests, stats.errors), (3, 3));
    }
}

