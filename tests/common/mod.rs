//! Local HTTP/1.1, HTTP/2 and HTTP/3 servers that all serve the same small test
//! application, so that every protocol can be put through the same checks.
//!
//! Shared by the integration tests; not part of the crate.
//!
//! Routes (the value of the parameter named in brackets is reflected):
//!
//! | route        | parameter | what the application does                                   |
//! |--------------|-----------|-------------------------------------------------------------|
//! | `/attr`      | `q`       | raw reflection in a double-quoted HTML attribute            |
//! | `/js`        | `name`    | raw reflection in a JavaScript string                       |
//! | `/json`      | `cb`      | JSON-escaped reflection                                     |
//! | `/xml`       | `id`      | raw reflection in an XML attribute                          |
//! | `/filter`    | `q`       | HTML-escaped reflection                                     |
//! | `/hdr`       | `q`       | reflection in the `X-Echo` response header only             |
//! | `/redir`     | `to`      | 302 whose `Location` carries the value to `/attr`           |
//! | `/sticky`    | `q`       | reflects `q` and the `sid` cookie it sets to the last `q`   |
//! | `/gzip` etc. | `q`       | raw reflection in a compressed body                         |
//! | `/latin1`    | `q`       | Latin-1 body                                                |
//! | `/utf16`     | `q`       | UTF-16 body with a byte-order mark                          |
//! | `/big`       | `q`       | reflection near the end of a ~1 MB page                     |
//! | `/static`    | —         | the same page whatever the query is                         |
//! | `/waf-cf`    | `q`       | Cloudflare-style block page for `<`                         |
//! | `/waf-generic` | `q`     | anonymous 403 for attack strings                            |
//! | `/retry`     | `q`       | 503 once, then the reflection                               |
//! | `/alt-svc`   | `q`       | reflection plus `Alt-Svc` pointing at the HTTP/3 port       |
//! | `/double`    | `q`       | strips `<`, then decodes a second time                     |
//! | `/lowerhex`  | `q`       | filters `%3C` in the raw request but not `%3c`             |
//! | `/encode-some` | `q`     | encodes `& < > " '` and nothing else                        |
//! | `/fussy`     | `q`       | drops the reflection for a value with more than three special characters |
//! | `/crowded`   | `q`       | 403 for a value with eight or more special characters       |
//! | `/trunc-utf8` | `q`      | cut off by length, multi-byte text right behind             |
//! | `/go`        | `code`,`to` | redirects with `code` to `to` (a path or an absolute URL)  |
//! | `/sink`      | —         | the method, credential headers and body that arrived         |
//! | `/busy`      | `q`       | always 503                                                   |
//! | `/cut20`     | `q`       | the first twenty characters of the value                     |
//! | `/accept-json` | `q`     | 406 unless `Accept` names JSON                               |
//! | `/lang`      | `q`       | reflects only for `Accept-Language: fr`                      |
//! | `/role`      | `q`       | raw for `X-Role: admin`, JSON otherwise                      |
//! | `/texthtml`  | —         | `text/plain` body that looks like a page with a DOM sink     |
//! | `/view`      | `page`, `q` | another page with a DOM sink for `page=profile`           |
//! | `/slow`      | `q`       | the reflection, two seconds late                           |
//! | `/search`    | `q` (form) | POST: reflection of a form field                          |
//! | `/api`       | `message` (JSON) | reflection of a JSON value                          |
//! | `/api/json`  | `message` (JSON) | the same, inside a JSON response                    |
//! | `/api/json-waf` | `message` (JSON) | refuses a raw `<` in the body, not `\u003c`     |
//! | `/echo-cookie` | `theme` (cookie) | reflection of a cookie value                        |
//! | `/echo-agent` | user-agent | reflection of the `User-Agent` header                  |
//! | `/echo-headers` | —      | the request headers as JSON                                 |
//! | anything else | path      | 404 page echoing the requested path                         |

#![allow(dead_code)]

use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use reflector::http::{Engine, EngineConfig, FetchError, Fetched, Http3Mode, RequestSpec};
use reflector::ratelimit::RateLimiter;
use reflector::scanner::ScanConfig;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

const HOST: &str = "127.0.0.1";

// ── Identities ───────────────────────────────────────────────────────────────

pub struct Identity {
    pub cert: CertificateDer<'static>,
    pub key: PrivatePkcs8KeyDer<'static>,
}

fn server_key() -> KeyPair {
    KeyPair::generate().expect("key")
}

fn server_params() -> CertificateParams {
    CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()]).expect("parameters")
}

/// A certificate for `127.0.0.1` and `localhost`, signed with its own key.
pub fn self_signed() -> Identity {
    let key = server_key();
    let cert = server_params().self_signed(&key).expect("certificate");
    Identity { cert: cert.der().clone(), key: PrivatePkcs8KeyDer::from(key.serialize_der()) }
}

/// The same certificate, issued by a private CA that is in no system trust store.
/// Returns the identity and the CA's PEM.
pub fn signed_by_private_ca() -> (Identity, String) {
    let ca_key = server_key();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("parameters");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.extended_key_usages = Vec::new();
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA");
    let key = server_key();
    let cert = server_params().signed_by(&key, &ca).expect("certificate");
    (Identity { cert: cert.der().clone(), key: PrivatePkcs8KeyDer::from(key.serialize_der()) }, ca.pem())
}

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn tls_config(id: &Identity) -> rustls::ServerConfig {
    rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert.clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(id.key.clone_key()))
        .expect("certificate and key")
}

// ── The application ──────────────────────────────────────────────────────────

/// One request as the server saw it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub target: String,
    pub proto: &'static str,
    /// The request method.
    pub method: String,
    pub headers: Vec<(String, String)>,
    /// The request body, if any.
    pub body: Vec<u8>,
}

impl Seen {
    /// Value of header `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
    }
}

/// A response the application wants sent.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    fn text(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Reply {
        Reply { status, headers: vec![("content-type", content_type.to_string())], body: body.into() }
    }

    fn html(body: impl Into<Vec<u8>>) -> Reply {
        Reply::text(200, "text/html; charset=utf-8", body)
    }

    fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Reply {
        self.headers.push((name, value.into()));
        self
    }
}

#[derive(Default)]
pub struct App {
    /// UDP port advertised in `Alt-Svc` (0: do not advertise).
    pub h3_port: AtomicU16,
    /// Responses to `/retry` that were already answered with 503.
    retries_served: AtomicU64,
    /// Where `/ext-other` points its script at: another origin, set by a test.
    other_origin: Mutex<String>,
    seen: Mutex<Vec<Seen>>,
}

impl App {
    pub fn new() -> Arc<App> {
        Arc::new(App::default())
    }

    /// Every request so far.
    pub fn requests(&self) -> Vec<Seen> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Makes `/ext-other` load its script from another origin.
    pub fn set_other_origin(&self, base: &str) {
        *self.other_origin.lock().unwrap_or_else(|e| e.into_inner()) = base.trim_end_matches('/').to_string();
    }

    pub fn requests_to(&self, path: &str) -> Vec<Seen> {
        self.requests().into_iter().filter(|r| r.target.split('?').next() == Some(path)).collect()
    }

    /// Whether `value` was the User-Agent of every request so far.
    pub fn agent_of_every_request(&self, value: &str) -> bool {
        let requests = self.requests();
        !requests.is_empty() && requests.iter().all(|r| r.header("user-agent").as_deref() == Some(value))
    }

    /// Value of header `name` (case-insensitive) in request number `index`.
    pub fn request_header(&self, index: usize, name: &str) -> Option<String> {
        self.requests().get(index)?.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
    }

    async fn answer(&self, proto: &'static str, method: &str, target: &str, headers: &[(String, String)], body: &[u8]) -> Reply {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).push(Seen { target: target.to_string(), proto, method: method.to_string(), headers: headers.to_vec(), body: body.to_vec() });
        // HTTP/2 (and HTTP/3) requests name the whole origin; HTTP/1.1 only the path.
        // (Only a target that begins with a scheme is in absolute form: a query of its own may hold a URL.)
        let origin_form = match ["http://", "https://"].iter().find_map(|scheme| target.strip_prefix(scheme)) {
            Some(rest) => rest.find('/').map(|at| &rest[at..]).unwrap_or("/"),
            None => target,
        };
        let (path, query) = origin_form.split_once('?').unwrap_or((origin_form, ""));
        let value = |name: &str| param(query, name).unwrap_or_default();
        let page = |value: &str| format!("<!doctype html>\n<html>\n<body>\n<input value=\"{value}\">\n</body>\n</html>\n");
        let request_header = |name: &str| headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).unwrap_or("");
        // A page whose body is exactly the given markup.
        let markup = |body: String| Reply::html(format!("<!doctype html>\n<html>\n<body>\n{body}\n</body>\n</html>\n"));

        match path {
            "/attr" => Reply::html(page(&value("q"))),
            "/js" => Reply::html(format!("<html>\n<script>\nvar name = \"{}\";\n</script>\n</html>\n", value("name"))),
            "/json" => Reply::text(200, "application/json; charset=utf-8", format!("{{\"cb\":\"{}\"}}", json_escape(&value("cb")))),
            "/xml" => Reply::text(200, "application/xml", format!("<root id=\"{}\"/>", value("id"))),
            "/filter" => Reply::html(format!("<!doctype html>\n<html>\n<body>\n<input value=\"{}\">\n</body>\n</html>\n", html_escape(&value("q")))),
            "/hdr" => Reply::text(200, "text/plain", "ok").with_header("x-echo", value("q")),
            "/redir" => {
                if value("to").chars().any(char::is_control) {
                    Reply::text(400, "text/plain", "control characters are not allowed in a redirect")
                } else {
                    Reply { status: 302, headers: vec![("location", format!("/attr?q={}", encode_all(&value("to"))))], body: Vec::new() }
                }
            }
            "/sticky" => {
                let sid = request_header("cookie").split(';').find_map(|c| c.trim().strip_prefix("sid=")).unwrap_or("").to_string();
                Reply::html(format!("<!doctype html>\n<html>\n<body>\n<input value=\"{}\">\n<input value=\"{sid}\">\n</body>\n</html>\n", value("q")))
                    .with_header("set-cookie", format!("sid={}; Path=/", value("q")))
            }
            "/gzip" | "/br" | "/zstd" | "/deflate" => {
                let html = page(&value("q")).into_bytes();
                let (encoding, body) = match path {
                    "/gzip" => ("gzip", gzip(&html)),
                    "/br" => ("br", brotli(&html)),
                    "/zstd" => ("zstd", zstd(&html)),
                    _ => ("deflate", zlib(&html)),
                };
                Reply::html(body).with_header("content-encoding", encoding.to_string())
            }
            "/latin1" => {
                let mut body = b"<!doctype html>\n<html>\n<body>\nCaf\xe9 cr\xe8me <input value=\"".to_vec();
                body.extend(value("q").chars().map(|c| if c.is_ascii() { c as u8 } else { b'?' }));
                body.extend_from_slice(b"\">\n</body>\n</html>\n");
                Reply::text(200, "text/html; charset=iso-8859-1", body)
            }
            "/utf16" => {
                let html = format!("<!doctype html>\n<html><head><meta charset=\"utf-16\"></head>\n<body>\n<input value=\"{}\">\n</body>\n</html>\n", value("q"));
                let mut body = vec![0xff, 0xfe];
                for unit in html.encode_utf16() {
                    body.extend_from_slice(&unit.to_le_bytes());
                }
                Reply::text(200, "text/html", body)
            }
            "/big" => {
                let mut html = String::with_capacity(1_100_000);
                html.push_str("<!doctype html>\n<html>\n<body>\n");
                for _ in 0..30_000 {
                    html.push_str("<p>padding padding padding padding padding</p>\n");
                }
                html.push_str(&format!("<input value=\"{}\">\n", value("q")));
                for _ in 0..2_000 {
                    html.push_str("<p>tail</p>\n");
                }
                html.push_str("</body>\n</html>\n");
                Reply::html(html)
            }
            "/static" => Reply::html("<!doctype html>\n<html>\n<body>\n<p>Nothing to see here.</p>\n</body>\n</html>\n"),
            "/waf-cf" => {
                if value("q").contains('<') || value("reflector_waf_check").contains('<') {
                    Reply::text(403, "text/html; charset=utf-8", CLOUDFLARE_PAGE).with_header("cf-ray", "8f1c2a3b4d5e6f7a-SJC").with_header("server", "cloudflare")
                } else {
                    Reply::html(page(&value("q")))
                }
            }
            "/waf-generic" => {
                if value("q").contains(['<', '\'']) || value("reflector_waf_check").contains(['<', '\'']) {
                    Reply::text(403, "text/html", "<html><body><h1>403 Forbidden</h1><p>Request blocked by the security policy.</p></body></html>")
                } else {
                    Reply::html(page(&value("q")))
                }
            }
            "/retry" => {
                if self.retries_served.fetch_add(1, Ordering::SeqCst) < 1 {
                    Reply::text(503, "text/plain", "Service Unavailable").with_header("retry-after", "0".to_string())
                } else {
                    Reply::html(page(&value("q")))
                }
            }
            "/alt-svc" => {
                let reply = Reply::html(page(&value("q")));
                match self.h3_port.load(Ordering::SeqCst) {
                    0 => reply,
                    port => reply.with_header("alt-svc", format!("h3=\":{port}\"; ma=86400")),
                }
            }
            "/double" => Reply::html(page(&decode(&value("q").replace('<', "")))),
            "/lowerhex" => {
                // Only the upper-case escape is noticed in the raw request.
                let raw = query.split('&').find_map(|pair| pair.strip_prefix("q=")).unwrap_or("");
                let shown = if raw.contains("%3C") { value("q").replace('<', "") } else { value("q") };
                Reply::html(page(&shown))
            }
            "/slow" => {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Reply::html(page(&value("q")))
            }
            "/echo-headers" => {
                let headers: Vec<String> = headers.iter().map(|(n, v)| format!("{}: {}", json_escape(n), json_escape(v))).collect();
                Reply::text(200, "application/json", format!("{{\"proto\":\"{proto}\",\"headers\":[{}]}}", headers.join(",")))
            }
            "/search" => Reply::html(page(&param(&String::from_utf8_lossy(body), "q").unwrap_or_default())),
            "/api/json" => Reply::text(200, "application/json; charset=utf-8", format!("{{\"message\":\"{}\"}}", json_escape(&json_field(body, "message")))),
            "/api/json-waf" if body.contains(&b'<') => Reply::text(403, "text/html", FORBIDDEN_PAGE),
            "/api" | "/api/json-waf" => Reply::html(page(&json_field(body, "message"))),
            "/echo-cookie" => Reply::html(page(request_header("cookie").split(';').find_map(|c| c.trim().strip_prefix("theme=")).unwrap_or(""))),
            "/echo-agent" => Reply::html(format!("<!doctype html>\n<html>\n<body>\n<div data-agent=\"{}\">agent</div>\n</body>\n</html>\n", request_header("user-agent"))),
            // ── Reflection positions with rules of their own ──────────────────
            "/event" => markup(format!("<div onclick=\"go('{}')\">go</div>", value("q"))),
            "/event-enc" => markup(format!("<div onclick=\"go('{}')\">go</div>", html_escape(&value("q")))),
            "/event-load" => markup(format!("<body onload=\"init('{}')\">", html_escape(&value("q")))),
            // The handler's own string is quoted like the attribute around it.
            "/event-dbl" => markup(format!("<div onclick=\"go(&quot;{}&quot;)\">go</div>", html_escape(&value("q")))),
            "/url" => markup(format!("<iframe src=\"{}\"></iframe>", value("q"))),
            "/url-enc" => markup(format!("<a href=\"{}\">link</a>", html_escape(&value("q")))),
            "/url-mid" => markup(format!("<a href=\"/r?u={}\">link</a>", value("q"))),
            "/srcdoc" => markup(format!("<iframe srcdoc=\"{}\"></iframe>", html_escape(&value("q")))),
            "/template" => markup(format!("<template><div>{}</div></template>", value("q"))),
            "/select" => markup(format!("<select><option>{}</option></select>", value("q"))),
            "/script-attr" => markup(format!("<script src=\"{}\"></script>", value("q"))),
            "/textarea" => markup(format!("<textarea>{}</textarea>", value("q"))),
            "/mustache" => markup(format!("<div ng-app ng-controller=\"App\"><p>{{{{ {} }}}}</p></div>", value("q"))),
            "/meta" => markup(format!("<meta http-equiv=\"refresh\" content=\"0;url={}\">", value("q"))),
            "/jsonp" | "/jsonp-strict" => {
                let reply = Reply::text(200, "application/json; charset=utf-8", format!("cb({{\"q\":\"{}\"}})", value("q")));
                if path == "/jsonp-strict" {
                    reply.with_header("x-content-type-options", "nosniff")
                } else {
                    reply
                }
            }
            // ── DOM-based XSS: the value never passes through the server ──
            "/dom" => markup(
                r#"<div id="out"></div>
<script>
var q = location.hash.substr(1);
document.getElementById('out').innerHTML = q;
</script>"#
                    .to_string(),
            ),
            // Reads the URL, writes nothing dangerous.
            "/dom-safe" => markup(
                r#"<div id="out"></div>
<script>
var q = location.hash.substr(1);
document.getElementById('out').textContent = q;
$('#x').attr('href', '/go?u=' + encodeURIComponent(location.search));
history.replaceState(null, '', location.pathname);
</script>"#
                    .to_string(),
            ),
            "/dom-message" => markup(
                r#"<div id="out"></div>
<script>
window.addEventListener('message', function (event) {
  document.getElementById('out').innerHTML = event.data;
});
</script>"#
                    .to_string(),
            ),
            // The value lands in an element whose content the script copies into a sink.
            "/dom-gadget" => markup(format!(
                "<input type=\"hidden\" id=\"query\" value=\"{}\">\n<div id=\"out\"></div>\n<script>\ndocument.getElementById('out').innerHTML = document.getElementById('query').value;\n</script>",
                value("q")
            )),
            // The same with the value encoded by the server: the browser decodes it when it reads the element.
            "/dom-gadget-enc" => markup(format!(
                "<input type=\"hidden\" id=\"query\" value=\"{}\">\n<div id=\"out\"></div>\n<script>\ndocument.getElementById('out').innerHTML = document.getElementById('query').value;\n</script>",
                html_escape(&value("q"))
            )),
            // The value is encoded and the script reads an element it is not in.
            "/dom-gadget-other" => markup(format!(
                "<input type=\"hidden\" id=\"other\" value=\"{}\">\n<input type=\"hidden\" id=\"query\" value=\"\">\n<script>\ndocument.getElementById('out').innerHTML = document.getElementById('query').value;\n</script>",
                value("q")
            )),
            "/dom-binding" => markup(
                r#"<div id="app"><p v-html="message"></p></div>
<script>
new Vue({ el: '#app', data: { message: 'static' } });
</script>"#
                    .to_string(),
            ),
            "/dom-external" | "/dom-external-again" => markup(r#"<div id="out"></div><script src="/assets/app.js"></script>"#.to_string()),
            "/dom-external-404" => markup(r#"<div id="out"></div><script src="/dom/missing.js"></script>"#.to_string()),
            "/assets/app.js" => Reply::text(200, "application/javascript; charset=utf-8", "var q = window.name;\ndocument.getElementById('out').innerHTML = q;\n"),
            // ── Redirects, and what a request keeps across them ──────────────────
            "/go" => Reply { status: value("code").parse().unwrap_or(302), headers: vec![("location", value("to"))], body: Vec::new() },
            "/loop" => Reply { status: 302, headers: vec![("location", "/loop".to_string())], body: Vec::new() },
            // What arrived: the method, the headers that carry credentials, and the body.
            "/sink" => markup(format!(
                "<p>{} auth={} cookie={} key={} lang={} body={}</p>",
                method,
                request_header("authorization"),
                request_header("cookie"),
                request_header("x-api-key"),
                request_header("accept-language"),
                String::from_utf8_lossy(body)
            )),
            "/ext-other" => markup(format!("<div id=\"out\"></div><script src=\"{}/assets/app.js\"></script>", self.other_origin.lock().unwrap_or_else(|e| e.into_inner()))),
            "/bighdr" => markup(format!("<input value=\"{}\">", value("q"))).with_header("x-big", "x".repeat(20_000)),
            // ── Answers a scan has to tell apart ─────────────────────────────────
            "/busy" => Reply::text(503, "text/plain", "Service Unavailable"),
            "/strip-all" => markup(format!("<input value=\"{}\">", value("q").chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>())),
            "/cut20" => markup(format!("<input value=\"{}\">", value("q").chars().take(20).collect::<String>())),
            "/accept-json" if !request_header("accept").contains("application/json") => Reply::text(406, "text/plain", "JSON only"),
            "/accept-json" => markup(format!("<input value=\"{}\">", value("q"))),
            "/lang" if request_header("accept-language").starts_with("fr") => markup(format!("<input value=\"{}\">", value("q"))),
            "/lang" => markup("<p>Bienvenue</p>".to_string()),
            "/role" if request_header("x-role") == "admin" => markup(format!("<input value=\"{}\">", value("q"))),
            "/role" => Reply::text(200, "application/json; charset=utf-8", format!("{{\"q\":\"{}\"}}", json_escape(&value("q")))),
            "/texthtml" => Reply::text(200, "text/plain", "<div id=\"out\"></div>\n<script>\nvar q = location.hash.substr(1);\ndocument.getElementById('out').innerHTML = q;\n</script>"),
            "/view" if value("page") == "profile" => markup(format!(
                "<input value=\"{}\">\n<div id=\"out\"></div>\n<script>\nvar q = location.hash.substr(1);\ndocument.getElementById('out').innerHTML = q;\n</script>",
                value("q")
            )),
            "/view" => markup(format!("<input value=\"{}\">", value("q"))),
            // ── The page's script carries a reflected value on: by the sink it meets ──
            "/dom-href" => markup(format!(
                "<input id=\"query\" value=\"{}\">\n<a id=\"link\">link</a>\n<script>\n$('#link').attr('href', $('#query').val());\n</script>",
                value("q").replace(['(', ')', '/'], "")
            )),
            "/dom-parse" => markup(format!(
                "<input id=\"query\" value=\"{}\">\n<script>\nnew DOMParser().parseFromString($('#query').val(), 'text/html');\n</script>",
                value("q")
            )),
            "/dom-copy" => markup(format!(
                "<div id=\"box\">{}</div><div id=\"out\"></div>\n<script>\ndocument.getElementById('out').innerHTML = document.getElementById('box').innerHTML;\n</script>",
                html_escape(&value("q"))
            )),
            "/dom-child" => markup(format!(
                "<div id=\"query\"><span>{}</span></div><div id=\"out\"></div>\n<script>\ndocument.getElementById('out').innerHTML = document.getElementById('query').innerHTML;\n</script>",
                value("q")
            )),
            "/csp" => markup(format!("<input value=\"{}\">", value("q"))).with_header("content-security-policy", "script-src 'self'".to_string()),
            "/csp-lax" => markup(format!("<input value=\"{}\">", value("q"))).with_header("content-security-policy", "script-src 'self' 'unsafe-inline'".to_string()),
            "/download" => markup(format!("<input value=\"{}\">", value("q"))).with_header("content-disposition", "attachment; filename=\"page.html\"".to_string()),
            "/text" => Reply::text(200, "text/plain; charset=utf-8", format!("<input value=\"{}\">\n", value("q"))),
            "/trunc" => markup(format!("<input value=\"{}\">", value("q").chars().take(10).collect::<String>())),
            "/trunc-word" => markup(format!("<input value=\"{}\">", value("q").split('<').next().unwrap_or(""))),
            // Cut off by length, with multi-byte text right behind the reflection.
            "/trunc-utf8" => markup(format!("<input value=\"{}\"> àéîöü àéîöü àéîöü", value("q").chars().take(10).collect::<String>())),
            // ── Fast mode: what one batched probe for every character runs into ──
            // Encodes the five characters a typical application encodes, and no others.
            "/encode-some" => markup(format!("<input value=\"{}\">", html_escape(&value("q")))),
            // Drops the reflection once a value carries more than three special characters.
            "/fussy" => {
                if value("q").matches(['<', '>', '"', '\'', '&', '`']).count() > 3 {
                    markup("<p>Nothing found for that.</p>".to_string())
                } else {
                    markup(format!("<input value=\"{}\">", value("q")))
                }
            }
            // Refuses a value with eight or more special characters.
            "/crowded" => {
                if value("q").matches(['<', '>', '"', '\'', '&', '`', '(', ')', '{', '}', '|', ';', '\\']).count() >= 8 {
                    Reply::text(403, "text/html", FORBIDDEN_PAGE)
                } else {
                    markup(format!("<input value=\"{}\">", value("q")))
                }
            }
            "/sanitize" => {
                // Removes the dangerous words from whatever is sent.
                let cleaned = value("q").replace("<script>", "").replace("</script>", "").replace("onerror=", "").replace("alert(", "aler(");
                markup(format!("<input value=\"{}\">", cleaned))
            }
            // The value is decoded before it is reflected, as redirects and
            // serialised data often are.
            "/b64" | "/hex" => {
                let decoded = if path == "/b64" { unbase64(&value("d")) } else { unhex(&value("d")) };
                markup(format!("<input value=\"{}\">", decoded))
            }
            // Every parameter, decoded as a framework would, for the speed
            // measurement. Linear in the number of parameters, so that it is the
            // scanner that is measured and not this application.
            "/many" => {
                let inputs: Vec<String> = query.split('&').filter_map(|pair| pair.split_once('=')).map(|(name, value)| format!("<input name=\"{}\" value=\"{}\">", decode(name), decode(value))).collect();
                markup(inputs.join("\n"))
            }
            "/keyword-waf" => {
                if ["<script", "onerror", "javascript:"].iter().any(|word| value("q").contains(word)) {
                    Reply::text(403, "text/html", FORBIDDEN_PAGE)
                } else {
                    markup(format!("<input value=\"{}\">", value("q")))
                }
            }
            _ => Reply::text(404, "text/html; charset=utf-8", format!("<!doctype html>\n<html>\n<body>\n<h1>Not found</h1>\n<p>Requested: {}</p>\n</body>\n</html>\n", decode(path))),
        }
    }
}

const FORBIDDEN_PAGE: &str = "<html><body><h1>403 Forbidden</h1><p>Request blocked by the security policy.</p></body></html>";

/// Standard Base64, as a lenient server library would decode it.
fn unbase64(text: &str) -> String {
    let value = |c: u8| -> Option<u8> {
        match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
        }
    };
    let mut out = Vec::new();
    let mut group = [0u8; 4];
    let mut have = 0;
    for byte in text.bytes().take_while(|b| *b != b'=') {
        let Some(v) = value(byte) else { break };
        group[have] = v;
        have += 1;
        if have == 4 {
            out.extend_from_slice(&[group[0] << 2 | group[1] >> 4, group[1] << 4 | group[2] >> 2, group[2] << 6 | group[3]]);
            have = 0;
        }
    }
    match have {
        2 => out.extend_from_slice(&[group[0] << 2 | group[1] >> 4]),
        3 => out.extend_from_slice(&[group[0] << 2 | group[1] >> 4, group[1] << 4 | group[2] >> 2]),
        _ => {}
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn unhex(text: &str) -> String {
    let bytes: Vec<u8> = text.as_bytes().chunks(2).filter(|pair| pair.len() == 2 && pair.iter().all(|b| b.is_ascii_hexdigit())).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("hex"), 16).expect("hex")).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Value of the string field `name` at the top level of a JSON body.
fn json_field(body: &[u8], name: &str) -> String {
    serde_json::from_slice::<serde_json::Value>(body).ok().and_then(|value| value.get(name).and_then(serde_json::Value::as_str).map(str::to_string)).unwrap_or_default()
}

const CLOUDFLARE_PAGE: &str = "<!doctype html>\n<html>\n<head><title>Attention Required! | Cloudflare</title></head>\n<body>\n<h1>Sorry, you have been blocked</h1>\n</body>\n</html>\n";

// ── Encoding helpers ─────────────────────────────────────────────────────────

/// Percent-decoding as a typical web framework does it (`+` meaning space).
pub fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() && bytes[i + 1].is_ascii_hexdigit() && bytes[i + 2].is_ascii_hexdigit() => {
                out.push(u8::from_str_radix(&value[i + 1..i + 3], 16).expect("hex"));
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Value of query parameter `name`.
pub fn param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (decode(key) == name).then(|| decode(value))
    })
}

/// Percent-encodes everything but unreserved characters.
pub fn encode_all(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn html_escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#x27;")
}

pub fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).expect("gzip");
    encoder.finish().expect("gzip")
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).expect("zlib");
    encoder.finish().expect("zlib")
}

fn brotli(data: &[u8]) -> Vec<u8> {
    let mut reader = brotli::enc::reader::CompressorReader::new(data, 4096, 5, 22);
    let mut out = Vec::new();
    reader.read_to_end(&mut out).expect("brotli");
    out
}

fn zstd(data: &[u8]) -> Vec<u8> {
    zstd::stream::encode_all(data, 3).expect("zstd")
}

// ── Servers ──────────────────────────────────────────────────────────────────

fn proto_label(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_3 => "HTTP/3",
        http::Version::HTTP_2 => "HTTP/2",
        _ => "HTTP/1.1",
    }
}

fn headers_of(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers.iter().map(|(n, v)| (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect()
}

async fn serve(app: Arc<App>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    use http_body_util::BodyExt;
    let (parts, body) = req.into_parts();
    let body = body.collect().await.map(|collected| collected.to_bytes()).unwrap_or_default();
    let reply = app.answer(proto_label(parts.version), parts.method.as_str(), &parts.uri.to_string(), &headers_of(&parts.headers), &body).await;
    let mut response = Response::builder().status(StatusCode::from_u16(reply.status).expect("status"));
    for (name, value) in &reply.headers {
        response = response.header(*name, value.as_str());
    }
    response.body(Full::new(Bytes::from(reply.body))).unwrap_or_else(|_| Response::builder().status(500).body(Full::new(Bytes::from_static(b"bad header"))).expect("response"))
}

/// Plain HTTP/1.1.
pub async fn start_h1(app: Arc<App>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind((HOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        loop {
            let Ok((io, _)) = listener.accept().await else { break };
            let app = app.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let app = app.clone();
                    async move { Ok::<_, Infallible>(serve(app, req).await) }
                });
                // Keep header names as written, so case-insensitive matching is exercised.
                let _ = hyper::server::conn::http1::Builder::new().preserve_header_case(true).serve_connection(TokioIo::new(io), service).await;
            });
        }
    });
    addr
}

/// TLS with the given ALPN preference list (`b"h2"`, `b"http/1.1"`).
pub async fn start_tls(app: Arc<App>, id: &Identity, alpn: &[&[u8]]) -> SocketAddr {
    let mut tls = tls_config(id);
    tls.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind((HOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        loop {
            let Ok((io, _)) = listener.accept().await else { break };
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(io).await else { return };
                let service = service_fn(move |req| {
                    let app = app.clone();
                    async move { Ok::<_, Infallible>(serve(app, req).await) }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls), service).await;
            });
        }
    });
    addr
}

/// HTTP/3 over QUIC; returns the UDP port.
pub async fn start_h3(app: Arc<App>, id: &Identity) -> u16 {
    let mut tls = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(vec![id.cert.clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(id.key.clone_key()))
        .expect("certificate and key");
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(30)).expect("idle timeout")));
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).expect("QUIC config")));
    server_config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0))).expect("UDP socket");
    let port = endpoint.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let app = app.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(conn) => conn,
                    Err(e) => {
                        test_trace(format_args!("HTTP/3 connection failed: {e:?}"));
                        return;
                    }
                };
                let mut h3_conn = match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
                    Ok(conn) => conn,
                    Err(e) => {
                        test_trace(format_args!("HTTP/3 setup failed: {e:?}"));
                        return;
                    }
                };
                test_trace(format_args!("HTTP/3 connection ready"));
                loop {
                    match h3_conn.accept().await {
                        Ok(Some(resolver)) => {
                            // Each request is answered in its own task, so this loop
                            // keeps accepting while an answer is in flight. The request
                            // itself is never read to its end — as many real servers do
                            // not for a bodyless request — which makes QUIC tell the
                            // client to stop sending; the engine has to cope with that.
                            let app = app.clone();
                            tokio::spawn(async move {
                                let Ok((req, mut stream)) = resolver.resolve_request().await else { return };
                                let mut body = Vec::new();
                                if req.headers().contains_key("content-length") {
                                    // Read the request body to its end.
                                    use bytes::Buf as _;
                                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                        while chunk.has_remaining() {
                                            body.extend_from_slice(chunk.chunk());
                                            chunk.advance(chunk.remaining());
                                        }
                                    }
                                }
                                let reply = app.answer("HTTP/3", req.method().as_str(), &req.uri().to_string(), &headers_of(req.headers()), &body).await;
                                let mut response = http::Response::builder().status(reply.status);
                                for (name, value) in &reply.headers {
                                    response = response.header(*name, value.as_str());
                                }
                                test_trace(format_args!("HTTP/3 {} {}: answering {}", req.method(), req.uri(), reply.status));
                                match response.body(()) {
                                    Ok(response) => {
                                        if let Err(e) = stream.send_response(response).await {
                                            test_trace(format_args!("HTTP/3 {}: headers not sent: {e:?}", req.uri()));
                                        } else {
                                            if let Err(e) = stream.send_data(Bytes::from(reply.body)).await {
                                                test_trace(format_args!("HTTP/3 {}: data not sent: {e:?}", req.uri()));
                                            } else {
                                                test_trace(format_args!("HTTP/3 {}: data sent", req.uri()));
                                            }
                                            if let Err(e) = stream.finish().await {
                                                test_trace(format_args!("HTTP/3 {}: not finished: {e:?}", req.uri()));
                                            } else {
                                                test_trace(format_args!("HTTP/3 {}: finished", req.uri()));
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        let error = http::Response::builder().status(500).body(()).expect("response");
                                        let _ = stream.send_response(error).await;
                                    }
                                }
                            });
                        }
                        Ok(None) => {
                            test_trace(format_args!("HTTP/3 connection ended: no more requests"));
                            break;
                        }
                        Err(e) => {
                            test_trace(format_args!("HTTP/3 connection ended: {e:?}"));
                            break;
                        }
                    }
                }
            });
        }
    });
    port
}

/// What the test servers do, on stderr, when `REFLECTOR_TEST_TRACE` is set.
fn test_trace(what: std::fmt::Arguments<'_>) {
    static START: std::sync::LazyLock<std::time::Instant> = std::sync::LazyLock::new(std::time::Instant::now);
    if std::env::var_os("REFLECTOR_TEST_TRACE").is_some() {
        eprintln!("[test server {:>9.3}s] {what}", START.elapsed().as_secs_f32());
    }
}

/// A server that writes its response head by hand, the way C/C++ and scripted
/// applications do, reflecting `q` into the `X-Echo` header and the body
/// without any validation. A line break in the value therefore splits the
/// response head. Plain HTTP/1.1, keep-alive.
pub async fn start_raw_header_echo() -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind((HOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("address");
    tokio::spawn(async move {
        loop {
            let Ok((mut io, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match io.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let target = head.lines().next().and_then(|line| line.split(' ').nth(1)).unwrap_or("").to_string();
                    let value = param(target.split_once('?').map_or("", |(_, q)| q), "q").unwrap_or_default();
                    let body = format!("<html><body>{value}</body></html>");
                    let text = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nX-Echo: {value}\r\n\r\n{body}", body.len());
                    if io.write_all(text.as_bytes()).await.is_err() {
                        return;
                    }
                    let end_of_head = head.find("\r\n\r\n").expect("checked above") + 4;
                    buf.drain(..end_of_head.min(buf.len()));
                }
            });
        }
    });
    addr
}

// ── Engine helpers ───────────────────────────────────────────────────────────

/// The scan without its last stage, the whole-payload checks: for the tests
/// that are about the probing itself and count what it sends.
pub fn quiet() -> ScanConfig {
    ScanConfig { payload_checks: false, ..ScanConfig::default() }
}

pub fn engine_config(http3: Http3Mode) -> EngineConfig {
    EngineConfig { timeout: Duration::from_secs(10), connect_timeout: Duration::from_secs(10), retries: 0, http3, ..EngineConfig::default() }
}

pub fn new_engine(cfg: EngineConfig) -> Arc<Engine> {
    Arc::new(Engine::new(cfg, Arc::new(RateLimiter::new(0.0))).expect("engine"))
}

pub async fn get(engine: &Engine, url: &str) -> Result<Fetched, FetchError> {
    engine.fetch(&RequestSpec::get(url)).await
}

pub fn https(addr: SocketAddr) -> String {
    format!("https://{addr}")
}

pub fn http(addr: SocketAddr) -> String {
    format!("http://{addr}")
}
