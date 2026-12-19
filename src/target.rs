//! Testable values and the requests that carry them.
//!
//! A *target* is one place a value can be injected — a query parameter, a form or
//! JSON body field, a cookie, a header or the URL path — together with everything
//! needed to rebuild the request with any payload in that place. Everything
//! around the injected value is reproduced byte for byte, so signed URLs and
//! unusual encodings keep working (v5 rebuilt the whole query with `urlencode`).
//!
//! Requests come either from a bare URL or from a saved raw request
//! (`--request FILE`, as exported from a proxy):
//!
//! ```text
//! POST /search HTTP/1.1
//! Host: example.com
//! Cookie: theme=dark; lang=en
//! Content-Type: application/x-www-form-urlencoded
//!
//! q=test&page=2
//! ```

use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use serde::Serialize;

use crate::encoding::{percent_encode, Decoder, PayloadEncoding};
use crate::http::RequestSpec;
use crate::url::{percent_decode, sanitize_raw_component, split_pairs, split_url};

/// Where in a request a value is injected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamLocation {
    Query,
    /// The last segment of the URL path (routers and 404 pages echo it).
    Path,
    Cookie,
    Header,
    /// A field of an `application/x-www-form-urlencoded` request body.
    Form,
    /// A string value of a JSON request body.
    Json,
    /// Nothing is injected: the page is fetched for what its script does with
    /// the values it reads.
    Page,
}

impl ParamLocation {
    pub fn label(self) -> &'static str {
        match self {
            ParamLocation::Query => "query",
            ParamLocation::Path => "path",
            ParamLocation::Cookie => "cookie",
            ParamLocation::Header => "header",
            ParamLocation::Form => "form",
            ParamLocation::Json => "json",
            ParamLocation::Page => "page",
        }
    }

    /// The value travels percent-encoded, like a query parameter.
    pub fn is_percent_encoded(self) -> bool {
        matches!(self, ParamLocation::Query | ParamLocation::Path | ParamLocation::Cookie | ParamLocation::Form)
    }

    /// Whether a probed character can be put on the wire here: a header value
    /// cannot carry a line break.
    pub fn allows(self, c: char) -> bool {
        !(matches!(self, ParamLocation::Cookie | ParamLocation::Header) && matches!(c, '\n' | '\r'))
    }
}

/// Which values of a request, besides its query parameters, are tested.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TargetOptions {
    /// The last segment of the URL path.
    pub path: bool,
    /// Every cookie of the request.
    pub cookies: bool,
    /// Headers whose value is tested too (any case).
    pub headers: Vec<String>,
}

/// Headers most often worth testing when `--inject-headers` names none.
pub const DEFAULT_INJECTED_HEADERS: &[&str] = &["user-agent", "referer", "x-forwarded-for", "x-forwarded-host"];

/// A saved raw HTTP request, before it is turned into an [`OriginalRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRequest {
    pub method: String,
    /// The path, or an absolute URL.
    pub target: String,
    /// Header names are lowercased.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Parses a raw HTTP request as a proxy saves it. Line endings may be LF or CRLF.
pub fn parse_raw_request(text: &str) -> Result<RawRequest, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text).replace("\r\n", "\n");
    let text = text.trim_start_matches('\n');
    let (head, body) = match text.split_once("\n\n") {
        Some((head, body)) => (head, body),
        None => (text.trim_end_matches('\n'), ""),
    };
    let mut lines = head.lines();
    let first = lines.next().filter(|line| !line.trim().is_empty()).ok_or("the request is empty")?;
    let mut parts = first.split_whitespace();
    let method = parts.next().ok_or("the request line has no method")?;
    let target = parts.next().ok_or("the request line has no path")?;
    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| format!("not a header line: {line:?}"))?;
        if name.trim().is_empty() {
            return Err(format!("header without a name: {line:?}"));
        }
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    if !headers.iter().any(|(name, _)| name == "host") && !target.contains("://") {
        return Err("the request has neither a Host header nor an absolute URL".into());
    }
    Ok(RawRequest { method: method.to_string(), target: target.to_string(), headers, body: body.to_string() })
}

/// An original request: what the targets of one input are built from.
#[derive(Debug, Clone)]
pub struct OriginalRequest {
    /// The URL as findings report it.
    pub url: String,
    pub method: Method,
    /// Headers other than `Host` and `Content-Length` (names lowercased).
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    pub options: TargetOptions,
}

impl OriginalRequest {
    /// The request as it is, as a target: nothing is injected and the page is
    /// fetched for what its script does with the values it reads.
    pub fn page_target(&self) -> ParamTarget {
        let body = self.body.as_deref().map(Arc::from);
        ParamTarget::new(&self.url, String::new(), ParamLocation::Page, String::new(), self.method.clone(), self.headers.clone(), body, Slot::Whole)
    }

    /// A plain `GET` of `url`, whose query parameters are the targets.
    pub fn from_url(url: &str, options: TargetOptions) -> OriginalRequest {
        OriginalRequest { url: url.to_string(), method: Method::GET, headers: Vec::new(), body: None, options }
    }

    /// A request with a body given on the command line (`--method`, `--data`, `--json`).
    pub fn with_body(url: &str, method: Option<String>, form: Option<String>, json: Option<String>, options: TargetOptions) -> Result<OriginalRequest, String> {
        let (content_type, body) = match (form, json) {
            (Some(_), Some(_)) => return Err("--data and --json cannot be combined".into()),
            (Some(form), None) => ("application/x-www-form-urlencoded", form),
            (None, Some(json)) => ("application/json", json),
            (None, None) => ("", String::new()),
        };
        let method = match method {
            Some(method) => Method::from_bytes(method.to_ascii_uppercase().as_bytes()).map_err(|_| format!("unknown method {method:?}"))?,
            None if body.is_empty() => Method::GET,
            None => Method::POST,
        };
        let mut headers = Vec::new();
        if !content_type.is_empty() {
            headers.push(("content-type".to_string(), content_type.to_string()));
        }
        Ok(OriginalRequest { url: url.to_string(), method, headers, body: (!body.is_empty()).then_some(body), options })
    }

    /// Turns a saved raw request into an original one. A path is resolved against
    /// the request's `Host` header and `default_scheme`.
    pub fn from_raw(raw: &RawRequest, default_scheme: &str, options: TargetOptions) -> Result<OriginalRequest, String> {
        let host = raw.headers.iter().find(|(name, _)| name == "host").map(|(_, value)| value.trim()).unwrap_or("");
        let mut url = if raw.target.contains("://") {
            raw.target.clone()
        } else if raw.target.starts_with('/') {
            format!("{default_scheme}://{host}{}", raw.target)
        } else {
            format!("{default_scheme}://{host}/{}", raw.target)
        };
        if let Some(hash) = url.find('#') {
            url.truncate(hash);
        }
        let method = Method::from_bytes(raw.method.to_ascii_uppercase().as_bytes()).map_err(|_| format!("unknown method {:?}", raw.method))?;
        let headers = raw.headers.iter().filter(|(name, _)| !matches!(name.as_str(), "host" | "content-length")).cloned().collect();
        Ok(OriginalRequest { url, method, headers, body: (!raw.body.is_empty()).then(|| raw.body.clone()), options })
    }

    /// Every value of the request that can be tested, in order of appearance.
    pub fn targets(&self) -> Vec<ParamTarget> {
        let mut targets = Vec::new();
        let parts = split_url(&self.url);
        let body = self.body.as_deref().map(Arc::from);
        let base = |method: &Method| (method.clone(), self.headers.clone(), body.clone());

        // 1. Query parameters.
        if let Some(query) = parts.query {
            for (name, head, mids, tail, values) in pair_targets(query, &format!("{}?", parts.pre), parts.fragment) {
                let (method, headers, body) = base(&self.method);
                targets.push(ParamTarget::new(&self.url, name, ParamLocation::Query, values[0].clone(), method, headers, body, Slot::Pieces { head, mids, tail, values, in_body: false }));
            }
        }

        // 2. The path.
        if self.options.path {
            let path_end = self.url.len() - parts.query.map_or(0, |q| q.len() + 1) - parts.fragment.len();
            let mut prefix = self.url[..path_end].to_string();
            // `https://host` has no path: the payload becomes its first segment.
            let authority_end = prefix.find("://").map_or(0, |at| at + 3);
            if !prefix[authority_end..].contains('/') {
                prefix.push('/');
            }
            let suffix = self.url[path_end..].to_string();
            let (method, headers, body) = base(&self.method);
            let last_segment = parts.pre.rsplit('/').next().unwrap_or("").to_string();
            targets.push(ParamTarget::new(&self.url, last_segment, ParamLocation::Path, String::new(), method, headers, body, Slot::Path { prefix, suffix }));
        }

        // 3. Cookies.
        if self.options.cookies {
            for (header_name, value) in self.headers.iter().filter(|(name, _)| name == "cookie") {
                let mut start = 0;
                for cookie in value.split(';') {
                    let end = start + cookie.len();
                    let Some(eq) = cookie.find('=') else {
                        start = end + 1;
                        continue;
                    };
                    let name = cookie[..eq].trim();
                    if !name.is_empty() {
                        let lead = value[..start + eq + 1].to_string();
                        let cookie_value = value[start + eq + 1..end].to_string();
                        let suffix = value[end..].to_string();
                        let (method, headers, body) = base(&self.method);
                        targets.push(ParamTarget::new(&self.url, name.to_string(), ParamLocation::Cookie, cookie_value.clone(), method, headers, body, Slot::Header { name: header_name.clone(), lead, value: cookie_value, suffix }));
                    }
                    start = end + 1;
                }
            }
        }

        // 4. Headers.
        let mut named: Vec<String> = Vec::new();
        for name in &self.options.headers {
            let name = name.trim().to_ascii_lowercase();
            if !name.is_empty() && !named.contains(&name) && !matches!(name.as_str(), "host" | "content-length" | "cookie") {
                named.push(name);
            }
        }
        for name in named {
            let value = self.headers.iter().filter(|(n, _)| *n == name).map(|(_, v)| v.clone()).next().unwrap_or_default();
            let (method, headers, body) = base(&self.method);
            targets.push(ParamTarget::new(&self.url, name.clone(), ParamLocation::Header, value.clone(), method, headers, body, Slot::Header { name, lead: String::new(), value, suffix: String::new() }));
        }

        // 5. The body.
        if let Some(text) = &self.body {
            let content_type = self.headers.iter().find(|(name, _)| name == "content-type").map(|(_, v)| v.to_ascii_lowercase()).unwrap_or_default();
            // A body without a content type is recognised by its shape.
            let looks_json = text.trim_start().starts_with(['{', '[']);
            let kind = if content_type.contains("x-www-form-urlencoded") || (content_type.is_empty() && text.contains('=') && !looks_json) {
                BodyKind::Form
            } else if content_type.contains("json") || (content_type.is_empty() && looks_json) {
                BodyKind::Json
            } else {
                BodyKind::Other
            };
            let (location, pieces) = match kind {
                BodyKind::Form => (ParamLocation::Form, pair_targets(text, "", "")),
                BodyKind::Json => (ParamLocation::Json, json_targets(text)),
                BodyKind::Other => return targets,
            };
            for (name, head, mids, tail, values) in pieces {
                targets.push(ParamTarget::new(&self.url, name, location, values[0].clone(), self.method.clone(), self.headers.clone(), body.clone(), Slot::Pieces { head, mids, tail, values, in_body: true }));
            }
        }
        targets
    }
}

#[derive(Clone, Copy)]
enum BodyKind {
    Form,
    Json,
    Other,
}

/// A single value to test, with everything needed to rebuild its request.
#[derive(Debug, Clone)]
pub struct ParamTarget {
    /// The URL exactly as it is reported.
    pub url: Arc<str>,
    /// The parameter's name (decoded; the header or cookie name for those).
    pub name: String,
    pub location: ParamLocation,
    /// The value as it is on the wire.
    pub value_raw: String,
    method: Method,
    /// Headers of the original request, other than the injected one.
    headers: Vec<(String, String)>,
    /// The original body, resent unchanged by targets that are not inside it.
    body: Option<Arc<str>>,
    slot: Slot,
    /// The application decodes the value in this form before it reflects it, so
    /// everything sent has to be encoded with it.
    decoder: Option<Decoder>,
}

#[derive(Debug, Clone)]
enum Slot {
    /// `head [value] {payload} mid… [value] {payload} tail`: a query string, a form
    /// body or a JSON body.
    Pieces { head: String, mids: Vec<String>, tail: String, values: Vec<String>, in_body: bool },
    /// `prefix {payload} suffix`: the end of the URL path.
    Path { prefix: String, suffix: String },
    /// `lead [value] {payload} suffix` as the value of one header.
    Header { name: String, lead: String, value: String, suffix: String },
    /// The request exactly as it was given.
    Whole,
}

impl ParamTarget {
    #[allow(clippy::too_many_arguments)]
    fn new(url: &str, name: String, location: ParamLocation, value_raw: String, method: Method, headers: Vec<(String, String)>, body: Option<Arc<str>>, slot: Slot) -> ParamTarget {
        ParamTarget { url: Arc::from(url), name, location, value_raw, method, headers, body, slot, decoder: None }
    }

    /// The same value, sent in the form the application decodes before reflecting it.
    pub fn with_decoder(&self, decoder: Decoder) -> ParamTarget {
        ParamTarget { decoder: Some(decoder), ..self.clone() }
    }

    /// The decoder the application applies to the value first, when there is one.
    pub fn decoder(&self) -> Option<Decoder> {
        self.decoder
    }

    /// How a probe character is written inside the value. Inside a value that is
    /// decoded first nothing is decoded again, so a character travels as it is —
    /// except where the value's own syntax (JSON, a cookie, a header) needs more.
    pub fn wire_encoding(&self) -> PayloadEncoding {
        match (self.decoder.is_some(), self.location) {
            (true, ParamLocation::Query | ParamLocation::Path | ParamLocation::Form) => PayloadEncoding::Raw,
            _ => PayloadEncoding::standard_for(self.location),
        }
    }

    /// The value as the application reads it.
    pub fn value_decoded(&self) -> String {
        match self.decoder {
            Some(decoder) => decoder.decode(&self.read_value(&self.value_raw)).unwrap_or_default(),
            None => self.read_value(&self.value_raw),
        }
    }

    /// What the application reads from `text` written where this target's value is.
    pub fn read_value(&self, text: &str) -> String {
        match self.location {
            ParamLocation::Query | ParamLocation::Path | ParamLocation::Form => crate::url::percent_decode(text, true),
            _ => text.to_string(),
        }
    }

    /// The request carrying `payload` in this target's place. `payload` must already
    /// be encoded for the wire. The original value stays in front of the payload
    /// unless `replace` is set, which makes the payload the whole value.
    pub fn request(&self, payload: &str, replace: bool) -> RequestSpec {
        let mut url = self.url.to_string();
        // A value the application decodes first travels encoded, as one piece:
        // the payload alone, or behind the original value, is encoded with it.
        let encoded;
        let payload = match self.decoder {
            Some(decoder) => {
                let whole = if replace { payload.to_string() } else { format!("{}{payload}", self.value_decoded()) };
                encoded = match self.location {
                    // `+`, `/` and `=` are not safe in a URL or a form body.
                    ParamLocation::Query | ParamLocation::Path | ParamLocation::Form => percent_encode(&decoder.encode(&whole), true),
                    _ => decoder.encode(&whole),
                };
                encoded.as_str()
            }
            None => payload,
        };
        // What the original value contributed is already part of the payload.
        let replace = replace || self.decoder.is_some();
        let mut headers = self.headers.clone();
        let mut body = self.body.as_ref().map(|b| bytes::Bytes::copy_from_slice(b.as_bytes()));
        match &self.slot {
            Slot::Pieces { head, mids, tail, values, in_body } => {
                let text = fill(head, mids, tail, if replace { &[] } else { values }, payload);
                if *in_body {
                    body = Some(bytes::Bytes::from(text));
                } else {
                    url = text;
                }
            }
            Slot::Path { prefix, suffix } => {
                url = format!("{prefix}{payload}{suffix}");
            }
            Slot::Header { name, lead, value, suffix } => {
                headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
                headers.push((name.clone(), format!("{lead}{}{payload}{suffix}", if replace { "" } else { value.as_str() })));
            }
            Slot::Whole => {}
        }
        RequestSpec { method: self.method.clone(), url, headers: header_map(&headers), body, retries: None }
    }

    /// `request(payload, false)` as text: the URL, or the body for body targets.
    pub fn render(&self, payload: &str) -> String {
        let spec = self.request(payload, false);
        match &self.slot {
            Slot::Pieces { in_body: true, .. } => spec.body.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default(),
            _ => spec.url,
        }
    }

    /// The headers of the original request, other than the injected one.
    pub fn request_headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// The name of the header this target injects into, for header and cookie targets.
    pub fn header_name(&self) -> Option<&str> {
        match &self.slot {
            Slot::Header { name, .. } => Some(name),
            _ => None,
        }
    }

}

fn fill(head: &str, mids: &[String], tail: &str, values: &[String], payload: &str) -> String {
    let mut out = String::with_capacity(head.len() + tail.len() + mids.iter().map(String::len).sum::<usize>() + payload.len() * (mids.len() + 1));
    out.push_str(head);
    for (i, mid) in mids.iter().enumerate() {
        if let Some(value) = values.get(i) {
            out.push_str(value);
        }
        out.push_str(payload);
        out.push_str(mid);
    }
    if let Some(value) = values.last() {
        out.push_str(value);
    }
    out.push_str(payload);
    out.push_str(tail);
    out
}

fn header_map(headers: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value)) {
            map.insert(name, value);
        }
    }
    map
}

/// Lists every parameter of `url` as a target (its query parameters).
pub fn build_targets(url: &str) -> Vec<ParamTarget> {
    OriginalRequest::from_url(url, TargetOptions::default()).targets()
}

/// A ready-to-run curl command for a request, spoken with the protocol the
/// scan saw (`proto`): what reached the page one way may not another.
pub fn curl_command(spec: &RequestSpec, proto: crate::http::Proto) -> String {
    use crate::http::Proto;
    let quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let version = match proto {
        Proto::Http1 => "--http1.1",
        Proto::Http2 => "--http2",
        Proto::Http3 => "--http3-only",
    };
    let mut words = vec!["curl".to_string(), "-sk".to_string(), version.to_string()];
    if spec.method != Method::GET {
        words.push("-X".to_string());
        words.push(spec.method.as_str().to_string());
    }
    words.push(quote(&spec.url));
    let mut headers: Vec<(String, String)> = spec.headers.iter().map(|(name, value)| (name.as_str().to_string(), String::from_utf8_lossy(value.as_bytes()).into_owned())).collect();
    headers.sort();
    for (name, value) in headers {
        if matches!(name.as_str(), "host" | "content-length" | "accept-encoding") {
            continue;
        }
        words.push("-H".to_string());
        words.push(quote(&format!("{name}: {value}")));
    }
    if let Some(body) = &spec.body {
        words.push("--data-raw".into());
        words.push(quote(&String::from_utf8_lossy(body)));
    }
    words.join(" ")
}

/// Groups the `name=value` pairs of `text` by decoded name and lays a slot over
/// every value of each group: `head [value] {payload} mid… [value] {payload} tail`.
/// `prefix` and `suffix` are the text around the pairs (the URL in front, the rest
/// behind). Returns `(name, head, mids, tail, values)`, in order of first appearance.
#[allow(clippy::type_complexity)]
fn pair_targets(text: &str, prefix: &str, suffix: &str) -> Vec<(String, String, Vec<String>, String, Vec<String>)> {
    let pairs = split_pairs(text);
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (idx, pair) in pairs.iter().enumerate() {
        let name = percent_decode(pair.name_raw, true);
        if name.is_empty() {
            continue;
        }
        match groups.iter_mut().find(|(n, _)| *n == name) {
            Some((_, idxs)) => idxs.push(idx),
            None => groups.push((name, vec![idx])),
        }
    }
    let mut offsets = Vec::with_capacity(pairs.len());
    let mut at = 0;
    for pair in &pairs {
        offsets.push(at);
        at += pair.raw.len() + 1;
    }

    groups
        .into_iter()
        .map(|(name, idxs)| {
            let mut head = String::from(prefix);
            let mut mids = Vec::with_capacity(idxs.len() - 1);
            let mut values = Vec::with_capacity(idxs.len());
            let mut prev_end = 0;
            for (n, &idx) in idxs.iter().enumerate() {
                let pair = &pairs[idx];
                let end = offsets[idx] + pair.raw.len();
                // `name=` in front of the slot; a flag-style `name` stays without `=`.
                let lead = format!("{}{}{}", &text[prev_end..offsets[idx]], pair.name_raw, if pair.raw.len() > pair.name_raw.len() { "=" } else { "" });
                let value = sanitize_raw_component(pair.value_raw);
                if n == 0 {
                    head.push_str(&lead);
                } else {
                    mids.push(lead);
                }
                values.push(value);
                prev_end = end;
            }
            let tail = format!("{}{suffix}", &text[prev_end..]);
            (name, head, mids, tail, values)
        })
        .collect()
}

/// One string value of a JSON document: the name of the key it belongs to and the
/// span of its raw text (between the quotes).
struct JsonString {
    name: String,
    start: usize,
    end: usize,
}

/// Lays slots over the string values of a JSON body, like [`pair_targets`] does for
/// pairs. Values that share a key name (also inside arrays and sibling objects)
/// form one group, as repeated parameters do.
#[allow(clippy::type_complexity)]
fn json_targets(body: &str) -> Vec<(String, String, Vec<String>, String, Vec<String>)> {
    let strings = json_strings(body);
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (idx, string) in strings.iter().enumerate() {
        if string.name.is_empty() {
            continue;
        }
        match groups.iter_mut().find(|(name, _)| *name == string.name) {
            Some((_, idxs)) => idxs.push(idx),
            None => groups.push((string.name.clone(), vec![idx])),
        }
    }
    groups
        .into_iter()
        .map(|(name, idxs)| {
            let first = &strings[idxs[0]];
            let last = &strings[*idxs.last().expect("at least one")];
            let head = body[..first.start].to_string();
            let tail = body[last.end..].to_string();
            let mut mids = Vec::with_capacity(idxs.len() - 1);
            for pair in idxs.windows(2) {
                mids.push(body[strings[pair[0]].end..strings[pair[1]].start].to_string());
            }
            let values = idxs.iter().map(|&i| body[strings[i].start..strings[i].end].to_string()).collect();
            (name, head, mids, tail, values)
        })
        .collect()
}

/// The string values of a JSON document, in document order. Anything that is not
/// a complete, valid JSON document yields an empty list.
fn json_strings(text: &str) -> Vec<JsonString> {
    let mut scan = JsonScan { text: text.as_bytes(), out: Vec::new(), at: 0 };
    let mut path = Vec::new();
    if scan.value(&mut path).is_err() {
        return Vec::new();
    }
    scan.skip_ws();
    if scan.at != scan.text.len() {
        return Vec::new();
    }
    scan.out
}

struct JsonScan<'a> {
    text: &'a [u8],
    out: Vec<JsonString>,
    at: usize,
}

impl<'a> JsonScan<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn skip_ws(&mut self) {
        while self.at < self.text.len() && matches!(self.text[self.at], b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
    }

    /// Reads a string: `(decoded text, start and end of the raw text between the quotes)`.
    fn string(&mut self) -> Result<(String, usize, usize), ()> {
        if !self.eat(b'"') {
            return Err(());
        }
        let start = self.at;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self.peek().ok_or(())?;
            self.at += 1;
            match byte {
                b'"' => break,
                b'\\' => {
                    let escape = self.peek().ok_or(())?;
                    self.at += 1;
                    match escape {
                        b'"' | b'\\' | b'/' => out.push(escape),
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'u' => {
                            let unit = self.hex4()?;
                            // Surrogate pairs make one character.
                            let point = if (0xd800..0xdc00).contains(&unit) {
                                if !self.eat(b'\\') || !self.eat(b'u') {
                                    return Err(());
                                }
                                let low = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&low) {
                                    return Err(());
                                }
                                0x10000 + ((u32::from(unit) - 0xd800) << 10) + (u32::from(low) - 0xdc00)
                            } else {
                                u32::from(unit)
                            };
                            let character = char::from_u32(point).ok_or(())?;
                            let mut buffer = [0u8; 4];
                            out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
                        }
                        _ => return Err(()),
                    }
                }
                byte => out.push(byte),
            }
        }
        Ok((String::from_utf8_lossy(&out).into_owned(), start, self.at - 1))
    }

    fn hex4(&mut self) -> Result<u16, ()> {
        let slice = self.text.get(self.at..self.at + 4).ok_or(())?;
        let mut unit = 0u16;
        for &byte in slice {
            unit = unit << 4 | (byte as char).to_digit(16).ok_or(())? as u16;
        }
        self.at += 4;
        Ok(unit)
    }

    fn literal(&mut self, word: &str) -> Result<(), ()> {
        if self.text[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn value(&mut self, path: &mut Vec<String>) -> Result<(), ()> {
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'{' => {
                self.at += 1;
                self.skip_ws();
                if self.eat(b'}') {
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let (key, _, _) = self.string()?;
                    self.skip_ws();
                    if !self.eat(b':') {
                        return Err(());
                    }
                    path.push(key);
                    self.value(path)?;
                    path.pop();
                    self.skip_ws();
                    if self.eat(b',') {
                        continue;
                    }
                    return if self.eat(b'}') { Ok(()) } else { Err(()) };
                }
            }
            b'[' => {
                self.at += 1;
                self.skip_ws();
                if self.eat(b']') {
                    return Ok(());
                }
                loop {
                    self.value(path)?;
                    self.skip_ws();
                    if self.eat(b',') {
                        continue;
                    }
                    return if self.eat(b']') { Ok(()) } else { Err(()) };
                }
            }
            b'"' => {
                let (_, start, end) = self.string()?;
                if let Some(name) = path.last() {
                    self.out.push(JsonString { name: name.clone(), start, end });
                }
                Ok(())
            }
            b'-' | b'0'..=b'9' => {
                while self.at < self.text.len() && matches!(self.text[self.at], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    self.at += 1;
                }
                Ok(())
            }
            b't' => self.literal("true"),
            b'f' => self.literal("false"),
            b'n' => self.literal("null"),
            _ => Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Proto;

    fn rendered(url: &str, param: &str, payload: &str) -> String {
        let t = build_targets(url);
        let t = t.iter().find(|t| t.name == param).expect("param exists");
        t.render(payload)
    }

    fn target<'a>(targets: &'a [ParamTarget], location: ParamLocation, name: &str) -> &'a ParamTarget {
        targets.iter().find(|t| t.location == location && t.name == name).unwrap_or_else(|| panic!("no {location:?} target {name:?}"))
    }

    #[test]
    fn replaces_only_the_tested_value() {
        // Other parameters keep their exact encoding (v5 would have rewritten %2F and ~).
        let out = rendered("https://h/p?a%20b=1%202&keep=x%2Fy%7Ez", "a b", "MARK");
        assert_eq!(out, "https://h/p?a%20b=1%202MARK&keep=x%2Fy%7Ez");
    }

    #[test]
    fn replaces_every_occurrence_and_keeps_fragment() {
        assert_eq!(rendered("https://h/p?a=1&b=2&a=3#f", "a", "X"), "https://h/p?a=1X&b=2&a=3X#f");
    }

    #[test]
    fn handles_flag_style_and_empty_values() {
        assert_eq!(rendered("https://h/p?flag&b=", "flag", "X"), "https://h/p?flagX&b=");
        assert_eq!(rendered("https://h/p?flag&b=", "b", "X"), "https://h/p?flag&b=X");
    }

    #[test]
    fn repeated_params_keep_their_own_original_values() {
        let t = build_targets("https://h/p?id=10&id=20");
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].render("-X"), "https://h/p?id=10-X&id=20-X");
        assert_eq!(t[0].request("-X", true).url, "https://h/p?id=-X&id=-X");
        assert_eq!(t[0].value_raw, "10");
    }

    #[test]
    fn groups_names_that_decode_equal() {
        assert_eq!(rendered("https://h/p?a=1&%61=2", "a", "X"), "https://h/p?a=1X&%61=2X");
    }

    #[test]
    fn sanitizes_raw_value_for_the_wire() {
        assert_eq!(rendered("https://h/p?a=hello world#x", "a", "X"), "https://h/p?a=hello%20worldX#x");
        assert_eq!(rendered("https://h/p?a=%C3%A9", "a", "X"), "https://h/p?a=%C3%A9X");
    }

    #[test]
    fn ignores_empty_names_and_urls_without_query() {
        assert!(build_targets("https://h/p").is_empty());
        assert!(build_targets("https://h/p?=x&y=1").len() == 1);
        assert!(build_targets("https://h/p?&&&").is_empty());
    }

    #[test]
    fn decodes_display_names() {
        let names: Vec<String> = build_targets("https://h/p?foo%5Bbar%5D=1&baz=2").into_iter().map(|t| t.name).collect();
        assert_eq!(names, ["foo[bar]", "baz"]);
    }

    #[test]
    fn whole_value_replacement_for_every_location() {
        let raw = parse_raw_request("POST /s?a=1 HTTP/1.1\nHost: h\nCookie: c=old; d=2\nContent-Type: application/x-www-form-urlencoded\n\nb=old&k=v").unwrap();
        let options = TargetOptions { cookies: true, headers: vec!["Referer".into()], ..TargetOptions::default() };
        let request = OriginalRequest::from_raw(&raw, "https", options).unwrap();
        let targets = request.targets();
        let names: Vec<(ParamLocation, &str)> = targets.iter().map(|t| (t.location, t.name.as_str())).collect();
        assert_eq!(names, [(ParamLocation::Query, "a"), (ParamLocation::Cookie, "c"), (ParamLocation::Cookie, "d"), (ParamLocation::Header, "referer"), (ParamLocation::Form, "b"), (ParamLocation::Form, "k")]);

        let a = target(&targets, ParamLocation::Query, "a");
        assert_eq!(a.request("P", false).url, "https://h/s?a=1P");
        assert_eq!(a.request("P", true).url, "https://h/s?a=P");
        // A query target of a request with a body resends the body unchanged.
        assert_eq!(a.request("P", true).body.as_ref().map(|b| b.as_ref()), Some(b"b=old&k=v".as_slice()));
        assert_eq!(a.method, Method::POST);

        let c = target(&targets, ParamLocation::Cookie, "c");
        let spec = c.request("P", false);
        assert_eq!(spec.headers.get("cookie").unwrap(), "c=oldP; d=2");
        assert_eq!(c.request("P", true).headers.get("cookie").unwrap(), "c=P; d=2");
        let d = target(&targets, ParamLocation::Cookie, "d");
        assert_eq!(d.request("P", true).headers.get("cookie").unwrap(), "c=old; d=P");

        let referer = target(&targets, ParamLocation::Header, "referer");
        assert_eq!(referer.value_raw, "");
        assert_eq!(referer.request("P", true).headers.get("referer").unwrap(), "P");

        let b = target(&targets, ParamLocation::Form, "b");
        let spec = b.request("%3C", true);
        assert_eq!(spec.body.as_ref().map(|b| b.as_ref()), Some(b"b=%3C&k=v".as_slice()));
        assert_eq!(spec.headers.get("content-type").unwrap(), "application/x-www-form-urlencoded");
        assert_eq!(spec.method, Method::POST);
        assert_eq!(b.request("%3C", false).body.as_ref().map(|b| b.as_ref()), Some(b"b=old%3C&k=v".as_slice()));
    }

    #[test]
    fn the_path_is_the_last_segment() {
        let options = TargetOptions { path: true, ..TargetOptions::default() };
        for (url, expected) in [("https://h/a/b?a=1#f", "https://h/a/bP?a=1#f"), ("https://h", "https://h/P"), ("https://h/", "https://h/P"), ("https://h/a/b%20c?x=1", "https://h/a/b%20cP?x=1")] {
            let request = OriginalRequest::from_url(url, options.clone());
            let targets = request.targets();
            let path: Vec<_> = targets.iter().filter(|t| t.location == ParamLocation::Path).collect();
            assert_eq!(path.len(), 1, "{url}");
            assert_eq!(path[0].request("P", true).url, expected);
        }
        // Without the option there is no path target.
        assert!(OriginalRequest::from_url("https://h/a/b", TargetOptions::default()).targets().is_empty());
    }

    #[test]
    fn json_body_values_are_targets() {
        let json = r#"{"q":"a\"b","n":1,"list":["x","y"],"o":{"q":"z","deep":{"w":"€"}},"t":true,"name":"n"}"#;
        let request = OriginalRequest::with_body("https://h/api", None, None, Some(json.to_string()), TargetOptions::default()).unwrap();
        let targets = request.targets();
        let names: Vec<(&str, &str)> = targets.iter().map(|t| (t.name.as_str(), t.location.label())).collect();
        assert_eq!(names, [("q", "json"), ("list", "json"), ("w", "json"), ("name", "json")], "numbers and booleans are not injectable");

        // Both `q` values belong to one target and keep their own original text.
        let q = target(&targets, ParamLocation::Json, "q");
        let body = |replace: bool| q.request("<", replace).body.as_ref().map(|b| b.as_ref()).unwrap().to_vec();
        let replaced = String::from_utf8(body(true)).unwrap();
        assert!(replaced.starts_with(r#"{"q":"<","n":1"#), "{replaced}");
        assert!(replaced.contains(r#""o":{"q":"<","deep""#), "{replaced}");
        let appended = String::from_utf8(body(false)).unwrap();
        assert!(appended.contains(r#"{"q":"a\"b<""#), "{appended}");

        let list = target(&targets, ParamLocation::Json, "list");
        assert!(String::from_utf8(list.request("P", true).body.unwrap().to_vec()).unwrap().contains(r#""list":["P","P"]"#));
        let w = target(&targets, ParamLocation::Json, "w");
        assert_eq!(w.value_raw, "€");
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.headers[0], ("content-type".to_string(), "application/json".to_string()));
    }

    #[test]
    fn invalid_json_has_no_targets() {
        for text in [r#"{"a":"1""#, r#"{"a":}"#, r#"[1,]"#, r#"{"a":"\q"}"#, "not json", r#""alone""#] {
            assert!(json_strings(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn raw_requests_are_parsed_leniently() {
        let raw = parse_raw_request("\u{feff}GET /a/b?x=1 HTTP/1.1\r\nHost: Example.com\r\nX-A: 1\r\n\r\n").unwrap();
        assert_eq!(raw.method, "GET");
        assert_eq!(raw.headers, [("host".to_string(), "Example.com".to_string()), ("x-a".to_string(), "1".to_string())]);
        assert_eq!(raw.body, "");

        let raw = parse_raw_request("GET https://elsewhere.example/p HTTP/1.1\n\n").unwrap();
        assert_eq!(OriginalRequest::from_raw(&raw, "http", TargetOptions::default()).unwrap().url, "https://elsewhere.example/p");

        let raw = parse_raw_request("GET /p#frag HTTP/1.1\nHost: h\n\nbody").unwrap();
        let request = OriginalRequest::from_raw(&raw, "http", TargetOptions::default()).unwrap();
        assert_eq!((request.url.as_str(), request.body.as_deref()), ("http://h/p", Some("body")));
        assert!(request.headers.is_empty(), "Host is dropped");

        assert_eq!(parse_raw_request("GET / HTTP/1.1\nHost: h\nbroken line\n\n").unwrap_err(), "not a header line: \"broken line\"");
        assert!(parse_raw_request("GET / HTTP/1.1\n\n").is_err(), "no Host and no absolute URL");
        assert!(parse_raw_request("").is_err());
        // The method is checked when the request is put to use, not while parsing.
        let raw = parse_raw_request("GE(T / HTTP/1.1\nHost: h\n\n").unwrap();
        assert!(OriginalRequest::from_raw(&raw, "http", TargetOptions::default()).unwrap_err().contains("GE(T"));
    }

    #[test]
    fn bodies_from_the_command_line() {
        let request = OriginalRequest::with_body("https://h/s", None, Some("a=1".into()), None, TargetOptions::default()).unwrap();
        assert_eq!(request.method, Method::POST);
        assert_eq!(request.targets()[0].location, ParamLocation::Form);
        let request = OriginalRequest::with_body("https://h/s", Some("put".into()), None, Some("{}".into()), TargetOptions::default()).unwrap();
        assert_eq!(request.method, Method::PUT);
        assert!(OriginalRequest::with_body("https://h/s", None, Some("a=1".into()), Some("{}".into()), TargetOptions::default()).is_err());
        // Custom methods are legal HTTP; a token with a space is not.
        assert_eq!(OriginalRequest::with_body("https://h/s", Some("boogie".into()), None, None, TargetOptions::default()).unwrap().method, Method::from_bytes(b"BOOGIE").unwrap());
        assert!(OriginalRequest::with_body("https://h/s", Some("bad method".into()), None, None, TargetOptions::default()).is_err());
    }

    #[test]
    fn curl_commands_reproduce_the_request() {
        let t = build_targets("https://h/p?a=1&b=2")[0].request("%3C", true);
        assert_eq!(curl_command(&t, Proto::Http1), "curl -sk --http1.1 'https://h/p?a=%3C&b=2'");
        assert_eq!(curl_command(&t, Proto::Http3), "curl -sk --http3-only 'https://h/p?a=%3C&b=2'");

        let raw = parse_raw_request("POST /s HTTP/1.1\nHost: h\nCookie: a=b\nX-Token: s3cret\nContent-Type: application/json\n\n{\"q\":\"1\"}").unwrap();
        let request = OriginalRequest::from_raw(&raw, "https", TargetOptions::default()).unwrap();
        let curl = curl_command(&request.targets()[0].request("x", true), Proto::Http2);
        assert_eq!(curl, "curl -sk --http2 -X POST 'https://h/s' -H 'content-type: application/json' -H 'cookie: a=b' -H 'x-token: s3cret' --data-raw '{\"q\":\"x\"}'");

        let with_quote = build_targets("https://h/p?a=1")[0].request("%27", true);
        assert_eq!(curl_command(&with_quote, Proto::Http1), "curl -sk --http1.1 'https://h/p?a=%27'");
    }

    #[test]
    fn locations_know_their_wire_format() {
        assert!(ParamLocation::Query.is_percent_encoded() && ParamLocation::Cookie.is_percent_encoded() && ParamLocation::Form.is_percent_encoded() && ParamLocation::Path.is_percent_encoded());
        assert!(!ParamLocation::Json.is_percent_encoded() && !ParamLocation::Header.is_percent_encoded());
        assert!(ParamLocation::Query.allows('\n') && ParamLocation::Json.allows('\n'));
        assert!(!ParamLocation::Header.allows('\n') && !ParamLocation::Cookie.allows('\n'));
        assert!(ParamLocation::Header.allows('"'));
        assert_eq!(ParamLocation::Form.label(), "form");
    }
}
