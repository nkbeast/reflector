//! Context detection: works out where in a response a reflection sits.
//!
//! v5 only reported a line number. The same unfiltered `"` is harmless between
//! tags and decisive inside a double-quoted attribute, so every reflection site
//! is classified with a small single-pass tokenizer (HTML, XML, JSON, JS, CSS).

use std::sync::LazyLock;

use serde::Serialize;

/// Where in the document a reflection sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextKind {
    /// Text between tags in HTML.
    HtmlText,
    /// Text between tags in XML / XHTML / SVG, where markup must be well-formed.
    XmlText,
    HtmlComment,
    TagName,
    AttrName,
    /// Attribute value delimited by `"`.
    AttrDouble,
    /// Attribute value delimited by `'`.
    AttrSingle,
    /// Attribute value without quotes.
    AttrUnquoted,
    /// Escapable raw text: `<title>`, `<textarea>`.
    RcData,
    JsCode,
    JsStringSq,
    JsStringDq,
    JsTemplate,
    JsComment,
    CssCode,
    CssString,
    CssComment,
    JsonString,
    JsonCode,
    Text,
}

impl ContextKind {
    pub fn label(self) -> &'static str {
        match self {
            ContextKind::HtmlText => "HTML text",
            ContextKind::XmlText => "XML/XHTML text",
            ContextKind::HtmlComment => "HTML comment",
            ContextKind::TagName => "tag name",
            ContextKind::AttrName => "attribute name",
            ContextKind::AttrDouble => "attribute value (double-quoted)",
            ContextKind::AttrSingle => "attribute value (single-quoted)",
            ContextKind::AttrUnquoted => "attribute value (unquoted)",
            ContextKind::RcData => "raw text",
            ContextKind::JsCode => "JavaScript code",
            ContextKind::JsStringSq => "JavaScript string ('')",
            ContextKind::JsStringDq => "JavaScript string (\"\")",
            ContextKind::JsTemplate => "JavaScript template literal",
            ContextKind::JsComment => "JavaScript comment",
            ContextKind::CssCode => "CSS code",
            ContextKind::CssString => "CSS string",
            ContextKind::CssComment => "CSS comment",
            ContextKind::JsonString => "JSON string",
            ContextKind::JsonCode => "JSON structure",
            ContextKind::Text => "plain text",
        }
    }

    /// Characters a payload needs unfiltered to break out of this context.
    pub fn breakout_chars(self) -> &'static [char] {
        match self {
            ContextKind::HtmlText | ContextKind::XmlText | ContextKind::HtmlComment => &['<', '>'],
            ContextKind::TagName => &[' ', '>'],
            ContextKind::AttrName => &[' ', '=', '>'],
            ContextKind::AttrDouble => &['"'],
            ContextKind::AttrSingle => &['\''],
            ContextKind::AttrUnquoted => &[' ', '>'],
            ContextKind::RcData => &['<', '/', '>'],
            ContextKind::JsCode => &['(', ')'],
            ContextKind::JsStringSq => &['\'', '\\'],
            ContextKind::JsStringDq => &['"', '\\'],
            ContextKind::JsTemplate => &['`', '{', '}'],
            ContextKind::JsComment => &['\n', '<', '>'],
            ContextKind::CssCode | ContextKind::CssString | ContextKind::CssComment => &['<', '/', '>'],
            ContextKind::JsonString => &['"', '\\'],
            ContextKind::JsonCode => &['"', '<', '>'],
            ContextKind::Text => &[],
        }
    }
}

/// What the surrounding markup does with the reflected value. The same
/// characters are harmless in one place and decisive in another: `'` inside an
/// event handler breaks out of a string, `javascript:` only counts at the start
/// of a URL, and HTML-encoded markup inside `srcdoc` runs all the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Inline event handler (`onclick="…"`): the value is JavaScript, and the
    /// browser decodes HTML entities in it before the code runs.
    EventHandler,
    /// Attribute holding a URL (`href`, `src`, `action`, `data`, …).
    Url,
    /// `<iframe srcdoc>`: the value is an HTML document of its own, entities decoded.
    Srcdoc,
    /// `<meta http-equiv="refresh" content="0;url=…">`.
    MetaRefresh,
    /// Client-side template syntax (`{{ … }}`: AngularJS, Vue, Handlebars…).
    Mustache,
    /// Inside a client-side template (`<template>`, `<script type="text/template">`):
    /// markup there is inert until the page's script renders it.
    Template,
    /// JSON-P: a JSON response wrapped in a callback call, executed when another
    /// page includes the URL as a script.
    Callback,
}

/// The context of one reflection site.
#[derive(Debug, Clone, Eq, Serialize)]
pub struct Context {
    pub kind: ContextKind,
    /// Enclosing element for script/style contexts, the element owning the attribute
    /// for attribute contexts, the parent element for text, or the callback name
    /// of a JSON-P response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// For an event handler: the JavaScript context inside the handler's code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<ContextKind>,
    /// The reflection starts at the first character of the value (or of the URL in
    /// a meta refresh): where a `javascript:` URL has to begin.
    #[serde(skip_serializing_if = "is_false")]
    pub at_value_start: bool,
    /// Closing tags that have to come before injected markup does anything,
    /// innermost first, because the elements' content is not rendered as markup:
    /// `</script>`, `</select>`, `</template>`…
    #[serde(skip)]
    pub close: Vec<&'static str>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

// `at_value_start` is a derived detail, not part of what a site is: the baseline
// and the probes must merge into one site whether or not it was corrected.
impl PartialEq for Context {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.tag == other.tag && self.attr == other.attr && self.role == other.role && self.script == other.script && self.close == other.close
    }
}

impl std::hash::Hash for Context {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.kind.hash(state);
        self.tag.hash(state);
        self.attr.hash(state);
        self.role.hash(state);
        self.script.hash(state);
        self.close.hash(state);
    }
}

pub const EXIT_SCRIPT: &str = "</script>";
pub const EXIT_TEMPLATE: &str = "</template>";
pub const EXIT_SELECT: &str = "</select>";

/// Elements whose content is raw text or dropped: markup injected there does
/// nothing until the element is closed.
const CLOSED_BY: &[(&str, &str)] = &[
    ("script", EXIT_SCRIPT),
    ("style", "</style>"),
    ("title", "</title>"),
    ("textarea", "</textarea>"),
    ("iframe", "</iframe>"),
    ("noscript", "</noscript>"),
    ("noembed", "</noembed>"),
    ("noframes", "</noframes>"),
    ("xmp", "</xmp>"),
    ("select", EXIT_SELECT),
    ("optgroup", EXIT_SELECT),
    ("option", EXIT_SELECT),
    ("template", EXIT_TEMPLATE),
];

/// The closing tag `name` needs before markup inside it takes effect.
pub fn closing_tag(name: &[u8]) -> Option<&'static str> {
    CLOSED_BY.iter().find(|(element, _)| name.eq_ignore_ascii_case(element.as_bytes())).map(|(_, close)| *close)
}

/// Whether a `javascript:` URL in `attr` of `tag` runs script: links and
/// redirections follow it (on a click, or by themselves for frames). In an
/// image, a stylesheet or a script tag it would do nothing.
fn is_url_attribute(tag: &[u8], attr: &[u8]) -> bool {
    let is = |t: &[u8], a: &[u8]| tag.eq_ignore_ascii_case(t) && attr.eq_ignore_ascii_case(a);
    let one_of = |t: &[&[u8]]| t.iter().any(|t| tag.eq_ignore_ascii_case(t));
    match () {
        // `<link href>` names a stylesheet or icon; a `javascript:` there is never followed.
        _ if attr.eq_ignore_ascii_case(b"href") && !tag.eq_ignore_ascii_case(b"link") => true,
        _ if attr.eq_ignore_ascii_case(b"xlink:href") => true,
        _ if attr.eq_ignore_ascii_case(b"src") && one_of(&[b"iframe", b"frame", b"embed", b"object", b"input", b"portal"]) => true,
        _ if attr.eq_ignore_ascii_case(b"data") && one_of(&[b"object", b"portal"]) => true,
        _ if attr.eq_ignore_ascii_case(b"action") && tag.eq_ignore_ascii_case(b"form") => true,
        _ if attr.eq_ignore_ascii_case(b"formaction") && one_of(&[b"input", b"button"]) => true,
        _ if is(b"meta", b"content") => false,
        _ => false,
    }
}

impl Context {
    pub fn plain(kind: ContextKind) -> Self {
        Context { kind, tag: None, attr: None, role: None, script: None, at_value_start: false, close: Vec::new() }
    }

    pub fn with(kind: ContextKind, tag: Option<String>, attr: Option<String>) -> Self {
        Context { kind, tag, attr, role: None, script: None, at_value_start: false, close: Vec::new() }
    }

    /// Whether the browser decodes HTML entities in this position before using
    /// the value, which makes entity encoding no protection here.
    pub fn decodes_entities(&self) -> bool {
        matches!(self.role, Some(Role::EventHandler | Role::Url | Role::Srcdoc | Role::MetaRefresh))
    }

    /// The character that ends the value when injected raw, so that a payload
    /// meant to stay inside it may only use it in entity form.
    pub fn barrier(&self) -> Option<char> {
        match self.kind {
            ContextKind::AttrDouble => Some('"'),
            ContextKind::AttrSingle => Some('\''),
            // An unquoted value ends at the first whitespace; a space stands for all of them.
            ContextKind::AttrUnquoted => Some(' '),
            _ => None,
        }
    }

    /// One-line human readable description, e.g. `attribute value (double-quoted) value of <input>`.
    pub fn describe(&self) -> String {
        if self.role == Some(Role::Callback) {
            let name = self.tag.as_deref().unwrap_or("callback");
            return format!("{} in the JSON-P callback {name}(…)", self.kind.label());
        }
        let kind = self.kind.label();
        let mut text = match (&self.tag, &self.attr) {
            (_, Some(attr)) => match &self.tag {
                Some(tag) => format!("{kind} {attr} of <{tag}>"),
                None => format!("{kind} {attr}"),
            },
            (Some(tag), None) if self.kind == ContextKind::TagName => format!("{kind} of <{tag}>"),
            (Some(tag), None) if self.kind == ContextKind::RcData => format!("{kind} of <{tag}>"),
            (Some(tag), None) => format!("{kind} in <{tag}>"),
            _ => kind.to_string(),
        };
        match self.role {
            Some(Role::EventHandler) => {
                let script = self.script.map(|s| s.label()).unwrap_or("code");
                text.push_str(&format!(" — {script}"));
            }
            Some(Role::Url) if self.at_value_start => text.push_str(" — URL, from its first character"),
            Some(Role::Url) => text.push_str(" — URL"),
            Some(Role::Srcdoc) => text.push_str(" — an HTML document of its own"),
            Some(Role::MetaRefresh) if self.at_value_start => text.push_str(" — redirect target"),
            Some(Role::MetaRefresh) => text.push_str(" — redirect setting"),
            Some(Role::Mustache) => text.push_str(", inside {{ … }} template syntax"),
            Some(Role::Template) if self.tag.as_deref() == Some("script") => text.push_str(" (a client-side template block)"),
            Some(Role::Template) => text.push_str(", inside <template>"),
            _ => {}
        }
        // Markup inside `<select>` is dropped, and only its closing tag gets out.
        if self.role != Some(Role::Template) && self.close.contains(&EXIT_SELECT) && self.tag.as_deref() != Some("select") {
            text.push_str(", inside <select>");
        }
        text
    }
}

/// Decodes the HTML entities that matter for payloads: numeric references and
/// the XML ones. Used to read an event handler or `srcdoc` value as the browser
/// will, and to recognise a payload that the application entity-encoded.
pub fn decode_entities(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut plain_from = 0;
    let mut i = 0;
    while let Some(off) = memchr::memchr(b'&', &b[i..]) {
        let at = i + off;
        let Some((len, value)) = decode_entity_at(b, at) else {
            i = at + 1;
            continue;
        };
        // Only what an encoder produces for ASCII (plus the non-breaking space).
        if value > 0x7f && value != 0xa0 {
            i = at + 1;
            continue;
        }
        out.push_str(&text[plain_from..at]);
        out.push(char::from_u32(value).unwrap_or('\u{fffd}'));
        i = at + len;
        plain_from = i;
    }
    out.push_str(&text[plain_from..]);
    out
}

/// An entity at `b[at]` (`&`): its byte length and code point.
fn decode_entity_at(b: &[u8], at: usize) -> Option<(usize, u32)> {
    let rest = &b[at..];
    if let Some(num) = rest.strip_prefix(b"&#") {
        let (digits, radix) = match num.first() {
            Some(b'x') | Some(b'X') => (&num[1..], 16),
            _ => (num, 10),
        };
        let is_digit = |c: &u8| c.is_ascii_digit() || (radix == 16 && c.is_ascii_hexdigit());
        let run = digits.iter().take(8).take_while(|c| is_digit(c)).count();
        // With digits following, as in a probe, the reference needs its semicolon.
        if run == 0 || digits.get(run) != Some(&b';') {
            return None;
        }
        let value = u32::from_str_radix(std::str::from_utf8(&digits[..run]).ok()?, radix).ok()?;
        return Some((2 + num.len() - digits.len() + run + 1, value));
    }
    let name_len = rest[1..].iter().take(8).take_while(|c| c.is_ascii_alphanumeric()).count();
    let name = std::str::from_utf8(&rest[1..1 + name_len]).ok()?;
    let semicolon = rest.get(1 + name_len) == Some(&b';');
    let decoded = match (name, semicolon) {
        ("amp", true) => Some(0x26),
        ("lt", _) => Some(0x3c),
        ("gt", _) => Some(0x3e),
        ("quot", _) => Some(0x22),
        // Only the four legacy entities may omit their semicolon in browsers.
        ("apos", true) => Some(0x27),
        ("nbsp", true) => Some(0xa0),
        _ => None,
    };
    decoded.map(|value| (1 + name_len + usize::from(semicolon), value))
}

/// Whether position `at` of `body` sits between `{{` and `}}`.
pub fn in_mustache(b: &[u8], at: usize) -> bool {
    let from = at.saturating_sub(512);
    let before = &b[from..at];
    // The nearest `{{` before the position must be closer than any `}}`.
    let opened = memchr::memmem::rfind(before, b"{{").is_some_and(|o| memchr::memmem::rfind(&before[o + 2..], b"}}").is_none());
    let after = &b[at..b.len().min(at + 512)];
    opened && memchr::memmem::find(after, b"}}").is_some_and(|c| memchr::memmem::find(&after[..c], b"{{").is_none())
}

/// A JSON-P document (`callback({"a":1})`): the callback name and the offset
/// just past its opening parenthesis.
pub fn jsonp_wrapper(body: &str) -> Option<(&str, usize)> {
    let b = body.as_bytes();
    let mut i = b.iter().position(|c| !c.is_ascii_whitespace())?;
    // A UTF-8 BOM.
    if b[i..].starts_with(&[0xef, 0xbb, 0xbf]) {
        i += 3;
        i += b[i..].iter().take_while(|c| c.is_ascii_whitespace()).count();
    }
    let start = i;
    while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'$' | b'.')) {
        i += 1;
    }
    let name = &body[start..i];
    if name.is_empty() || !name.as_bytes()[0].is_ascii_alphabetic() && name.as_bytes()[0] != b'_' && name.as_bytes()[0] != b'$' {
        return None;
    }
    i += b[i..].iter().take_while(|c| c.is_ascii_whitespace()).count();
    if b.get(i) != Some(&b'(') {
        return None;
    }
    let after = b[i + 1..].iter().position(|c| !c.is_ascii_whitespace()).map(|k| i + 1 + k)?;
    // What follows must be JSON, not a parenthesised expression or a function body.
    matches!(b[after], b'{' | b'[' | b'"' | b'\'' | b'-' | b'0'..=b'9').then_some((name, i + 1))
}

/// What kind of document the body is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DocKind {
    Html,
    Xml,
    Json,
    JavaScript,
    Css,
    Text,
}

/// Result of looking at the `Content-Type` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentTypeClass {
    Doc(DocKind),
    /// Known binary type: the body cannot reflect anything useful.
    Binary,
    /// Missing or non-specific type: decide by looking at the first bytes.
    Unknown,
}

/// Media types that are never text.
static BINARY_TYPES: LazyLock<regex::Regex> = LazyLock::new(|| {
    const BINARY_APPLICATION: &str = concat!(
        "pdf|zip|x-zip|x-zip-compressed|gzip|x-gzip|x-tar|x-7z|x-7z-compressed|",
        "wasm|java-archive|vnd.android.package-archive|x-shockwave-flash|x-elf|x-executable|",
        "x-sharedlib|x-msdownload|x-msdos-program|vnd.ms-.*|",
        "vnd.openxmlformats-officedocument..*|vnd.oasis.opendocument..*|vnd.sqlite3|",
        "x-sqlite3|x-sqlite|msgpack|x-protobuf|protobuf|x-httpd-php|pgp-.*|pkcs.*|",
        "x-x509-.*|x-pkcs.*|vnd.google.earth.kmz|x-iso9660-image|x-bittorrent|",
        "vnd.rn-realmedia.*|epub+zip|x-debian-package|vnd.apple.mach-o-binary|x-java-vm|",
        "x-msmetafile|vnd.ms-fontobject|x-font-.*|mac-binhex40|macbase64|",
        "vnd.ms-cab-compressed|x-msi|vnd.ms-msi|x-ole-storage|oleobject|x-oleobject|",
        "internet-property-stream|x-compress|zlib|x-xz|bzip2|x-bzip2|x-lzma|x-lzip|",
        "vnd.tcpdump.pcap.*|x-pcap.*|x-hdf|vnd.hdf|vnd.matlab.*|x-matlab.*|",
        "vnd.wolfram.mathematica.*|vnd.flographit|x-navimap|x-nsvlp|mnostep"
    );
    regex::Regex::new(&format!(r"^(audio/.*|video/.*|font/.*|model/.*|image/.*|application/({BINARY_APPLICATION}))$"))
        .expect("static regex")
});

/// Classifies a body from its `Content-Type` header (essence only, parameters ignored).
///
/// v5 dropped everything that did not say `text`, `html` or `json`, which silently
/// skipped XML, JavaScript/JSONP and SVG responses. Only known binary types are
/// skipped now; anything non-specific is sniffed from its first bytes.
pub fn classify_content_type(content_type: Option<&str>) -> ContentTypeClass {
    let Some(ct) = content_type else { return ContentTypeClass::Unknown };
    let essence = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if essence.is_empty() {
        return ContentTypeClass::Unknown;
    }
    let class = match essence.as_str() {
        "text/html" => DocKind::Html,
        // XML dialects (XHTML, SVG, plain XML, RSS…) all need well-formed markup.
        _ if essence.ends_with("xml") || essence.ends_with("+xml") => DocKind::Xml,
        _ if essence == "application/json" || essence == "text/json" || essence.ends_with("+json") => DocKind::Json,
        _ if matches!(
            essence.as_str(),
            "application/javascript" | "text/javascript" | "application/x-javascript" | "application/ecmascript" | "text/ecmascript"
        ) || essence.ends_with("+javascript") =>
            DocKind::JavaScript,
        "text/css" => DocKind::Css,
        _ if essence.starts_with("text/") => DocKind::Text,
        _ if BINARY_TYPES.is_match(&essence) => return ContentTypeClass::Binary,
        // Anything else (form-urlencoded, yaml, graphql, unknown vendor types…) may be text.
        _ => return ContentTypeClass::Unknown,
    };
    ContentTypeClass::Doc(class)
}

/// The `charset` parameter of a `Content-Type` header, if any.
pub fn charset_param(content_type: Option<&str>) -> Option<String> {
    let ct = content_type?;
    let (_, params) = ct.split_once(';')?;
    for param in params.split(';') {
        if let Some((name, value)) = param.split_once('=') {
            if name.trim().eq_ignore_ascii_case("charset") {
                let value = value.trim().trim_matches('"').trim_matches('\'');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// `<meta charset>` of an HTML body, which browsers use when the header has none.
pub fn meta_charset(prefix: &str) -> Option<String> {
    static RE: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r#"(?i)<meta[^>]{0,400}?\bcharset\s*=\s*["']?\s*([a-z0-9_:.+-]{1,64})"#).expect("static regex"));
    let head: String = prefix.chars().take(4096).collect();
    RE.captures(&head).map(|c| c[1].to_ascii_lowercase())
}

/// Guesses the document kind of a body whose type is missing or non-specific.
pub fn sniff_doc_kind(prefix: &str) -> DocKind {
    static XML_RE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)^\s*<\?xml\b").expect("static regex"));
    // Close to the signature list browsers use when they have to sniff.
    static HTML_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)^\s*(<!doctype\s+html\b|<!--|<(html|head|body|script|iframe|title|div|style|table|svg|font|h[1-6]|a|b|p|br|span|form|img|input|link|meta|noscript|ul|li|nav|section|article|main|header|footer)\b)",
        )
        .expect("static regex")
    });
    static JSON_RE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^\s*[{\[]").expect("static regex"));
    let head: String = prefix.chars().take(2048).collect();
    if XML_RE.is_match(&head) {
        return DocKind::Xml;
    }
    if HTML_RE.is_match(&head) {
        return DocKind::Html;
    }
    if JSON_RE.is_match(&head) {
        return DocKind::Json;
    }
    DocKind::Text
}

/// True when the first bytes look like a binary file rather than text.
pub fn looks_binary(prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if prefix.contains(&0) {
        return true;
    }
    let controls = prefix.iter().filter(|&&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c | 0x1b)).count();
    controls * 20 > prefix.len()
}

/// Returns the context at each byte offset of `body`, in the same order as `positions`.
pub fn analyze(kind: DocKind, body: &str, positions: &[usize]) -> Vec<Context> {
    let len = body.len();
    let mut order: Vec<usize> = (0..positions.len()).collect();
    order.sort_by_key(|&k| positions[k].min(len));
    let mut out: Vec<Option<Context>> = vec![None; positions.len()];
    let b = body.as_bytes();

    match kind {
        DocKind::Html | DocKind::Xml => MarkupScanner::scan(b, kind == DocKind::Html, positions, &order, &mut out, len),
        DocKind::Json | DocKind::JavaScript => {
            // A JSON document wrapped in a callback call (`cb({"a":1})`) is a script.
            let mut json = JsonLexer::default();
            let mut js = JsLexer::new();
            match jsonp_wrapper(body) {
                Some((name, call)) => {
                    for &k in &order {
                        js.feed(b, positions[k].min(len));
                        let mut ctx = Context::plain(js.kind());
                        if positions[k].min(len) >= call {
                            ctx.role = Some(Role::Callback);
                            ctx.tag = Some(name.to_string());
                        }
                        out[k] = Some(ctx);
                    }
                }
                None => {
                    for &k in &order {
                        match kind {
                            DocKind::Json => {
                                json.feed(b, positions[k].min(len));
                                out[k] = Some(Context::plain(json.kind()));
                            }
                            _ => {
                                js.feed(b, positions[k].min(len));
                                out[k] = Some(Context::plain(js.kind()));
                            }
                        }
                    }
                }
            }
        }
        DocKind::Css => {
            let mut lexer = CssLexer::default();
            for &k in &order {
                lexer.feed(b, positions[k].min(len));
                out[k] = Some(Context::plain(lexer.kind()));
            }
        }
        DocKind::Text => {}
    }
    out.into_iter().map(|c| c.unwrap_or_else(|| Context::plain(ContextKind::Text))).collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// JavaScript lexer
// ─────────────────────────────────────────────────────────────────────────────
#[derive(Clone, Copy, PartialEq, Eq)]
enum JsFrame {
    /// Code, with the brace depth (0 at top level, or right inside a `${ … }`).
    Code(u32),
    Sq,
    Dq,
    Tpl,
    LineComment,
    BlockComment,
}

/// Tracks whether positions in JavaScript are code, a string, a template literal
/// or a comment. Resumable, so one pass serves every position of a script block.
#[derive(Clone)]
struct JsLexer {
    stack: Vec<JsFrame>,
    pos: usize,
}

impl JsLexer {
    fn new() -> Self {
        JsLexer { stack: vec![JsFrame::Code(0)], pos: 0 }
    }

    fn top(&self) -> JsFrame {
        *self.stack.last().expect("stack never empty")
    }

    fn pop(&mut self) {
        if self.stack.len() > 1 {
            self.stack.pop();
        } else {
            self.stack[0] = JsFrame::Code(0);
        }
    }

    /// Lexes `b[pos..upto]`. Bytes past `upto` are peeked at for two-character
    /// tokens, but `pos` never moves beyond `upto`.
    fn feed(&mut self, b: &[u8], upto: usize) {
        while self.pos < upto {
            let i = self.pos;
            match self.top() {
                JsFrame::Code(depth) => match b[i] {
                    b'\'' => self.stack.push(JsFrame::Sq),
                    b'"' => self.stack.push(JsFrame::Dq),
                    b'`' => self.stack.push(JsFrame::Tpl),
                    b'/' => match b.get(i + 1) {
                        Some(b'/') => self.stack.push(JsFrame::LineComment),
                        Some(b'*') => self.stack.push(JsFrame::BlockComment),
                        _ if regex_allowed(b, i) => {
                            self.pos = skip_regex(b, i).min(upto);
                            continue;
                        }
                        _ => {}
                    },
                    b'{' => *self.stack.last_mut().expect("stack never empty") = JsFrame::Code(depth + 1),
                    b'}' => {
                        if depth == 0 {
                            self.pop();
                        } else {
                            *self.stack.last_mut().expect("stack never empty") = JsFrame::Code(depth - 1);
                        }
                    }
                    // `<!--` opens a single-line comment inside scripts (legacy HTML-like comment).
                    b'<' if b[i..].starts_with(b"<!--") => self.stack.push(JsFrame::LineComment),
                    _ => {}
                },
                JsFrame::Sq | JsFrame::Dq => {
                    let quote = if self.top() == JsFrame::Sq { b'\'' } else { b'"' };
                    if b[i] == quote || b[i] == b'\n' {
                        self.pop();
                    } else if b[i] == b'\\' {
                        // The escaped character belongs to the string too.
                        self.pos += 2;
                        continue;
                    }
                }
                JsFrame::Tpl => match b[i] {
                    b'\\' => {
                        self.pos += 2;
                        continue;
                    }
                    b'`' => self.pop(),
                    b'$' if b.get(i + 1) == Some(&b'{') => {
                        self.stack.push(JsFrame::Code(0));
                        self.pos += 2;
                        continue;
                    }
                    _ => {}
                },
                JsFrame::LineComment => {
                    if b[i] == b'\n' {
                        self.pop();
                    }
                    // `-->` at the start of a line also closes an HTML-like comment.
                    if b[i..].starts_with(b"-->") && (i == 0 || b[i - 1] == b'\n') {
                        self.pop();
                        self.pos += 3;
                        continue;
                    }
                }
                JsFrame::BlockComment => {
                    if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                        self.pop();
                        self.pos += 2;
                        continue;
                    }
                }
            }
            self.pos += 1;
        }
    }

    fn kind(&self) -> ContextKind {
        match self.top() {
            JsFrame::Code(_) => ContextKind::JsCode,
            JsFrame::Sq => ContextKind::JsStringSq,
            JsFrame::Dq => ContextKind::JsStringDq,
            JsFrame::Tpl => ContextKind::JsTemplate,
            JsFrame::LineComment | JsFrame::BlockComment => ContextKind::JsComment,
        }
    }
}

/// Whether a `/` at `i` starts a regex literal rather than a division.
fn regex_allowed(b: &[u8], i: usize) -> bool {
    const KEYWORDS: &[&str] = &[
        "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "case", "do", "else", "yield", "await", "throw",
    ];
    let mut j = i;
    let prev = loop {
        if j == 0 {
            return true;
        }
        j -= 1;
        if !b[j].is_ascii_whitespace() {
            break b[j];
        }
    };
    match prev {
        // A value just ended, or this is a property access: a division.
        b']' | b'}' | b'"' | b'\'' | b'`' | b'.' => false,
        b')' => {
            // Division after `f(a)`, but a regex after `if (a)`: look at what opened the parens.
            let mut depth = 0u32;
            let mut k = j + 1;
            while k > 0 {
                k -= 1;
                if b[k] == b')' {
                    depth += 1;
                } else if b[k] == b'(' {
                    depth -= 1;
                    if depth == 0 {
                        return ends_with_keyword(&b[..k], &["if", "while", "for", "with"]);
                    }
                }
            }
            false
        }
        _ if b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'$' => ends_with_keyword(&b[..j + 1], KEYWORDS),
        _ => true,
    }
}

/// Whether `b` ends with one of `keywords` as a whole word.
fn ends_with_keyword(b: &[u8], keywords: &[&str]) -> bool {
    let is_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$';
    let mut start = b.len();
    while start > 0 && is_word(b[start - 1]) {
        start -= 1;
    }
    std::str::from_utf8(&b[start..]).is_ok_and(|word| keywords.contains(&word))
}

/// Returns the index just past a regex literal starting at `i` (`/`). Falls back to
/// `i + 1` when it turns out not to be a regex.
fn skip_regex(b: &[u8], i: usize) -> usize {
    let mut j = i + 1;
    let mut in_class = false;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'\n' => return i + 1,
            b'[' => {
                in_class = true;
                j += 1;
            }
            b']' => {
                in_class = false;
                j += 1;
            }
            b'/' if !in_class => {
                j += 1;
                while j < b.len() && b[j].is_ascii_alphabetic() {
                    j += 1;
                }
                return j;
            }
            _ => j += 1,
        }
    }
    i + 1
}

// ─────────────────────────────────────────────────────────────────────────────
// CSS and JSON lexers
// ─────────────────────────────────────────────────────────────────────────────
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum CssState {
    #[default]
    Code,
    Sq,
    Dq,
    BlockComment,
}

#[derive(Clone, Default)]
struct CssLexer {
    state: CssState,
    pos: usize,
}

impl CssLexer {
    fn feed(&mut self, b: &[u8], upto: usize) {
        while self.pos < upto {
            let i = self.pos;
            match self.state {
                CssState::Code => match b[i] {
                    b'\'' => self.state = CssState::Sq,
                    b'"' => self.state = CssState::Dq,
                    b'/' if b.get(i + 1) == Some(&b'*') => {
                        self.state = CssState::BlockComment;
                        self.pos += 2;
                        continue;
                    }
                    _ => {}
                },
                CssState::Sq | CssState::Dq => {
                    let quote = if self.state == CssState::Sq { b'\'' } else { b'"' };
                    if b[i] == quote || b[i] == b'\n' {
                        self.state = CssState::Code;
                    } else if b[i] == b'\\' {
                        self.pos += 2;
                        continue;
                    }
                }
                CssState::BlockComment => {
                    if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                        self.state = CssState::Code;
                        self.pos += 2;
                        continue;
                    }
                }
            }
            self.pos += 1;
        }
    }

    fn kind(&self) -> ContextKind {
        match self.state {
            CssState::Code => ContextKind::CssCode,
            CssState::Sq | CssState::Dq => ContextKind::CssString,
            CssState::BlockComment => ContextKind::CssComment,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct JsonLexer {
    in_string: bool,
    escaped: bool,
    pos: usize,
}

impl JsonLexer {
    fn feed(&mut self, b: &[u8], upto: usize) {
        while self.pos < upto {
            let c = b[self.pos];
            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                } else if c == b'\\' {
                    self.escaped = true;
                } else if c == b'"' {
                    self.in_string = false;
                }
            } else if c == b'"' {
                self.in_string = true;
            }
            self.pos += 1;
        }
    }

    fn kind(&self) -> ContextKind {
        if self.in_string { ContextKind::JsonString } else { ContextKind::JsonCode }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// HTML / XML scanner
// ─────────────────────────────────────────────────────────────────────────────
#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Text,
    Tag,
    Comment,
    /// `<!DOCTYPE …>`, `<?xml …?>` and other declarations.
    Bogus,
    /// `<![CDATA[ … ]]>` (XML only).
    Cdata,
    /// `<script>`, `<style>`, `<title>`, `<textarea>` content.
    Raw,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TagSt {
    Name,
    BeforeAttrName,
    AttrName,
    AfterAttrName,
    BeforeAttrValue,
    ValueQuoted,
    ValueUnquoted,
    AfterValueQuoted,
    SelfClosing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RawKind {
    Script,
    Style,
    RcData,
}

enum RawLexer {
    /// Raw text that is not lexed: title/textarea, or a non-JavaScript `<script type>`.
    None,
    Js(JsLexer),
    Json(JsonLexer),
    Css(CssLexer),
}

const VOID_ELEMENTS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr",
];

/// Elements whose content the HTML parser reads as raw text: markup injected
/// there is shown as text until the element is closed.
const RAW_TEXT_ELEMENTS: &[&str] = &["title", "textarea", "noscript", "noembed", "noframes", "iframe", "xmp", "plaintext"];

fn raw_kind_of(name: &[u8]) -> Option<RawKind> {
    if name.eq_ignore_ascii_case(b"script") {
        Some(RawKind::Script)
    } else if name.eq_ignore_ascii_case(b"style") {
        Some(RawKind::Style)
    } else if RAW_TEXT_ELEMENTS.iter().any(|e| name.eq_ignore_ascii_case(e.as_bytes())) {
        Some(RawKind::RcData)
    } else {
        None
    }
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c)
}

struct MarkupScanner<'a> {
    b: &'a [u8],
    i: usize,
    st: St,
    // tag being parsed
    tag_st: TagSt,
    tag_start: usize,
    tag_name_end: usize,
    is_end_tag: bool,
    attr_start: usize,
    attr_end: usize,
    quote: u8,
    /// First byte of the attribute value being parsed.
    value_start: usize,
    /// Values of the `type` attribute (decides what a `<script>` holds) and of
    /// `http-equiv` (decides what a `<meta>` content is).
    type_value: Option<(usize, usize)>,
    equiv_value: Option<(usize, usize)>,
    // raw-text block
    raw_kind: RawKind,
    raw_name: &'static str,
    raw_lexer: RawLexer,
    raw_start: usize,
    raw_close: usize,
    cdata_close: usize,
    // HTML has raw-text elements and ignores `/` on start tags; XML has neither.
    html: bool,
    text_kind: ContextKind,
    open: Vec<&'a [u8]>,
}

impl<'a> MarkupScanner<'a> {
    fn scan(
        b: &'a [u8],
        html: bool,
        positions: &[usize],
        order: &[usize],
        out: &mut [Option<Context>],
        len: usize,
    ) {
        let mut s = MarkupScanner {
            b,
            i: 0,
            st: St::Text,
            tag_st: TagSt::Name,
            tag_start: 0,
            tag_name_end: 0,
            is_end_tag: false,
            attr_start: 0,
            attr_end: 0,
            quote: 0,
            value_start: 0,
            type_value: None,
            equiv_value: None,
            raw_kind: RawKind::Script,
            raw_name: "",
            raw_lexer: RawLexer::None,
            raw_start: 0,
            raw_close: 0,
            cdata_close: 0,
            html,
            text_kind: if html { ContextKind::HtmlText } else { ContextKind::XmlText },
            open: Vec::new(),
        };
        let mut k = 0;
        while s.i < b.len() {
            while k < order.len() && positions[order[k]].min(len) <= s.i {
                out[order[k]] = Some(s.sample(positions[order[k]].min(len)));
                k += 1;
            }
            s.step();
        }
        for &rest in &order[k..] {
            out[rest] = Some(s.sample(positions[rest].min(len)));
        }
    }

    fn step(&mut self) {
        let c = self.b[self.i];
        match self.st {
            St::Text => self.step_text(c),
            St::Comment => {
                if self.b[self.i..].starts_with(b"-->") {
                    self.st = St::Text;
                    self.i += 3;
                } else {
                    self.i += 1;
                }
            }
            St::Cdata => {
                if self.i >= self.cdata_close {
                    self.st = St::Text;
                    self.i += 3;
                } else {
                    self.i += 1;
                }
            }
            St::Bogus => {
                self.i += 1;
                if c == b'>' {
                    self.st = St::Text;
                }
            }
            St::Raw => self.step_raw(),
            St::Tag => self.step_tag(c),
        }
    }

    fn step_text(&mut self, c: u8) {
        if c != b'<' {
            self.i += 1;
            return;
        }
        let rest = &self.b[self.i..];
        let next = rest.get(1).copied();
        if rest.starts_with(b"<!--") {
            self.st = St::Comment;
            self.i += 4;
        } else if !self.html && rest.starts_with(b"<![CDATA[") {
            self.st = St::Cdata;
            self.i += 9;
            self.cdata_close = self.i + find_bytes(&self.b[self.i..], b"]]>").unwrap_or(self.b.len() - self.i);
        } else if matches!(next, Some(b'!') | Some(b'?')) {
            self.st = St::Bogus;
            self.i += 2;
        } else if next == Some(b'/') && rest.get(2).is_some_and(|c| c.is_ascii_alphabetic()) {
            self.i += 2;
            self.begin_tag(true);
        } else if next.is_some_and(|c| c.is_ascii_alphabetic()) {
            self.i += 1;
            self.begin_tag(false);
        } else {
            // A `<` that does not open anything is ordinary text (`a < b`).
            self.i += 1;
        }
    }

    fn begin_tag(&mut self, is_end: bool) {
        self.st = St::Tag;
        self.tag_st = TagSt::Name;
        self.tag_start = self.i;
        self.tag_name_end = self.i;
        self.is_end_tag = is_end;
        self.type_value = None;
        self.equiv_value = None;
    }

    /// Byte range of the tag name so far (without its closing delimiter).
    fn tag_name(&self) -> &'a [u8] {
        let end = if self.tag_name_end > self.tag_start { self.tag_name_end } else { self.i.min(self.b.len()) };
        &self.b[self.tag_start.min(self.b.len())..end]
    }

    /// Byte range of the attribute name being parsed.
    fn attr_name(&self) -> &'a [u8] {
        let end = if self.tag_st == TagSt::AttrName { self.i } else { self.attr_end };
        &self.b[self.attr_start..end]
    }

    fn step_tag(&mut self, c: u8) {
        match self.tag_st {
            TagSt::Name => {
                if is_ws(c) {
                    self.tag_name_end = self.i;
                    self.tag_st = TagSt::BeforeAttrName;
                } else if c == b'/' {
                    self.tag_name_end = self.i;
                    self.tag_st = TagSt::SelfClosing;
                } else if c == b'>' {
                    self.tag_name_end = self.i;
                    self.i += 1;
                    self.end_tag();
                    return;
                }
                self.i += 1;
            }
            TagSt::BeforeAttrName => match c {
                c if is_ws(c) => self.i += 1,
                b'/' => {
                    self.tag_st = TagSt::SelfClosing;
                    self.i += 1;
                }
                b'>' => {
                    self.i += 1;
                    self.end_tag();
                }
                _ => {
                    self.tag_st = TagSt::AttrName;
                    self.attr_start = self.i;
                    self.attr_end = self.i;
                    self.i += 1;
                }
            },
            TagSt::AttrName => {
                if is_ws(c) {
                    self.attr_end = self.i;
                    self.tag_st = TagSt::AfterAttrName;
                } else if c == b'=' {
                    self.attr_end = self.i;
                    self.tag_st = TagSt::BeforeAttrValue;
                } else if c == b'/' {
                    self.attr_end = self.i;
                    self.tag_st = TagSt::SelfClosing;
                } else if c == b'>' {
                    self.attr_end = self.i;
                    self.i += 1;
                    self.end_tag();
                    return;
                }
                self.i += 1;
            }
            TagSt::AfterAttrName => match c {
                c if is_ws(c) => self.i += 1,
                b'=' => {
                    self.tag_st = TagSt::BeforeAttrValue;
                    self.i += 1;
                }
                b'/' => {
                    self.tag_st = TagSt::SelfClosing;
                    self.i += 1;
                }
                b'>' => {
                    self.i += 1;
                    self.end_tag();
                }
                // A new attribute starts here.
                _ => {
                    self.tag_st = TagSt::AttrName;
                    self.attr_start = self.i;
                    self.attr_end = self.i;
                    self.i += 1;
                }
            },
            TagSt::BeforeAttrValue => match c {
                c if is_ws(c) => self.i += 1,
                b'"' | b'\'' => {
                    self.quote = c;
                    self.tag_st = TagSt::ValueQuoted;
                    self.i += 1;
                    self.value_start = self.i;
                    self.note_special_values();
                }
                b'>' => {
                    self.i += 1;
                    self.end_tag();
                }
                _ => {
                    self.tag_st = TagSt::ValueUnquoted;
                    self.value_start = self.i;
                    self.note_special_values();
                    self.i += 1;
                }
            },
            TagSt::ValueQuoted => {
                if c == self.quote {
                    self.tag_st = TagSt::AfterValueQuoted;
                    self.close_special_values();
                }
                self.i += 1;
            }
            TagSt::ValueUnquoted => {
                if is_ws(c) {
                    self.tag_st = TagSt::BeforeAttrName;
                    self.close_special_values();
                } else if c == b'>' {
                    self.close_special_values();
                    self.i += 1;
                    self.end_tag();
                    return;
                }
                self.i += 1;
            }
            TagSt::AfterValueQuoted => match c {
                c if is_ws(c) => {
                    self.tag_st = TagSt::BeforeAttrName;
                    self.i += 1;
                }
                b'/' => {
                    self.tag_st = TagSt::SelfClosing;
                    self.i += 1;
                }
                b'>' => {
                    self.i += 1;
                    self.end_tag();
                }
                // A new attribute starts here (reconsumed in the next step).
                _ => self.tag_st = TagSt::BeforeAttrName,
            },
            TagSt::SelfClosing => match c {
                b'>' => {
                    self.i += 1;
                    self.end_tag();
                }
                // Browsers ignore a stray `/`; the byte starts a new attribute.
                _ => self.tag_st = TagSt::BeforeAttrName,
            },
        }
    }

    fn note_special_values(&mut self) {
        let name = self.attr_name();
        if name.eq_ignore_ascii_case(b"type") {
            self.type_value = Some((self.i, self.i));
        } else if name.eq_ignore_ascii_case(b"http-equiv") {
            self.equiv_value = Some((self.i, self.i));
        }
    }

    fn close_special_values(&mut self) {
        if let Some((_, end)) = self.type_value.as_mut() {
            *end = self.i;
        }
        if let Some((_, end)) = self.equiv_value.as_mut() {
            *end = self.i;
        }
    }

    /// Called once the `>` of a tag has been consumed.
    fn end_tag(&mut self) {
        let name = self.tag_name();
        if !self.is_end_tag && self.html {
            if let Some(kind) = raw_kind_of(name) {
                self.start_raw(kind);
                return;
            }
        }
        self.track_open_element(name);
        self.st = St::Text;
    }

    fn start_raw(&mut self, kind: RawKind) {
        self.raw_kind = kind;
        self.raw_name = match kind {
            RawKind::Script => "script",
            RawKind::Style => "style",
            RawKind::RcData => RAW_TEXT_ELEMENTS.iter().find(|e| self.tag_name().eq_ignore_ascii_case(e.as_bytes())).copied().unwrap_or("title"),
        };
        self.raw_lexer = match kind {
            RawKind::Script => {
                let type_ = self
                    .type_value
                    .map(|(s, e)| String::from_utf8_lossy(&self.b[s..e]).trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if type_.is_empty() || is_js_type(&type_) {
                    RawLexer::Js(JsLexer::new())
                } else if type_ == "application/json" || type_.ends_with("+json") {
                    RawLexer::Json(JsonLexer::default())
                } else {
                    // Templates (`text/template`, `text/html`, …) hold markup, not code.
                    RawLexer::None
                }
            }
            RawKind::Style => RawLexer::Css(CssLexer::default()),
            RawKind::RcData => RawLexer::None,
        };
        self.raw_start = self.i;
        self.raw_close = self.find_raw_close();
        self.st = St::Raw;
        // The raw-text element is the parent of its content.
        if self.open.len() < 64 {
            self.open.push(self.raw_name.as_bytes());
        }
    }

    /// Locates the `</name` that ends the raw-text block.
    fn find_raw_close(&self) -> usize {
        let name = self.raw_name.as_bytes();
        let b = self.b;
        let mut j = self.i;
        while let Some(off) = memchr::memchr(b'<', &b[j..]) {
            let p = j + off;
            let after = p + 2 + name.len();
            if b.get(p + 1) == Some(&b'/')
                && after <= b.len()
                && b[p + 2..after].eq_ignore_ascii_case(name)
                && b.get(after).copied().is_none_or(|c| is_ws(c) || c == b'/' || c == b'>')
            {
                return p;
            }
            j = p + 1;
        }
        b.len()
    }

    fn step_raw(&mut self) {
        if self.i < self.raw_close {
            self.i += 1;
            return;
        }
        // At `</name` (or past the end of an unterminated block): parse the end tag.
        self.i += 2;
        self.begin_tag(true);
        self.st = St::Tag;
    }

    /// Keeps the stack of open elements used to report the parent of text.
    fn track_open_element(&mut self, name: &'a [u8]) {
        if self.is_end_tag {
            if let Some(pos) = self.open.iter().rposition(|t| t.eq_ignore_ascii_case(name)) {
                self.open.truncate(pos);
            }
        } else {
            let self_closed = self.tag_st == TagSt::SelfClosing && !self.html;
            let void = VOID_ELEMENTS.iter().any(|v| v.as_bytes().eq_ignore_ascii_case(name));
            if !self_closed && !void && self.open.len() < 64 {
                self.open.push(name);
            }
        }
    }

    /// Brings the raw-text lexer up to the current index, then reports the context.
    fn sample(&mut self, at: usize) -> Context {
        if self.st == St::Raw {
            let upto = self.i.saturating_sub(self.raw_start);
            match &mut self.raw_lexer {
                RawLexer::None => {}
                RawLexer::Js(l) => l.feed(&self.b[self.raw_start..], upto),
                RawLexer::Json(l) => l.feed(&self.b[self.raw_start..], upto),
                RawLexer::Css(l) => l.feed(&self.b[self.raw_start..], upto),
            }
        }
        self.context(at)
    }

    fn context(&self, at: usize) -> Context {
        let parent = || self.open.last().map(|t| String::from_utf8_lossy(t).to_ascii_lowercase());
        match self.st {
            St::Text => {
                let mut ctx = Context::with(self.text_kind, parent(), None);
                ctx.close = restricted_close(self.open.iter().rev().copied());
                ctx.role = if ctx.close.contains(&EXIT_TEMPLATE) {
                    Some(Role::Template)
                } else if self.html && in_mustache(self.b, at) {
                    Some(Role::Mustache)
                } else {
                    None
                };
                ctx
            }
            St::Comment | St::Bogus => Context::plain(ContextKind::HtmlComment),
            St::Cdata => Context::with(ContextKind::XmlText, parent(), None),
            St::Raw => {
                let tag = Some(self.raw_name.to_string());
                let kind = match (&self.raw_kind, &self.raw_lexer) {
                    (RawKind::RcData, _) => ContextKind::RcData,
                    (RawKind::Style, RawLexer::Css(l)) => l.kind(),
                    (RawKind::Script, RawLexer::Js(l)) => l.kind(),
                    (RawKind::Script, RawLexer::Json(l)) => l.kind(),
                    _ => ContextKind::HtmlText,
                };
                let mut ctx = Context::with(kind, tag, None);
                // A template block (`<script type="text/template">`) holds inert markup.
                if self.raw_kind == RawKind::Script && matches!(self.raw_lexer, RawLexer::None) {
                    ctx.close = vec![EXIT_SCRIPT];
                    ctx.role = Some(Role::Template);
                }
                ctx
            }
            St::Tag => self.tag_context(),
        }
    }

    /// Whether the element being parsed is `<meta http-equiv="refresh">`.
    fn equiv_is_refresh(&self) -> bool {
        self.equiv_value.is_some_and(|(s, e)| self.b[s..e].trim_ascii().eq_ignore_ascii_case(b"refresh"))
    }

    /// What the value of the attribute being parsed is used for.
    fn attribute_role(&self, tag: &[u8], attr: &[u8]) -> Option<Role> {
        if attr.len() > 2 && attr[..2].eq_ignore_ascii_case(b"on") && attr[2..].iter().all(|c| c.is_ascii_alphabetic()) {
            return Some(Role::EventHandler);
        }
        if attr.eq_ignore_ascii_case(b"srcdoc") && tag.eq_ignore_ascii_case(b"iframe") {
            return Some(Role::Srcdoc);
        }
        if is_url_attribute(tag, attr) {
            return Some(Role::Url);
        }
        if attr.eq_ignore_ascii_case(b"content") && self.equiv_is_refresh() {
            return Some(Role::MetaRefresh);
        }
        None
    }

    fn tag_context(&self) -> Context {
        let pos = self.i;
        let name = self.tag_name();
        let tag = (!name.is_empty()).then(|| String::from_utf8_lossy(name).to_ascii_lowercase());
        let in_attr = matches!(
            self.tag_st,
            TagSt::AttrName | TagSt::AfterAttrName | TagSt::BeforeAttrValue | TagSt::ValueQuoted | TagSt::ValueUnquoted
        );
        let attr_name = self.attr_name();
        let attr = (in_attr && !attr_name.is_empty()).then(|| String::from_utf8_lossy(attr_name).to_ascii_lowercase());
        // The byte at the index is the first character of the value.
        let first_of_unquoted = self.tag_st == TagSt::BeforeAttrValue
            && !matches!(self.b.get(pos), None | Some(b'"') | Some(b'\'') | Some(b'>'))
            && !self.b.get(pos).is_some_and(|&c| is_ws(c));
        let kind = match self.tag_st {
            TagSt::Name => ContextKind::TagName,
            TagSt::BeforeAttrValue if first_of_unquoted => ContextKind::AttrUnquoted,
            TagSt::ValueQuoted if self.quote == b'\'' => ContextKind::AttrSingle,
            TagSt::ValueQuoted => ContextKind::AttrDouble,
            TagSt::ValueUnquoted => ContextKind::AttrUnquoted,
            _ => ContextKind::AttrName,
        };
        let mut ctx = Context::with(kind, tag, attr);
        if matches!(kind, ContextKind::AttrDouble | ContextKind::AttrSingle | ContextKind::AttrUnquoted) {
            let value_start = if first_of_unquoted { pos } else { self.value_start };
            // Whitespace in front of a URL is skipped by the browser, so the
            // reflection still begins the value.
            ctx.at_value_start = self.b[value_start..pos].iter().all(|&c| is_ws(c));
            // A value broken out of leaves its element open, and its ancestors
            // with it: each one that swallows markup has to be closed.
            ctx.close = restricted_close(std::iter::once(name).chain(self.open.iter().rev().copied()));
            ctx.role = self.attribute_role(name, attr_name).or(ctx.close.contains(&EXIT_TEMPLATE).then_some(Role::Template));
            if ctx.role.is_none() && self.html && in_mustache(self.b, pos) {
                ctx.role = Some(Role::Mustache);
            }
            match ctx.role {
                Some(Role::MetaRefresh) => ctx.at_value_start = meta_url_started(&self.b[value_start..pos]),
                Some(Role::EventHandler) => {
                    // The handler's code is read after entity decoding, as the browser reads it.
                    let prefix = decode_entities(String::from_utf8_lossy(&self.b[value_start..pos]).as_ref());
                    let mut lexer = JsLexer::new();
                    lexer.feed(prefix.as_bytes(), prefix.len());
                    ctx.script = Some(lexer.kind());
                }
                _ => {}
            }
        }
        ctx
    }
}

/// The closing tags for a run of elements, innermost first, without repeats.
fn restricted_close<'a>(names: impl Iterator<Item = &'a [u8]>) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for name in names {
        if let Some(close) = closing_tag(name) {
            if !out.contains(&close) {
                out.push(close);
            }
        }
    }
    out
}

/// Whether the text in front of a reflection in a `<meta refresh>` content
/// value is the delay part (`0;`, `0;url=`), so that the reflection starts the URL.
fn meta_url_started(prefix: &[u8]) -> bool {
    static RE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"(?i)^[\s\d.]*[;,]?\s*(?:url\s*=\s*)?["']?\s*$"#).expect("static regex"));
    let text = decode_entities(String::from_utf8_lossy(prefix).as_ref());
    RE.is_match(&text)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

fn is_js_type(type_: &str) -> bool {
    matches!(
        type_,
        "text/javascript" | "application/javascript" | "application/x-javascript" | "text/ecmascript" | "application/ecmascript" | "module"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(kind: DocKind, doc: &str, needle: &str) -> Context {
        let at = doc.find(needle).unwrap_or_else(|| panic!("needle {needle:?} not in document"));
        analyze(kind, doc, &[at])[0].clone()
    }

    /// Context of the single `X` in an HTML document.
    fn html(doc: &str) -> Context {
        ctx(DocKind::Html, doc, "X")
    }

    /// Context of the single `X` inside a `<script>` block.
    fn js(code: &str) -> ContextKind {
        html(&format!("<script>{code}</script>")).kind
    }

    fn c(kind: ContextKind, tag: Option<&str>, attr: Option<&str>) -> Context {
        Context::with(kind, tag.map(str::to_string), attr.map(str::to_string))
    }

    /// The same context, for a marker that is the first thing in the value.
    fn at_start(mut ctx: Context) -> Context {
        ctx.at_value_start = true;
        ctx
    }

    #[test]
    fn attribute_contexts() {
        assert_eq!(html(r#"<form><input value="X"></form>"#), at_start(c(ContextKind::AttrDouble, Some("input"), Some("value"))));
        assert_eq!(html(r#"<INPUT VALUE='X'>"#), at_start(c(ContextKind::AttrSingle, Some("input"), Some("value"))));
        assert_eq!(html(r#"<input value=X>"#), at_start(c(ContextKind::AttrUnquoted, Some("input"), Some("value"))));
        assert!(html("<input value= X >").at_value_start);
        assert!(!html(r#"<input value="a X">"#).at_value_start);
        assert_eq!(html(r#"<input value=X class="a">"#).kind, ContextKind::AttrUnquoted);
        assert_eq!(html(r#"<div data-x = 'X' >"#).kind, ContextKind::AttrSingle);
        assert_eq!(html(r#"<div title="it's X">"#).kind, ContextKind::AttrDouble);
        assert_eq!(html(r#"<a href="/s?q=X&amp;p=1">"#), Context { role: Some(Role::Url), ..c(ContextKind::AttrDouble, Some("a"), Some("href")) });
        assert!(!html(r#"<a href="/s?q=X&amp;p=1">"#).at_value_start);
        // Between attributes / attribute names / tag names.
        assert_eq!(html(r#"<div X="a">"#), c(ContextKind::AttrName, Some("div"), None));
        assert_eq!(html(r#"<div X>"#).kind, ContextKind::AttrName);
        assert_eq!(html(r#"<div class="a" X>"#), c(ContextKind::AttrName, Some("div"), None));
        assert_eq!(html("<Xy class='a'>"), c(ContextKind::TagName, None, None));
        assert_eq!(html("<X>").kind, ContextKind::TagName);
    }

    #[test]
    fn text_contexts_track_the_parent_element() {
        assert_eq!(html("<p>hello X</p>"), c(ContextKind::HtmlText, Some("p"), None));
        assert_eq!(html("X"), c(ContextKind::HtmlText, None, None));
        assert_eq!(html("<div><span>a</span> X</div>").tag.as_deref(), Some("div"));
        assert_eq!(html("<div><p>x</div> X").tag, None);
        // Void elements are never the parent.
        assert_eq!(html("<p>a<br>b X</p>").tag.as_deref(), Some("p"));
        assert_eq!(html("<ul><li>a<li>b X</ul>").tag.as_deref(), Some("li"));
        // A `<` that opens nothing is text.
        assert_eq!(html("<p>1 < 2 and X</p>").kind, ContextKind::HtmlText);
        assert_eq!(html("<p>a < b > X</p>").kind, ContextKind::HtmlText);
        // Multi-byte characters before the marker do not disturb offsets.
        assert_eq!(html("<p>héllo €€€ X</p>").kind, ContextKind::HtmlText);
    }

    #[test]
    fn comments_and_declarations() {
        assert_eq!(html("<!-- X -->").kind, ContextKind::HtmlComment);
        assert_eq!(html("<!-- X").kind, ContextKind::HtmlComment);
        assert_eq!(html("<!DOCTYPE X>").kind, ContextKind::HtmlComment);
        assert_eq!(html("<!doctype html>X").kind, ContextKind::HtmlText);
        assert_eq!(html("<p><!-- c --></p>X").tag, None);
    }

    #[test]
    fn escapable_raw_text_elements() {
        assert_eq!(html("<title>X</title>"), c(ContextKind::RcData, Some("title"), None));
        assert_eq!(html(r#"<textarea cols="2">X &amp; </textarea>"#), c(ContextKind::RcData, Some("textarea"), None));
        assert_eq!(html("<div><title>a</title><p>X</p></div>").tag.as_deref(), Some("p"));
    }

    #[test]
    fn script_contexts() {
        assert_eq!(html("<script>var a = \"X\";</script>"), c(ContextKind::JsStringDq, Some("script"), None));
        assert_eq!(js("var a = 'X';"), ContextKind::JsStringSq);
        assert_eq!(js("var a = `X`;"), ContextKind::JsTemplate);
        assert_eq!(js("var a = 1 + X;"), ContextKind::JsCode);
        assert_eq!(js("// X\nvar a = 1;"), ContextKind::JsComment);
        assert_eq!(js("/* X */"), ContextKind::JsComment);
        assert_eq!(js(r#"var a = "he said \"hi\" to X";"#), ContextKind::JsStringDq);
        assert_eq!(js(r#"var a = "back\\ X";"#), ContextKind::JsStringDq);
    }

    #[test]
    fn regex_with_quotes_does_not_open_a_string() {
        assert_eq!(js(r#"var re = /["']/g; var s = "X";"#), ContextKind::JsStringDq);
    }

    #[test]
    fn division_after_parens() {
        assert_eq!(js("var x = (a + b) / 2; var s = 'X';"), ContextKind::JsStringSq);
    }

    #[test]
    fn division_after_index() {
        assert_eq!(js("var x = arr[0] / 2; var s = 'X';"), ContextKind::JsStringSq);
    }

    #[test]
    fn division_after_property() {
        assert_eq!(js("var x = a.b / 2; var s = 'X';"), ContextKind::JsStringSq);
    }

    #[test]
    fn regex_after_if() {
        assert_eq!(js("if (x) /re/.test(y); var s = \"X\";"), ContextKind::JsStringDq);
    }

    #[test]
    fn regex_after_return() {
        assert_eq!(js("return /re/.test(y); var s = \"X\";"), ContextKind::JsStringDq);
    }

    #[test]
    fn division_after_identifier() {
        assert_eq!(js("var x = typeof y / 2; var s = \"X\";"), ContextKind::JsStringDq);
    }

    #[test]
    fn template_literal_nesting() {
        assert_eq!(js("var a = `x${ {b: \"X\"} }y`;"), ContextKind::JsStringDq);
        assert_eq!(js("var a = `x${X}y`;"), ContextKind::JsCode);
        assert_eq!(js("var a = `x${ `y${X}z` }y`;"), ContextKind::JsCode);
        assert_eq!(js("var a = `x${ \"y\" }X`;"), ContextKind::JsTemplate);
        assert_eq!(js("var a = `\\`X`;"), ContextKind::JsTemplate);
    }

    #[test]
    fn script_ends_at_the_first_closing_tag_even_inside_a_string() {
        // This is how browsers parse it, so X is ordinary text.
        assert_eq!(html("<script>var s = \"</script>X\";</script>").kind, ContextKind::HtmlText);
        assert_eq!(html("<script>var a = 'X'").kind, ContextKind::JsStringSq);
        assert_eq!(html("<SCRIPT>var a = 'X'</SCRIPT>").kind, ContextKind::JsStringSq);
        assert_eq!(html("<script src=\"x.js\"></script><p>X</p>").kind, ContextKind::HtmlText);
        assert_eq!(html("<script>var s = '</scriptx>' + 'X';</script>").kind, ContextKind::JsStringSq);
    }

    #[test]
    fn script_types() {
        assert_eq!(html("<script type=\"application/json\">{\"a\": \"X\"}</script>").kind, ContextKind::JsonString);
        assert_eq!(html("<script type=application/json>{\"a\": \"X\"}</script>").kind, ContextKind::JsonString);
        assert_eq!(html("<script type=\"text/template\"><div class=\"X\"></div></script>").kind, ContextKind::HtmlText);
        assert_eq!(html("<script type=\"module\">import 'a'; let s = 'X';</script>").kind, ContextKind::JsStringSq);
        assert_eq!(html("<script type=\"text/javascript\">let s = 'X';</script>").kind, ContextKind::JsStringSq);
    }

    #[test]
    fn style_contexts() {
        assert_eq!(html("<style>a { content: \"X\" }</style>"), c(ContextKind::CssString, Some("style"), None));
        assert_eq!(html("<style>/* X */</style>").kind, ContextKind::CssComment);
        assert_eq!(html("<style>a { color: X }</style>").kind, ContextKind::CssCode);
        assert_eq!(html("<style>a::after { content: \"\\\"X\" }</style>").kind, ContextKind::CssString);
    }

    #[test]
    fn xml_documents() {
        let xml = |doc| ctx(DocKind::Xml, doc, "X");
        assert_eq!(xml("<?xml version=\"1.0\"?><root attr=\"X\"/>"), at_start(c(ContextKind::AttrDouble, Some("root"), Some("attr"))));
        assert_eq!(xml("<root><item>X</item></root>"), c(ContextKind::XmlText, Some("item"), None));
        assert_eq!(xml("<svg><script>alert(1)</script><text>X</text></svg>"), c(ContextKind::XmlText, Some("text"), None));
        assert_eq!(xml("<svg><script>var a = 'X';</script></svg>").kind, ContextKind::XmlText);
        assert_eq!(xml("<root><![CDATA[ if (a<b) { X } ]]></root>").kind, ContextKind::XmlText);
        assert_eq!(xml("<root><a/>X</root>").tag.as_deref(), Some("root"));
        assert_eq!(xml("<!-- X -->").kind, ContextKind::HtmlComment);
        assert_eq!(xml("<root a='X'/>"), at_start(c(ContextKind::AttrSingle, Some("root"), Some("a"))));
    }

    #[test]
    fn non_markup_documents() {
        assert_eq!(ctx(DocKind::Json, r#"{"a": "X", "b": 1}"#, "X").kind, ContextKind::JsonString);
        assert_eq!(ctx(DocKind::Json, r#"{"a": "x\"X"}"#, "X").kind, ContextKind::JsonString);
        assert_eq!(ctx(DocKind::Json, "{\"a\": \"X", "X").kind, ContextKind::JsonString);
        assert_eq!(ctx(DocKind::Json, "[1, X]", "X").kind, ContextKind::JsonCode);
        // A string holding an escaped backslash closes normally, so X is inside the next string.
        assert_eq!(ctx(DocKind::Json, r#"{"a": "\\", "b": "X"}"#, "X").kind, ContextKind::JsonString);
        // A backslash that is itself escaped does not protect the closing quote, so X is outside.
        let doc = format!("{{\"a\": \"{bs}{bs}\"X}}", bs = '\\');
        assert_eq!(ctx(DocKind::Json, &doc, "X").kind, ContextKind::JsonCode);
        assert_eq!(ctx(DocKind::JavaScript, "cb({\"q\": \"X\"})", "X").kind, ContextKind::JsStringDq);
        assert_eq!(ctx(DocKind::JavaScript, "var a = 'X'; alert(1)", "X").kind, ContextKind::JsStringSq);
        assert_eq!(ctx(DocKind::Css, "a { content: 'X' }", "X").kind, ContextKind::CssString);
        assert_eq!(ctx(DocKind::Text, "<b>X</b>", "X").kind, ContextKind::Text);
    }

    #[test]
    fn many_positions_keep_input_order() {
        let doc = "<div title=\"X\">X</div><script>var a = 'X';</script><!-- X --><style>a{content:\"X\"}</style>";
        let mut positions: Vec<usize> = doc.match_indices('X').map(|(i, _)| i).collect();
        positions.rotate_left(2);
        positions.swap(0, 4);
        let got: Vec<ContextKind> = analyze(DocKind::Html, doc, &positions).into_iter().map(|c| c.kind).collect();
        // Each position must get the same answer it would get on its own.
        let expected: Vec<ContextKind> = positions.iter().map(|&p| analyze(DocKind::Html, doc, &[p])[0].kind).collect();
        assert_eq!(got, expected);
        assert_eq!(got.len(), 5);
        assert!(got.contains(&ContextKind::AttrDouble) && got.contains(&ContextKind::JsStringSq));
    }

    #[test]
    fn positions_past_the_end_are_safe() {
        let got = analyze(DocKind::Html, "<p>ab</p>", &[3, 9, 100]);
        assert_eq!(got[0].kind, ContextKind::HtmlText);
        assert_eq!(got[2].kind, ContextKind::HtmlText);
    }

    #[test]
    fn attribute_roles() {
        // Event handlers hold JavaScript.
        let handler = html(r#"<div onclick="go('X')">"#);
        assert_eq!((handler.kind, handler.role, handler.script), (ContextKind::AttrDouble, Some(Role::EventHandler), Some(ContextKind::JsStringSq)));
        assert_eq!(html(r#"<body onload="X">"#).script, Some(ContextKind::JsCode));
        assert_eq!(html(r#"<input onfocus="if (a) { X }">"#).script, Some(ContextKind::JsCode));
        assert_eq!(html(r#"<div ONCLICK="go(`X`)">"#).role, Some(Role::EventHandler));
        assert_eq!(html(r#"<div class="X">"#).role, None);
        // The browser decodes entities before the handler code runs.
        assert_eq!(html(r#"<div onclick="go(&#39;X&#39;)">"#).script, Some(ContextKind::JsStringSq));
        assert!(handler.decodes_entities());
        assert_eq!(handler.describe(), "attribute value (double-quoted) onclick of <div> — JavaScript string ('')");

        // URL attributes: `javascript:` only counts from the first character.
        let url = html(r#"<a href="X">"#);
        assert_eq!((url.role, url.at_value_start), (Some(Role::Url), true));
        let mid = html(r#"<a href="/r?u=X">"#);
        assert!(!mid.at_value_start);
        // Leading whitespace is skipped by the URL parser.
        assert!(html(r#"<a href="  X">"#).at_value_start);
        assert_eq!(html("<iframe src=X>").role, Some(Role::Url));
        assert_eq!(html("<form action=X>").role, Some(Role::Url));
        assert_eq!(html(r#"<svg><a xlink:href="X"></a></svg>"#).role, Some(Role::Url));
        assert_eq!(html(r#"<object data="X"></object>"#).role, Some(Role::Url));
        assert_eq!(html("<input formaction=X>").role, Some(Role::Url));
        // Loaded, but never followed: script does not run from these.
        assert_eq!(html(r#"<img src="X">"#).role, None);
        assert_eq!(html(r#"<script src="X"></script>"#).role, None);
        assert_eq!(html(r#"<link rel=stylesheet href="X">"#).role, None);
        assert_eq!(html(r#"<a title="http://x/X">"#).role, None);
        assert_eq!(html("<img alt=X>").role, None);
        assert!(!html(r#"<img alt="X">"#).decodes_entities());
        assert!(url.decodes_entities());

        // `srcdoc` is a document of its own; a meta refresh content holds a URL.
        assert_eq!(html(r#"<iframe srcdoc="X"></iframe>"#).role, Some(Role::Srcdoc));
        let refresh = html(r#"<meta http-equiv="refresh" content="0;url=X">"#);
        assert_eq!((refresh.role, refresh.at_value_start), (Some(Role::MetaRefresh), true));
        assert!(html(r#"<meta http-equiv="REFRESH" content="0; X">"#).at_value_start);
        assert!(!html(r#"<meta http-equiv="refresh" content="0;url=/next?to=X">"#).at_value_start);
        assert_eq!(html(r#"<meta name="x" content="0;url=X">"#).role, None);
    }

    #[test]
    fn markup_swallowing_elements() {
        // Text inside these is not rendered as markup until they are closed.
        assert_eq!(html("<select><option>X</option></select>").close, [EXIT_SELECT]);
        assert_eq!(html("<select><option value=\"X\">").close, [EXIT_SELECT]);
        assert_eq!(html("<template><div>X</div></template>").close, [EXIT_TEMPLATE]);
        assert_eq!(html("<template><div class=\"X\"></div></template>").close, [EXIT_TEMPLATE]);
        assert_eq!(html("<select><template><option>X").close, [EXIT_SELECT, EXIT_TEMPLATE]);
        assert_eq!(html("<script src=\"X\"></script>").close, [EXIT_SCRIPT]);
        assert_eq!(html("<textarea title=\"X\">").close, ["</textarea>"]);
        assert!(html("<p title=\"X\">").close.is_empty());
        assert!(html("<p>X</p>").close.is_empty());
        assert_eq!(html("<template><p>X</p></template>").role, Some(Role::Template));
        assert_eq!(html("<script type=\"text/template\"><div class=\"X\"></div></script>").role, Some(Role::Template));
        // The element's own event handler still fires, whatever surrounds it.
        assert_eq!(html("<textarea onfocus=\"go('X')\">").role, Some(Role::EventHandler));
        assert_eq!(html("<option onclick=\"go('X')\">").close, [EXIT_SELECT]);
        // Raw-text elements whose content is shown as text.
        for name in ["iframe", "noscript", "noembed", "noframes", "xmp"] {
            let doc = format!("<{name}>X</{name}>");
            assert_eq!(html(&doc).kind, ContextKind::RcData, "{name}");
            assert_eq!(html(&doc).tag.as_deref(), Some(name));
        }
        assert_eq!(html("<iframe>X</iframe>").describe(), "raw text of <iframe>");
        assert_eq!(html("<p>a<br>b</p>X").role, None);
    }

    #[test]
    fn mustache_templates() {
        assert_eq!(html("<div>{{ user.X }}</div>").role, Some(Role::Mustache));
        assert_eq!(html("<div>{{ X }}</div>").role, Some(Role::Mustache));
        assert_eq!(html("<div>{{ X }}</div>").describe(), "HTML text in <div>, inside {{ … }} template syntax");
        assert_eq!(html(r#"<div title="{{ X }}">"#).role, Some(Role::Mustache));
        assert_eq!(html("<div>{{a}} X {{b}}</div>").role, None);
        assert_eq!(html("<div>{{ X }}</div>").kind, ContextKind::HtmlText);
        // Never opened, or opened but never closed.
        assert_eq!(html("<div>{ X }</div>").role, None);
        assert_eq!(html("<div>X }}</div>").role, None);
        assert_eq!(html("<div>{{ X </div>").role, None);
    }

    #[test]
    fn jsonp_is_read_as_script() {
        let json = |doc: &str| ctx(DocKind::Json, doc, "X");
        let call = json(r#"cb({"q": "X"})"#);
        assert_eq!((call.kind, call.role, call.tag.as_deref()), (ContextKind::JsStringDq, Some(Role::Callback), Some("cb")));
        assert!(call.describe().contains("JSON-P callback cb("));
        assert_eq!(json(r#"[{"q": "X"}]"#).role, None);
        assert_eq!(json(r#"{"cb(": "X"}"#).role, None);
        assert_eq!(ctx(DocKind::JavaScript, "jQuery112404({\"q\": \"X\"})", "X").role, Some(Role::Callback));
        assert_eq!(ctx(DocKind::JavaScript, r#"if (x) { alert("X") }"#, "X").role, None);
        // The callback name itself is not the payload.
        assert_eq!(ctx(DocKind::Json, r#"X({"q": "a"})"#, "X").role, None);
    }

    #[test]
    fn entity_decoding() {
        assert_eq!(decode_entities("&#39;-alert(1)-&#39;"), "'-alert(1)-'");
        assert_eq!(decode_entities("&#x27;-alert(1)-&#x27;"), "'-alert(1)-'");
        assert_eq!(decode_entities("&quot;a&lt;b&gt;c&amp;d&quot;"), "\"a<b>c&d\"");
        assert_eq!(decode_entities("&#x3C;svg onload=alert(1)&#x3E;"), "<svg onload=alert(1)>");
        assert_eq!(decode_entities("&nbsp;x&nbsp;"), "\u{a0}x\u{a0}");
        assert_eq!(decode_entities("&apos;"), "'");
        // Unknown or incomplete references are left alone, as is anything an
        // encoder would not produce for a payload.
        assert_eq!(decode_entities("a &lt b &unknown; &#x41 &amp;#58; &#8217;"), "a < b &unknown; &#x41 &#58; &#8217;");
        assert_eq!(decode_entities(""), "");
        assert_eq!(decode_entities("&"), "&");
    }

    #[test]
    fn content_type_classification() {
        use ContentTypeClass::*;
        let k = |ct: &str| classify_content_type(Some(ct));
        assert_eq!(k("text/html; charset=utf-8"), Doc(DocKind::Html));
        assert_eq!(k("Application/JSON; charset=UTF-8"), Doc(DocKind::Json));
        assert_eq!(k("application/vnd.api+json"), Doc(DocKind::Json));
        assert_eq!(k("application/hal+json"), Doc(DocKind::Json));
        assert_eq!(k("application/xhtml+xml"), Doc(DocKind::Xml));
        assert_eq!(k("image/svg+xml"), Doc(DocKind::Xml));
        assert_eq!(k("text/xml"), Doc(DocKind::Xml));
        assert_eq!(k("application/rss+xml"), Doc(DocKind::Xml));
        assert_eq!(k("application/javascript"), Doc(DocKind::JavaScript));
        assert_eq!(k("application/x-javascript; charset=utf-8"), Doc(DocKind::JavaScript));
        assert_eq!(k("text/css"), Doc(DocKind::Css));
        assert_eq!(k("text/plain"), Doc(DocKind::Text));
        assert_eq!(k("application/octet-stream"), Unknown);
        assert_eq!(k("application/x-www-form-urlencoded"), Unknown);
        assert_eq!(k("application/yaml"), Unknown);
        assert_eq!(k(""), Unknown);
        assert_eq!(classify_content_type(None), Unknown);
        assert_eq!(k("image/png"), Binary);
        assert_eq!(k("image/jpeg"), Binary);
        assert_eq!(k("application/pdf"), Binary);
        assert_eq!(k("application/zip"), Binary);
        assert_eq!(k("font/woff2"), Binary);
        assert_eq!(k("video/mp4"), Binary);
        assert_eq!(k("application/vnd.ms-excel"), Binary);
        assert_eq!(k("application/wasm"), Binary);
        assert_eq!(k("audio/ogg"), Binary);
    }

    #[test]
    fn charset_detection() {
        assert_eq!(charset_param(Some("text/html; charset=GBK")), Some("GBK".to_string()));
        assert_eq!(charset_param(Some("text/html;charset=\"gb2312\"")), Some("gb2312".to_string()));
        assert_eq!(charset_param(Some("text/html")), None);
        assert_eq!(charset_param(None), None);
        assert_eq!(meta_charset("<html><head><meta charset=\"GBK\"></head><body></body></html>").as_deref(), Some("gbk"));
        assert_eq!(meta_charset("<meta http-equiv=\"Content-Type\" content=\"text/html; charset=Windows-1252\">").as_deref(), Some("windows-1252"));
        assert_eq!(meta_charset("<meta name=\"viewport\" content=\"width=device-width\">"), None);
    }

    #[test]
    fn sniffing() {
        assert_eq!(sniff_doc_kind("<!DOCTYPE html><html>"), DocKind::Html);
        assert_eq!(sniff_doc_kind("\n  <html lang=en>"), DocKind::Html);
        assert_eq!(sniff_doc_kind("<!-- x --><p>hi</p>"), DocKind::Html);
        assert_eq!(sniff_doc_kind("<?xml version=\"1.0\"?><a/>"), DocKind::Xml);
        assert_eq!(sniff_doc_kind("{\"a\":1}"), DocKind::Json);
        assert_eq!(sniff_doc_kind("hello there"), DocKind::Text);
        assert!(!looks_binary(b"<html>hello\r\n</html>"));
        assert!(looks_binary(b"PNG\x00\x00\x01"));
        assert!(looks_binary(&[0x01, 0x02, 0x03, 0x01]));
        assert!(!looks_binary(b""));
    }

    #[test]
    fn large_documents_are_scanned_in_one_pass() {
        let mut doc = String::with_capacity(4 << 20);
        doc.push_str("<html><head><script>var config = {\"a\": \"b\"}; /* c */ var re = /x[/]y/;</script></head><body>");
        for n in 0..60_000 {
            doc.push_str(&format!("<div class=\"row {n}\"><a href=\"/p?n={n}&amp;x=1\">link {n}</a> <input value=\"v{n}\"></div>"));
        }
        doc.push_str("<script>var last = 'X';</script></body></html>");
        let positions: Vec<usize> = (0..40).map(|k| doc.len() / 41 * (k + 1)).collect();
        let started = std::time::Instant::now();
        let got = analyze(DocKind::Html, &doc, &positions);
        assert_eq!(got.len(), positions.len());
        assert_eq!(ctx(DocKind::Html, &doc, "X").kind, ContextKind::JsStringSq);
        eprintln!("{} bytes, {} positions scanned in {:?}", doc.len(), positions.len(), started.elapsed());
    }
}
