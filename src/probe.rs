//! Reflection analysis.
//!
//! Finds every place a value is reflected — body, headers, redirect URL — and
//! works out what the application did to each probed character there. v5 looked
//! for the probe string verbatim only, so "filtered" could mean HTML-encoded,
//! stripped, backslash-escaped, URL-encoded or simply that the request failed.
//!
//! Probes are digit-only and unique per request: `483920174<771620453` is
//! `<` between two random nonces. Digits survive case changes and character
//! stripping, never need encoding on the wire, and cannot collide with a stale
//! cookie or cached page left over from another parameter's probes.

use std::collections::{BTreeMap, HashMap};

use memchr::memmem;
use rand::Rng;
use serde::Serialize;

use crate::context::{self, Context, DocKind};
use crate::encoding::{encode_char, PayloadEncoding};

/// Characters v5 probed.
pub const CLASSIC_CHARS: &[char] = &['"', '\'', '<', '>', '`', ';', '|', '(', ')', '{', '}', '\\'];

/// Extra characters real payloads need: attribute separation, closing tags,
/// attribute assignment, entity encoding detection and line breaks.
pub const EXTRA_CHARS: &[char] = &[' ', '/', '=', '&', '\n'];

/// Filtered characters in order of importance; the first filtered one is used as
/// the canary for each alternative encoding.
pub const KEY_ORDER: &[char] =
    &['<', '>', '"', '\'', '`', '\\', ' ', '/', '=', '&', ';', '(', ')', '{', '}', '|', '\n'];

/// Most reflection sites reported per parameter.
pub const MAX_SITES: usize = 64;

/// What a probe character turned into.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CharStatus {
    /// The character is in the response verbatim.
    Unfiltered,
    HtmlEncoded,
    UrlEncoded,
    /// Backslash- or unicode-escaped (`\'`, `\u003c`, `\x3c`).
    Escaped,
    /// Removed.
    Stripped,
    /// The reflection stops before the character: the application cuts the value
    /// off, by length or at this character.
    Truncated,
    /// Replaced by something else.
    Replaced,
    /// The value is not reflected at all for this request.
    NotReflected,
    /// The request was answered with an error (likely rejected by a WAF or the application).
    Blocked,
    /// The response could not be parsed: the probe itself broke it, which for a
    /// value reflected into a header means a line break got into that header.
    InvalidResponse,
    /// The request could not be completed.
    Error,
    /// The reflection is cut off right before the character.
    Unknown,
}

impl CharStatus {
    pub fn label(self) -> &'static str {
        match self {
            CharStatus::Unfiltered => "unfiltered",
            CharStatus::HtmlEncoded => "html-encoded",
            CharStatus::UrlEncoded => "url-encoded",
            CharStatus::Escaped => "escaped",
            CharStatus::Stripped => "stripped",
            CharStatus::Truncated => "truncated",
            CharStatus::Replaced => "replaced",
            CharStatus::NotReflected => "not reflected",
            CharStatus::Blocked => "blocked",
            CharStatus::InvalidResponse => "response unparsable",
            CharStatus::Error => "request failed",
            CharStatus::Unknown => "unknown",
        }
    }
}

/// Which part of the response a reflection is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Where {
    Body,
    /// Any header of any response in the redirect chain (`Location` included).
    Header,
}

/// Identity of a reflection site. The column is deliberately not part of it: a
/// probe value is longer than the baseline marker's neighbourhood, and dynamic
/// page content shifts things around, but the line and context stay the same.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SiteKey {
    pub where_: Where,
    /// Header name (lowercase) and its index among headers with that name.
    pub header: Option<(String, usize)>,
    /// 1-based line of the body; 0 for header sites.
    pub line: usize,
    pub context: Option<Context>,
}

/// One place a value is reflected.
#[derive(Debug, Clone, Serialize)]
pub struct Site {
    #[serde(rename = "where")]
    pub where_: Where,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub line: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub col: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Context>,
    /// What the response contains instead of each probed character at this site.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub chars: BTreeMap<char, CharStatus>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// The parts of a response the analysis looks at.
#[derive(Debug, Clone, Copy)]
pub struct ResponseParts<'a> {
    pub status: u16,
    pub headers: &'a [(String, String)],
    pub final_url: &'a str,
    /// Decoded body text; empty for binary responses.
    pub body: &'a str,
    pub doc: Option<DocKind>,
}

/// A reflection found by [`find_sites`].
#[derive(Debug, Clone)]
pub struct Found {
    pub key: SiteKey,
    pub col: usize,
    /// Byte offset of the match inside its text (body, header value or URL).
    pub at: usize,
    pub area: Area,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    Body,
    Header(usize),
}

impl Found {
    fn where_(&self) -> Where {
        match self.area {
            Area::Body => Where::Body,
            Area::Header(_) => Where::Header,
        }
    }
}

fn text_of<'a>(resp: &'a ResponseParts, area: Area) -> &'a str {
    match area {
        Area::Body => resp.body,
        Area::Header(idx) => &resp.headers[idx].1,
    }
}

/// Every occurrence of `needle` in `haystack`, up to `limit`.
fn find_all(haystack: &str, needle: &str, limit: usize) -> Vec<usize> {
    memmem::find_iter(haystack.as_bytes(), needle.as_bytes()).take(limit).collect()
}

/// 1-based line and character column of each byte offset. `positions` must be ascending.
fn line_columns(body: &str, positions: &[usize]) -> Vec<(usize, usize)> {
    let bytes = body.as_bytes();
    let (mut line, mut line_start, mut scanned) = (1usize, 0usize, 0usize);
    positions
        .iter()
        .map(|&p| {
            let mut i = scanned;
            while let Some(off) = memchr::memchr(b'\n', &bytes[i..p]) {
                line_start = i + off + 1;
                line += 1;
                i = line_start;
            }
            scanned = p;
            (line, body[line_start..p].chars().count() + 1)
        })
        .collect()
}

/// Finds every reflection of `needle`. Returns the sites and whether more were dropped.
pub fn find_sites(resp: &ResponseParts, needle: &str, max_sites: usize) -> (Vec<Found>, bool) {
    let mut found = Vec::new();
    let mut truncated = false;
    if needle.is_empty() || max_sites == 0 {
        return (found, truncated);
    }

    let body_hits = find_all(resp.body, needle, max_sites + 1);
    let positions: Vec<usize> = body_hits.iter().copied().take(max_sites).collect();
    truncated |= body_hits.len() > max_sites;
    let doc = resp.doc.unwrap_or(DocKind::Text);
    let contexts = context::analyze(doc, resp.body, &positions);
    let columns = line_columns(resp.body, &positions);
    for ((&(line, col), &at), ctx) in columns.iter().zip(positions.iter()).zip(contexts) {
        found.push(Found { key: SiteKey { where_: Where::Body, header: None, line, context: Some(ctx) }, col, at, area: Area::Body });
    }

    // Headers: `Set-Cookie` repeats, so a site is identified by name and occurrence.
    let mut seen: Vec<(String, usize)> = Vec::new();
    for (idx, (name, value)) in resp.headers.iter().enumerate() {
        let lower = name.to_ascii_lowercase();
        let ordinal = seen.iter().filter(|(n, _)| *n == lower).count();
        seen.push((lower.clone(), ordinal));
        for at in find_all(value, needle, max_sites) {
            if found.len() >= max_sites {
                truncated = true;
                break;
            }
            found.push(Found {
                key: SiteKey { where_: Where::Header, header: Some((lower.clone(), ordinal)), line: 0, context: None },
                col: at + 1,
                at,
                area: Area::Header(idx),
            });
        }
    }

    // The final URL is not searched: it always contains the request's own query.
    // A value the server puts into a redirect is caught by the `Location` header,
    // which is kept for every hop of the redirect chain.
    (found, truncated)
}

/// A random 9-digit nonce: 10^9 values, so a coincidental match in a page is
/// practically impossible even for data-heavy pages.
pub fn nonce(rng: &mut impl Rng) -> String {
    format!("{:09}", rng.random_range(0..1_000_000_000u32))
}

/// Whether a response shows the beginning of `marker` but not all of it: the
/// value was cut off before the marker ended. Looked for where the value is
/// followed by at least four of its digits, and for seven of them anywhere,
/// which a page does not happen to contain.
pub fn marker_cut_off(resp: &ResponseParts, marker: &str, value: &str) -> bool {
    let mut texts = std::iter::once(resp.body).chain(resp.headers.iter().map(|(_, value)| value.as_str()));
    // The marker as a whole is not a cut.
    if texts.clone().any(|text| memmem::find(text.as_bytes(), marker.as_bytes()).is_some()) {
        return false;
    }
    if marker.len() >= 5 && !value.is_empty() {
        let joined: Vec<String> = (4..marker.len()).rev().map(|len| format!("{value}{}", &marker[..len])).collect();
        if texts.clone().any(|text| joined.iter().any(|needle| memmem::find(text.as_bytes(), needle.as_bytes()).is_some())) {
            return true;
        }
    }
    let alone: Vec<&str> = (7..marker.len()).rev().map(|len| &marker[..len]).collect();
    texts.any(|text| alone.iter().any(|prefix| memmem::find(text.as_bytes(), prefix.as_bytes()).is_some()))
}

/// The two nonces around a probed character.
#[derive(Debug, Clone)]
pub struct Probe {
    pub nonce: String,
    pub suffix: String,
}

/// Characters in a nonce.
pub const MARKER_LEN: usize = 9;

impl Probe {
    pub fn new(rng: &mut impl Rng) -> Self {
        Probe { nonce: nonce(rng), suffix: nonce(rng) }
    }

    /// Wire form of `nonce + character + suffix` for the given encoding.
    pub fn wire(&self, ch: char, enc: PayloadEncoding) -> String {
        format!("{}{}{}", self.nonce, encode_char(enc, ch), self.suffix)
    }
}

/// Several character probes sent as one value: `nonce₀ char₀ nonce₁ char₁ …
/// nonceₙ`. Every character sits between two nonces of its own, where a probe
/// of its own would put it, so the response reads as one response per probe.
#[derive(Debug, Clone)]
pub struct Batch {
    /// One more than `chars`.
    pub nonces: Vec<String>,
    pub chars: Vec<char>,
}

impl Batch {
    pub fn new(rng: &mut impl Rng, chars: &[char]) -> Self {
        let mut nonces: Vec<String> = Vec::with_capacity(chars.len() + 1);
        while nonces.len() <= chars.len() {
            let fresh = nonce(rng);
            if !nonces.contains(&fresh) {
                nonces.push(fresh);
            }
        }
        Batch { nonces, chars: chars.to_vec() }
    }

    /// Wire form: the probe of every character, end to end.
    pub fn wire(&self, enc: PayloadEncoding) -> String {
        let mut wire = self.nonces[0].clone();
        for (ch, nonce) in self.chars.iter().zip(&self.nonces[1..]) {
            wire.push_str(&encode_char(enc, *ch));
            wire.push_str(nonce);
        }
        wire
    }

    /// Reads the response as what it shows for each character, in order. A
    /// reflection is identified by the baseline's site it is (the same line or
    /// header, in the same order), because the characters before a nonce can
    /// change how the page parses there: a quote that survives closes the
    /// attribute the next character is reflected in.
    pub fn analyze(
        &self,
        resp: &ResponseParts,
        baseline_status: u16,
        baseline_url: &str,
        max_sites: usize,
        tails: Option<&Tails>,
        baseline: &[SiteKey],
    ) -> Vec<(char, ProbeAnalysis)> {
        // Every nonce in the body; the page is parsed once for all of them.
        let mut hits: Vec<(usize, usize)> = Vec::new();
        for (i, nonce) in self.nonces.iter().take(self.chars.len()).enumerate() {
            hits.extend(find_all(resp.body, nonce, max_sites).into_iter().map(|at| (at, i)));
        }
        hits.sort_unstable();
        let positions: Vec<usize> = hits.iter().map(|&(at, _)| at).collect();
        let contexts = context::analyze(resp.doc.unwrap_or(DocKind::Text), resp.body, &positions);
        let columns = line_columns(resp.body, &positions);
        let mut found: Vec<Vec<Found>> = self.chars.iter().map(|_| Vec::new()).collect();
        for ((&(at, i), &(line, col)), ctx) in hits.iter().zip(&columns).zip(contexts) {
            found[i].push(Found { key: SiteKey { where_: Where::Body, header: None, line, context: Some(ctx) }, col, at, area: Area::Body });
        }
        // Headers: a site is a header and its occurrence among those of the same name.
        let mut names: Vec<String> = Vec::new();
        for (idx, (name, value)) in resp.headers.iter().enumerate() {
            let lower = name.to_ascii_lowercase();
            let ordinal = names.iter().filter(|n| **n == lower).count();
            names.push(lower.clone());
            for (i, nonce) in self.nonces.iter().take(self.chars.len()).enumerate() {
                for at in find_all(value, nonce, max_sites) {
                    found[i].push(Found { key: SiteKey { where_: Where::Header, header: Some((lower.clone(), ordinal)), line: 0, context: None }, col: at + 1, at, area: Area::Header(idx) });
                }
            }
        }
        self.chars
            .iter()
            .enumerate()
            .map(|(i, &ch)| {
                let mut analysis = ProbeAnalysis { sites: Vec::new(), not_found: true, missing: None };
                let sites = std::mem::take(&mut found[i]);
                read_sites(resp, sites, &self.nonces[i], &self.nonces[i + 1], ch, tails, baseline, &mut analysis);
                if analysis.not_found {
                    analysis.missing = Some(missing_status(resp, baseline_status, baseline_url));
                }
                (ch, analysis)
            })
            .collect()
    }
}

/// What the page showed behind the marker at each site of the baseline response.
/// A reflection that is cut off loses the probe's second nonce; comparing the
/// page's own text behind the marker tells a character that still made it from
/// one that did not.
#[derive(Debug, Default)]
pub struct Tails {
    by_site: std::collections::HashMap<SiteKey, String>,
}

/// Characters of the page behind the marker that are compared.
const TAIL_CHARS: usize = 32;

impl Tails {
    /// From the baseline response, whose sites are `found`.
    pub fn of(resp: &ResponseParts, found: &[Found], marker_len: usize) -> Tails {
        Tails {
            by_site: found
                .iter()
                .map(|f| {
                    let text = text_of(resp, f.area);
                    let behind = &text[(f.at + marker_len).min(text.len())..];
                    (f.key.clone(), head_chars(behind, TAIL_CHARS).to_string())
                })
                .collect(),
        }
    }
}

/// Result of analysing one character probe.
#[derive(Debug, Clone)]
pub struct ProbeAnalysis {
    pub sites: Vec<(Found, CharStatus, String)>,
    /// `true` when the nonce was not found anywhere in the response.
    pub not_found: bool,
    /// Set when `not_found`: why the value is missing.
    pub missing: Option<CharStatus>,
}

impl ProbeAnalysis {
    /// Fast mode: the character came back verbatim at every site of the
    /// baseline, so a probe of its own would have said the same.
    pub fn verbatim_everywhere(&self, baseline: &[SiteKey]) -> bool {
        !self.not_found
            && self.sites.iter().all(|s| s.1 == CharStatus::Unfiltered)
            && baseline.iter().all(|key| self.sites.iter().any(|(f, _, _)| &f.key == key))
    }
}

/// Looks for the probe in a response and classifies what became of `ch` at each site.
pub fn analyze_probe(
    resp: &ResponseParts,
    probe: &Probe,
    ch: char,
    baseline_status: u16,
    baseline_url: &str,
    max_sites: usize,
    tails: Option<&Tails>,
) -> ProbeAnalysis {
    let (found, _) = find_sites(resp, &probe.nonce, max_sites);
    let mut analysis = ProbeAnalysis { sites: Vec::new(), not_found: true, missing: None };
    read_sites(resp, found, &probe.nonce, &probe.suffix, ch, tails, &[], &mut analysis);
    if analysis.not_found {
        analysis.missing = Some(missing_status(resp, baseline_status, baseline_url));
    }
    analysis
}

/// Why a value that should be reflected is missing from a response.
fn missing_status(resp: &ResponseParts, baseline_status: u16, baseline_url: &str) -> CharStatus {
    if resp.status != baseline_status && matches!(resp.status, 429 | 502 | 503 | 504) {
        // Overloaded for a moment: says nothing about the character.
        CharStatus::Error
    } else if resp.status != baseline_status && (resp.status >= 400 || path_differs(resp.final_url, baseline_url)) {
        CharStatus::Blocked
    } else {
        CharStatus::NotReflected
    }
}

/// A line of the body, or one header, where a reflection can be.
type Place = (Where, Option<(String, usize)>, usize);

fn place_of(found: &Found) -> Place {
    (found.key.where_, found.key.header.clone(), found.key.line)
}

/// The baseline's sites on that line, or in that header.
fn sites_at<'a>(baseline: &'a [SiteKey], place: Place) -> impl Iterator<Item = &'a SiteKey> + use<'a> {
    baseline.iter().filter(move |k| k.where_ == place.0 && k.header == place.1 && k.line == place.2)
}

/// Reads the reflections of one nonce: every site gets what became of `ch`
/// behind the nonce. A site is given the identity of the baseline's site it
/// is — the same line, or header, reflecting as many times as at baseline, in
/// the same order (see [`Batch::analyze`]). A probe of its own sends no
/// baseline: the page behind its nonce is the page behind the marker's, so the
/// identities already agree.
#[allow(clippy::too_many_arguments)]
fn read_sites(
    resp: &ResponseParts,
    found: Vec<Found>,
    nonce: &str,
    suffix: &str,
    ch: char,
    tails: Option<&Tails>,
    baseline: &[SiteKey],
    analysis: &mut ProbeAnalysis,
) {
    let mut showing: HashMap<Place, usize> = HashMap::new();
    for f in &found {
        *showing.entry(place_of(f)).or_default() += 1;
    }
    let mut seen: HashMap<Place, usize> = HashMap::new();
    for mut f in found {
        if !baseline.is_empty() {
            let place = place_of(&f);
            // More reflections on one line than the baseline has cannot be
            // told apart: they keep an identity of their own.
            let index = seen.entry(place.clone()).or_default();
            if showing[&place] <= sites_at(baseline, place.clone()).count() {
                if let Some(key) = sites_at(baseline, place.clone()).nth(*index) {
                    f.key = key.clone();
                }
            }
            *index += 1;
        }
        let text = text_of(resp, f.area);
        let tail = tails.and_then(|tails| tails.by_site.get(&f.key)).map(String::as_str);
        let (status, as_text) = classify_after(text, f.at + nonce.len(), ch, suffix, tail);
        analysis.sites.push((f, status, as_text));
    }
    analysis.not_found = analysis.sites.is_empty();
}

/// Whether two URLs point at different pages (query and fragment ignored).
fn path_differs(a: &str, b: &str) -> bool {
    url_path(a) != url_path(b)
}

fn url_path(u: &str) -> &str {
    let start = u.find("://").map(|p| p + 3).unwrap_or(0);
    &u[..start + u[start..].find(['?', '#']).unwrap_or(u.len() - start)]
}

/// Whether `ch` appears verbatim at the start of `rest`.
fn is_verbatim(ch: char, first: char) -> bool {
    if ch == ' ' {
        // Every ASCII whitespace separates attributes and tokens the same way.
        return matches!(first, ' ' | '\t' | '\n' | '\r' | '\x0c');
    }
    if ch == '\n' {
        return first == '\n' || first == '\r';
    }
    first == ch
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// The raw text at the start of `rest` when it is `ch` in percent-encoded form,
/// encoded once (`%3C`) or twice (`%253C`).
fn percent_encoded_form(rest: &str, ch: char) -> Option<String> {
    let b = rest.as_bytes();
    let (mut i, mut out) = (0usize, Vec::new());
    while i + 2 < b.len() && b[i] == b'%' {
        let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) else { break };
        out.push(hi << 4 | lo);
        i += 3;
    }
    if i == 0 {
        return None;
    }
    let mut decoded = String::from_utf8_lossy(&out).into_owned();
    let mut raw_len = i;
    // `%253C`: the run decodes to `%` and the next two characters complete a second encoding.
    if decoded == "%" && raw_len + 2 <= b.len() && b[raw_len..raw_len + 2].iter().all(|c| c.is_ascii_hexdigit()) {
        decoded.push(b[raw_len] as char);
        decoded.push(b[raw_len + 1] as char);
        raw_len += 2;
    }
    let once = crate::encoding::percent_encode(&ch.to_string(), true);
    (decoded == ch.to_string() || decoded.eq_ignore_ascii_case(&once)).then(|| rest[..raw_len].to_string())
}

/// An HTML entity at the start of `rest`: `(decoded character, raw length)`.
fn decode_entity(rest: &str) -> Option<(char, usize)> {
    let after = &rest[1..];
    if let Some(num) = after.strip_prefix('#') {
        let (digits, radix) = if num.starts_with(['x', 'X']) { (&num[1..], 16) } else { (num, 10) };
        let run = digits.chars().take(10).take_while(|c| c.is_digit(radix)).count();
        if run == 0 {
            return None;
        }
        let digits_start = after.len() - digits.len();
        let semicolon = after[digits_start + run..].starts_with(';');
        // Browsers consume the whole digit run (up to a limit), semicolon or not.
        let len = run.min(8);
        let value = u32::from_str_radix(&digits[..len], radix).unwrap_or(u32::MAX);
        return Some((char::from_u32(value).unwrap_or('\u{fffd}'), 1 + digits_start + len + usize::from(semicolon)));
    }
    // Entity names are letters, so `&lt` followed by the probe's digits still parses.
    let name_len = after.bytes().take(32).take_while(|b| b.is_ascii_alphabetic()).count();
    if name_len == 0 {
        return None;
    }
    let name = &after[..name_len];
    let semicolon = after[name_len..].starts_with(';');
    let decoded = match (name, name.to_ascii_lowercase().as_str()) {
        (_, "amp") => Some('&'),
        (_, "lt") => Some('<'),
        (_, "gt") => Some('>'),
        (_, "quot") => Some('"'),
        // Only the four legacy entities may omit their semicolon in browsers.
        ("apos", "apos") if semicolon => Some('\''),
        _ => None,
    };
    decoded.map(|c| (c, 1 + name_len + usize::from(semicolon)))
}

/// Length of a numeric reference at the start of `rest` that decodes to `ch`
/// although more digits follow it (`&#60` in `&#60771620453`). Without a semicolon,
/// browsers would read the whole digit run, but the application clearly encoded
/// just the character — which is what matters for exploitability.
fn numeric_prefix_matching(rest: &str, ch: char) -> Option<usize> {
    let after = &rest[1..];
    let num = after.strip_prefix('#')?;
    let (digits, radix) = if num.starts_with(['x', 'X']) { (&num[1..], 16) } else { (num, 10) };
    let run = digits.chars().take(10).take_while(|c| c.is_digit(radix)).count();
    let digits_start = after.len() - digits.len();
    (1..=run.min(7)).find(|&len| u32::from_str_radix(&digits[..len], radix) == Ok(ch as u32)).map(|len| 1 + digits_start + len)
}

/// `\uXXXX` (4 hex digits) or `\xXX` (2) at the start of `rest`.
fn unicode_escape(rest: &str, digits: usize) -> Option<char> {
    if rest.len() < 2 + digits || !rest[2..2 + digits].bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(&rest[2..2 + digits], 16).ok().and_then(char::from_u32)
}

pub(crate) fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

/// Cuts `s` at a character boundary after at most `max` characters.
fn head_chars(s: &str, max: usize) -> &str {
    match s.char_indices().nth(max) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// The known forms a character comes back in when it is not raw, at the start
/// of `rest`: its status and what the application put there.
fn leading_form(ch: char, rest: &str) -> Option<(CharStatus, String)> {
    let first = rest.chars().next()?;
    // A probe contains a single backslash, so two in a row mean it was doubled.
    if is_verbatim(ch, first) && !(ch == '\\' && rest.starts_with("\\\\")) {
        let shown = if ch == '\n' && rest.starts_with("\r\n") { "\r\n".to_string() } else { first.to_string() };
        return Some((CharStatus::Unfiltered, shown));
    }
    if first == '%' {
        if let Some(raw) = percent_encoded_form(rest, ch) {
            return Some((CharStatus::UrlEncoded, raw));
        }
    }
    if first == '&' {
        if let Some((decoded, raw)) = decode_entity(rest) {
            if decoded == ch {
                return Some((CharStatus::HtmlEncoded, rest[..raw].to_string()));
            }
        }
        if let Some(raw) = numeric_prefix_matching(rest, ch) {
            return Some((CharStatus::HtmlEncoded, rest[..raw].to_string()));
        }
    }
    if first == '\\' {
        if let Some(second) = rest.chars().nth(1) {
            let escaped = match second {
                c if c == ch => Some(format!("\\{c}")),
                'u' => unicode_escape(rest, 4).filter(|&c| c == ch).map(|_| rest[..6].to_string()),
                'x' => unicode_escape(rest, 2).filter(|&c| c == ch).map(|_| rest[..4].to_string()),
                'n' if ch == '\n' => Some("\\n".to_string()),
                _ => None,
            };
            if let Some(raw) = escaped {
                return Some((CharStatus::Escaped, raw));
            }
        }
    }
    None
}

/// Characters of the page behind the marker that are compared: enough to
/// recognise the page by, little enough to end before dynamic content starts.
const AGREEMENT: usize = 8;

/// The suffix never turns up, so the reflection ends behind the nonce. `tail` is
/// what the page showed behind the marker in the baseline: where the page goes
/// on exactly as before, the character is not there; where it comes first and
/// the page follows, the value was merely cut behind it.
fn cut_off(rest: &str, ch: char, tail: Option<&str>) -> (CharStatus, String) {
    let Some(head) = tail.filter(|tail| !tail.is_empty()).map(|tail| head_chars(tail, AGREEMENT)) else {
        return (CharStatus::Truncated, String::new());
    };
    if rest.starts_with(head) {
        return (CharStatus::Truncated, String::new());
    }
    match leading_form(ch, rest) {
        Some((status, shown)) if rest[shown.len()..].starts_with(head) => (status, shown),
        _ => (CharStatus::Truncated, String::new()),
    }
}

/// Classifies what follows the probe nonce: the probed character itself, or what
/// the application turned it into.
pub fn classify_after(text: &str, at: usize, ch: char, suffix: &str, tail: Option<&str>) -> (CharStatus, String) {
    let rest = &text[at.min(text.len())..];
    if rest.is_empty() {
        return (CharStatus::Truncated, String::new());
    }

    // Nothing between the two nonces: the character was removed. A truncated
    // reflection is accepted once three suffix digits line up (1 in 1000 by chance).
    let common = common_prefix_len(rest.as_bytes(), suffix.as_bytes());
    if common == suffix.len() || common >= 3 {
        return (CharStatus::Stripped, String::new());
    }

    // The suffix never turns up: the reflection ends right here.
    if find_all(head_chars(rest, 256), suffix, 1).is_empty() {
        return cut_off(rest, ch, tail);
    }

    // Something else took its place: report what, up to the suffix.
    leading_form(ch, rest).unwrap_or_else(|| {
        let window = head_chars(rest, 256);
        let end = find_all(window, suffix, 1).first().map_or(32, |&at| at);
        (CharStatus::Replaced, head_chars(&rest[..end.min(rest.len())], 32).to_string())
    })
}

/// All reflection sites of one parameter, merged across its baseline and probes.
#[derive(Debug, Default)]
pub struct SiteMap {
    sites: Vec<Site>,
    /// The identity of each site, in the same order.
    keys: Vec<SiteKey>,
    index: HashMap<SiteKey, usize>,
}

impl SiteMap {
    /// Adds the sites of the baseline response (where the marker was reflected).
    pub fn seed(&mut self, found: Vec<Found>) {
        for f in found {
            self.entry(&f);
        }
    }

    fn entry(&mut self, f: &Found) -> &mut Site {
        let index = match self.index.get(&f.key) {
            Some(&i) => i,
            None => {
                let i = self.sites.len();
                self.sites.push(Site {
                    where_: f.where_(),
                    header: f.key.header.as_ref().map(|(name, _)| name.clone()),
                    line: f.key.line,
                    col: f.col,
                    context: f.key.context.clone(),
                    chars: BTreeMap::new(),
                });
                self.keys.push(f.key.clone());
                self.index.insert(f.key.clone(), i);
                i
            }
        };
        &mut self.sites[index]
    }

    /// Records the outcome of one character probe at each of its sites.
    pub fn merge_probe(&mut self, probe: &ProbeAnalysis, ch: char) {
        for (found, status, _) in &probe.sites {
            self.entry(found).chars.insert(ch, *status);
        }
    }

    /// Marks `ch` as reflected verbatim at one site (used by the bypass stage).
    pub fn set_char(&mut self, found: &Found, ch: char) {
        if let Some(&i) = self.index.get(&found.key) {
            self.sites[i].chars.insert(ch, CharStatus::Unfiltered);
        }
    }

    /// A site by its identity.
    pub fn get(&self, key: &SiteKey) -> Option<&Site> {
        self.index.get(key).map(|&i| &self.sites[i])
    }

    pub fn sites(&self) -> &[Site] {
        &self.sites
    }

    /// The identity of every site, in the order they were first seen.
    pub fn keys(&self) -> &[SiteKey] {
        &self.keys
    }


}

/// Visible label for a probed character (`" "` and newline would otherwise be invisible).
pub fn char_label(ch: char) -> String {
    match ch {
        ' ' => "[sp]".to_string(),
        '\n' => "[nl]".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(body: &str) -> ResponseParts<'_> {
        ResponseParts { status: 200, headers: &[], final_url: "https://h/p", body, doc: Some(DocKind::Html) }
    }

    fn probe() -> Probe {
        Probe { nonce: "483920174".into(), suffix: "771620453".into() }
    }

    fn probe_parts(body: &str) -> (ResponseParts<'_>, Probe) {
        (parts(body), probe())
    }

    fn status_of(body: &str, ch: char) -> (CharStatus, String) {
        let (resp, probe) = probe_parts(body);
        let a = analyze_probe(&resp, &probe, ch, 200, "https://h/p", 64, None);
        assert!(!a.not_found, "probe not found in {body:?}");
        (a.sites[0].1, a.sites[0].2.clone())
    }

    #[test]
    fn verbatim_characters() {
        assert_eq!(status_of(r#"<input value="483920174<771620453">"#, '<'), (CharStatus::Unfiltered, "<".into()));
        assert_eq!(status_of(r#"<input value="483920174"771620453">"#, '"'), (CharStatus::Unfiltered, "\"".into()));
        assert_eq!(status_of("483920174 771620453", ' '), (CharStatus::Unfiltered, " ".into()));
        assert_eq!(status_of("483920174\t771620453", ' '), (CharStatus::Unfiltered, "\t".into()));
        assert_eq!(status_of("483920174\n771620453", '\n'), (CharStatus::Unfiltered, "\n".into()));
        assert_eq!(status_of("483920174\r\n771620453", '\n'), (CharStatus::Unfiltered, "\r\n".into()));
        assert_eq!(status_of("483920174/771620453", '/'), (CharStatus::Unfiltered, "/".into()));
        assert_eq!(status_of("483920174&amp;771620453", '&'), (CharStatus::Unfiltered, "&".into()));
    }

    #[test]
    fn encoded_variants_are_told_apart() {
        assert_eq!(status_of("483920174&lt;771620453", '<'), (CharStatus::HtmlEncoded, "&lt;".into()));
        assert_eq!(status_of("483920174&#60;771620453", '<'), (CharStatus::HtmlEncoded, "&#60;".into()));
        assert_eq!(status_of("483920174&#x3C;771620453", '<'), (CharStatus::HtmlEncoded, "&#x3C;".into()));
        assert_eq!(status_of("483920174&#X3C;771620453", '<'), (CharStatus::HtmlEncoded, "&#X3C;".into()));
        assert_eq!(status_of("483920174&quot;771620453", '"'), (CharStatus::HtmlEncoded, "&quot;".into()));
        assert_eq!(status_of("483920174&#39;771620453", '\''), (CharStatus::HtmlEncoded, "&#39;".into()));
        assert_eq!(status_of("483920174&#x27;771620453", '\''), (CharStatus::HtmlEncoded, "&#x27;".into()));
        assert_eq!(status_of("483920174&apos;771620453", '\''), (CharStatus::HtmlEncoded, "&apos;".into()));
        assert_eq!(status_of("483920174&#40;771620453", '('), (CharStatus::HtmlEncoded, "&#40;".into()));
        // Without the semicolon, as browsers also accept.
        assert_eq!(status_of("483920174&lt771620453", '<'), (CharStatus::HtmlEncoded, "&lt".into()));
        assert_eq!(status_of("483920174&#60771620453", '<'), (CharStatus::HtmlEncoded, "&#60".into()));
        assert_eq!(status_of("483920174%3C771620453", '<'), (CharStatus::UrlEncoded, "%3C".into()));
        assert_eq!(status_of("483920174%3c771620453", '<'), (CharStatus::UrlEncoded, "%3c".into()));
        assert_eq!(status_of("483920174%253C771620453", '<'), (CharStatus::UrlEncoded, "%253C".into()));
        assert_eq!(status_of("483920174%22771620453", '"'), (CharStatus::UrlEncoded, "%22".into()));
        assert_eq!(status_of(r"483920174\'771620453", '\''), (CharStatus::Escaped, "\\'".into()));
        assert_eq!(status_of(r#"483920174\"771620453"#, '"'), (CharStatus::Escaped, "\\\"".into()));
        assert_eq!(status_of(r"483920174\\771620453", '\\'), (CharStatus::Escaped, "\\\\".into()));
        assert_eq!(status_of(r"483920174\u003c771620453", '<'), (CharStatus::Escaped, "\\u003c".into()));
        assert_eq!(status_of(r"483920174\u003C771620453", '<'), (CharStatus::Escaped, "\\u003C".into()));
        assert_eq!(status_of(r"483920174\x3c771620453", '<'), (CharStatus::Escaped, "\\x3c".into()));
        assert_eq!(status_of(r"483920174\n771620453", '\n'), (CharStatus::Escaped, "\\n".into()));
    }

    #[test]
    fn stripped_replaced_and_truncated() {
        assert_eq!(status_of("483920174771620453", '<'), (CharStatus::Stripped, String::new()));
        // Truncated after a few suffix digits still counts as stripped.
        assert_eq!(status_of("483920174771620", '<'), (CharStatus::Stripped, String::new()));
        assert_eq!(status_of(r#"483920174"771620453"#, '<'), (CharStatus::Replaced, "\"".into()));
        assert_eq!(status_of("483920174&#102;771620453", '<'), (CharStatus::Replaced, "&#102;".into()));
        assert_eq!(status_of("483920174[b]771620453", '<'), (CharStatus::Replaced, "[b]".into()));
        assert_eq!(status_of("483920174[b<x>]771620453", '<'), (CharStatus::Replaced, "[b<x>]".into()));
        // Cut off right after the nonce: the character's fate is not visible.
        assert_eq!(status_of("483920174", '<'), (CharStatus::Truncated, String::new()));
        assert_eq!(status_of("4839201747", '<'), (CharStatus::Truncated, String::new()));
        assert_eq!(status_of("48392017477", '<'), (CharStatus::Truncated, String::new()));
        // Newline turned into a space is a replacement, not a line break.
        assert_eq!(status_of("483920174 771620453", '\n'), (CharStatus::Replaced, " ".into()));
        // Three suffix digits line up right behind the nonce: accepted as stripped.
        assert_eq!(status_of("483920174771\"><div>", '<'), (CharStatus::Stripped, String::new()));
        // Cut off behind the nonce in the middle of a page: nothing can be
        // concluded without knowing what the page shows behind the marker.
        assert_eq!(status_of(r#"<input value="1483920174">"#, '\''), (CharStatus::Truncated, String::new()));
        assert_eq!(status_of(r##"<input value="1483920174(">"##, '('), (CharStatus::Truncated, String::new()));
    }

    /// A probe whose reflection was cut off: the page up to the marker's
    /// character, the probe's character, and what the page showed behind the
    /// marker at baseline.
    fn cut(cut_page: &str, ch: char, tail: &str) -> (CharStatus, String) {
        let page = format!("{cut_page}{tail}");
        let at = page.find("483920174").expect("nonce") + 9;
        classify_after(&page, at, ch, "771620453", Some(tail))
    }

    #[test]
    fn a_cut_off_reflection_is_judged_against_the_page_behind_the_marker() {
        let tail = "\">\n</body>\n</html>\n";
        let before = r#"<input value="1483920174"#;
        // The page goes on exactly as before: the character is not there …
        assert_eq!(cut(before, '\'', tail), (CharStatus::Truncated, String::new()));
        // … even when the character is the very quote the page shows next.
        assert_eq!(cut(before, '"', tail), (CharStatus::Truncated, String::new()));
        // The character came first, and the page follows: the value was cut behind it.
        assert_eq!(cut(&format!("{before}<"), '<', tail), (CharStatus::Unfiltered, "<".into()));
        assert_eq!(cut(&format!("{before}&quot;"), '"', tail), (CharStatus::HtmlEncoded, "&quot;".into()));
        assert_eq!(cut(&format!("{before}&#39;"), '\'', tail), (CharStatus::HtmlEncoded, "&#39;".into()));
        assert_eq!(cut(&format!("{before}%3C"), '<', tail), (CharStatus::UrlEncoded, "%3C".into()));
        // The page changed right behind the marker (dynamic content): the
        // character cannot be told from the page's own text.
        let page = format!("{before}<\">\n<footer>12:00:01</footer>");
        assert_eq!(classify_after(&page, 14, '<', "771620453", Some(tail)), (CharStatus::Truncated, String::new()));
        // Something else took the character's place.
        assert_eq!(cut(&format!("{before}[b]"), '<', tail), (CharStatus::Truncated, String::new()));
        // Nothing to compare with.
        let page = format!("{before}<\">");
        assert_eq!(classify_after(&page, 14, '<', "771620453", None), (CharStatus::Truncated, String::new()));
        assert_eq!(classify_after(&page, 14, '<', "771620453", Some("")), (CharStatus::Truncated, String::new()));
    }

    #[test]
    fn a_marker_cut_off_in_the_middle_is_recognised() {
        let marker = "483920174";
        // The value, then five of the marker's digits, then the page.
        let resp = parts("<input value=\"abcdefghijklmno48392\">");
        assert!(marker_cut_off(&resp, marker, "abcdefghijklmno"));
        // Seven of its digits on their own; six are not enough to be sure.
        assert!(marker_cut_off(&parts("<p>4839201</p>"), marker, ""));
        assert!(!marker_cut_off(&parts("<p>483920</p>"), marker, ""));
        // The whole marker is not a cut.
        assert!(!marker_cut_off(&parts("<p>1483920174</p>"), marker, "1"));
        // Nothing of it.
        assert!(!marker_cut_off(&parts("<p>Nothing to see.</p>"), marker, "1"));
        assert!(!marker_cut_off(&parts("<p>48392</p>"), marker, ""), "four digits on their own prove nothing");
        // In a header too.
        let headers = vec![("X-Echo".to_string(), "abcdefghijklmno48392".to_string())];
        let resp = ResponseParts { status: 200, headers: &headers, final_url: "https://h/p", body: "", doc: Some(DocKind::Html) };
        assert!(marker_cut_off(&resp, marker, "abcdefghijklmno"));
    }

    #[test]
    fn a_waf_block_page_is_not_mistaken_for_filtering() {
        let body = "<html>Access denied</html>";
        let mut resp = parts(body);
        resp.status = 403;
        let a = analyze_probe(&resp, &probe(), '<', 200, "https://h/p", 64, None);
        assert!(a.not_found);
        assert_eq!(a.missing, Some(CharStatus::Blocked));
    }

    #[test]
    fn an_overloaded_moment_is_not_a_block() {
        let mut resp = parts("<html>busy</html>");
        resp.status = 503;
        let a = analyze_probe(&resp, &probe(), '<', 200, "https://h/p", 64, None);
        assert_eq!(a.missing, Some(CharStatus::Error));
        resp.status = 403;
        let a = analyze_probe(&resp, &probe(), '<', 200, "https://h/p", 64, None);
        assert_eq!(a.missing, Some(CharStatus::Blocked));
    }

    #[test]
    fn a_value_that_simply_vanished_is_not_reflected() {
        let a = analyze_probe(&parts("<html>no reflection here</html>"), &probe(), '<', 200, "https://h/p", 64, None);
        assert!(a.not_found);
        assert_eq!(a.missing, Some(CharStatus::NotReflected));
    }

    #[test]
    fn every_site_is_reported_with_its_context() {
        let body = "<title>483920174</title>\n<input value=\"483920174\">\n<script>var q = \"483920174\";</script>";
        let (resp, probe) = probe_parts(body);
        let (found, truncated) = find_sites(&resp, &probe.nonce, 64);
        assert!(!truncated);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].key.line, 1);
        assert_eq!(found[1].key.line, 2);
        assert_eq!(found[2].key.line, 3);
        assert_eq!(found[0].key.context.as_ref().unwrap().kind, context::ContextKind::RcData);
        assert_eq!(found[1].key.context.as_ref().unwrap().kind, context::ContextKind::AttrDouble);
        assert_eq!(found[2].key.context.as_ref().unwrap().kind, context::ContextKind::JsStringDq);
        assert_eq!(found[1].col, 15);
    }

    #[test]
    fn line_and_column_survive_multibyte_text() {
        let body = "héllo wörld\n€€€ x\nab 483920174";
        let (resp, probe) = probe_parts(body);
        let (found, _) = find_sites(&resp, &probe.nonce, 64);
        assert_eq!((found[0].key.line, found[0].col), (3, 4));
        let cols = line_columns("a\néééz\nq", &[1, 8, 10]);
        assert_eq!(cols, vec![(1, 2), (2, 4), (3, 1)]);
    }

    #[test]
    fn headers_and_final_url_are_sites_too() {
        let headers = vec![
            ("Location".to_string(), "/next?m=483920174".to_string()),
            ("X-Echo".to_string(), "v=483920174".to_string()),
            ("Set-Cookie".to_string(), "a=1".to_string()),
            ("Set-Cookie".to_string(), "last=483920174; Path=/".to_string()),
        ];
        let resp = ResponseParts {
            status: 200,
            headers: &headers,
            final_url: "https://h/next?m=483920174",
            body: "",
            doc: Some(DocKind::Html),
        };
        let (found, _) = find_sites(&resp, "483920174", 64);
        let describe = |f: &Found| (f.key.where_, f.key.header.clone());
        assert_eq!(describe(&found[0]), (Where::Header, Some(("location".into(), 0))));
        assert_eq!(describe(&found[1]), (Where::Header, Some(("x-echo".into(), 0))));
        assert_eq!(describe(&found[2]), (Where::Header, Some(("set-cookie".into(), 1))));
        // The request URL contains the nonce too, but that is not a reflection.
        assert_eq!(found.len(), 3);
        // The redirect target carries the value percent-encoded.
        let headers = vec![("Location".to_string(), "/next?m=483920174%3C771620453".to_string())];
        let resp = ResponseParts { headers: &headers, body: "", ..resp };
        let a = analyze_probe(&resp, &probe(), '<', 200, "https://h/p", 64, None);
        assert_eq!((a.sites[0].1, a.sites[0].2.as_str()), (CharStatus::UrlEncoded, "%3C"));
    }

    #[test]
    fn sites_are_capped() {
        let body = "483920174 ".repeat(100);
        let (resp, probe) = probe_parts(&body);
        let (found, truncated) = find_sites(&resp, &probe.nonce, 64);
        assert_eq!(found.len(), 64);
        assert!(truncated);
    }

    #[test]
    fn site_map_merges_probes_by_line_and_context() {
        let baseline = "<input value=\"483920174\">\n<script>var q = \"483920174\";</script>";
        let (resp, probe) = probe_parts(baseline);
        let (found, _) = find_sites(&resp, &probe.nonce, 64);
        let mut map = SiteMap::default();
        map.seed(found);

        let probed = "<input value=\"483920174&lt;771620453\">\n<script>var q = \"483920174<771620453\";</script>";
        let (resp, probe) = probe_parts(probed);
        map.merge_probe(&analyze_probe(&resp, &probe, '<', 200, "https://h/p", 64, None), '<');
        let probed = "<input value=\"483920174&quot;771620453\">\n<script>var q = \"483920174\"771620453\";</script>";
        let (resp, probe) = probe_parts(probed);
        map.merge_probe(&analyze_probe(&resp, &probe, '"', 200, "https://h/p", 64, None), '"');

        let sites = map.sites();
        assert_eq!(sites.len(), 2, "probe sites must merge into the baseline sites");
        assert_eq!(sites[0].chars[&'<'], CharStatus::HtmlEncoded);
        assert_eq!(sites[0].chars[&'"'], CharStatus::HtmlEncoded);
        assert_eq!(sites[1].chars[&'<'], CharStatus::Unfiltered);
        assert_eq!(sites[1].chars[&'"'], CharStatus::Unfiltered);
    }

    #[test]
    fn a_site_only_seen_in_a_probe_is_added() {
        let (resp, probe) = probe_parts("<p>483920174</p>");
        let (found, _) = find_sites(&resp, &probe.nonce, 64);
        let mut map = SiteMap::default();
        map.seed(found);
        let (resp, probe) = probe_parts("<p>483920174</p><input value=\"483920174<771620453\">");
        map.merge_probe(&analyze_probe(&resp, &probe, '<', 200, "https://h/p", 64, None), '<');
        assert_eq!(map.sites().len(), 2);
        assert_eq!(map.sites()[1].where_, Where::Body);
        assert_eq!(map.sites()[1].chars[&'<'], CharStatus::Unfiltered);
    }

    #[test]
    fn nonces_are_nine_digits_and_unique() {
        let mut rng = rand::rng();
        let a = Probe::new(&mut rng);
        let b = Probe::new(&mut rng);
        for s in [&a.nonce, &a.suffix, &b.nonce, &b.suffix] {
            assert_eq!(s.len(), 9);
            assert!(s.bytes().all(|c| c.is_ascii_digit()), "{s}");
        }
        assert_ne!(a.nonce, a.suffix);
        assert_eq!(a.wire('<', PayloadEncoding::Standard), format!("{}%3C{}", a.nonce, a.suffix));
        assert_eq!(a.wire('<', PayloadEncoding::Double), format!("{}%253C{}", a.nonce, a.suffix));
    }

    /// `"` `'` `<` `>` between fixed nonces `100000001` … `100000005`.
    fn batch() -> Batch {
        Batch { nonces: (1..=5).map(|i| format!("10000000{i}")).collect(), chars: vec!['"', '\'', '<', '>'] }
    }

    /// The baseline's two sites on one line, and what the batch response shows.
    fn batch_case(body: &str) -> (Vec<SiteKey>, Vec<(char, ProbeAnalysis)>) {
        let (found, _) = find_sites(&parts("<input value=\"100000000\" title=\"100000000\">"), "100000000", 64);
        let keys: Vec<SiteKey> = found.iter().map(|f| f.key.clone()).collect();
        assert_eq!(keys.len(), 2);
        (keys.clone(), batch().analyze(&parts(body), 200, "https://h/p", 64, None, &keys))
    }

    fn outcome(analyses: &[(char, ProbeAnalysis)], keys: &[SiteKey]) -> Vec<(char, CharStatus, usize, bool)> {
        analyses
            .iter()
            .map(|(ch, a)| {
                let at = a.sites.iter().filter(|(f, _, _)| keys.contains(&f.key)).count();
                (*ch, overall(a), at, a.verbatim_everywhere(keys))
            })
            .collect()
    }

    fn overall(analysis: &ProbeAnalysis) -> CharStatus {
        if analysis.not_found {
            return analysis.missing.unwrap_or(CharStatus::NotReflected);
        }
        analysis.sites.iter().map(|s| s.1).min().unwrap_or(CharStatus::Unknown)
    }

    #[test]
    fn a_batch_is_every_probe_end_to_end() {
        let batch = Batch { nonces: vec!["111111111".into(), "222222222".into(), "333333333".into()], chars: vec!['<', ' '] };
        assert_eq!(batch.wire(PayloadEncoding::Standard), "111111111%3C222222222%20333333333");
        assert_eq!(batch.wire(PayloadEncoding::Double), "111111111%253C222222222%2520333333333");
        let mut rng = rand::rng();
        for len in [0usize, 1, 2, 17] {
            let batch = Batch::new(&mut rng, &[CLASSIC_CHARS, EXTRA_CHARS].concat()[..len]);
            assert_eq!(batch.nonces.len(), len + 1);
            let unique: std::collections::HashSet<&String> = batch.nonces.iter().collect();
            assert_eq!(unique.len(), len + 1);
            assert!(batch.nonces.iter().all(|n| n.len() == 9 && n.bytes().all(|b| b.is_ascii_digit())));
            assert_eq!(batch.chars.len(), len);
        }
    }

    #[test]
    fn a_batch_reads_as_one_response_per_probe() {
        // Both reflections show every character raw; the second and later
        // nonces sit in a different context than at baseline, the first quote
        // having closed the attribute.
        let shown = "100000001\"100000002'100000003<100000004>100000005";
        let (keys, analyses) = batch_case(&format!("<input value=\"{shown}\" title=\"{shown}\">"));
        let raw = |ch| (ch, CharStatus::Unfiltered, 2, true);
        assert_eq!(outcome(&analyses, &keys), vec![raw('"'), raw('\''), raw('<'), raw('>')]);
        // Every result landed on the baseline's sites.
        for (_, a) in &analyses {
            let at: Vec<&SiteKey> = a.sites.iter().map(|(f, _, _)| &f.key).collect();
            assert_eq!(at, vec![&keys[0], &keys[1]]);
        }

        // Encoded characters are told apart just as a probe of their own would.
        let shown = "100000001&quot;100000002&#39;100000003&lt;100000004&gt;100000005";
        let (_, analyses) = batch_case(&format!("<input value=\"{shown}\" title=\"{shown}\">"));
        assert_eq!(
            outcome(&analyses, &keys),
            vec![
                ('"', CharStatus::HtmlEncoded, 2, false),
                ('\'', CharStatus::HtmlEncoded, 2, false),
                ('<', CharStatus::HtmlEncoded, 2, false),
                ('>', CharStatus::HtmlEncoded, 2, false),
            ]
        );
        // Only the quote is encoded: the others are taken as probed.
        let shown = "100000001&quot;100000002'100000003<100000004>100000005";
        let (_, analyses) = batch_case(&format!("<input value=\"{shown}\" title=\"{shown}\">"));
        assert_eq!(outcome(&analyses, &keys), vec![('"', CharStatus::HtmlEncoded, 2, false), raw('\''), raw('<'), raw('>')]);
        // Stripped somewhere.
        let (_, analyses) = batch_case("<input value=\"100000001100000002'100000003<100000004>100000005\" title=\"100000001&quot;100000002'100000003<100000004>100000005\">");
        // Stripped at one site and encoded at the other: the milder fate is reported.
        assert_eq!(outcome(&analyses, &keys)[0], ('"', CharStatus::HtmlEncoded, 2, false));
    }

    #[test]
    fn a_character_is_believed_only_where_every_site_shows_it() {
        // The second reflection does not show the third nonce.
        let (keys, analyses) = batch_case("<input value=\"100000001\"100000002'100000003<100000004>\" title=\"100000001\"100000002'\">");
        assert_eq!(
            outcome(&analyses, &keys),
            vec![('"', CharStatus::Unfiltered, 2, true), ('\'', CharStatus::Unfiltered, 2, false), ('<', CharStatus::Unfiltered, 1, false), ('>', CharStatus::Truncated, 1, false)]
        );
        // Not reflected at all: an application that refuses the value.
        let (_, analyses) = batch_case("<html>Invalid input</html>");
        assert!(analyses.iter().all(|(_, a)| a.not_found && a.missing == Some(CharStatus::NotReflected)));
        let mut refused = parts("<html>Forbidden</html>");
        refused.status = 403;
        let analyses = batch().analyze(&refused, 200, "https://h/p", 64, None, &keys);
        assert!(analyses.iter().all(|(_, a)| a.not_found && a.missing == Some(CharStatus::Blocked)));
        // A reflection that only the batch draws out, before the baseline's on
        // the same line, cannot be told from it.
        let (keys, analyses) = batch_case("<!-- 100000001\"100000002'100000003<100000004>100000005 --><input value=\"100000001\"100000002'100000003<100000004>100000005\" title=\"100000001\"100000002'100000003<100000004>100000005\">");
        let (_, a) = &analyses[2];
        assert!(!keys.contains(&a.sites[0].0.key), "a site the baseline does not have keeps its own identity");
        assert!(analyses.iter().all(|(_, a)| !a.verbatim_everywhere(&keys)));
    }

    #[test]
    fn a_cut_off_batch_is_judged_like_a_cut_off_probe() {
        // The value is cut behind the `<`: the page goes on as it did at baseline.
        let page = "<input value=\"1483920174\">\n</body>\n";
        let (found, _) = find_sites(&parts(page), "483920174", 64);
        let tails = Tails::of(&parts(page), &found, 9);
        let keys: Vec<SiteKey> = found.iter().map(|f| f.key.clone()).collect();
        let resp = parts("<input value=\"100000001\"100000002'100000003<\">\n</body>\n");
        let analyses = batch().analyze(&resp, 200, "https://h/p", 64, Some(&tails), &keys);
        assert_eq!(outcome(&analyses, &keys), vec![('"', CharStatus::Unfiltered, 1, true), ('\'', CharStatus::Unfiltered, 1, true), ('<', CharStatus::Unfiltered, 1, true), ('>', CharStatus::NotReflected, 0, false)]);
        // Cut in front of the `<`.
        let resp = parts("<input value=\"100000001\"100000002'\">\n</body>\n");
        let analyses = batch().analyze(&resp, 200, "https://h/p", 64, Some(&tails), &keys);
        let outcomes = outcome(&analyses, &keys);
        // The quote came through, and the value was cut right behind it.
        assert_eq!(outcomes[1], ('\'', CharStatus::Unfiltered, 1, true));
        // Everything behind the cut is simply not in the page.
        assert_eq!(outcomes[2], ('<', CharStatus::NotReflected, 0, false));
        assert_eq!(outcomes[3], ('>', CharStatus::NotReflected, 0, false));
    }

    #[test]
    fn a_batch_is_read_in_headers_too() {
        let headers = vec![("X-Echo".to_string(), "v=100000001\"100000002'100000003<100000004>100000005".to_string())];
        let resp = ResponseParts { status: 200, headers: &headers, final_url: "https://h/p", body: "", doc: Some(DocKind::Html) };
        let (found, _) = find_sites(&ResponseParts { headers: &[("X-Echo".to_string(), "v=100000000".to_string())], ..resp }, "100000000", 64);
        let keys: Vec<SiteKey> = found.iter().map(|f| f.key.clone()).collect();
        let analyses = batch().analyze(&resp, 200, "https://h/p", 64, None, &keys);
        assert_eq!(outcome(&analyses, &keys), vec![('"', CharStatus::Unfiltered, 1, true), ('\'', CharStatus::Unfiltered, 1, true), ('<', CharStatus::Unfiltered, 1, true), ('>', CharStatus::Unfiltered, 1, true)]);
        assert_eq!(analyses[1].1.sites[0].0.key, keys[0]);
        assert_eq!(analyses[1].1.sites[0].0.col, 13);
    }

    #[test]
    fn labels() {
        assert_eq!(char_label(' '), "[sp]");
        assert_eq!(char_label('\n'), "[nl]");
        assert_eq!(char_label('<'), "<");
        assert_eq!(CharStatus::Unfiltered.label(), "unfiltered");
        assert_eq!(CharStatus::Truncated.label(), "truncated");
        assert!(CharStatus::Unfiltered < CharStatus::HtmlEncoded);
        assert!(CharStatus::Stripped < CharStatus::Truncated && CharStatus::Truncated < CharStatus::Replaced);
    }
}

