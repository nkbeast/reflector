//! What a parameter test produced, and the finding derived from it.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::classify::Confidence;
use crate::encoding::{Decoder, PayloadEncoding};
use crate::payloads::PayloadCheck;
use crate::probe::{CharStatus, Site};

/// A proof-of-concept request for a finding.
#[derive(Debug, Clone, Serialize)]
pub struct Poc {
    /// The payload that was injected (decoded form).
    pub payload: String,
    /// The request that carries it — ready to open in a browser.
    pub url: String,
    /// The same request for the terminal; the only form that shows a body, cookies
    /// or injected headers.
    pub curl: String,
    /// The payload came back verbatim, so nothing was altered on the way in.
    pub reflected: bool,
    /// The reflection site it was aimed at.
    pub context: String,
}

/// A parameter whose value is reflected with characters the application leaves alone.
///
/// The first seven fields are v5's, unchanged. `waf` is `null` when nothing was
/// detected (v5 wrote the string `"Not Detected"`).
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub url: String,
    pub param: String,
    pub param_location: &'static str,
    pub confidence: Confidence,
    /// Characters that can be injected verbatim, sorted.
    pub unfiltered_chars: Vec<char>,
    /// First line of the body containing the reflection (0 when only in headers/URL).
    pub line_number: usize,
    pub waf: Option<String>,

    // ── Added in the Rust edition ───────────────────────────────────────────────────────
    /// URL finally served after redirects.
    pub final_url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub http_version: &'static str,
    /// Every reflection site and what became of each probed character there.
    pub reflections: Vec<Site>,
    /// What the application did to each probed character (the most permissive site).
    pub char_status: BTreeMap<char, CharStatus>,
    /// How each character that is not reflected verbatim came back.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub transforms: BTreeMap<char, String>,
    /// Characters that only get through with another request encoding.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub char_encoding: BTreeMap<char, PayloadEncoding>,
    /// Request encodings that produced raw characters where the standard one did not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bypasses: Vec<&'static str>,
    /// The application decodes the value in this form before reflecting it
    /// (found with `--decoders`); every payload was sent encoded with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoder: Option<Decoder>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// What the application made of the classic payloads, sent whole.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub payload_checks: Vec<PayloadCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poc: Option<Poc>,
    /// The page's script carries the reflected value on from the element it
    /// lands in to a place that runs it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dom: Vec<DomLink>,
    /// The application cuts the value off behind itself: every probe and PoC
    /// took the place of the original value.
    #[serde(skip)]
    pub replace: bool,
}

/// A flow in a page's script: a value the attacker controls reaching a place
/// that runs markup or code without the server seeing any of it.
#[derive(Debug, Clone, Serialize)]
pub struct DomFlow {
    /// `location.hash`, `window.name`, `postMessage (event.data)`, `#query`…
    pub source: String,
    /// `innerHTML`, `document.write(…)`, `.attr(…)`, `href`…
    pub sink: String,
    pub severity: Confidence,
    /// `inline #2`, or the URL of the script.
    pub script: String,
    /// 1-based: a line of the page for an inline script, of the file for another.
    pub line: usize,
    /// The line the sink is on.
    pub snippet: String,
    /// The lines that carried the value from the source.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<String>,
    /// The element of the page whose content the value is read from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element: Option<String>,
    /// A `postMessage` handler that compares where the message came from.
    #[serde(skip_serializing_if = "is_false")]
    pub origin_checked: bool,
}

/// How many scripts of the page were read.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct DomScripts {
    /// Inline scripts analysed.
    pub inline: usize,
    /// Inline scripts that are not JavaScript (JSON, an import map, a template).
    pub skipped: usize,
    /// External scripts fetched and analysed (`--dom-external`).
    pub external: usize,
    /// External scripts that were not fetched.
    pub unfetched: usize,
}

/// A page whose script carries attacker-controlled values to a sink. Reported
/// on its own, with `"type": "dom"`: no parameter is involved.
#[derive(Debug, Clone, Serialize)]
pub struct DomFinding {
    /// Always `dom`: the line is not about a parameter.
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub http_version: &'static str,
    pub confidence: Confidence,
    pub flows: Vec<DomFlow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<crate::dom::Binding>,
    /// The sources the script reads.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    pub scripts: DomScripts,
}

/// The script of the page reads a reflected value out of the element it lands
/// in and writes it to a sink: reflected DOM XSS, where the value never has to
/// break out of its own context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomLink {
    /// The `id` of the element the value is reflected into.
    pub element: String,
    pub sink: String,
    /// `inline #2`, or the URL of the script.
    pub script: String,
    /// 1-based line, as for [`DomFlow::line`].
    pub line: usize,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl Finding {

    /// The list shown after `Unfiltered Chars:`, in v5's order.
    pub fn unfiltered_display(&self) -> String {
        self.unfiltered_chars.iter().map(|c| crate::probe::char_label(*c)).collect::<Vec<_>>().join(" ")
    }
}
