//! Whole-payload filter checks.
//!
//! Characters that pass one by one do not make a payload that passes: plenty of
//! filters remove `<script>`, `onerror=` or `alert(` as words. So the classic
//! payloads are sent whole — once each, after the quiet probing of the host is
//! over — and what comes back is reported as it is.

use memchr::memmem;
use serde::Serialize;

use crate::probe::{find_sites, Area, Probe, ResponseParts};

/// The payloads, chosen so that each one isolates something a filter might
/// match: a tag, an event handler, a scheme, a keyword, or a nesting trick.
pub const CLASSIC: &[&str] = &[
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "<iframe src=javascript:alert(1)>",
    "<<script>alert(1)//<</script>",
    "alert(1)",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Reflected exactly as it was sent.
    Passed,
    /// Reflected, but something was taken out or rewritten: `shown` is what came back.
    Altered,
    /// The request itself was refused.
    Blocked,
    /// The response was fine but the value is gone.
    Dropped,
}

#[derive(Debug, Clone, Serialize)]
pub struct PayloadCheck {
    pub payload: &'static str,
    pub outcome: Outcome,
    /// What the application made of an altered payload, up to a line of text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shown: Option<String>,
}

/// What became of `payload`, sent between the two nonces of `probe`. Where the
/// page `decodes_entities` before using the value (a handler, a `srcdoc`), a
/// payload that arrives HTML-encoded is as good as intact.
pub fn judge(payload: &'static str, resp: &ResponseParts, probe: &Probe, baseline_status: u16, decodes_entities: bool) -> PayloadCheck {
    let check = |outcome, shown| PayloadCheck { payload, outcome, shown };
    let (found, _) = find_sites(resp, &probe.nonce, 1);
    let Some(found) = found.first() else {
        // Refused outright, or simply not reflected any more. A busy moment
        // (429, 502–504) is a failed request, not a verdict on the payload.
        let refused = resp.status != baseline_status && resp.status >= 400 && !matches!(resp.status, 429 | 502 | 503 | 504);
        return check(if refused { Outcome::Blocked } else { Outcome::Dropped }, None);
    };
    let text = match found.area {
        Area::Body => resp.body,
        Area::Header(idx) => &resp.headers[idx].1,
    };
    let rest = &text[found.at + probe.nonce.len()..];
    let window = rest.len().min(payload.len() * 8 + 512);
    // The suffix never turns up: the reflection ends behind the nonce. What
    // follows is the page's own text, not a rewrite of the payload, and how
    // much of the payload the cut left cannot be told from it.
    let Some(end) = memmem::find(&rest.as_bytes()[..window], probe.suffix.as_bytes()) else {
        return check(Outcome::Altered, None);
    };
    let between = &rest[..end];
    if between.eq_ignore_ascii_case(payload) {
        return check(Outcome::Passed, None);
    }
    if decodes_entities && crate::context::decode_entities(between).eq_ignore_ascii_case(payload) {
        return check(Outcome::Passed, None);
    }
    // Something is left of it: show the rewrite, which is what reveals the rule.
    let shown: String = between.chars().take(96).collect();
    check(Outcome::Altered, (!shown.is_empty()).then_some(shown))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::DocKind;
    use crate::probe::{analyze_probe, CharStatus};

    fn probe() -> Probe {
        Probe { nonce: "483920174".into(), suffix: "771620453".into() }
    }

    fn parts(body: &str, status: u16) -> ResponseParts<'_> {
        ResponseParts { status, headers: &[], final_url: "https://h/p", body, doc: Some(DocKind::Html) }
    }

    fn judge_in(body: &str, payload: &'static str) -> PayloadCheck {
        judge(payload, &parts(body, 200), &probe(), 200, false)
    }

    #[test]
    fn a_payload_that_comes_back_whole_passes() {
        let body = r#"<p>483920174<img src=x onerror=alert(1)>771620453</p>"#;
        assert_eq!(judge_in(body, "<img src=x onerror=alert(1)>").outcome, Outcome::Passed);
        // Case changes do not count against it.
        let upper = r#"<p>483920174<IMG SRC=X ONERROR=ALERT(1)>771620453</p>"#;
        assert_eq!(judge_in(upper, "<img src=x onerror=alert(1)>").outcome, Outcome::Passed);
    }

    #[test]
    fn a_rewritten_payload_shows_the_rule() {
        // The event handler was removed.
        let body = r#"<p>483920174<img src=x alert(1)>771620453</p>"#;
        let check = judge_in(body, "<img src=x onerror=alert(1)>");
        assert_eq!((check.outcome, check.shown.as_deref()), (Outcome::Altered, Some("<img src=x alert(1)>")));
        // The tag was removed, and what is left is plain text.
        let check = judge_in("<p>483920174alert(1)771620453</p>", "<script>alert(1)</script>");
        assert_eq!(check.shown.as_deref(), Some("alert(1)"));
        // The keyword was broken up.
        let check = judge_in("<p>483920174aler__t(1)771620453</p>", "alert(1)");
        assert_eq!(check.shown.as_deref(), Some("aler__t(1)"));
    }

    #[test]
    fn a_reflection_cut_off_behind_the_payload_is_not_shown_as_a_rewrite() {
        // The page goes on behind the cut with text of its own, multi-byte
        // characters among the first bytes.
        let page = "<input value=\"1483920174\">\n<p>àéîöü àéîöü àéîöü — àéîöü</p>";
        let check = judge("<img src=x onerror=alert(1)>", &parts(page, 200), &probe(), 200, false);
        assert_eq!((check.outcome, check.shown.clone()), (Outcome::Altered, None));
        // The nonce is the last thing on the page.
        let check = judge("<svg onload=alert(1)>", &parts("<input value=\"1483920174", 200), &probe(), 200, false);
        assert_eq!((check.outcome, check.shown.clone()), (Outcome::Altered, None));
        // Nothing between the nonces is a rewrite: the payload was removed.
        let check = judge_in("<p>483920174771620453</p>", "<img src=x onerror=alert(1)>");
        assert_eq!((check.outcome, check.shown.clone()), (Outcome::Altered, None));
    }

    #[test]
    fn a_payload_that_vanished_is_not_one_that_was_refused() {
        // The application drops the whole value when it looks dangerous.
        let dropped = judge("<svg onload=alert(1)>", &parts("<p>nothing to see</p>", 200), &probe(), 200, false);
        assert_eq!((dropped.outcome, dropped.shown.clone()), (Outcome::Dropped, None));
        let refused = judge("<svg onload=alert(1)>", &parts("<h1>Forbidden</h1>", 403), &probe(), 200, false);
        assert_eq!(refused.outcome, Outcome::Blocked);
        // A busy moment is a failed request, not a filter.
        let busy = judge("<svg onload=alert(1)>", &parts("busy", 503), &probe(), 200, false);
        assert_eq!(busy.outcome, Outcome::Dropped);
    }

    #[test]
    fn an_entity_encoded_payload_is_intact_where_the_browser_decodes_it() {
        let body = r#"<iframe srcdoc="483920174&lt;script&gt;alert(1)&lt;/script&gt;771620453"></iframe>"#;
        let rewritten = judge("<script>alert(1)</script>", &parts(body, 200), &probe(), 200, false);
        assert_eq!(rewritten.outcome, Outcome::Altered);
        let intact = judge("<script>alert(1)</script>", &parts(body, 200), &probe(), 200, true);
        assert_eq!((intact.outcome, intact.shown), (Outcome::Passed, None));
        // Decoding does not make a real rewrite pass.
        let body = r#"<div onclick="483920174&lt;svg alert(1)&gt;771620453">"#;
        assert_eq!(judge("<svg onload=alert(1)>", &parts(body, 200), &probe(), 200, true).outcome, Outcome::Altered);
    }

    #[test]
    fn classic_payloads_use_only_probe_friendly_characters() {
        // `judge` must still work with the probe machinery, and the payloads
        // must not contain the nonce characters in a way that could confuse it:
        // they are sent between two nonces and looked up by the first one.
        for payload in CLASSIC {
            let body = format!("<p>483920174{payload}771620453</p>");
            let check = judge_in(&body, payload);
            assert_eq!(check.outcome, Outcome::Passed, "{payload}");
            assert!(!payload.contains('\n'), "{payload}");
        }
        let a = analyze_probe(&parts("<p>483920174&lt;771620453</p>", 200), &probe(), '<', 200, "https://h/p", 8, None);
        assert_eq!(a.sites[0].1, CharStatus::HtmlEncoded);
    }
}
