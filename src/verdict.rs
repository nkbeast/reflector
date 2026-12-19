//! What a reflection can amount to, given how the response is served.
//!
//! v5 judged by characters alone, so a JSON API echoing every character
//! verbatim was reported as "Potential XSS (High Confidence)" although no
//! browser renders it. The character sets still decide — within the limits of
//! the response itself, and of the position the value lands in.

use std::sync::LazyLock;

use crate::classify::Confidence;
use crate::context::{DocKind, Role};
use crate::http::Fetched;
use crate::probe::{Site, Where};

/// The limits a response puts on its reflections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The confidence no finding on this response may exceed.
    pub ceiling: Confidence,
    pub notes: Vec<String>,
}

impl Fetched {
    /// A header of the final response (the earlier ones belong to redirects).
    pub fn final_header(&self, name: &str) -> Option<&str> {
        self.headers[self.final_header_start.min(self.headers.len())..].iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// Every value of a header of the final response.
    pub fn final_headers(&self, name: &str) -> Vec<&str> {
        self.headers[self.final_header_start.min(self.headers.len())..].iter().filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }
}

/// The sources of the directive `name` of a policy, whatever the case it is
/// written in (`SCRIPT-SRC`, `Default-Src`); an empty list for a directive
/// without sources, which allows nothing; `None` when the policy has no such directive.
fn sources_of<'a>(policy: &'a str, name: &str) -> Option<Vec<&'a str>> {
    policy.split(';').find_map(|directive| {
        let directive = directive.trim();
        match directive.split_once(char::is_whitespace) {
            Some((head, rest)) => head.eq_ignore_ascii_case(name).then(|| rest.split_whitespace().collect()),
            None => directive.eq_ignore_ascii_case(name).then(Vec::new),
        }
    })
}

/// Whether a Content-Security-Policy lets inline script run: both `<script>`
/// blocks and event handlers. An absent directive allows everything.
pub fn allows_inline_script(policy: &str) -> Option<bool> {
    let directive = |name: &str| sources_of(policy, name).or_else(|| sources_of(policy, "script-src")).or_else(|| sources_of(policy, "default-src"));
    let element = directive("script-src-elem");
    let attribute = directive("script-src-attr");
    let allows = |tokens: &Option<Vec<&str>>| match tokens {
        None => true,
        Some(tokens) => {
            // A nonce, a hash or `'strict-dynamic'` makes browsers ignore `'unsafe-inline'`.
            let specific = tokens.iter().any(|t| {
                let t = t.to_ascii_lowercase();
                t.starts_with("'nonce-") || t.starts_with("'sha") || t == "'strict-dynamic'"
            });
            tokens.iter().any(|t| t.eq_ignore_ascii_case("'unsafe-inline'")) && !specific
        }
    };
    match (element.is_some(), attribute.is_some()) {
        (false, false) => None,
        _ => Some(allows(&element) || allows(&attribute)),
    }
}

/// Whether a policy's `sandbox` directive stops script: a sandbox without
/// `allow-scripts` runs none, inline or not.
fn sandbox_blocks_script(policy: &str) -> bool {
    sources_of(policy, "sandbox").is_some_and(|tokens| !tokens.iter().any(|t| t.eq_ignore_ascii_case("allow-scripts")))
}

/// The policy's script directive, for the report.
fn script_directive(policy: &str) -> String {
    let directives: Vec<&str> = policy.split(';').map(str::trim).collect();
    directives
        .iter()
        .find(|d| d.to_ascii_lowercase().starts_with("script-src"))
        .or_else(|| directives.iter().find(|d| d.to_ascii_lowercase().starts_with("default-src")))
        .or_else(|| directives.iter().find(|d| d.eq_ignore_ascii_case("sandbox")))
        .copied()
        .unwrap_or(policy.trim())
        .chars()
        .take(96)
        .collect()
}

/// The `<meta>` policies a browser enforces: `http-equiv="Content-Security-Policy"`
/// and a `content` of its own. A report-only policy, or the words in any other
/// attribute, enforce nothing.
fn meta_policies(body: &str) -> Vec<String> {
    static TAG: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"(?is)<meta\s[^>]{0,2000}>"#).expect("static regex"));
    static ATTRIBUTE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"(?is)\b(http-equiv|content)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))"#).expect("static regex"));
    let head: String = body.chars().take(16_384).collect();
    TAG.find_iter(&head)
        .filter_map(|tag| {
            let text = &head[tag.start()..tag.end()];
            let (mut enforced, mut policy) = (false, None);
            for attribute in ATTRIBUTE.captures_iter(text) {
                let value = attribute.get(3).or_else(|| attribute.get(4)).or_else(|| attribute.get(5)).map_or("", |v| v.as_str());
                if attribute.get(1).is_some_and(|n| n.as_str().eq_ignore_ascii_case("http-equiv")) {
                    if !value.trim().eq_ignore_ascii_case("content-security-policy") {
                        return None;
                    }
                    enforced = true;
                } else if attribute.get(1).is_some_and(|n| n.as_str().eq_ignore_ascii_case("content")) {
                    policy = Some(value.to_string());
                }
            }
            enforced.then_some(policy).flatten()
        })
        .collect()
}

/// The limits the response itself puts on what a reflection can mean.
pub fn assess(response: &Fetched, sites: &[Site]) -> Verdict {
    let mut notes = Vec::new();
    let mut ceiling = Confidence::High;
    let body_site = sites.iter().any(|s| s.where_ == Where::Body);
    let shown_type = response.content_type.as_deref().map(|ct| ct.split(';').next().unwrap_or(ct).trim().to_string()).unwrap_or_else(|| "no content type".to_string());

    // The type of the disposition alone: `inline; filename="attachment.html"` is shown.
    if response.final_header("content-disposition").is_some_and(|d| d.split(';').next().unwrap_or_default().trim().eq_ignore_ascii_case("attachment")) {
        ceiling = Confidence::Low;
        notes.push("served as a download (Content-Disposition: attachment): a browser saves the page instead of rendering it".to_string());
    }

    match response.doc {
        Some(DocKind::Text) => {
            ceiling = Confidence::Low;
            notes.push(format!("served as {shown_type} and not recognised as markup: browsers display it as text, they do not render it"));
        }
        Some(DocKind::Json) => {
            ceiling = Confidence::Low;
            let callback = sites.iter().find_map(|s| s.context.as_ref().filter(|c| c.role == Some(Role::Callback)).and_then(|c| c.tag.clone()));
            match callback {
                Some(name) => {
                    // Only a script tag of another page executes it — unless the
                    // browser is told not to ignore the content type.
                    let nosniff = response.final_header("x-content-type-options").is_some_and(|v| v.to_ascii_lowercase().contains("nosniff"));
                    if !nosniff {
                        ceiling = Confidence::Medium;
                    }
                    notes.push(format!(
                        "JSON-P response, {name}(…): no browser renders it as a page{}",
                        if nosniff { ", and X-Content-Type-Options: nosniff stops other pages from loading it as a script" } else { ", but another site can load this URL as a <script> and run the reflection" }
                    ));
                }
                None => notes.push(format!("served as JSON ({shown_type}): browsers do not render it as HTML, so the reflection stays data")),
            }
        }
        Some(DocKind::JavaScript) => {
            ceiling = Confidence::Medium;
            notes.push("served as JavaScript: it runs only when another page loads this URL as a <script>".to_string());
        }
        Some(DocKind::Css) => {
            ceiling = Confidence::Low;
            notes.push("served as CSS: a stylesheet cannot run script in a current browser".to_string());
        }
        _ => {}
    }

    // Inline script is what every reflection payload comes down to.
    if matches!(response.doc, Some(DocKind::Html | DocKind::Xml)) {
        let mut policies: Vec<String> = response.final_headers("content-security-policy").into_iter().map(str::to_string).collect();
        policies.extend(meta_policies(&response.body));
        for policy in policies.iter().filter(|p| allows_inline_script(p) == Some(false) || sandbox_blocks_script(p)) {
            ceiling = ceiling.min(Confidence::Medium);
            let note = if sandbox_blocks_script(policy) {
                format!("Content-Security-Policy sandbox without allow-scripts ({}): no script runs on the page", script_directive(policy))
            } else {
                format!("Content-Security-Policy forbids inline script ({}): injected event handlers and <script> blocks will not run", script_directive(policy))
            };
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
    }

    if !body_site {
        ceiling = ceiling.min(Confidence::Medium);
        let mut names: Vec<String> = Vec::new();
        for site in sites {
            let name = site.header.clone().unwrap_or_default();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        notes.push(match names.first().filter(|_| names.len() == 1).map(String::as_str) {
            Some("location") => "reflected only into the redirect target (Location): a URL victims can be sent to — check whether the page it leads to reflects it".to_string(),
            _ => format!("reflected only in response headers ({}): exploitable through header injection (CRLF) or a client that renders the header, not as a page", names.join(", ")),
        });
    }
    Verdict { ceiling, notes }
}

/// The client-side template syntax a page is built with, if recognisable.
fn template_engine(body: &str) -> Option<&'static str> {
    static ANGULAR: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)\bng-(app|controller|init|repeat|model|bind)\b|\bangular\.module\(").expect("static regex"));
    static VUE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"(?i)\sv-(model|if|for|bind|on|show|html|text|cloak)\b|\bcreateApp\(|\bnew\s+Vue\("#).expect("static regex"));
    if ANGULAR.is_match(body) {
        Some("AngularJS")
    } else if VUE.is_match(body) {
        Some("Vue")
    } else if body.contains("data-bind=") {
        Some("Knockout")
    } else if body.contains("Handlebars.compile") || body.contains("Handlebars.registerHelper") {
        Some("Handlebars")
    } else {
        None
    }
}

/// What the reflection sites say about themselves, beyond their characters.
pub fn site_notes(sites: &[Site], body: &str) -> Vec<String> {
    let mut notes: Vec<String> = Vec::new();
    let has = |role: Role| sites.iter().any(|s| s.context.as_ref().is_some_and(|c| c.role == Some(role)));
    if has(Role::Mustache) {
        let engine = template_engine(body).map(|e| format!("; the page uses {e}")).unwrap_or_default();
        notes.push(format!("the value sits inside {{{{ … }}}} client-side template syntax{engine}: the framework may evaluate it as an expression"));
    }
    if has(Role::Template) {
        notes.push("inside a client-side template: markup there is inert until the page's script renders it, so the payload closes the template first".to_string());
    }
    if sites.iter().any(|s| s.context.as_ref().is_some_and(|c| c.role == Some(Role::MetaRefresh) && c.at_value_start)) {
        notes.push("the value sets the target of a <meta http-equiv=\"refresh\"> redirect: an open redirect, although current browsers refuse javascript: and data: URLs there".to_string());
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::Context;
    use crate::context::ContextKind as K;
    use crate::http::Proto;

    fn response(doc: Option<DocKind>, headers: &[(&str, &str)], body: &str) -> Fetched {
        Fetched {
            status: 200,
            headers: headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect(),
            final_header_start: 0,
            final_url: "https://h/p".into(),
            body: body.into(),
            doc,
            content_type: headers.first().filter(|(n, _)| n.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.to_string()),
            charset: "utf-8".into(),
            proto: Proto::Http2,
            redirects: 0,
            body_bytes: body.len(),
            truncated: false,
        }
    }

    fn body_site() -> Site {
        Site { where_: Where::Body, header: None, line: 3, col: 5, context: Some(Context::with(K::HtmlText, None, None)), chars: Default::default() }
    }

    fn header_site(name: &str) -> Site {
        Site { where_: Where::Header, header: Some(name.into()), line: 0, col: 1, context: None, chars: Default::default() }
    }

    #[test]
    fn markup_without_restrictions_has_no_ceiling() {
        let html = response(Some(DocKind::Html), &[("Content-Type", "text/html; charset=utf-8")], "<p>x</p>");
        assert_eq!(assess(&html, &[body_site()]), Verdict { ceiling: Confidence::High, notes: Vec::new() });
    }

    #[test]
    fn data_documents_are_capped() {
        let json = response(Some(DocKind::Json), &[("Content-Type", "application/json")], r#"{"q":"x"}"#);
        let v = assess(&json, &[body_site()]);
        assert_eq!(v.ceiling, Confidence::Low);
        assert!(v.notes[0].contains("served as JSON"));

        let text = response(Some(DocKind::Text), &[("Content-Type", "text/plain")], "x");
        assert_eq!(assess(&text, &[body_site()]).ceiling, Confidence::Low);

        let css = response(Some(DocKind::Css), &[("Content-Type", "text/css")], "a{}");
        assert_eq!(assess(&css, &[body_site()]).ceiling, Confidence::Low);

        let js = response(Some(DocKind::JavaScript), &[("Content-Type", "application/javascript")], "var a=1;");
        assert_eq!(assess(&js, &[body_site()]).ceiling, Confidence::Medium);
    }

    #[test]
    fn jsonp_counts_more_than_plain_json_unless_nosniff() {
        let headers = [("Content-Type", "application/json")];
        let mut site = body_site();
        site.context = Some(Context { role: Some(Role::Callback), tag: Some("cb".into()), ..Context::with(K::JsStringDq, None, None) });
        let jsonp = response(Some(DocKind::Json), &headers, r#"cb({"q":"x"})"#);
        let v = assess(&jsonp, &[site.clone()]);
        assert_eq!(v.ceiling, Confidence::Medium);
        assert!(v.notes[0].starts_with("JSON-P response, cb(…)"));
        let strict = response(Some(DocKind::Json), &[("Content-Type", "application/json"), ("X-Content-Type-Options", "nosniff")], "");
        assert_eq!(assess(&strict, &[site]).ceiling, Confidence::Low);
    }

    #[test]
    fn downloads_and_header_only_reflections() {
        let download = response(Some(DocKind::Html), &[("Content-Type", "text/html"), ("Content-Disposition", "attachment; filename=x.html")], "<p>x</p>");
        let v = assess(&download, &[body_site()]);
        assert_eq!(v.ceiling, Confidence::Low);
        assert!(v.notes[0].contains("download"));

        // Only the final response's headers count, not a redirect's.
        let mut redirected = response(Some(DocKind::Html), &[("Content-Type", "text/html"), ("Content-Disposition", "attachment"), ("Content-Type", "text/html")], "<p>x</p>");
        redirected.final_header_start = 2;
        assert_eq!(assess(&redirected, &[body_site()]).ceiling, Confidence::High);
        assert_eq!(redirected.final_header("content-disposition"), None);

        let html = response(Some(DocKind::Html), &[("Content-Type", "text/html")], "");
        let v = assess(&html, &[header_site("location")]);
        assert_eq!(v.ceiling, Confidence::Medium);
        assert!(v.notes[0].contains("redirect target"));
        let v = assess(&html, &[header_site("x-echo"), header_site("set-cookie")]);
        assert_eq!(v.ceiling, Confidence::Medium);
        assert!(v.notes[0].contains("(x-echo, set-cookie)"));
    }

    #[test]
    fn content_security_policy() {
        assert_eq!(allows_inline_script("default-src 'self'; script-src 'self' 'unsafe-inline'"), Some(true));
        assert_eq!(allows_inline_script("script-src 'self' 'nonce-abc' 'unsafe-inline'"), Some(false), "a nonce makes unsafe-inline void");
        assert_eq!(allows_inline_script("default-src 'self'; style-src 'unsafe-inline'"), Some(false));
        // One way in is enough: handlers where blocks are forbidden, and vice versa.
        assert_eq!(allows_inline_script("script-src-elem 'self'; script-src-attr 'unsafe-inline'"), Some(true));
        assert_eq!(allows_inline_script("script-src-elem 'unsafe-inline'; script-src-attr 'none'"), Some(true));
        assert_eq!(allows_inline_script("script-src-elem 'self'; script-src-attr 'none'"), Some(false));
        assert_eq!(allows_inline_script("img-src 'self'"), None);
        assert_eq!(allows_inline_script(""), None);

        let html = [("Content-Type", "text/html")];
        let page = "<html><head></head><body><p>x</p></body></html>";
        let free = response(Some(DocKind::Html), &html, page);
        assert_eq!(assess(&free, &[body_site()]).ceiling, Confidence::High);
        // A policy that only reports does not enforce.
        let reporting = response(Some(DocKind::Html), &[("Content-Type", "text/html"), ("Content-Security-Policy-Report-Only", "script-src 'self'")], page);
        assert_eq!(assess(&reporting, &[body_site()]).ceiling, Confidence::High);

        let csp = response(Some(DocKind::Html), &[("Content-Type", "text/html"), ("Content-Security-Policy", "default-src 'self'; script-src 'self' cdn.example")], page);
        let v = assess(&csp, &[body_site()]);
        assert_eq!(v.ceiling, Confidence::Medium);
        assert!(v.notes[0].contains("script-src 'self' cdn.example"), "{}", v.notes[0]);

        let lax = response(Some(DocKind::Html), &[("Content-Type", "text/html"), ("Content-Security-Policy", "script-src 'unsafe-inline'")], page);
        assert_eq!(assess(&lax, &[body_site()]).ceiling, Confidence::High);

        let meta = response(Some(DocKind::Html), &html, r#"<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'self'"></head><body></body></html>"#);
        let v = assess(&meta, &[body_site()]);
        assert_eq!(v.ceiling, Confidence::Medium);
        assert!(v.notes[0].contains("script-src 'self'"));
    }

    #[test]
    fn a_policy_is_read_the_way_a_browser_reads_it() {
        // Whatever the case it is written in.
        assert_eq!(allows_inline_script("SCRIPT-SRC 'SELF'"), Some(false));
        assert_eq!(allows_inline_script("Default-Src 'none'"), Some(false));
        assert_eq!(allows_inline_script("script-src 'UNSAFE-INLINE'"), Some(true));
        assert_eq!(allows_inline_script("script-src 'SHA256-abc=' 'unsafe-inline'"), Some(false));
        assert_eq!(allows_inline_script("script-src 'NONCE-abc' 'unsafe-inline'"), Some(false));
        // `'strict-dynamic'` sets a nonce or a hash, and voids `'unsafe-inline'` as they do.
        assert_eq!(allows_inline_script("script-src 'strict-dynamic' 'unsafe-inline'"), Some(false));
        // A directive without sources allows nothing: it does not fall back to `default-src`.
        assert_eq!(allows_inline_script("default-src *; script-src;"), Some(false));
        assert_eq!(allows_inline_script("default-src *; script-src"), Some(false));
        // A `default-src` without `'unsafe-inline'` holds for scripts too; a policy without either says nothing.
        assert_eq!(allows_inline_script("default-src *; img-src 'self'"), Some(false));
        assert_eq!(allows_inline_script("img-src 'self'"), None);
        assert_eq!(allows_inline_script("default-src *; script-src-elem 'self'; script-src-attr 'unsafe-inline'"), Some(true));
        assert_eq!(allows_inline_script("default-src 'none'; script-src-elem 'self'; script-src-attr 'self'"), Some(false));
        // Sandboxed without scripts.
        assert!(sandbox_blocks_script("sandbox allow-forms"));
        assert!(sandbox_blocks_script("SANDBOX"));
        assert!(!sandbox_blocks_script("sandbox allow-scripts allow-same-origin"));
        assert!(!sandbox_blocks_script("script-src 'self'"));
    }

    #[test]
    fn only_a_real_meta_policy_counts() {
        let policies = meta_policies("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'self'\">");
        assert_eq!(policies, ["default-src 'self'; script-src 'self'"]);
        assert_eq!(meta_policies("<META HTTP-EQUIV='content-security-policy' CONTENT=\"script-src 'none'\">"), ["script-src 'none'"]);
        // Report-only enforces nothing; neither do the words in another attribute.
        assert!(meta_policies("<meta http-equiv=\"Content-Security-Policy-Report-Only\" content=\"default-src 'none'\">").is_empty());
        assert!(meta_policies("<meta name=\"content-security-policy\" content=\"default-src 'none'\">").is_empty());
        assert!(meta_policies("<meta data-x=\"content-security-policy\">").is_empty());
        // Beyond the first 16 KiB of the page a meta policy is not enforced by browsers either.
        let far = format!("<p>{}</p><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'\">", "x".repeat(20_000));
        assert!(meta_policies(&far).is_empty());
    }

    #[test]
    fn only_a_download_is_a_download() {
        let shown = assess(&response(Some(DocKind::Html), &[("content-type", "text/html"), ("content-disposition", "inline; filename=\"attachment.html\"")], ""), &[body_site()]);
        assert_eq!(shown.ceiling, Confidence::High, "{:?}", shown.notes);
        let saved = assess(&response(Some(DocKind::Html), &[("content-type", "text/html"), ("content-disposition", "ATTACHMENT; filename=a.html")], ""), &[body_site()]);
        assert_eq!(saved.ceiling, Confidence::Low);
        // A sandboxed page and a report-only meta policy.
        let page = "<meta http-equiv=\"Content-Security-Policy-Report-Only\" content=\"default-src 'none'\"><meta http-equiv=\"content-security-policy\" content=\"sandbox allow-forms\">";
        let sandboxed = assess(&response(Some(DocKind::Html), &[("content-type", "text/html")], page), &[body_site()]);
        assert_eq!(sandboxed.ceiling, Confidence::Medium);
        assert!(sandboxed.notes.iter().any(|n| n.contains("sandbox without allow-scripts")), "{:?}", sandboxed.notes);
        let report_only = assess(&response(Some(DocKind::Html), &[("content-type", "text/html"), ("content-security-policy", "default-src 'none'"), ("content-security-policy-report-only", "script-src 'none'")], ""), &[body_site()]);
        assert_eq!(report_only.ceiling, Confidence::Medium, "{:?}", report_only.notes);
    }

    #[test]
    fn notes_from_the_sites() {
        let mut mustache = body_site();
        mustache.context = Some(Context { role: Some(Role::Mustache), ..Context::with(K::HtmlText, Some("div".into()), None) });
        let notes = site_notes(&[mustache.clone()], "<div ng-app>…</div>");
        assert!(notes[0].contains("{{ … }}") && notes[0].contains("the page uses AngularJS"), "{}", notes[0]);
        assert_eq!(site_notes(&[mustache.clone()], "<div>plain</div>")[0], "the value sits inside {{ … }} client-side template syntax: the framework may evaluate it as an expression");

        let mut template = body_site();
        template.context = Some(Context { role: Some(Role::Template), ..Context::with(K::HtmlText, Some("template".into()), None) });
        assert!(site_notes(&[template], "")[0].contains("inert until"));

        let mut refresh = body_site();
        refresh.context = Some(Context { role: Some(Role::MetaRefresh), at_value_start: true, ..Context::with(K::AttrDouble, Some("meta".into()), Some("content".into())) });
        assert!(site_notes(&[refresh], "")[0].contains("open redirect"));

        assert!(site_notes(&[body_site()], "<p>x</p>").is_empty());
    }
}
