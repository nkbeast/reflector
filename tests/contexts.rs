//! Reflection positions with rules of their own — and responses that limit what
//! a reflection can mean — scanned end to end against the local application.

mod common;

use std::sync::Arc;

use common::*;
use reflector::classify::Confidence;
use reflector::context::{Context, ContextKind, Role};
use reflector::http::Http3Mode;
use reflector::model::Finding;
use reflector::payloads::Outcome;
use reflector::probe::{CharStatus, Where};
use reflector::ratelimit::RateLimiter;
use reflector::scanner::{run_scan, ScanConfig, ScanStats, StopSignal};
use reflector::target::{build_targets, ParamTarget};
use tokio::sync::mpsc;

struct Scanned {
    findings: Vec<Finding>,
    debug: Vec<String>,
    stats: ScanStats,
}

async fn scan_targets(targets: Vec<ParamTarget>, cfg: ScanConfig) -> Scanned {
    let engine = reflector::http::Engine::new(engine_config(Http3Mode::Off), Arc::new(RateLimiter::new(0.0))).expect("engine");
    let (tx, mut rx) = mpsc::channel(4096);
    let collector = tokio::spawn(async move {
        let (mut findings, mut debug) = (Vec::new(), Vec::new());
        while let Some(event) = rx.recv().await {
            match event {
                reflector::scanner::Event::Finding(finding) => findings.push(*finding),
                reflector::scanner::Event::Waf { .. } | reflector::scanner::Event::Dom(_) => {}
                reflector::scanner::Event::Debug(line) => debug.push(line),
            }
        }
        (findings, debug)
    });
    let outcome = run_scan(&targets, ScanConfig { verbose: true, ..cfg }, Arc::new(engine), tx, Arc::new(<reflector::scanner::Counters as Default>::default()), Arc::new(StopSignal::default())).await;
    let (findings, debug) = collector.await.expect("collector");
    Scanned { findings, debug, stats: outcome.stats }
}

/// Scans `routes` of one application over plain HTTP/1.1.
async fn scan(app: Arc<App>, routes: &[&str], cfg: ScanConfig) -> Scanned {
    let addr = start_h1(app).await;
    let targets = routes.iter().flat_map(|route| build_targets(&format!("http://{addr}{route}"))).collect();
    scan_targets(targets, cfg).await
}

/// The defaults a tester gets, minus the WAF fingerprinting these tests are not about.
fn checked(poc: bool) -> ScanConfig {
    ScanConfig { waf: false, poc, ..ScanConfig::default() }
}

fn at<'a>(scanned: &'a Scanned, route: &str) -> &'a Finding {
    scanned.findings.iter().find(|f| f.url.contains(&format!("{route}?"))).unwrap_or_else(|| {
        let seen: Vec<&str> = scanned.findings.iter().map(|f| f.url.as_str()).collect();
        panic!("no finding for {route}; findings: {seen:?}\n{}", scanned.debug.join("\n"))
    })
}

fn context(finding: &Finding) -> &Context {
    finding.reflections[0].context.as_ref().expect("a context")
}

fn has_note(finding: &Finding, text: &str) -> bool {
    finding.notes.iter().any(|n| n.contains(text))
}

fn poc_payload(finding: &Finding) -> &str {
    finding.poc.as_ref().unwrap_or_else(|| panic!("no PoC for {}", finding.url)).payload.as_str()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn event_handlers_run_their_value_as_javascript() {
    let scanned = scan(App::new(), &["/event?q=1", "/event-enc?q=1", "/event-load?q=1", "/event-dbl?q=1"], checked(true)).await;

    // The reflection sits in a single-quoted string of the handler's code.
    let event = at(&scanned, "/event");
    let ctx = context(event);
    assert_eq!((ctx.kind, ctx.attr.as_deref(), ctx.role, ctx.script), (ContextKind::AttrDouble, Some("onclick"), Some(Role::EventHandler), Some(ContextKind::JsStringSq)));
    assert!(ctx.describe().contains("onclick of <div> — JavaScript string ('')"), "{}", ctx.describe());
    assert_eq!(event.confidence, Confidence::High);
    assert_eq!(poc_payload(event), "'-alert(1)-'");
    assert!(event.notes.is_empty(), "{:?}", event.notes);

    // The application encodes the quote — which the browser decodes before the code runs.
    let encoded = at(&scanned, "/event-enc");
    assert_eq!(encoded.char_status.get(&'\''), Some(&CharStatus::HtmlEncoded));
    assert!(!encoded.unfiltered_chars.contains(&'\''), "only raw characters count as unfiltered");
    assert_eq!(encoded.confidence, Confidence::Medium, "a click on the div runs it");
    assert!(has_note(encoded, "HTML-encoded characters are decoded again by the browser in this position"), "{:?}", encoded.notes);
    assert_eq!(poc_payload(encoded), "'-alert(1)-'");
    assert!(param(encoded.poc.as_ref().unwrap().url.split_once('?').expect("query").1, "q").unwrap_or_default().ends_with("'-alert(1)-'"), "{}", encoded.poc.as_ref().unwrap().url);

    // It fires by itself.
    assert_eq!(at(&scanned, "/event-load").confidence, Confidence::High);

    // The handler's string is quoted like the attribute itself: the raw quote
    // would only cut the attribute short, the encoded one does the job.
    let dbl = at(&scanned, "/event-dbl");
    assert_eq!(context(dbl).script, Some(ContextKind::JsStringDq), "{:#?}\n{}", context(dbl), dbl.poc.as_ref().map(|p| format!("{} {}", p.payload, p.url)).unwrap_or_default());
    assert_eq!(poc_payload(dbl), "\"-alert(1)-\"");
    assert!(has_note(dbl, "decoded again by the browser"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn url_attributes_report_where_a_javascript_url_would_run() {
    let scanned = scan(App::new(), &["/url?q=1", "/url-enc?q=1", "/url-mid?q=1"], checked(true)).await;

    // A frame loads its URL by itself; the colon is probed for this position only.
    let frame = at(&scanned, "/url");
    let ctx = context(frame);
    assert_eq!((ctx.role, ctx.at_value_start, ctx.attr.as_deref()), (Some(Role::Url), true, Some("src")));
    assert!(ctx.describe().contains("URL, from its first character"), "{}", ctx.describe());
    assert_eq!(frame.char_status.get(&':'), Some(&CharStatus::Unfiltered));
    assert!(frame.unfiltered_chars.contains(&':'));
    assert_eq!(poc_payload(frame), "javascript:alert(1)//");

    // Tags and quotes are encoded, the colon is not: still a `javascript:` link.
    let link = at(&scanned, "/url-enc");
    assert_eq!(link.char_status.get(&'<'), Some(&CharStatus::HtmlEncoded));
    assert_eq!(link.char_status.get(&':'), Some(&CharStatus::Unfiltered));
    assert_eq!(link.confidence, Confidence::Medium, "it takes a click on the link");
    assert!(!has_note(link, "decoded again"), "nothing needs decoding: {:?}", link.notes);
    assert_eq!(poc_payload(link), "javascript:alert(1)//");

    // In the middle of a URL the scheme cannot be set.
    let mid = at(&scanned, "/url-mid");
    assert_eq!((context(mid).role, context(mid).at_value_start), (Some(Role::Url), false));
    assert_eq!(mid.char_status.get(&':'), None, "no colon probe where it cannot matter");
    assert_ne!(poc_payload(mid), "javascript:alert(1)//");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn srcdoc_runs_markup_even_when_it_arrives_html_encoded() {
    let scanned = scan(App::new(), &["/srcdoc?q=1"], checked(true)).await;
    let srcdoc = at(&scanned, "/srcdoc");
    assert_eq!((context(srcdoc).role, context(srcdoc).attr.as_deref()), (Some(Role::Srcdoc), Some("srcdoc")));
    assert_eq!(srcdoc.char_status.get(&'<'), Some(&CharStatus::HtmlEncoded));
    assert_eq!(srcdoc.confidence, Confidence::High, "the frame runs it on load");
    assert!(has_note(srcdoc, "decoded again by the browser"));
    assert_eq!(poc_payload(srcdoc), "<script>alert(1)</script>");
    // Encoded on the way out, decoded by the frame before it runs: intact all the same.
    assert!(srcdoc.payload_checks.iter().all(|c| c.outcome == Outcome::Passed), "{:?}", srcdoc.payload_checks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn markup_only_counts_once_inert_elements_are_closed() {
    let scanned = scan(App::new(), &["/template?q=1", "/select?q=1", "/script-attr?q=1", "/textarea?q=1"], checked(true)).await;

    let template = at(&scanned, "/template");
    assert_eq!(context(template).role, Some(Role::Template));
    assert_eq!(context(template).close, ["</template>"]);
    assert!(has_note(template, "inside a client-side template"), "{:?}", template.notes);
    assert_eq!(poc_payload(template), "</template><svg onload=alert(1)>");

    assert_eq!(context(at(&scanned, "/select")).close, ["</select>"]);
    assert_eq!(poc_payload(at(&scanned, "/select")), "</select><svg onload=alert(1)>");

    // An attribute of a script tag: the element's own content has to be closed.
    assert_eq!(context(at(&scanned, "/script-attr")).close, ["</script>"]);
    assert_eq!(poc_payload(at(&scanned, "/script-attr")), "\"></script><svg onload=alert(1)>");

    assert_eq!(context(at(&scanned, "/textarea")).kind, ContextKind::RcData);
    assert_eq!(poc_payload(at(&scanned, "/textarea")), "</textarea><svg onload=alert(1)>");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn template_syntax_and_meta_refresh_are_pointed_out() {
    let scanned = scan(App::new(), &["/mustache?q=1", "/meta?q=1"], checked(true)).await;

    let mustache = at(&scanned, "/mustache");
    assert_eq!((context(mustache).role, context(mustache).kind), (Some(Role::Mustache), ContextKind::HtmlText));
    assert!(has_note(mustache, "inside {{ … }} client-side template syntax; the page uses AngularJS"), "{:?}", mustache.notes);
    assert_eq!(poc_payload(mustache), "{{constructor.constructor('alert(1)')()}}");

    let meta = at(&scanned, "/meta");
    let ctx = context(meta);
    assert_eq!((ctx.role, ctx.at_value_start), (Some(Role::MetaRefresh), true));
    assert!(has_note(meta, "open redirect"), "{:?}", meta.notes);
    // Current browsers refuse javascript: and data: URLs in a meta refresh.
    assert_ne!(poc_payload(meta), "javascript:alert(1)//");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jsonp_is_read_as_the_script_it_is() {
    let scanned = scan(App::new(), &["/jsonp?q=1", "/jsonp-strict?q=1", "/json?cb=1"], checked(true)).await;

    let jsonp = at(&scanned, "/jsonp");
    let ctx = context(jsonp);
    assert_eq!((ctx.kind, ctx.role, ctx.tag.as_deref()), (ContextKind::JsStringDq, Some(Role::Callback), Some("cb")));
    assert!(jsonp.content_type.as_deref().unwrap().starts_with("application/json"));
    assert_eq!(jsonp.confidence, Confidence::Medium, "another page can load it as a script");
    assert!(has_note(jsonp, "JSON-P response, cb(…)"), "{:?}", jsonp.notes);
    assert_eq!(poc_payload(jsonp), "\"-alert(1)-\"");

    // With nosniff the browser refuses to run it as a script at all.
    let strict = at(&scanned, "/jsonp-strict");
    assert_eq!(strict.confidence, Confidence::Low);
    assert!(has_note(strict, "nosniff"), "{:?}", strict.notes);

    // Plain JSON is data, however many characters survive.
    let json = at(&scanned, "/json");
    assert_eq!(json.confidence, Confidence::Low);
    assert!(has_note(json, "served as JSON"), "{:?}", json.notes);
    assert!(json.poc.is_none(), "nothing to open in a browser");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_response_itself_limits_the_verdict() {
    let scanned = scan(App::new(), &["/csp?q=1", "/csp-lax?q=1", "/download?q=1", "/text?q=1"], checked(true)).await;

    // Every character is unfiltered on all four pages; what differs is the response.
    for route in ["/csp", "/csp-lax", "/download", "/text"] {
        assert_eq!(at(&scanned, route).char_status.get(&'<'), Some(&CharStatus::Unfiltered), "{route}");
    }

    let csp = at(&scanned, "/csp");
    assert_eq!(csp.confidence, Confidence::Medium);
    assert!(has_note(csp, "Content-Security-Policy forbids inline script (script-src 'self')"), "{:?}", csp.notes);

    assert_eq!(at(&scanned, "/csp-lax").confidence, Confidence::High);
    assert!(!has_note(at(&scanned, "/csp-lax"), "Content-Security-Policy"));

    let download = at(&scanned, "/download");
    assert_eq!(download.confidence, Confidence::Low);
    assert!(has_note(download, "served as a download"), "{:?}", download.notes);

    let text = at(&scanned, "/text");
    assert_eq!(text.confidence, Confidence::Low);
    assert!(has_note(text, "served as text/plain"), "{:?}", text.notes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cut_off_values_are_measured_and_probed_again() {
    // The page shows ten characters of the value: the single-character probes
    // end right behind their marker, which hides what became of the character.
    let scanned = scan(App::new(), &["/trunc?q=1"], checked(false)).await;
    let trunc = at(&scanned, "/trunc");
    assert!(scanned.debug.iter().any(|l| l.contains("cut off behind the marker, probing again with the value replaced")), "{:?}", scanned.debug);
    // With the value replaced the probe fits, so the characters are known after all.
    assert_eq!(trunc.char_status.get(&'<'), Some(&CharStatus::Unfiltered));
    assert!(!trunc.char_status.values().any(|s| *s == CharStatus::Truncated), "{:?}", trunc.char_status);
    assert_eq!(trunc.confidence, Confidence::High);
    assert!(has_note(trunc, "cuts the value off after about 10 characters of input"), "{:?}", trunc.notes);

    // A cut that depends on the character, not on the length.
    let scanned = scan(App::new(), &["/trunc-word?q=1"], ScanConfig { waf: false, payload_checks: false, min_confidence: Confidence::Info, ..ScanConfig::default() }).await;
    let word = at(&scanned, "/trunc-word");
    assert_eq!(word.char_status.get(&'<'), Some(&CharStatus::Truncated));
    assert_eq!(word.char_status.get(&'>'), Some(&CharStatus::Unfiltered));
    assert!(!word.unfiltered_chars.contains(&'<'));
    assert!(has_note(word, "cuts the value off at some characters"), "{:?}", word.notes);
    assert!(!has_note(word, "after about"), "no length to report: {:?}", word.notes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whole_payloads_behind_a_cut_off_are_not_read_as_a_filter() {
    // Multi-byte text right behind the cut once made the scanner abort here.
    let scanned = scan(App::new(), &["/trunc-utf8?q=1"], checked(false)).await;
    let finding = at(&scanned, "/trunc-utf8");
    assert_eq!(finding.payload_checks.len(), 6);
    assert!(finding.payload_checks.iter().all(|c| c.outcome == Outcome::Altered && c.shown.is_none()), "{:?}", finding.payload_checks);
    assert!(!finding.notes.iter().any(|n| n.contains("filter works on whole tags")), "{:?}", finding.notes);
    assert!(has_note(finding, "cuts the value off after about 10 characters of input"), "{:?}", finding.notes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whole_payloads_show_what_a_filter_really_blocks() {
    let scanned = scan(App::new(), &["/sanitize?q=1", "/keyword-waf?q=1"], checked(false)).await;
    assert_eq!(scanned.stats.payload_requests, 12, "six per finding");

    // Single characters pass; the dangerous words do not.
    let sanitize = at(&scanned, "/sanitize");
    assert_eq!(sanitize.char_status.get(&'<'), Some(&CharStatus::Unfiltered));
    assert_eq!(sanitize.payload_checks.len(), 6);
    assert!(sanitize.payload_checks.iter().all(|c| c.outcome == Outcome::Altered), "{:?}", sanitize.payload_checks);
    let shown = |payload: &str| sanitize.payload_checks.iter().find(|c| c.payload == payload).unwrap().shown.clone();
    assert_eq!(shown("<img src=x onerror=alert(1)>").as_deref(), Some("<img src=x aler(1)>"));
    assert_eq!(shown("<script>alert(1)</script>").as_deref(), Some("aler(1)"));
    assert!(has_note(sanitize, "not one of 6 classic payloads comes back whole (0 refused, 6 rewritten)"), "{:?}", sanitize.notes);

    // A filter on whole words: it refuses the request, and lets the rest through.
    let waf = at(&scanned, "/keyword-waf");
    let outcome = |payload: &str| waf.payload_checks.iter().find(|c| c.payload == payload).unwrap().outcome;
    assert_eq!(outcome("<script>alert(1)</script>"), Outcome::Blocked);
    assert_eq!(outcome("<img src=x onerror=alert(1)>"), Outcome::Blocked);
    assert_eq!(outcome("<iframe src=javascript:alert(1)>"), Outcome::Blocked);
    assert_eq!(outcome("<svg onload=alert(1)>"), Outcome::Passed);
    assert_eq!(outcome("alert(1)"), Outcome::Passed);
    assert!(!has_note(waf, "not one of 6"), "{:?}", waf.notes);

    // The same scans without the checks.
    let quiet = scan(App::new(), &["/sanitize?q=1"], quiet()).await;
    assert!(at(&quiet, "/sanitize").payload_checks.is_empty());
    assert_eq!(quiet.stats.payload_requests, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn values_that_are_decoded_first_are_found_with_the_decoders() {
    use reflector::encoding::Decoder;

    // As it is sent, the marker is not in the page.
    let plain = scan(App::new(), &["/b64?d=SGVsbG8=", "/hex?d=48656c6c6f"], quiet()).await;
    assert!(plain.findings.is_empty());
    assert_eq!((plain.stats.dynamic, plain.stats.not_dynamic, plain.stats.decoder_requests), (0, 2, 0));

    let scanned = scan(App::new(), &["/b64?d=SGVsbG8=", "/hex?d=48656c6c6f", "/static?d=1"], ScanConfig { waf: false, poc: true, decoders: Decoder::ALL.to_vec(), ..ScanConfig::default() }).await;
    // Two tries for each of the three values.
    assert_eq!((scanned.stats.dynamic, scanned.stats.not_dynamic, scanned.stats.decoder_requests), (2, 1, 6), "{:?}\n{}", scanned.stats, scanned.debug.join("\n"));
    assert_eq!(scanned.findings.len(), 2, "{:?}", scanned.debug);

    // Every character reaches the page raw, because the filter never sees them raw.
    let b64 = at(&scanned, "/b64");
    assert_eq!(b64.decoder, Some(Decoder::Base64));
    assert_eq!(b64.char_status.get(&'<'), Some(&CharStatus::Unfiltered));
    assert_eq!(b64.confidence, Confidence::High);
    assert!(has_note(b64, "the value is base64-decoded before it is reflected"), "{:?}", b64.notes);
    let poc = b64.poc.as_ref().expect("a PoC");
    assert_eq!(poc.payload, "\"><svg onload=alert(1)>");
    // The request carries the payload encoded, the way the application wants it.
    let query = poc.url.split_once('?').expect("query").1;
    assert!(query.starts_with("d=") && param(query, "d").unwrap_or_default().starts_with("Ij48c3ZnIG9ubG9hZD1hbGVydCgxKT4"), "{}", poc.url);
    assert!(!poc.curl.contains("--data") && poc.curl.contains("Ij48c3Zn"), "{}", poc.curl);

    let hex = at(&scanned, "/hex");
    assert_eq!(hex.decoder, Some(Decoder::Hex));
    assert_eq!(hex.poc.as_ref().unwrap().payload, "\"><svg onload=alert(1)>");

    // Only the decoder asked for.
    let only = scan(App::new(), &["/b64?d=SGVsbG8=", "/hex?d=48656c6c6f"], ScanConfig { waf: false, payload_checks: false, decoders: vec![Decoder::Hex], ..ScanConfig::default() }).await;
    assert_eq!(only.findings.len(), 1);
    assert_eq!(only.findings[0].decoder, Some(Decoder::Hex));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whole_payloads_survive_the_json_output() {
    let scanned = scan(App::new(), &["/attr?q=1"], checked(false)).await;
    let value = serde_json::to_value(at(&scanned, "/attr")).expect("serializes");
    let checks = value["payload_checks"].as_array().expect("payload checks");
    assert_eq!(checks.len(), 6);
    assert_eq!(checks[0], serde_json::json!({"payload": "<script>alert(1)</script>", "outcome": "passed"}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attack_requests_wait_until_the_quiet_probing_is_over() {
    let app = App::new();
    let scanned = scan(app.clone(), &["/keyword-waf?q=1", "/event?q=1"], ScanConfig { waf: true, poc: true, ..ScanConfig::default() }).await;
    assert_eq!(scanned.findings.len(), 2, "{:?}", scanned.debug);

    // Every request the application saw, with the value of `q` or `p` decoded.
    let values: Vec<String> = app
        .requests()
        .iter()
        .filter_map(|r| r.target.split_once('?'))
        .map(|(_, query)| param(query, "q").unwrap_or_default())
        .collect();
    assert!(values.len() > 50, "{} requests", values.len());
    let (mut last_probe, mut first_payload) = (0, usize::MAX);
    for (i, value) in values.iter().enumerate() {
        let is_marker = |v: &str| v.len() == 9 && v.bytes().all(|b| b.is_ascii_digit());
        if value.len() >= 19 && is_marker(&value[..9]) && is_marker(&value[value.len() - 9..]) && !reflector::payloads::CLASSIC.iter().any(|p| value.contains(p)) {
            last_probe = i;
        }
        if reflector::payloads::CLASSIC.iter().any(|p| value.contains(p)) {
            first_payload = first_payload.min(i);
        }
    }
    let first_waf = app.requests().iter().position(|r| r.target.contains("reflector_waf_check")).unwrap_or(usize::MAX);
    assert!(first_payload > last_probe, "a payload went out at {first_payload} before the last probe at {last_probe}");
    assert!(first_waf > first_payload, "the WAF noise at {first_waf} came before the payloads at {first_payload}");
    for finding in &scanned.findings {
        assert_eq!(finding.reflections[0].where_, Where::Body);
        assert!(finding.poc.is_some(), "the PoC still works: {}", finding.url);
    }
}
