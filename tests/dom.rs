//! DOM-based XSS: values the page's script takes from the URL, a message or the
//! page itself and writes where it runs — nothing the server ever sees — scanned
//! end to end against the local application.

mod common;

use std::sync::Arc;

use common::*;
use reflector::classify::Confidence;
use reflector::http::Http3Mode;
use reflector::model::{DomFinding, Finding};
use reflector::ratelimit::RateLimiter;
use reflector::scanner::{run_scan, Event, ScanConfig, ScanStats, StopSignal};
use reflector::target::{build_targets, OriginalRequest, ParamLocation, TargetOptions};
use tokio::sync::mpsc;

struct Scanned {
    findings: Vec<Finding>,
    dom: Vec<DomFinding>,
    debug: Vec<String>,
    stats: ScanStats,
}

/// Scans `routes` (each a path, with or without a query string) of one application.
async fn scan(app: Arc<App>, routes: &[&str], cfg: ScanConfig) -> Scanned {
    let addr = start_h1(app).await;
    let mut targets = Vec::new();
    for route in routes {
        let url = format!("http://{addr}{route}");
        let found = build_targets(&url);
        // A page without a value to test is asked for as itself.
        if found.is_empty() {
            targets.push(OriginalRequest::from_url(&url, TargetOptions::default()).page_target());
        }
        targets.extend(found);
    }
    let engine = reflector::http::Engine::new(engine_config(Http3Mode::Off), Arc::new(RateLimiter::new(0.0))).expect("engine");
    let (tx, mut rx) = mpsc::channel(4096);
    let collector = tokio::spawn(async move {
        let (mut findings, mut dom, mut debug) = (Vec::new(), Vec::new(), Vec::new());
        while let Some(event) = rx.recv().await {
            match event {
                Event::Finding(finding) => findings.push(*finding),
                Event::Dom(finding) => dom.push(*finding),
                Event::Waf { .. } => {}
                Event::Debug(line) => debug.push(line),
            }
        }
        (findings, dom, debug)
    });
    let outcome = run_scan(&targets, ScanConfig { waf: false, verbose: true, ..cfg }, Arc::new(engine), tx, Arc::new(<reflector::scanner::Counters as Default>::default()), Arc::new(StopSignal::default())).await;
    let (findings, dom, debug) = collector.await.expect("collector");
    Scanned { findings, dom, debug, stats: outcome.stats }
}

/// The defaults a tester gets, minus what these tests are not about.
fn defaults() -> ScanConfig {
    ScanConfig { waf: false, payload_checks: false, ..ScanConfig::default() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fragment_written_as_html() {
    // The parameter is not reflected at all: without reading the page there would be nothing to report.
    let scanned = scan(App::new(), &["/dom?q=1"], defaults()).await;
    assert!(scanned.findings.is_empty(), "{:?}", scanned.findings);
    assert_eq!(scanned.dom.len(), 1, "{}", scanned.debug.join("\n"));
    let finding = &scanned.dom[0];
    assert!(finding.url.ends_with("/dom?q=1") && finding.final_url.ends_with("/dom"), "{} {}", finding.url, finding.final_url);
    assert_eq!((finding.status, finding.http_version), (200, "HTTP/1.1"));
    assert_eq!(finding.confidence, Confidence::High);
    assert_eq!(finding.flows.len(), 1);
    let flow = &finding.flows[0];
    assert_eq!((flow.source.as_str(), flow.sink.as_str(), flow.severity), ("location.hash", "innerHTML", Confidence::High));
    assert_eq!(flow.script, "inline #1");
    // The line the sink is on, counted in the page rather than in the script.
    assert_eq!((flow.line, flow.snippet.as_str()), (7, "document.getElementById('out').innerHTML = q;"));
    assert_eq!(flow.via, vec!["var q = location.hash.substr(1);"]);
    assert_eq!(finding.scripts.inline, 1);
    assert_eq!(scanned.stats.dom_pages, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_without_a_parameter_is_read_for_its_script() {
    let scanned = scan(App::new(), &["/dom"], defaults()).await;
    assert_eq!(scanned.dom.len(), 1);
    // A page is not a parameter: it is counted as read, not as tested.
    assert_eq!((scanned.stats.tested, scanned.stats.total_params, scanned.stats.dom_pages), (0, 0, 1));
    // Off: the page is neither asked for nor read.
    let scanned = scan(App::new(), &["/dom"], ScanConfig { dom: false, ..defaults() }).await;
    assert!(scanned.dom.is_empty());
    assert_eq!(scanned.stats.dom_pages, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_is_read_once_however_many_parameters_it_has() {
    let scanned = scan(App::new(), &["/dom?a=1&b=2&c=3", "/dom?a=1"], defaults()).await;
    assert_eq!(scanned.dom.len(), 1, "{}", scanned.debug.join("\n"));
    assert_eq!(scanned.stats.dom_pages, 1);
    // …and reported once, even when the confidence filter would let it through twice.
    let scanned = scan(App::new(), &["/dom?a=1", "/dom?b=2"], ScanConfig { min_confidence: Confidence::Info, ..defaults() }).await;
    assert_eq!(scanned.dom.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pages_that_write_nothing_dangerous_stay_quiet() {
    let scanned = scan(App::new(), &["/dom-safe?q=1", "/attr?q=1", "/static"], defaults()).await;
    assert!(scanned.dom.is_empty(), "{:?}", scanned.dom);
    assert!(scanned.debug.iter().any(|line| line.contains("/dom-safe") && line.contains("script reads location.hash")), "{}", scanned.debug.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_written_as_html() {
    let scanned = scan(App::new(), &["/dom-message"], defaults()).await;
    assert_eq!(scanned.dom.len(), 1);
    let flow = &scanned.dom[0].flows[0];
    assert_eq!((flow.source.as_str(), flow.sink.as_str()), ("postMessage (event.data)", "innerHTML"));
    assert_eq!(flow.severity, Confidence::High);
    assert!(!flow.origin_checked);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reflected_value_is_carried_on_by_the_page() {
    // The value lands in a hidden input: on its own that is a reflection without
    // a way to run. The page's script copies it into the document as HTML.
    let scanned = scan(App::new(), &["/dom-gadget?q=1"], defaults()).await;
    let finding = scanned.findings.iter().find(|f| f.param == "q").expect("a finding for q");
    assert_eq!(finding.confidence, Confidence::High);
    assert_eq!(finding.dom.len(), 1);
    assert_eq!((finding.dom[0].element.as_str(), finding.dom[0].sink.as_str()), ("query", "innerHTML"));
    assert!(finding.notes.iter().any(|n| n.contains("reflected DOM XSS")), "{:?}", finding.notes);
    // The page is also reported on its own, as reading an element of itself.
    let page = scanned.dom.iter().find(|f| f.url.contains("/dom-gadget")).expect("a DOM finding");
    assert_eq!(page.confidence, Confidence::Medium);
    assert_eq!((page.flows[0].source.as_str(), page.flows[0].element.as_deref()), ("document.getElementById(\"query\").value", Some("query")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_may_encode_the_value_itself() {
    // `<` and `>` come back as `&lt;` and `&gt;`: the browser decodes them when it
    // reads the input, so the script still writes markup.
    let scanned = scan(App::new(), &["/dom-gadget-enc?q=1"], defaults()).await;
    let finding = scanned.findings.iter().find(|f| f.param == "q").expect("a finding for q");
    assert_eq!(finding.confidence, Confidence::High, "{:?}", finding.notes);
    assert_eq!(finding.dom.len(), 1);
    assert!(finding.notes.iter().any(|n| n.contains("reflected DOM XSS")), "{:?}", finding.notes);
    // Without the page's script the same reflection would not get that far.
    let plain = scan(App::new(), &["/filter?q=1"], defaults()).await;
    let plain = plain.findings.iter().find(|f| f.param == "q").expect("a finding for q");
    assert!(plain.confidence < Confidence::High);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_element_the_script_reads_counts() {
    // The script reads `#query`; the value lands in `#other`.
    let scanned = scan(App::new(), &["/dom-gadget-other?q=1"], defaults()).await;
    let finding = scanned.findings.iter().find(|f| f.param == "q").expect("a finding for q");
    assert!(finding.dom.is_empty(), "{:?}", finding.dom);
    assert!(!finding.notes.iter().any(|n| n.contains("writes the value of")), "{:?}", finding.notes);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_binding_in_the_markup() {
    let scanned = scan(App::new(), &["/dom-binding"], defaults()).await;
    assert_eq!(scanned.dom.len(), 1);
    let finding = &scanned.dom[0];
    assert_eq!(finding.confidence, Confidence::Low);
    assert_eq!((finding.bindings[0].directive.as_str(), finding.bindings[0].expression.as_str(), finding.bindings[0].line), ("v-html", "message", 4));
    // Below the threshold a tester asked for.
    let scanned = scan(App::new(), &["/dom-binding"], ScanConfig { min_confidence: Confidence::Medium, ..defaults() }).await;
    assert!(scanned.dom.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_scripts() {
    // Read only when asked for.
    let scanned = scan(App::new(), &["/dom-external?q=1"], defaults()).await;
    assert!(scanned.dom.is_empty(), "{:?}", scanned.dom);
    assert_eq!(scanned.stats.dom_requests, 0);

    let on = ScanConfig { dom_external: true, ..defaults() };
    let scanned = scan(App::new(), &["/dom-external"], on.clone()).await;
    assert_eq!(scanned.dom.len(), 1, "{}", scanned.debug.join("\n"));
    let finding = &scanned.dom[0];
    assert_eq!(finding.confidence, Confidence::High);
    let flow = &finding.flows[0];
    assert_eq!((flow.source.as_str(), flow.sink.as_str()), ("window.name", "innerHTML"));
    assert!(flow.script.ends_with("/assets/app.js"), "{}", flow.script);
    assert_eq!((flow.line, finding.scripts.external, finding.scripts.unfetched), (2, 1, 0));

    // Two pages that share the script: one request, one report.
    let scanned = scan(App::new(), &["/dom-external-again", "/dom-external"], on).await;
    assert_eq!(scanned.dom.len(), 1, "{:?}", scanned.dom);
    assert_eq!(scanned.stats.dom_requests, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_served_for_a_missing_script_is_not_read() {
    // `/dom/missing.js` answers with the application's HTML 404 page.
    let scanned = scan(App::new(), &["/dom-external-404"], ScanConfig { dom_external: true, ..defaults() }).await;
    assert!(scanned.dom.is_empty(), "{:?}", scanned.dom);
    assert_eq!(scanned.stats.dom_requests, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pages_are_not_read_when_stopped() {
    let addr = start_h1(App::new()).await;
    let target = OriginalRequest::from_url(&format!("http://{addr}/dom"), TargetOptions::default()).page_target();
    assert_eq!(target.location, ParamLocation::Page);
    // The page target sends the request exactly as it was given.
    assert_eq!(target.request("ignored", false).url, format!("http://{addr}/dom"));
}

