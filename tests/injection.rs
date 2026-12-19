//! Values outside the query string: request bodies, cookies, headers and the URL
//! path, given either as saved requests or on the command line.

mod common;

use std::sync::Arc;

use common::*;
use reflector::context::ContextKind;
use reflector::encoding::PayloadEncoding;
use reflector::classify::Confidence;
use reflector::http::{EngineConfig, Http3Mode};
use reflector::model::Finding;
use reflector::probe::CharStatus;
use reflector::ratelimit::RateLimiter;
use reflector::scanner::{run_scan, Counters, Event, Outcome, ScanConfig, StopSignal};
use reflector::target::{parse_raw_request, ParamLocation, ParamTarget, TargetOptions};
use reflector::waf::WafVerdict;

struct Scanned {
    findings: Vec<Finding>,
    debug: Vec<String>,
    outcome: Outcome,
}

async fn scan(targets: Vec<ParamTarget>, scan_cfg: ScanConfig, engine_cfg: EngineConfig) -> Scanned {
    let engine = Arc::new(reflector::http::Engine::new(engine_cfg, Arc::new(RateLimiter::new(0.0))).expect("engine"));
    let (tx, mut rx) = tokio::sync::mpsc::channel(4096);
    let collector = tokio::spawn(async move {
        let (mut findings, mut debug, mut waf) = (Vec::new(), Vec::new(), Vec::<(String, WafVerdict)>::new());
        while let Some(event) = rx.recv().await {
            match event {
                Event::Finding(finding) => findings.push(*finding),
                Event::Waf { origin, verdict } => waf.push((origin, verdict)),
                Event::Debug(line) => debug.push(line),
                Event::Dom(_) => {}
            }
        }
        let _ = waf;
        (findings, debug)
    });
    let outcome = run_scan(&targets, scan_cfg, engine, tx, Arc::new(Counters::default()), Arc::new(StopSignal::default())).await;
    let (findings, debug) = collector.await.expect("collector");
    Scanned { findings, debug, outcome }
}

fn at<'a>(scanned: &'a Scanned, name: &str, location: ParamLocation) -> &'a Finding {
    scanned.findings.iter().find(|f| f.param == name && f.param_location == location.label()).unwrap_or_else(|| {
        let seen: Vec<String> = scanned.findings.iter().map(|f| format!("{} in {}", f.param, f.param_location)).collect();
        panic!("no finding for {name:?} in {location:?}; findings: {seen:?}; {:?}\n{}", scanned.outcome.stats, scanned.debug.join("\n"))
    })
}

/// A saved request for the server at `base`, which already carries the scheme.
fn saved(base: &str, lines: &[&str], body: &str, options: TargetOptions) -> Vec<ParamTarget> {
    let authority = base.split_once("://").expect("absolute base").1;
    let head = lines.iter().map(|line| line.replace("{host}", authority)).collect::<Vec<_>>().join("\n");
    let text = format!("{head}\n\n{body}");
    let raw = parse_raw_request(&text).expect("valid saved request");
    let scheme = base.split_once("://").expect("absolute base").0;
    let request = reflector::target::OriginalRequest::from_raw(&raw, scheme, options).expect("usable request");
    assert!(request.url.starts_with(base), "{} is not under {base}", request.url);
    request.targets()
}

async fn scan_saved(base: &str, lines: &[&str], body: &str, options: TargetOptions, cfg: ScanConfig, mode: Http3Mode) -> Scanned {
    scan(saved(base, lines, body, options), cfg, engine_config(mode)).await
}

const FORM: &[&str] = &["POST /search HTTP/1.1", "Host: {host}", "Content-Type: application/x-www-form-urlencoded"];
const JSON: &[&str] = &["POST /api HTTP/1.1", "Host: {host}", "Content-Type: application/json", "X-Token: s3cret", "User-Agent: SavedAgent/1.0"];

async fn one_origin_per_protocol() -> (Arc<App>, Vec<(&'static str, String, Http3Mode)>) {
    let id = self_signed();
    let app = App::new();
    let h1 = start_h1(app.clone()).await;
    let h2 = start_tls(app.clone(), &id, &[b"h2", b"http/1.1"]).await;
    let h3 = start_h3(app.clone(), &id).await;
    let origins = vec![("HTTP/1.1", http(h1), Http3Mode::Off), ("HTTP/2", https(h2), Http3Mode::Off), ("HTTP/3", format!("https://127.0.0.1:{h3}"), Http3Mode::Only)];
    (app, origins)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn form_fields_are_found_over_every_protocol() {
    for (label, base, mode) in one_origin_per_protocol().await.1 {
        let scanned = scan_saved(&base, FORM, "q=test&page=2", TargetOptions::default(), ScanConfig { verbose: true, ..quiet() }, mode).await;
        let finding = at(&scanned, "q", ParamLocation::Form);
        assert_eq!((finding.confidence, finding.http_version, finding.status), (Confidence::High, label, 200), "{label}");
        assert_eq!(finding.url, format!("{base}/search"), "{label}");
        assert_eq!(kind(finding), ContextKind::AttrDouble, "{label}");
        // `page` is sent along but not reflected.
        assert_eq!((scanned.outcome.stats.dynamic, scanned.outcome.stats.not_dynamic, scanned.outcome.stats.errors), (1, 1, 0), "{label}: {:?}", scanned.outcome.stats);
        let _ = finding;
    }
}

fn kind(finding: &Finding) -> ContextKind {
    finding.reflections[0].context.as_ref().expect("a context").kind
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn json_values_are_found_over_every_protocol() {
    for (label, base, mode) in one_origin_per_protocol().await.1 {
        let scanned = scan_saved(&base, JSON, r#"{"message":"hello","n":1,"list":["a"]}"#, TargetOptions::default(), quiet(), mode).await;
        let finding = at(&scanned, "message", ParamLocation::Json);
        assert_eq!((finding.confidence, finding.http_version), (Confidence::High, label), "{label}");
        assert_eq!(kind(finding), ContextKind::AttrDouble, "{label}");
        for c in ['<', '>', '"', '\''] {
            assert_eq!(finding.char_status.get(&c), Some(&CharStatus::Unfiltered), "{label}: {c:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn json_values_travel_json_escaped() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let base = http(addr);
    let scanned = scan_saved(&base, JSON, r#"{"message":"hello"}"#, TargetOptions::default(), quiet(), Http3Mode::Off).await;
    let finding = at(&scanned, "message", ParamLocation::Json);
    assert_eq!(finding.param_location, "json");

    // A quote is the one probe that needs escaping on the wire; every body stays JSON.
    let bodies: Vec<String> = app.requests().iter().map(|r| String::from_utf8_lossy(&r.body).into_owned()).collect();
    let quoted = bodies.iter().find(|b| b.contains(r#"\""#)).unwrap_or_else(|| panic!("no body with an escaped quote: {bodies:?}"));
    let value = serde_json::from_str::<serde_json::Value>(quoted).expect("still JSON").to_string();
    assert!(value.starts_with(r#"{"message":"hello"#) && value.contains("\"") && value.ends_with("}"), "{value}");
    // A line break reaches the application as a real character.
    assert!(bodies.iter().any(|b| b.contains(r"\n")), "{bodies:?}");
    assert!(finding.unfiltered_chars.contains(&'\n'));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_json_unicode_escape_bypasses_a_filter_on_the_raw_body() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let base = http(addr);
    let lines = ["POST /api/json-waf HTTP/1.1", "Host: {host}", "Content-Type: application/json"];
    let scanned = scan_saved(&base, &lines, r#"{"message":"hello"}"#, TargetOptions::default(), quiet(), Http3Mode::Off).await;
    let finding = at(&scanned, "message", ParamLocation::Json);

    // The filter sees `<` in the raw body; the same character written `\u003c` passes.
    assert_eq!(finding.char_status.get(&'<'), Some(&CharStatus::Blocked), "in its standard form");
    assert_eq!(finding.bypasses, ["json-unicode"]);
    assert_eq!(finding.char_encoding.get(&'<'), Some(&PayloadEncoding::JsonUnicode));
    assert!(finding.unfiltered_chars.contains(&'<'));
    assert!(app.requests().iter().any(|r| r.target.starts_with("/api/json-waf") && String::from_utf8_lossy(&r.body).contains(r"\u003c")));

    // With the bypass stage switched off, the block is all there is to report.
    let scanned = scan_saved(&base, &lines, r#"{"message":"hello"}"#, TargetOptions::default(), ScanConfig { encodings: Vec::new(), ..quiet() }, Http3Mode::Off).await;
    let finding = at(&scanned, "message", ParamLocation::Json);
    assert!(finding.bypasses.is_empty() && !finding.unfiltered_chars.contains(&'<'));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cookies_are_tested_when_asked_for() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let base = http(addr);
    let lines = ["GET /echo-cookie HTTP/1.1", "Host: {host}", "Cookie: theme=light; other=1"];

    // Without the flag a request without a query has nothing to test.
    let raw = parse_raw_request(&format!("{}\n\n", lines.iter().map(|l| l.replace("{host}", base.split_once("://").unwrap().1)).collect::<Vec<_>>().join("\n"))).unwrap();
    assert!(reflector::target::OriginalRequest::from_raw(&raw, "http", TargetOptions::default()).unwrap().targets().is_empty());

    let scanned = scan_saved(&base, &lines, "", TargetOptions { cookies: true, ..TargetOptions::default() }, ScanConfig { waf: false, verbose: true, ..quiet() }, Http3Mode::Off).await;
    let finding = at(&scanned, "theme", ParamLocation::Cookie);
    assert_eq!((finding.confidence, finding.param_location), (Confidence::High, "cookie"));
    assert_eq!(finding.url, format!("{base}/echo-cookie"));
    // A legal cookie character travels raw; one the syntax asks to be encoded comes
    // back encoded here (the application does not decode cookies), and its raw form
    // is the bypass that gets it through.
    assert_eq!(finding.char_status.get(&'<'), Some(&CharStatus::Unfiltered));
    assert_eq!(finding.char_encoding.get(&'"'), Some(&PayloadEncoding::Raw));
    assert_eq!(finding.bypasses, ["raw"]);
    assert!(finding.unfiltered_chars.contains(&'<') && finding.unfiltered_chars.contains(&'"'));
    // The other cookie is untouched, the tested one carries the probe, and no line
    // break is ever attempted (it cannot be sent in a header).
    let cookies: Vec<String> = app.requests().iter().filter_map(|r| r.header("cookie")).collect();
    assert!(cookies.iter().any(|c| c.starts_with("theme=light") && c.ends_with("; other=1")), "{cookies:?}");
    assert!(!finding.char_status.contains_key(&'\n'));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headers_are_tested_when_asked_for() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let base = http(addr);
    let lines = ["GET /echo-agent HTTP/1.1", "Host: {host}"];
    let options = TargetOptions { headers: vec!["User-Agent".to_string()], ..TargetOptions::default() };
    let scanned = scan_saved(&base, &lines, "", options, ScanConfig { waf: false, ..quiet() }, Http3Mode::Off).await;
    let finding = at(&scanned, "user-agent", ParamLocation::Header);
    assert_eq!((finding.confidence, finding.param_location), (Confidence::High, "header"));
    assert_eq!(kind(finding), ContextKind::AttrDouble);
    assert!(!finding.char_status.contains_key(&'\n'));
    // The probe is the agent of the request itself, not the scanner's own.
    // Every probe is nine digits, a character and nine digits.
    let agents: Vec<String> = app.requests().iter().filter_map(|r| r.header("user-agent")).collect();
    assert!(agents.len() > 10, "{agents:?}");
    for agent in &agents {
        let digits = agent.chars().filter(char::is_ascii_digit).count();
        let non_digits: Vec<char> = agent.chars().filter(|c| !c.is_ascii_digit()).collect();
        // The baseline carries the marker alone; every probe adds one character.
        assert!((digits, non_digits.len()) == (9, 0) || (digits, non_digits.len()) == (18, 1), "{agent:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_url_path_is_tested_when_asked_for() {
    let app = App::new();
    let id = self_signed();
    let h3 = start_h3(app.clone(), &id).await;
    let base = format!("https://127.0.0.1:{h3}");
    let request = reflector::target::OriginalRequest::from_url(&format!("{base}/missing/page"), TargetOptions { path: true, ..TargetOptions::default() });
    let targets = request.targets();
    assert_eq!((targets.len(), targets[0].name.as_str(), targets[0].location), (1, "page", ParamLocation::Path));
    let scanned = scan(targets, quiet(), engine_config(Http3Mode::Only)).await;

    let finding = at(&scanned, "page", ParamLocation::Path);
    assert_eq!((finding.confidence, finding.status, finding.http_version), (Confidence::High, 404, "HTTP/3"));
    assert_eq!(kind(finding), ContextKind::HtmlText);
    assert_eq!(finding.url, format!("{base}/missing/page"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saved_request_keeps_its_headers_unless_told_otherwise() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let base = http(addr);
    let target = saved(&base, JSON, r#"{"message":"hello"}"#, TargetOptions::default());
    scan(target.clone(), quiet(), engine_config(Http3Mode::Off)).await;
    let requests = app.requests();
    assert!(requests.len() > 10);
    assert!(requests.iter().all(|r| r.header("x-token").as_deref() == Some("s3cret")), "the saved headers are resent");
    assert!(app.agent_of_every_request("SavedAgent/1.0"), "a saved agent is kept");

    // An agent chosen on the command line wins.
    let before = app.requests().len();
    scan(target, ScanConfig { user_agent: Some("Chosen/2.0".to_string()), ..quiet() }, engine_config(Http3Mode::Off)).await;
    assert!(app.requests()[before..].iter().all(|r| r.header("user-agent").as_deref() == Some("Chosen/2.0")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_poc_for_a_body_value_is_a_complete_command() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let base = http(addr);
    let scanned = scan_saved(&base, FORM, "q=test", TargetOptions::default(), ScanConfig { poc: true, ..quiet() }, Http3Mode::Off).await;
    let poc = at(&scanned, "q", ParamLocation::Form).poc.as_ref().expect("a PoC");
    assert_eq!(poc.payload, "\"><svg onload=alert(1)>");
    assert!(poc.url.ends_with("/search"), "{}", poc.url);
    // Spoken with the protocol the scan used, so curl reproduces what was seen.
    assert!(poc.curl.starts_with(&format!("curl -sk --http1.1 -X POST '{base}/search' -H '")), "{}", poc.curl);
    assert!(poc.curl.contains("-H 'content-type: application/x-www-form-urlencoded'"), "{}", poc.curl);
    assert!(poc.curl.ends_with("--data-raw 'q=%22%3E%3Csvg%20onload%3Dalert%281%29%3E'"), "{}", poc.curl);
    assert!(app.requests().iter().any(|r| r.body == b"q=%22%3E%3Csvg%20onload%3Dalert%281%29%3E"), "the PoC replaced the value");
}
