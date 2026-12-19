//! Whole scans against the local servers, on each protocol version.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use reflector::classify::Confidence;
use reflector::context::ContextKind;
use reflector::encoding::PayloadEncoding;
use reflector::http::{EngineConfig, Http3Mode};
use reflector::model::Finding;
use reflector::probe::{CharStatus, Where};
use reflector::ratelimit::RateLimiter;
use reflector::scanner::{run_scan, Counters, Event, Outcome, ScanConfig, StopSignal, CRLF_NOTE};
use reflector::target::{build_targets, ParamTarget};
use reflector::waf::WafVerdict;
use tokio::sync::mpsc;

struct Scanned {
    findings: Vec<Finding>,
    waf: Vec<(String, WafVerdict)>,
    debug: Vec<String>,
    outcome: Outcome,
}

async fn scan(targets: Vec<ParamTarget>, scan_cfg: ScanConfig, engine_cfg: EngineConfig, limiter: Arc<RateLimiter>, stop: Option<Arc<StopSignal>>) -> Scanned {
    let engine = reflector::http::Engine::new(engine_cfg, limiter).expect("engine");
    let (tx, mut rx) = mpsc::channel(4096);
    let collector = tokio::spawn(async move {
        let (mut findings, mut waf, mut debug) = (Vec::new(), Vec::new(), Vec::new());
        while let Some(event) = rx.recv().await {
            match event {
                Event::Finding(finding) => findings.push(*finding),
                Event::Waf { origin, verdict } => waf.push((origin, verdict)),
                Event::Debug(line) => debug.push(line),
                Event::Dom(_) => {}
            }
        }
        (findings, waf, debug)
    });
    let stop = stop.unwrap_or_default();
    let counters = Arc::new(Counters::default());
    let outcome = run_scan(&targets, scan_cfg, Arc::new(engine), tx, counters, stop).await;
    let (findings, waf, debug) = collector.await.expect("collector");
    Scanned { findings, waf, debug, outcome }
}

/// Scans `paths` under `base` with verbose diagnostics switched on.
async fn scan_paths(base: &str, paths: &[&str], scan_cfg: ScanConfig, engine_cfg: EngineConfig) -> Scanned {
    let targets = paths.iter().flat_map(|path| build_targets(&format!("{base}{path}"))).collect();
    scan(targets, ScanConfig { verbose: true, ..scan_cfg }, engine_cfg, Arc::new(RateLimiter::new(0.0)), None).await
}

fn at<'a>(scanned: &'a Scanned, path: &str) -> &'a Finding {
    scanned.findings.iter().find(|f| f.url.contains(&format!("{path}?"))).unwrap_or_else(|| {
        let seen: Vec<&str> = scanned.findings.iter().map(|f| f.url.as_str()).collect();
        panic!("no finding for {path}; findings: {seen:?}\n{}", scanned.debug.join("\n"))
    })
}

fn kind(finding: &Finding) -> ContextKind {
    finding.reflections[0].context.as_ref().expect("a context").kind
}

fn site_at(finding: &Finding, where_: Where) -> &reflector::probe::Site {
    finding.reflections.iter().find(|s| s.where_ == where_).unwrap_or_else(|| panic!("no {where_:?} site in {:?}", finding.reflections))
}

/// Every route of the test application, scanned once per protocol.
async fn assert_full_scan(label: &'static str, base: &str, mode: Http3Mode) {
    let routes = ["/attr?q=1", "/js?name=1", "/json?cb=1", "/xml?id=1", "/filter?q=1", "/hdr?q=1", "/redir?to=1", "/big?q=1", "/gzip?q=1", "/latin1?q=1", "/static?q=1", "/sticky?q=1"];
    let scanned = scan_paths(base, &routes, quiet(), engine_config(mode)).await;

    let stats = &scanned.outcome.stats;
    assert_eq!((stats.tested, stats.dynamic, stats.not_dynamic, stats.errors, stats.probe_errors), (12, 11, 1, 0, 0), "{label}: {stats:?}\n{}", scanned.debug.iter().filter(|l| l.contains("failed")).cloned().collect::<Vec<_>>().join("\n"));
    assert_eq!(scanned.findings.len(), 11, "{label}: {} findings", scanned.findings.len());
    assert_eq!(scanned.outcome.origins, 1, "{label}");
    assert!(!scanned.outcome.interrupted, "{label}");
    for finding in &scanned.findings {
        assert_eq!(finding.http_version, label, "{label}: {}", finding.url);
        assert_eq!(finding.param_location, "query", "{label}");
        assert!(finding.waf.is_none(), "{label}: nothing blocks this origin");
    }

    // ── Raw reflection in an attribute ─────────────────────────────────────
    let attr = at(&scanned, "/attr");
    assert_eq!((attr.confidence, attr.param.as_str(), attr.status), (Confidence::High, "q", 200), "{label}");
    assert_eq!(attr.line_number, 4, "{label}");
    assert_eq!(attr.content_type.as_deref(), Some("text/html; charset=utf-8"), "{label}");
    assert_eq!(attr.reflections.len(), 1, "{label}");
    let site = site_at(attr, Where::Body);
    assert_eq!((site.line, site.col), (4, 16), "{label}");
    let context = site.context.as_ref().expect("context");
    assert_eq!((context.kind, context.tag.as_deref(), context.attr.as_deref()), (ContextKind::AttrDouble, Some("input"), Some("value")), "{label}");
    for c in ['<', '>', '"', '\'', '`', '(', ')', '{', '}', ';', '/', '=', '&', ' '] {
        assert_eq!(attr.char_status.get(&c), Some(&CharStatus::Unfiltered), "{label}: {c:?}");
    }
    assert!(attr.unfiltered_chars.contains(&'<') && attr.unfiltered_chars.contains(&'>'), "{label}");
    assert!(attr.transforms.is_empty() && attr.bypasses.is_empty() && attr.notes.is_empty(), "{label}");

    // ── JavaScript string ──────────────────────────────────────────────────
    let js = at(&scanned, "/js");
    assert_eq!(js.confidence, Confidence::High, "{label}");
    assert_eq!(kind(js), ContextKind::JsStringDq, "{label}");
    assert_eq!(js.reflections[0].context.as_ref().unwrap().tag.as_deref(), Some("script"), "{label}");
    assert_eq!(js.line_number, 3, "{label}");

    // ── JSON: the quotes are escaped, the angle brackets are not ───────────
    let json = at(&scanned, "/json");
    assert_eq!(kind(json), ContextKind::JsonString, "{label}");
    assert!(json.content_type.as_deref().unwrap_or("").starts_with("application/json"), "{label}");
    assert_eq!(json.char_status.get(&'<'), Some(&CharStatus::Unfiltered), "{label}");
    assert_eq!(json.transforms.get(&'"'), Some(&"\\\"".to_string()), "{label}");
    assert_eq!(json.transforms.get(&'\\'), Some(&"\\\\".to_string()), "{label}");
    assert_eq!(json.transforms.get(&'\n'), Some(&"\\n".to_string()), "{label}");
    assert!(!json.unfiltered_chars.contains(&'"') && json.unfiltered_chars.contains(&'<'), "{label}");

    // ── XML attribute ──────────────────────────────────────────────────────
    let xml = at(&scanned, "/xml");
    assert_eq!(kind(xml), ContextKind::AttrDouble, "{label}");
    let context = &xml.reflections[0].context.as_ref().unwrap();
    assert_eq!((context.tag.as_deref(), context.attr.as_deref()), (Some("root"), Some("id")), "{label}");
    assert!(xml.content_type.as_deref().unwrap_or("").starts_with("application/xml"), "{label}");

    // ── HTML-escaped: still interesting, no longer high confidence ────────
    let filter = at(&scanned, "/filter");
    assert_eq!(filter.confidence, Confidence::Low, "{label}");
    assert_eq!(filter.char_status.get(&'<'), Some(&CharStatus::HtmlEncoded), "{label}");
    assert_eq!(filter.transforms.get(&'<'), Some(&"&lt;".to_string()), "{label}");
    assert_eq!(filter.transforms.get(&'"'), Some(&"&quot;".to_string()), "{label}");
    assert!(filter.bypasses.is_empty(), "{label}: no encoding gets past escaping");

    // ── Reflection in a response header only ──────────────────────────────
    let hdr = at(&scanned, "/hdr");
    assert_eq!(hdr.line_number, 0, "{label}: no body line");
    assert_eq!(hdr.reflections.len(), 1, "{label}");
    assert_eq!(site_at(hdr, Where::Header).header.as_deref(), Some("x-echo"), "{label}");
    assert!(hdr.unfiltered_chars.contains(&'<'), "{label}");

    // ── Redirect: the value travels in `Location` and lands in a page ─────
    let redir = at(&scanned, "/redir");
    assert_eq!(redir.reflections.len(), 2, "{label}: {:?}", redir.reflections);
    assert_eq!(site_at(redir, Where::Header).header.as_deref(), Some("location"), "{label}");
    assert_eq!(kind(redir), ContextKind::AttrDouble, "{label}");
    assert!(redir.final_url.contains("/attr?q="), "{label}: {}", redir.final_url);

    // ── Far down a large page ─────────────────────────────────────────────
    let big = at(&scanned, "/big");
    assert_eq!(big.confidence, Confidence::High, "{label}");
    assert!(big.line_number > 30_000, "{label}: line {}", big.line_number);

    // ── Compressed and legacy-encoded bodies ──────────────────────────────
    for route in ["/gzip", "/latin1"] {
        let finding = at(&scanned, route);
        assert_eq!(finding.confidence, Confidence::High, "{label} {route}");
        assert_eq!(kind(finding), ContextKind::AttrDouble, "{label} {route}");
    }
    assert_eq!(at(&scanned, "/latin1").content_type.as_deref(), Some("text/html; charset=iso-8859-1"), "{label}");

    // ── A stale cookie echoing an earlier marker is not a reflection site ─
    // Each probe sets `sid` to its own value and carries the previous one, so
    // the page always shows the *last* probe's marker next to the live one.
    let sticky = at(&scanned, "/sticky");
    let body_sites: Vec<usize> = sticky.reflections.iter().filter(|s| s.where_ == Where::Body).map(|s| s.line).collect();
    // The live value is what is found. Line 5 only ever shows up for a request that
    // had to be replayed (HTTP/3 resets a stream now and then), because the replay
    // carries the cookie the first attempt set: its own value.
    assert_eq!(body_sites[0], 4, "{label}: the live value comes first: {body_sites:?}");
    assert!(body_sites.iter().all(|line| [4, 5].contains(line)), "{label}: {body_sites:?}");
    assert_eq!(site_at(sticky, Where::Header).header.as_deref(), Some("set-cookie"), "{label}: the value also comes back in the cookie it sets");
    assert!(sticky.reflections.len() <= 3, "{label}: {:?}", sticky.reflections);
    assert!(sticky.unfiltered_chars.contains(&'<'), "{label}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_whole_scan_over_http1() {
    let addr = start_h1(App::new()).await;
    assert_full_scan("HTTP/1.1", &http(addr), Http3Mode::Off).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_whole_scan_over_http2() {
    let addr = start_tls(App::new(), &self_signed(), &[b"h2", b"http/1.1"]).await;
    assert_full_scan("HTTP/2", &https(addr), Http3Mode::Off).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_whole_scan_over_http3() {
    let port = start_h3(App::new(), &self_signed()).await;
    assert_full_scan("HTTP/3", &format!("https://127.0.0.1:{port}"), Http3Mode::Only).await;
}

// ── Filters and bypasses ────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn characters_that_pass_in_another_encoding_are_reported_as_bypasses() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let scanned = scan_paths(&http(addr), &["/double?q=1", "/lowerhex?q=1"], quiet(), engine_config(Http3Mode::Off)).await;

    // The application filters after one decoding step and then decodes again.
    let double = at(&scanned, "/double");
    assert_eq!(double.char_status.get(&'<'), Some(&CharStatus::Stripped), "in its standard form");
    assert_eq!(double.bypasses, ["double"]);
    assert_eq!(double.char_encoding.get(&'<'), Some(&PayloadEncoding::Double));
    assert!(double.unfiltered_chars.contains(&'<') && double.confidence == Confidence::High);
    assert!(!double.transforms.contains_key(&'<'), "a bypassed character is no longer listed as transformed");

    // The filter looks for the upper-case escape in the raw request only.
    let lowerhex = at(&scanned, "/lowerhex");
    assert_eq!(lowerhex.char_status.get(&'<'), Some(&CharStatus::Stripped));
    assert_eq!(lowerhex.bypasses, ["lowerhex"]);
    assert_eq!(lowerhex.char_encoding.get(&'<'), Some(&PayloadEncoding::LowerHex));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bypasses_can_be_switched_off_or_narrowed_down() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let base = http(addr);

    let none = scan_paths(&base, &["/lowerhex?q=1"], ScanConfig { encodings: Vec::new(), ..quiet() }, engine_config(Http3Mode::Off)).await;
    let finding = at(&none, "/lowerhex");
    assert!(finding.bypasses.is_empty() && finding.char_encoding.is_empty());
    assert_eq!(none.outcome.stats.encoding_requests, 0);

    // Only encodings that cannot work here are allowed.
    let narrowed = scan_paths(&base, &["/lowerhex?q=1"], ScanConfig { encodings: vec![reflector::encoding::PayloadEncoding::Overlong], ..quiet() }, engine_config(Http3Mode::Off)).await;
    assert!(at(&narrowed, "/lowerhex").bypasses.is_empty());
}

// ── WAF fingerprinting ──────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_known_waf_is_named_once_per_origin() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let scanned = scan_paths(&http(addr), &["/waf-cf?q=1", "/attr?q=1"], quiet(), engine_config(Http3Mode::Off)).await;

    assert_eq!(scanned.findings.len(), 2, "both parameters are reported");
    assert_eq!(scanned.waf.len(), 1, "fingerprinted once for the origin");
    let verdict = &scanned.waf[0].1;
    assert_eq!(verdict.name, Some("CloudFlare Web Application Firewall (CloudFlare)"));
    assert_eq!((verdict.benign_status, verdict.attack_status), (Some(200), Some(403)));
    for finding in &scanned.findings {
        assert_eq!(finding.waf.as_deref(), Some("CloudFlare Web Application Firewall (CloudFlare)"));
    }
    // It stops at the first attack string that identifies the product.
    let attacks = app.requests().into_iter().filter(|r| r.target.contains("reflector_waf_check=")).count();
    assert_eq!(attacks, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_filter_is_reported_as_such() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let scanned = scan_paths(&http(addr), &["/waf-generic?q=1"], quiet(), engine_config(Http3Mode::Off)).await;

    assert_eq!(scanned.waf.len(), 1);
    let verdict = &scanned.waf[0].1;
    assert!(verdict.name.is_none(), "no product may be named on a bare 403: {:?}", verdict.name);
    assert!(verdict.generic.is_some(), "{verdict:?}");
    let waf = at(&scanned, "/waf-generic").waf.as_deref().expect("a waf field");
    assert!(waf.starts_with("Unknown WAF/filter"), "{waf}");
    assert_eq!(waf, verdict.summary().as_deref().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waf_fingerprinting_can_be_skipped() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let scanned = scan_paths(&http(addr), &["/waf-cf?q=1"], ScanConfig { waf: false, ..quiet() }, engine_config(Http3Mode::Off)).await;

    assert_eq!(scanned.findings.len(), 1);
    assert!(scanned.waf.is_empty());
    assert!(scanned.findings[0].waf.is_none());
    assert!(!app.requests().iter().any(|r| r.target.contains("reflector_waf_check")), "no attack strings are sent");
}

// ── Proof of concept ────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_poc_is_built_for_the_context_and_verified_on_the_server() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let scanned = scan_paths(&http(addr), &["/attr?q=1", "/js?name=1", "/json?cb=1"], ScanConfig { poc: true, ..quiet() }, engine_config(Http3Mode::Off)).await;

    let attr = at(&scanned, "/attr").poc.as_ref().expect("PoC for the attribute");
    assert_eq!(attr.payload, "\"><svg onload=alert(1)>");
    assert!(attr.reflected, "the server returned the payload untouched");
    // The payload is the whole value: the request is what an exploit would look like.
    assert!(attr.url.ends_with("/attr?q=%22%3E%3Csvg%20onload%3Dalert%281%29%3E"), "{}", attr.url);
    assert!(attr.curl.starts_with(&format!("curl -sk --http1.1 '{}'", attr.url)), "{}", attr.curl);
    assert!(app.requests().iter().any(|r| r.target.ends_with("q=%22%3E%3Csvg%20onload%3Dalert%281%29%3E")), "the PoC request reached the server");

    let js = at(&scanned, "/js").poc.as_ref().expect("PoC for the script");
    assert_eq!(js.payload, "\"-alert(1)-\"");
    assert!(js.reflected && js.url.ends_with("/js?name=%22-alert%281%29-%22"), "{}", js.url);

    // JSON escapes the quote, so no JavaScript breakout is possible there.
    assert!(at(&scanned, "/json").poc.is_none());
    assert_eq!(scanned.outcome.stats.pocs, 2);
    assert!(scanned.outcome.stats.poc_requests <= 4 * 3);
}

// ── CRLF injection ──────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_break_that_breaks_a_header_is_flagged() {
    let addr = start_raw_header_echo().await;
    let scanned = scan_paths(&http(addr), &["/?q=1"], quiet(), engine_config(Http3Mode::Off)).await;

    let finding = at(&scanned, "/");
    assert_eq!(finding.reflections.len(), 2, "header and body: {:?}", finding.reflections);
    assert_eq!(site_at(finding, Where::Header).header.as_deref(), Some("x-echo"));
    assert_eq!(finding.char_status.get(&'\n'), Some(&CharStatus::InvalidResponse));
    assert_eq!(finding.notes, [CRLF_NOTE.to_string()]);
    assert!(finding.confidence >= Confidence::Medium);
}

// ── Thresholds, filters, limits ─────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_confidence_threshold_decides_what_is_reported() {
    let app = App::new();
    let addr = start_h1(app).await;
    let base = http(addr);
    let routes = ["/attr?q=1", "/filter?q=1"];

    let scanned = scan_paths(&base, &routes, ScanConfig { min_confidence: Confidence::Medium, ..quiet() }, engine_config(Http3Mode::Off)).await;
    assert_eq!(scanned.findings.len(), 1, "only the attribute reflection is medium or above");
    assert_eq!(scanned.outcome.stats.below_threshold, 1);

    let scanned = scan_paths(&base, &routes, ScanConfig { min_confidence: Confidence::Info, ..quiet() }, engine_config(Http3Mode::Off)).await;
    assert_eq!(scanned.findings.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parameters_can_be_skipped_or_selected_by_name() {
    let app = App::new();
    let addr = start_h1(app).await;
    let urls = [format!("{}/attr?q=1", http(addr)), format!("{}/js?name=1", http(addr)), format!("{}/xml?id=1", http(addr))];
    let targets = || urls.iter().flat_map(|u| build_targets(u)).collect::<Vec<_>>();
    let params = |scanned: &Scanned| {
        let mut names: Vec<String> = scanned.findings.iter().map(|f| f.param.clone()).collect();
        names.sort_unstable();
        names
    };

    let mut cfg = quiet();
    cfg.skip_params.extend(["name".to_string(), "id".to_string()]);
    let scanned = scan(targets(), cfg, engine_config(Http3Mode::Off), Arc::new(RateLimiter::new(0.0)), None).await;
    assert_eq!(scanned.outcome.stats.total_params, 1);
    assert_eq!(params(&scanned), ["q"]);

    let cfg = ScanConfig { only_params: Some(["id".to_string()].into_iter().collect()), ..quiet() };
    let scanned = scan(targets(), cfg, engine_config(Http3Mode::Off), Arc::new(RateLimiter::new(0.0)), None).await;
    assert_eq!(scanned.outcome.stats.total_params, 1);
    assert_eq!(params(&scanned), ["id"]);

    let scanned = scan(targets(), quiet(), engine_config(Http3Mode::Off), Arc::new(RateLimiter::new(0.0)), None).await;
    assert_eq!(params(&scanned), ["id", "name", "q"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_headers_and_a_fixed_agent_reach_the_server() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let cfg = ScanConfig {
        extra_headers: vec![("x-api-key".to_string(), "s3cret".to_string()), ("accept".to_string(), "application/json".to_string())],
        user_agent: Some("reflector-integration-test".to_string()),
        ..quiet()
    };
    scan_paths(&http(addr), &["/attr?q=1"], cfg, engine_config(Http3Mode::Off)).await;

    let requests = app.requests();
    assert!(requests.len() > 5);
    for request in &requests {
        assert!(request.headers.contains(&("x-api-key".to_string(), "s3cret".to_string())), "{:?}", request.headers);
        assert!(request.headers.contains(&("user-agent".to_string(), "reflector-integration-test".to_string())), "{:?}", request.headers);
        assert!(request.headers.contains(&("accept".to_string(), "application/json".to_string())), "{:?}", request.headers);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_probe_carries_its_own_marker() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    scan_paths(&http(addr), &["/attr?q=1"], ScanConfig { waf: false, ..quiet() }, engine_config(Http3Mode::Off)).await;

    // A shared marker would let one response pass for another (caches, cookies).
    let mut markers: Vec<String> = Vec::new();
    for request in app.requests() {
        let marker = param(request.target.split_once('?').map_or("", |(_, q)| q), "q").unwrap_or_default().chars().filter(char::is_ascii_digit).collect::<String>();
        assert!(marker.len() >= 9, "{:?} carries no marker", request.target);
        markers.push(marker);
    }
    markers.sort();
    let unique = markers.len();
    markers.dedup();
    assert_eq!(markers.len(), unique, "every request used a different marker");
}

// ── Rate limiting and stopping ──────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rate_limit_is_honoured() {
    let app = App::new();
    let addr = start_h1(app).await;
    // Static pages cost exactly one request each, so the count is predictable.
    let routes: Vec<String> = (0..40).map(|i| format!("{}/static?p{i}=1", http(addr))).collect();
    let targets = routes.iter().flat_map(|u| build_targets(u)).collect();

    let started = Instant::now();
    let scanned = scan(targets, quiet(), engine_config(Http3Mode::Off), Arc::new(RateLimiter::new(20.0)), None).await;
    let elapsed = started.elapsed();
    assert_eq!(scanned.outcome.stats.not_dynamic, 40);
    assert_eq!(scanned.outcome.http.requests, 40);
    // The bucket starts full (a burst of 20); the other 20 go out at 20 per second.
    assert!(elapsed >= Duration::from_millis(900), "40 requests at 20/s took {elapsed:?}");
    assert!(elapsed < Duration::from_secs(6), "40 requests at 20/s took {elapsed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_scan_returns_promptly_and_keeps_what_was_found() {
    let app = App::new();
    let addr = start_h1(app).await;
    // Two parameters whose every request takes two seconds keep two workers
    // busy; the others work through the fast ones until the interrupt.
    let mut routes: Vec<String> = ["/slow?a=1", "/slow?b=1"].iter().map(|path| format!("{}{path}", http(addr))).collect();
    routes.extend(std::iter::repeat_n(format!("{}/attr?q=1", http(addr)), 400));
    let targets = routes.iter().flat_map(|u| build_targets(u)).collect();

    let stop = Arc::new(StopSignal::default());
    let signal = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        signal.stop();
    });
    let started = Instant::now();
    let scanned = scan(targets, ScanConfig { concurrency: 4, ..quiet() }, engine_config(Http3Mode::Off), Arc::new(RateLimiter::new(0.0)), Some(stop)).await;

    assert!(scanned.outcome.interrupted);
    assert!(scanned.outcome.stats.tested < 402, "{} parameters were tested after the stop", scanned.outcome.stats.tested);
    assert!(started.elapsed() < Duration::from_secs(3), "an interrupted scan must not wait for the slow requests: took {:?}", started.elapsed());
    // Findings finished before the interrupt are still delivered, without a WAF check.
    // Identical parameters de-duplicate into one finding.
    assert_eq!(scanned.outcome.stats.findings, 1, "{:?}", scanned.outcome.stats);
    assert_eq!(scanned.findings.len(), 1);
    assert!(scanned.waf.is_empty(), "no WAF fingerprinting after an interrupt");
    assert!(scanned.findings.iter().all(|f| f.waf.is_none()));
}
