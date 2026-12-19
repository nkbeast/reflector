//! Regression tests for the audit before the 1.0.1 release: redirects and what a
//! request keeps across them, answers a scan has to tell apart, and the
//! reflected-DOM cross-reference.

mod common;

use std::sync::Arc;

use common::*;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use reflector::classify::Confidence;
use reflector::http::{Engine, ErrorKind, Fetched, Http3Mode, Proto, RequestSpec};
use reflector::model::Finding;
use reflector::probe::CharStatus;
use reflector::scanner::{run_scan, Counters, Event, ScanConfig, ScanStats, StopSignal};
use reflector::target::{OriginalRequest, ParamTarget, TargetOptions};
use tokio::sync::mpsc;

const SECRETS: &[(&str, &str)] = &[("authorization", "Bearer SECRET-TOKEN"), ("cookie", "sid=SECRET-SESSION"), ("x-api-key", "s3cret-token"), ("accept-language", "fr"), ("accept", "text/html")];

async fn send(engine: &Engine, method: Method, url: &str, headers: &[(&str, &str)], body: Option<&str>) -> Result<Fetched, reflector::http::FetchError> {
    let mut spec = RequestSpec { method, url: url.to_string(), headers: HeaderMap::new(), body: body.map(|body| bytes::Bytes::from(body.to_string())), retries: Some(0) };
    for (name, value) in headers {
        spec.headers.insert(HeaderName::from_bytes(name.as_bytes()).expect("header name"), HeaderValue::from_str(value).expect("header value"));
    }
    engine.fetch(&spec).await
}

/// What the `/sink` page says arrived: `METHOD auth=… cookie=… key=… lang=… body=…`.
fn arrived(fetched: &Fetched) -> String {
    let body = fetched.body.trim_start_matches("<!doctype html>\n<html>\n<body>\n<p>").trim_end_matches("</p>\n</body>\n</html>\n");
    body.to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_change_the_method_as_browsers_do() {
    let app = App::new();
    let base = http(start_h1(app.clone()).await);
    let engine = new_engine(engine_config(Http3Mode::Off));
    // (status, method, whether the method and the body are kept)
    for (status, method, kept) in [(301, "PUT", true), (302, "DELETE", true), (301, "POST", false), (302, "POST", false), (303, "PUT", false), (303, "POST", false), (307, "POST", true), (308, "PUT", true)] {
        let fetched = send(&engine, Method::from_bytes(method.as_bytes()).expect("method"), &format!("{base}/go?code={status}&to=/sink"), &[("content-type", "text/plain")], Some("amount=1"))
            .await
            .unwrap_or_else(|e| panic!("{status} {method}: {}", e.message));
        let seen = arrived(&fetched);
        let expected_method = if kept { method } else { "GET" };
        assert!(seen.starts_with(&format!("{expected_method} auth=")), "{status} {method}: {seen}");
        assert_eq!(seen.contains("body=amount=1"), kept, "{status} {method}: {seen}");
        assert_eq!((fetched.redirects, fetched.status), (1, 200));
        // The headers of the redirect are kept: a `Location` that carries a value is a reflection too.
        assert!(fetched.headers.iter().any(|(name, value)| name == "location" && value == "/sink"), "{:?}", fetched.headers);
    }
    // Too many of them.
    let err = send(&engine, Method::GET, &format!("{base}/loop"), &[], None).await.expect_err("loop");
    assert!(matches!(err.kind, ErrorKind::Redirect) && err.message.contains("more than 10 redirects"), "{err:?}");
    assert_eq!(app.requests_to("/loop").len(), 11);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credentials_stay_on_their_site() {
    let first = App::new();
    let base = http(start_h1(first.clone()).await);
    let other = App::new();
    let elsewhere = http(start_h1(other.clone()).await);
    let engine = new_engine(engine_config(Http3Mode::Off));

    // On the same site everything arrives, redirect after redirect.
    let fetched = send(&engine, Method::GET, &format!("{base}/go?to=/sink"), SECRETS, None).await.expect("followed");
    let seen = arrived(&fetched);
    assert!(seen.contains("auth=Bearer SECRET-TOKEN") && seen.contains("cookie=sid=SECRET-SESSION") && seen.contains("key=s3cret-token") && seen.contains("lang=fr"), "{seen}");

    // Another site is followed without any of it: the redirect target is the
    // server's choice, and the tester's token is not meant for it.
    let fetched = send(&engine, Method::GET, &format!("{base}/go?to={elsewhere}/sink"), SECRETS, None).await.expect("followed");
    let seen = arrived(&fetched);
    assert!(seen.starts_with("GET auth= cookie= key= lang=fr"), "{seen}");
    let requests = other.requests();
    assert_eq!(requests.len(), 1);
    for name in ["authorization", "cookie", "x-api-key"] {
        assert_eq!(requests[0].header(name), None, "{name} left its site");
    }
    assert_eq!(requests[0].header("accept-language").as_deref(), Some("fr"));

    // Upgraded from http to https on the same host, the credentials still belong there.
    let secure = App::new();
    let tls = https(start_tls(secure.clone(), &self_signed(), &[b"http/1.1"]).await);
    let fetched = send(&engine, Method::GET, &format!("{base}/go?to={tls}/sink"), SECRETS, None).await.expect("followed");
    assert!(arrived(&fetched).contains("auth=Bearer SECRET-TOKEN"), "{}", arrived(&fetched));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credentials_written_in_the_url() {
    let first = App::new();
    let base = http(start_h1(first.clone()).await);
    let other = App::new();
    let elsewhere = http(start_h1(other.clone()).await);
    let engine = new_engine(engine_config(Http3Mode::Off));

    let authority = base.trim_start_matches("http://").to_string();
    let host = authority.split(':').next().unwrap_or("127.0.0.1").to_string();
    let with_credentials = |path: &str| format!("http://alice:secret@{authority}{path}");
    let fetched = send(&engine, Method::GET, &with_credentials("/sink"), &[], None).await.expect("fetched");
    assert!(arrived(&fetched).contains("auth=Basic YWxpY2U6c2VjcmV0"), "{}", arrived(&fetched));
    assert!(!fetched.final_url.contains("secret"), "reported: {}", fetched.final_url);

    // Kept across a redirect on the same site, not carried to another one.
    let fetched = send(&engine, Method::GET, &with_credentials("/go?to=/sink"), &[], None).await.expect("followed");
    assert!(arrived(&fetched).contains("auth=Basic YWxpY2U6c2VjcmV0"), "{}", arrived(&fetched));
    let fetched = send(&engine, Method::GET, &with_credentials(&format!("/go?to={elsewhere}/sink")), &[], None).await.expect("followed");
    assert!(arrived(&fetched).starts_with("GET auth= cookie="), "{}", arrived(&fetched));

    // Credentials the redirect target names are the server's: they are not taken up.
    let fetched = send(&engine, Method::GET, &format!("{base}/go?to=http://eve:stolen@{host}:{}/sink", elsewhere.rsplit(':').next().unwrap_or("")), &[], None).await.expect("followed");
    assert!(arrived(&fetched).starts_with("GET auth= cookie="), "{}", arrived(&fetched));
    assert!(!fetched.final_url.contains("stolen"), "reported: {}", fetched.final_url);

    // A header given explicitly wins over the URL.
    let fetched = send(&engine, Method::GET, &with_credentials("/sink"), &[("authorization", "Bearer explicit")], None).await.expect("fetched");
    assert!(arrived(&fetched).contains("auth=Bearer explicit"), "{}", arrived(&fetched));
    assert_eq!(reflector::url::redact("https://alice:secret@h/p?q=1"), "https://h/p?q=1");
    assert_eq!(reflector::url::origin_of("https://alice:secret@h/p"), Some("https://h".into()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_reads_large_header_lists() {
    let identity = self_signed();
    let base = https(start_tls(App::new(), &identity, &[b"h2"]).await);
    let engine = new_engine(engine_config(Http3Mode::Off));
    let fetched = get(&engine, &format!("{base}/bighdr?q=1")).await.expect("a response over HTTP/2");
    assert_eq!(fetched.proto, Proto::Http2);
    assert!(fetched.body.contains("<input value=\"1\">"), "{}", fetched.body);
    assert!(fetched.headers.iter().any(|(name, value)| name == "x-big" && value.len() == 20_000), "{:?}", fetched.headers.len());
}

struct Scanned {
    findings: Vec<Finding>,
    dom: Vec<reflector::model::DomFinding>,
    debug: Vec<String>,
    stats: ScanStats,
}

async fn scan(targets: Vec<ParamTarget>, cfg: ScanConfig) -> Scanned {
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
    let outcome = run_scan(&targets, ScanConfig { verbose: true, ..cfg }, new_engine(engine_config(Http3Mode::Off)), tx, Arc::new(Counters::default()), Arc::new(StopSignal::default())).await;
    let (findings, dom, debug) = collector.await.expect("collector");
    Scanned { findings, dom, debug, stats: outcome.stats }
}

/// The defaults, without the stages these tests are not about.
fn quiet() -> ScanConfig {
    ScanConfig { waf: false, payload_checks: false, ..ScanConfig::default() }
}

async fn scan_urls(urls: &[String], cfg: ScanConfig) -> Scanned {
    let mut targets: Vec<ParamTarget> = Vec::new();
    for url in urls {
        let found = reflector::target::build_targets(url);
        // A page without a value to test is asked for as itself.
        if found.is_empty() {
            targets.push(OriginalRequest::from_url(url, TargetOptions::default()).page_target());
        }
        targets.extend(found);
    }
    scan(targets, cfg).await
}

/// A saved request whose `Host` points at the test server.
fn saved(addr: std::net::SocketAddr, method: &str, target: &str, headers: &[&str], body: &str) -> Vec<ParamTarget> {
    let text = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\n{}\r\n{body}", headers.iter().map(|h| format!("{h}\r\n")).collect::<String>());
    let raw = reflector::target::parse_raw_request(&text).expect("a raw request");
    OriginalRequest::from_raw(&raw, "http", TargetOptions::default()).expect("a request").targets()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_answer_is_a_failed_request_not_a_page() {
    let addr = start_h1(App::new()).await;
    let scanned = scan(saved(addr, "GET", "/busy?q=1", &[], ""), ScanConfig { dom: false, ..quiet() }).await;
    assert!(scanned.findings.is_empty() && scanned.debug.iter().any(|line| line.contains("the server is busy (HTTP 503)")), "{}", scanned.debug.join("\n"));
    assert_eq!((scanned.stats.errors, scanned.stats.not_dynamic, scanned.stats.dynamic), (1, 0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_cut_off_before_the_marker_ends_is_probed_with_the_value_replaced() {
    let addr = start_h1(App::new()).await;
    // Fifteen characters of value: with the marker appended they exceed the cut of twenty.
    let scanned = scan(saved(addr, "GET", "/cut20?q=abcdefghijklmno", &[], ""), quiet()).await;
    let finding = &scanned.findings[0];
    assert_eq!(finding.confidence, Confidence::High, "{}", scanned.debug.join("\n"));
    assert_eq!(finding.unfiltered_chars.len(), 17, "{:?}", finding.char_status);
    assert!(finding.notes.iter().any(|note| note.starts_with("the application cuts the value off after about 20 characters of input") && note.contains("replaced the value")), "{:?}", finding.notes);
    // In place of the value, every probe fitted: nothing was left unknown.
    assert!(!finding.char_status.values().any(|status| matches!(status, CharStatus::Truncated | CharStatus::NotReflected)), "{:?}", finding.char_status);
    // A shorter value leaves room for the marker: the ordinary way, with the probes appended.
    let scanned = scan(saved(addr, "GET", "/cut20?q=abc", &[], ""), quiet()).await;
    assert!(scanned.findings[0].notes.iter().any(|note| note.contains("after about 20 characters of input")) && !scanned.findings[0].notes.iter().any(|note| note.contains("replaced the value")), "{:?}", scanned.findings[0].notes);
    // Nothing reflected at all: the second baseline is not sent for it.
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    scan(saved(addr, "GET", "/static?q=1", &[], ""), quiet()).await;
    assert_eq!(app.requests_to("/static").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_request_keeps_its_own_accept_headers() {
    let addr = start_h1(App::new()).await;
    let json = scan(saved(addr, "GET", "/accept-json?q=1", &["Accept: application/json"], ""), quiet()).await;
    assert_eq!(json.findings.len(), 1, "asked for JSON, and answered with the reflection: {}", json.debug.join("\n"));
    let not = scan(saved(addr, "GET", "/accept-json?q=1", &[], ""), quiet()).await;
    assert!(not.findings.is_empty() && not.debug.iter().any(|line| line.contains("HTTP 406")), "{}", not.debug.join("\n"));
    let french = scan(saved(addr, "GET", "/lang?q=1", &["Accept-Language: fr-FR,fr;q=0.9"], ""), quiet()).await;
    assert_eq!(french.findings.len(), 1, "{}", french.debug.join("\n"));
    let english = scan(saved(addr, "GET", "/lang?q=1", &[], ""), quiet()).await;
    assert!(english.findings.is_empty());
    // … unless another was asked for.
    let overridden = scan(
        saved(addr, "GET", "/lang?q=1", &["Accept-Language: de"], ""),
        ScanConfig { extra_headers: vec![("accept-language".to_string(), "fr".to_string())], ..quiet() },
    )
    .await;
    assert_eq!(overridden.findings.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_requests_answered_differently_are_two_findings() {
    let addr = start_h1(App::new()).await;
    let mut targets = saved(addr, "GET", "/role?q=1", &["X-Role: admin"], "");
    targets.extend(saved(addr, "GET", "/role?q=1", &["X-Role: user"], ""));
    let scanned = scan(targets, quiet()).await;
    let mut confidences: Vec<Confidence> = scanned.findings.iter().map(|f| f.confidence).collect();
    confidences.sort();
    assert_eq!(confidences, [Confidence::Low, Confidence::High], "{}", scanned.debug.join("\n"));
    assert_eq!(scanned.stats.duplicates, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classic_chars_probes_the_twelve_and_no_more() {
    let addr = start_h1(App::new()).await;
    let scanned = scan(saved(addr, "GET", "/attr?q=1", &[], ""), ScanConfig { chars: reflector::probe::CLASSIC_CHARS.to_vec(), ..quiet() }).await;
    assert_eq!(scanned.findings[0].char_status.len(), 12, "{:?}", scanned.findings[0].char_status);
    for left_out in [' ', '/', '=', '&', '\n'] {
        assert!(!scanned.findings[0].char_status.contains_key(&left_out), "{left_out:?} was probed");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_summary_adds_up() {
    let addr = start_h1(App::new()).await;
    let scanned = scan(saved(addr, "GET", "/strip-all?q=1", &[], ""), quiet()).await;
    assert!(scanned.findings.is_empty(), "every character is stripped: below the threshold");
    assert_eq!((scanned.stats.dynamic, scanned.stats.below_threshold), (1, 1));
    // A page without a parameter is read for its script and counted as such, not as a parameter.
    let scanned = scan_urls(&[format!("http://{addr}/dom")], quiet()).await;
    assert_eq!((scanned.stats.total_params, scanned.stats.tested, scanned.stats.dom_pages), (0, 0, 1));
    assert_eq!(scanned.dom.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reflected_dom_cross_reference_judges_each_sink() {
    let addr = start_h1(App::new()).await;
    let base = http(addr);
    // A URL sink that cannot carry `javascript:` code: no raise.
    let scanned = scan_urls(&[format!("{base}/dom-href?q=1")], quiet()).await;
    let finding = &scanned.findings[0];
    assert!(finding.confidence < Confidence::High, "{:?} {:?}", finding.confidence, finding.notes);
    assert!(finding.notes.iter().any(|note| note.contains("#query") && note.contains("not enough of `javascript:` code")), "{:?}", finding.notes);
    // A parser is not a sink of its own.
    let scanned = scan_urls(&[format!("{base}/dom-parse?q=1")], quiet()).await;
    assert!(!scanned.findings[0].notes.iter().any(|note| note.contains("#query")), "{:?}", scanned.findings[0].notes);
    // Markup read back as markup that the server encoded: nothing new runs.
    let scanned = scan_urls(&[format!("{base}/dom-copy?q=1")], quiet()).await;
    assert!(scanned.findings[0].confidence < Confidence::High, "{:?} {:?}", scanned.findings[0].confidence, scanned.findings[0].notes);
    // A value in a child of the element the script reads is carried on just the same.
    let scanned = scan_urls(&[format!("{base}/dom-child?q=1")], quiet()).await;
    let finding = &scanned.findings[0];
    assert_eq!(finding.confidence, Confidence::High, "{:?}", finding.notes);
    assert_eq!(finding.dom[0].element, "query");
    // … and one read through `.value`, which decodes what the server encoded.
    let scanned = scan_urls(&[format!("{base}/dom-gadget-enc?q=1")], quiet()).await;
    assert_eq!(scanned.findings[0].confidence, Confidence::High);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_views_behind_one_path_are_two_pages() {
    // Whichever is scanned first, the view with the sink is read for itself.
    for order in [["/view?page=home&q=1", "/view?page=profile&q=1"], ["/view?page=profile&q=1", "/view?page=home&q=1"]] {
        let base = http(start_h1(App::new()).await);
        let urls: Vec<String> = order.iter().map(|route| format!("{base}{route}")).collect();
        let scanned = scan_urls(&urls, ScanConfig { concurrency: 1, ..quiet() }).await;
        assert_eq!(scanned.dom.len(), 1, "{order:?}: {:?}\n{}", scanned.dom.iter().map(|d| (d.url.clone(), d.flows.len())).collect::<Vec<_>>(), scanned.debug.join("\n"));
        assert!(scanned.dom[0].url.contains("page=profile"), "{}", scanned.dom[0].url);
        assert_eq!(scanned.stats.dom_pages, 2, "{order:?}");
    }
    // The tested parameter's own value is not what tells the views apart.
    let base = http(start_h1(App::new()).await);
    let scanned = scan_urls(&[format!("{base}/view?page=profile&q=1")], ScanConfig { concurrency: 1, ..quiet() }).await;
    assert_eq!(scanned.dom.len(), 1, "{}", scanned.debug.join("\n"));
    // The request that changes `page` is answered with the other view: two pages read.
    assert_eq!(scanned.stats.dom_pages, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_page_a_browser_renders_is_read_for_dom_sinks() {
    let addr = start_h1(App::new()).await;
    let scanned = scan(saved(addr, "GET", "/texthtml", &[], ""), quiet()).await;
    assert!(scanned.dom.is_empty() && scanned.stats.dom_pages == 0, "{:?}", scanned.dom);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_from_another_origin_is_fetched_without_the_users_credentials() {
    let here = App::new();
    let here_addr = start_h1(here.clone()).await;
    let there = App::new();
    let there_addr = start_h1(there.clone()).await;
    here.set_other_origin(&http(there_addr));
    let cfg = ScanConfig {
        dom_external: true,
        extra_headers: vec![("authorization".to_string(), "Bearer SECRET-TOKEN".to_string()), ("x-api-key".to_string(), "s3cret-token".to_string()), ("cookie".to_string(), "sid=SECRET-SESSION".to_string())],
        ..quiet()
    };
    // The same origin: the page's own credentials go with its script, as a browser sends them.
    let same = scan_urls(&[format!("http://{here_addr}/dom-external")], cfg.clone()).await;
    assert_eq!(same.dom.len(), 1, "{}", same.debug.join("\n"));
    let own = here.requests_to("/assets/app.js");
    assert_eq!(own[0].header("cookie").as_deref(), Some("sid=SECRET-SESSION"));
    assert_eq!(own[0].header("authorization").as_deref(), Some("Bearer SECRET-TOKEN"));
    // Another origin: nothing of the sort.
    let crossed = scan_urls(&[format!("http://{here_addr}/ext-other")], cfg).await;
    assert_eq!(crossed.dom.len(), 1, "{}", crossed.debug.join("\n"));
    let foreign = there.requests_to("/assets/app.js");
    assert_eq!(foreign.len(), 1);
    for name in ["authorization", "cookie", "x-api-key"] {
        assert_eq!(foreign[0].header(name), None, "{name} went to another origin");
    }
    assert!(foreign[0].header("user-agent").is_some() && foreign[0].header("referer").is_some(), "fetched as a browser would");
}

