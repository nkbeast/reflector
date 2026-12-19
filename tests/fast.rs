//! Fast mode: one request for every character but the line break.

mod common;

use std::sync::Arc;

use common::*;
use reflector::classify::Confidence;
use reflector::http::Http3Mode;
use reflector::model::Finding;
use reflector::probe::{CharStatus, Site, Where};
use reflector::scanner::{run_scan, Counters, Event, ScanConfig, StopSignal, CRLF_NOTE};
use reflector::target::{build_targets, ParamTarget};
use tokio::sync::mpsc;

struct Scanned {
    findings: Vec<Finding>,
    debug: Vec<String>,
}

/// Only the probing: no whole payloads and no WAF fingerprinting, so that the
/// request counts are the probing's own.
fn quiet() -> ScanConfig {
    ScanConfig { payload_checks: false, waf: false, ..ScanConfig::default() }
}

/// Scans `paths` one parameter at a time, so that what is sent does not depend on timing.
async fn scan(base: &str, paths: &[&str], cfg: ScanConfig, mode: Http3Mode) -> Scanned {
    let targets: Vec<ParamTarget> = paths.iter().flat_map(|path| build_targets(&format!("{base}{path}"))).collect();
    let (tx, mut rx) = mpsc::channel(4096);
    let collector = tokio::spawn(async move {
        let (mut findings, mut debug) = (Vec::new(), Vec::new());
        while let Some(event) = rx.recv().await {
            match event {
                Event::Finding(finding) => findings.push(*finding),
                Event::Debug(line) => debug.push(line),
                _ => {}
            }
        }
        (findings, debug)
    });
    run_scan(&targets, ScanConfig { concurrency: 1, verbose: true, ..cfg }, new_engine(engine_config(mode)), tx, Arc::new(Counters::default()), Arc::new(StopSignal::default())).await;
    let (findings, debug) = collector.await.expect("collector");
    Scanned { findings, debug }
}

/// Scans `paths` in both modes, each on a server of its own: the findings of
/// the default mode (fast mode reported the same, or it panicked), and how
/// many requests each mode sent.
async fn both(paths: &[&str], cfg: ScanConfig) -> (Vec<Finding>, usize, usize) {
    let (plain_cfg, fast_cfg) = (cfg.clone(), ScanConfig { fast: true, ..cfg });
    let plain = async {
        let app = App::new();
        let addr = start_h1(app.clone()).await;
        let scanned = scan(&http(addr), paths, plain_cfg, Http3Mode::Off).await;
        (scanned, app.requests().len())
    };
    let fast = async {
        let app = App::new();
        let addr = start_h1(app.clone()).await;
        let scanned = scan(&http(addr), paths, fast_cfg, Http3Mode::Off).await;
        (scanned, app.requests().len())
    };
    let (plain, fast) = tokio::join!(plain, fast);
    let (mut left, mut right) = (Vec::new(), Vec::new());
    differences(&json(&plain.0.findings), &json(&fast.0.findings), String::new(), &mut left);
    differences(&json(&fast.0.findings), &json(&plain.0.findings), String::new(), &mut right);
    let mut differ = left;
    differ.extend(right);
    differ.sort();
    differ.dedup();
    assert!(differ.is_empty(), "fast mode reported something else for {paths:?}:\n{}\ndefault mode:\n{}\nfast mode:\n{}", differ.join("\n"), plain.0.debug.join("\n"), fast.0.debug.join("\n"));
    (plain.0.findings, plain.1, fast.1)
}

/// The findings as they are reported, without their URLs: each mode runs
/// against a server of its own, and the final URL carries the random marker of
/// the baseline request.
fn json(findings: &[Finding]) -> serde_json::Value {
    let mut shown = serde_json::to_value(findings).expect("serialisable");
    for finding in shown.as_array_mut().expect("a list") {
        let finding = finding.as_object_mut().expect("a finding");
        finding.remove("final_url");
        finding.insert("url".into(), serde_json::Value::String(finding["url"].as_str().unwrap_or_default().rsplit('/').next().unwrap_or("").to_string()));
    }
    shown
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_clean_reflection_costs_three_requests_instead_of_eighteen() {
    let (_, plain, fast) = both(&["/attr?q=1"], quiet()).await;
    assert_eq!((plain, fast), (18, 3), "the baseline, one batched probe and the line break");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_mode_reports_what_the_default_mode_reports() {
    let (findings, _, _) = both(&["/attr?q=1"], quiet()).await;
    assert_eq!(findings[0].unfiltered_chars.len(), 17);
    assert_eq!(findings[0].confidence, Confidence::High);
    assert_eq!(findings[0].reflections.len(), 1);
    assert!(findings[0].reflections[0].chars.values().all(|s| *s == CharStatus::Unfiltered));

    // An encoded character is not taken from the batch: it is probed on its own.
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let scanned = scan(&http(addr), &["/encode-some?q=1"], ScanConfig { fast: true, ..quiet() }, Http3Mode::Off).await;
    let finding = &scanned.findings[0];
    assert_eq!(finding.unfiltered_chars.len(), 13, "{finding:?}");
    // The ampersand comes back as `&amp;`, which for an ampersand is as good as raw.
    assert_eq!(finding.char_status.get(&'&'), Some(&CharStatus::Unfiltered));
    for ch in ['<', '>', '"', '\''] {
        assert_eq!(finding.char_status.get(&ch), Some(&CharStatus::HtmlEncoded));
        assert_eq!(finding.reflections[0].chars.get(&ch), Some(&CharStatus::HtmlEncoded), "the site's own record");
    }
    // 1 baseline, 1 batch, 1 line break, 4 characters of their own, 5 canaries.
    assert_eq!(app.requests().len(), 12);
    let (_, plain, fast) = both(&["/encode-some?q=1"], quiet()).await;
    assert_eq!((plain, fast), (23, 12));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn everything_a_reflection_can_do_to_a_value_survives_fast_mode() {
    // Cut off by length, cut off at a character, encoded, in a script, in XML,
    // in a header, behind a redirect, in JSON, refused for a crowd of
    // characters, decoded twice, filtered in the raw request, sanitised by
    // words, and in the positions with rules of their own.
    for path in [
        "/trunc?q=1", "/trunc-word?q=1", "/filter?q=1", "/js?name=1", "/xml?id=1", "/hdr?q=1", "/redir?to=1", "/json?cb=1", "/crowded?q=1", "/double?q=1", "/lowerhex?q=1", "/sanitize?q=1", "/url?q=1",
        "/url-enc?q=1", "/event?q=1", "/event-enc?q=1", "/textarea?q=1", "/srcdoc?q=1", "/big?q=1", "/sticky?q=1",
    ] {
        let (findings, plain, fast) = both(&[path], quiet()).await;
        assert!(!findings.is_empty(), "no finding for {path}");
        // A batch costs one request at most (two behind the redirect).
        assert!(fast <= plain + 2, "{path}: {plain} requests without fast mode, {fast} with");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_batch_costs_one_request_and_only_twice_per_origin() {
    // The application drops a value with many special characters: the batch
    // says nothing, so every character is probed on its own.
    let (findings, plain, fast) = both(&["/fussy?q=1"], quiet()).await;
    assert_eq!(findings[0].unfiltered_chars.len(), 17);
    assert_eq!((plain, fast), (18, 19));

    // Three parameters of that origin, one after the other: the first two pay
    // for a batch, the third does not send one.
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let scanned = scan(&http(addr), &["/fussy?q=1", "/fussy?q=2", "/fussy?q=3"], ScanConfig { fast: true, ..quiet() }, Http3Mode::Off).await;
    assert_eq!(scanned.findings.len(), 3);
    assert_eq!(app.requests().len(), 19 + 19 + 18);
    assert_eq!(scanned.debug.iter().filter(|line| line.contains("batched probe was refused")).count(), 2, "{}", scanned.debug.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_line_break_is_probed_on_its_own_in_fast_mode() {
    let addr = start_raw_header_echo().await;
    let plain = scan(&http(addr), &["/?q=1"], quiet(), Http3Mode::Off).await;
    let fast = scan(&http(addr), &["/?q=1"], ScanConfig { fast: true, ..quiet() }, Http3Mode::Off).await;
    for scanned in [&plain, &fast] {
        let finding = &scanned.findings[0];
        assert_eq!(site(finding, Where::Header).header.as_deref(), Some("x-echo"));
        assert_eq!(finding.char_status.get(&'\n'), Some(&CharStatus::InvalidResponse));
        assert_eq!(finding.notes, [CRLF_NOTE.to_string()]);
    }
    assert_eq!(json(&plain.findings), json(&fast.findings));
}

fn site(finding: &Finding, where_: Where) -> &Site {
    finding.reflections.iter().find(|s| s.where_ == where_).expect("a header site")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_mode_is_the_same_over_http2_and_http3() {
    let identity = self_signed();
    let over_h2 = https(start_tls(App::new(), &identity, &[b"h2"]).await);
    let over_h3 = format!("https://localhost:{}", start_h3(App::new(), &identity).await);
    for (mode, base, version) in [(Http3Mode::Off, over_h2, "HTTP/2"), (Http3Mode::Only, over_h3, "HTTP/3")] {
        let plain = scan(&base, &["/attr?q=1", "/encode-some?q=1"], quiet(), mode).await;
        let fast = scan(&base, &["/attr?q=1", "/encode-some?q=1"], ScanConfig { fast: true, ..quiet() }, mode).await;
        assert_eq!(json(&plain.findings), json(&fast.findings), "{mode:?}");
        assert_eq!(fast.findings.len(), 2, "{mode:?}");
        assert!(fast.findings.iter().all(|f| f.http_version == version), "{mode:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whole_payload_checks_and_doms_are_not_affected() {
    // With the last stage on, and with pages whose script carries the value on.
    let (findings, _, _) = both(&["/dom-gadget?q=1", "/dom-gadget-enc?q=1"], ScanConfig::default()).await;
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(findings[0].dom.iter().any(|link| link.element == "query"), "{:?}", findings[0].dom);
    assert_eq!(findings[0].payload_checks.len(), 6);
}

/// Where two JSON values differ, as `path: left != right` lines.
fn differences(a: &serde_json::Value, b: &serde_json::Value, path: String, out: &mut Vec<String>) {
    use serde_json::Value;
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for (key, value) in x {
                match y.get(key) {
                    Some(other) => differences(value, other, format!("{path}.{key}"), out),
                    None => out.push(format!("{path}.{key}: only on one side")),
                }
            }
            for key in y.keys().filter(|key| !x.contains_key(*key)) {
                out.push(format!("{path}.{key}: only on one side"));
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (a, b)) in x.iter().zip(y).enumerate() {
                differences(a, b, format!("{path}[{i}]"), out);
            }
        }
        _ if a == b => {}
        _ => out.push(format!("{path}:\n    {}\n    {}", a, b)),
    }
}


