//! Speed, measured rather than claimed. Not part of the normal test run:
//!     cargo test --release --test bench -- --ignored --nocapture
//! The numbers printed are what the README quotes.

mod common;

use std::sync::Arc;
use std::time::Instant;

use common::*;
use reflector::context::{analyze, DocKind};
use reflector::http::Http3Mode;
use reflector::ratelimit::RateLimiter;
use reflector::scanner::{run_scan, ScanConfig, StopSignal};
use reflector::target::build_targets;
use tokio::sync::mpsc;

/// Scans `params` reflecting parameters over one protocol; returns requests per second.
async fn scan_speed(label: &str, base: String, mode: Http3Mode, params: usize, concurrency: usize) -> f64 {
    let query: Vec<String> = (0..params).map(|i| format!("p{i}=1")).collect();
    let targets = build_targets(&format!("{base}/many?{}", query.join("&")));
    let engine = Arc::new(reflector::http::Engine::new(engine_config(mode), Arc::new(RateLimiter::new(0.0))).expect("engine"));
    let (tx, mut rx) = mpsc::channel(65536);
    let collector = tokio::spawn(async move { let mut n = 0u32; while rx.recv().await.is_some() { n += 1; } n });
    let cfg = ScanConfig { concurrency, fuzz_concurrency: 6, waf: false, payload_checks: false, ..ScanConfig::default() };
    let counters = Arc::new(<reflector::scanner::Counters as Default>::default());
    let started = Instant::now();
    let outcome = run_scan(&targets, cfg, engine.clone(), tx, counters, Arc::new(StopSignal::default())).await;
    let elapsed = started.elapsed().as_secs_f64();
    let findings = collector.await.expect("collector");
    let stats = engine.stats();
    let rps = stats.requests as f64 / elapsed;
    println!(
        "{label:>9}: {params} parameters, {} findings, {} requests in {elapsed:.3?} => {:>7.0} req/s  (h1 {} · h2 {} · h3 {}, {} retries)",
        findings, stats.requests, rps, stats.http1, stats.http2, stats.http3, stats.retries
    );
    assert_eq!(findings as usize, params, "every parameter is a finding: {:?} {}", outcome.stats, engine.stats().requests);
    assert_eq!(outcome.stats.probe_errors, 0, "{:?}", outcome.stats);
    rps
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn scan_speed_on_every_protocol() {
    let params = 200;
    let h1 = start_h1(App::new()).await;
    let h2 = start_tls(App::new(), &self_signed(), &[b"h2", b"http/1.1"]).await;
    let h3 = start_h3(App::new(), &self_signed()).await;
    for (label, base, mode) in [
        ("HTTP/1.1", http(h1), Http3Mode::Off),
        ("HTTP/2", https(h2), Http3Mode::Off),
        ("HTTP/3", format!("https://127.0.0.1:{h3}"), Http3Mode::Only),
    ] {
        // Once to warm up connections, once for the record.
        scan_speed(label, base.clone(), mode, 20, 10).await;
        let rps = scan_speed(label, base.clone(), mode, params, 10).await;
        let wide = scan_speed(label, base, mode, params, 50).await;
        println!("{label:>9}: {} req/s with 10 workers, {} req/s with 50", rps as u32, wide as u32);
    }
}

#[test]
#[ignore]
fn page_analysis_speed() {
    let mut doc = String::with_capacity(8 << 20);
    doc.push_str("<!doctype html><html><head><title>bench</title><script>var config = {\"a\": \"b\"}; /* c */ var re = /x[/]y/;</script></head><body>");
    while doc.len() < 1_400_000 {
        doc.push_str("<div class=\"row\"><a href=\"/p?n=1&amp;x=2\">link</a> <input value=\"v\"> <p>text &amp; more</p></div><!-- c --><style>a{content:\"x\"}</style>");
    }
    doc.push_str("<script>var last = 'x';</script></body></html>");
    let positions: Vec<usize> = (0..2000).map(|k| doc.len() / 2001 * (k + 1)).collect();
    let runs = 50;
    let started = Instant::now();
    for _ in 0..runs {
        let got = analyze(DocKind::Html, &doc, &positions);
        assert_eq!(got.len(), positions.len());
    }
    let per = started.elapsed().as_secs_f64() / runs as f64;
    println!("context analysis: {} KB with {} positions in {:.3?} per pass => {:.0} MB/s", doc.len() >> 10, positions.len(), per, doc.len() as f64 / per / 1_048_576.0);

    let needles: Vec<String> = (0..2000).map(|k| format!("{:09}", 100_000_000u32 + k * 37)).collect();
    doc.push_str(&needles.join(" <i>x</i> "));
    let started = Instant::now();
    for needle in &needles {
        let (found, _) = reflector::probe::find_sites(
            &reflector::probe::ResponseParts { status: 200, headers: &[], final_url: "", body: &doc, doc: Some(DocKind::Html) },
            needle,
            64,
        );
        assert!(!found.is_empty());
    }
    let per = started.elapsed().as_secs_f64() / needles.len() as f64;
    println!("finding a marker + classifying its context in a {} KB page: {:.3?} => {:.0} MB/s", doc.len() >> 10, per, doc.len() as f64 / per / 1_048_576.0);
}
