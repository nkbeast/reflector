//! One URL through Reflector's engine: the smallest possible check of how a host
//! answers, and over which protocol.
//!
//!     cargo run --release --example fetch -- https://example.com/ [auto|prefer|only|off]
//!
//! In `auto` mode (the scanner's default) the first request goes over TCP and
//! reads `Alt-Svc`; the second shows the switch to HTTP/3, as a browser would.

use std::sync::Arc;
use std::time::Instant;

use reflector::http::{Engine, EngineConfig, Http3Mode, RequestSpec};
use reflector::ratelimit::RateLimiter;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let Some(url) = args.next() else {
        eprintln!("usage: fetch <URL> [auto|prefer|only|off]");
        std::process::exit(2);
    };
    let http3 = match args.next().as_deref().unwrap_or("auto") {
        "auto" => Http3Mode::Auto,
        "prefer" => Http3Mode::Prefer,
        "only" => Http3Mode::Only,
        "off" => Http3Mode::Off,
        other => {
            eprintln!("unknown HTTP/3 mode {other:?}: auto, prefer, only or off");
            std::process::exit(2);
        }
    };
    // Certificates are verified here: this is a plain visit, not a scan.
    let config = EngineConfig { http3, verify_tls: true, ..EngineConfig::default() };
    let engine = match Engine::new(config, Arc::new(RateLimiter::new(0.0))) {
        Ok(engine) => engine,
        Err(error) => {
            eprintln!("cannot start the HTTP engine: {}", error.message);
            std::process::exit(1);
        }
    };
    let started = Instant::now();
    for attempt in 1..=2 {
        let elapsed = Instant::now();
        match engine.fetch(&RequestSpec::get(url.trim())).await {
            Ok(response) => {
                let alt_svc = response.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("alt-svc")).map(|(_, value)| format!("  alt-svc: {value}")).unwrap_or_default();
                println!(
                    "#{attempt}: HTTP {} over {} in {:?}{}",
                    response.status,
                    response.proto.label(),
                    elapsed.elapsed(),
                    if response.redirects > 0 { format!(" ({} redirects)", response.redirects) } else { String::new() }
                );
                println!("      {} — {} bytes of {:?}", response.final_url, response.body_bytes, response.content_type.as_deref().unwrap_or("?"));
                if !alt_svc.is_empty() {
                    println!("{alt_svc}");
                }
            }
            Err(error) => eprintln!("#{attempt}: {}: {}", error.label(), error.message),
        }
    }
    let stats = engine.stats();
    println!("{} requests in {:?} (HTTP/1.1 {}, HTTP/2 {}, HTTP/3 {})", stats.requests, started.elapsed(), stats.http1, stats.http2, stats.http3);
}
