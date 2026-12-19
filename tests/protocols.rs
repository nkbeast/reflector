//! The HTTP engine against local HTTP/1.1, HTTP/2 and HTTP/3 servers.

mod common;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use reflector::http::{EngineConfig, ErrorKind, Http3Mode, Proto, RequestSpec};
use reflector::ratelimit::RateLimiter;

/// One origin, served over one protocol version.
struct Origin {
    label: &'static str,
    base: String,
    /// How the engine must be configured to reach it.
    mode: Http3Mode,
}

/// One origin per protocol, all serving the same application.
async fn one_origin_per_protocol() -> (Arc<App>, Vec<Origin>) {
    let id = self_signed();
    let app = App::new();
    let h1 = start_h1(app.clone()).await;
    let h2 = start_tls(app.clone(), &id, &[b"h2", b"http/1.1"]).await;
    let h3 = start_h3(app.clone(), &id).await;
    let origins = vec![
        Origin { label: "HTTP/1.1", base: http(h1), mode: Http3Mode::Off },
        Origin { label: "HTTP/2", base: https(h2), mode: Http3Mode::Off },
        Origin { label: "HTTP/3", base: format!("https://127.0.0.1:{h3}"), mode: Http3Mode::Only },
    ];
    (app, origins)
}

fn engine_for(origin: &Origin) -> Arc<reflector::http::Engine> {
    new_engine(engine_config(origin.mode))
}

// ── Protocol selection ───────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_over_plain_tcp() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    // Even with HTTP/3 preferred, a plain-http origin goes (and stays) on TCP.
    let engine = new_engine(engine_config(Http3Mode::Prefer));
    let fetched = get(&engine, &format!("{}/attr?q=%3Cb%3Ehello", http(addr))).await.expect("response");

    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.proto, Proto::Http1);
    assert!(fetched.body.contains("<input value=\"<b>hello\">"), "{}", fetched.body);
    assert_eq!(engine.stats().h3_fallbacks, 0);
    assert_eq!(app.requests()[0].proto, "HTTP/1.1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http2_is_chosen_through_alpn() {
    let app = App::new();
    let addr = start_tls(app.clone(), &self_signed(), &[b"h2", b"http/1.1"]).await;
    let engine = new_engine(engine_config(Http3Mode::Off));
    let fetched = get(&engine, &format!("{}/attr?q=x%3Cy", https(addr))).await.expect("response");

    assert_eq!(fetched.proto, Proto::Http2);
    assert!(fetched.body.contains("<input value=\"x<y\">"));
    assert_eq!(app.requests()[0].proto, "HTTP/2");
    assert_eq!(engine.stats().http2, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_is_used_when_the_server_offers_nothing_newer() {
    let app = App::new();
    let addr = start_tls(app.clone(), &self_signed(), &[b"http/1.1"]).await;
    let fetched = get(&new_engine(engine_config(Http3Mode::Off)), &format!("{}/attr?q=1", https(addr))).await.expect("response");

    assert_eq!(fetched.proto, Proto::Http1);
    assert_eq!(app.requests()[0].proto, "HTTP/1.1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http1_only_stays_on_http1_even_where_http2_is_offered() {
    let app = App::new();
    let addr = start_tls(app, &self_signed(), &[b"h2", b"http/1.1"]).await;
    let cfg = EngineConfig { http1_only: true, ..engine_config(Http3Mode::Off) };
    let fetched = get(&new_engine(cfg), &format!("{}/attr?q=1", https(addr))).await.expect("response");

    assert_eq!(fetched.proto, Proto::Http1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http3_is_spoken_over_quic() {
    let app = App::new();
    let port = start_h3(app.clone(), &self_signed()).await;
    let engine = new_engine(engine_config(Http3Mode::Only));
    let base = format!("https://127.0.0.1:{port}");
    let fetched = get(&engine, &format!("{base}/attr?q=%3Csvg%2Fonload%3Dx%3E")).await.expect("response");

    assert_eq!(fetched.proto, Proto::Http3);
    assert!(fetched.body.contains("<input value=\"<svg/onload=x>\">"), "{:?} for {:?}", fetched.body, fetched.final_url);
    assert_eq!(app.requests()[0].proto, "HTTP/3");
    // A stream the server closes before reading it all is resent transparently,
    // so the count is "at least" — and never over TCP.
    assert!(engine.stats().http3 >= 1, "{:?}", engine.stats());
    assert_eq!((engine.stats().http1, engine.stats().http2), (0, 0));
    assert_eq!(engine.h3_origins(), 1);

    // The origin is remembered: the next request goes over QUIC without probing again.
    let fetched = get(&engine, &format!("{base}/hdr?q=again")).await.expect("response");
    assert_eq!(fetched.proto, Proto::Http3);
    assert!(fetched.headers.iter().any(|(n, v)| n == "x-echo" && v == "again"), "{:?}", fetched.headers);
    assert!(engine.stats().http3 >= 2, "{:?}", engine.stats());
    assert_eq!((engine.stats().http1, engine.stats().http2), (0, 0), "never over TCP");
    assert_eq!(engine.h3_origins(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http3_only_never_falls_back_to_tcp() {
    let app = App::new();
    let addr = start_tls(app.clone(), &self_signed(), &[b"h2"]).await;
    let cfg = EngineConfig { timeout: Duration::from_millis(500), ..engine_config(Http3Mode::Only) };
    let engine = new_engine(cfg);
    let err = get(&engine, &format!("{}/attr?q=1", https(addr))).await.expect_err("no HTTP/3 on that port");

    assert!(app.requests().is_empty(), "nothing may reach the server over TCP");
    assert_eq!(engine.stats().h3_fallbacks, 0);
    assert_eq!(engine.stats().http2, 0);
    let _ = err;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http3_prefer_falls_back_to_tcp_when_quic_is_unanswered() {
    let app = App::new();
    // TLS on TCP only: the UDP port of the same number has no listener.
    let addr = start_tls(app.clone(), &self_signed(), &[b"h2"]).await;
    let cfg = EngineConfig { timeout: Duration::from_secs(3), ..engine_config(Http3Mode::Prefer) };
    let engine = new_engine(cfg);

    let started = Instant::now();
    let fetched = get(&engine, &format!("{}/attr?q=1", https(addr))).await.expect("fallback to TCP");
    assert_eq!(fetched.proto, Proto::Http2);
    assert_eq!(engine.stats().h3_fallbacks, 1);
    assert!(started.elapsed() < Duration::from_secs(10), "fallback took {:?}", started.elapsed());

    // The origin is remembered as TCP-only: no second QUIC attempt.
    let fetched = get(&engine, &format!("{}/attr?q=2", https(addr))).await.expect("response");
    assert_eq!(fetched.proto, Proto::Http2);
    assert_eq!(engine.stats().h3_fallbacks, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http3_is_given_up_after_too_many_failed_origins() {
    let app = App::new();
    let addr = start_tls(app.clone(), &self_signed(), &[b"h2"]).await;
    let cfg = EngineConfig { timeout: Duration::from_secs(3), ..engine_config(Http3Mode::Prefer) };
    let engine = new_engine(cfg);

    // This origin answers over TCP, and over QUIC it does not.
    for q in ["1", "2"] {
        get(&engine, &format!("{}/attr?q={q}", https(addr))).await.expect("fallback");
    }
    assert_eq!(engine.stats().h3_fallbacks, 1);
    assert!(!engine.take_h3_disabled_notice());

    // Two more origins with no QUIC at all (nothing listens on these ports).
    let (_, extra) = signed_by_private_ca();
    let _ = extra;
    let second = start_tls(app.clone(), &self_signed(), &[b"h2"]).await;
    let third = start_tls(app, &self_signed(), &[b"h2"]).await;
    for other in [second, third] {
        get(&engine, &format!("{}/attr?q=1", https(other))).await.expect("fallback");
    }
    assert_eq!(engine.stats().h3_fallbacks, 3);
    assert!(engine.take_h3_disabled_notice(), "HTTP/3 should be given up for the rest of the run");
    // And it is not reported twice.
    assert!(!engine.take_h3_disabled_notice());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alt_svc_switches_the_origin_to_http3() {
    let app = App::new();
    let id = self_signed();
    let h3_port = start_h3(app.clone(), &id).await;
    let tcp = start_tls(app.clone(), &id, &[b"h2"]).await;
    app.h3_port.store(h3_port, Ordering::SeqCst);

    let engine = new_engine(engine_config(Http3Mode::Auto));
    assert_eq!(engine.h3_origins(), 0, "nothing is known about HTTP/3 before the first answer");
    let first = get(&engine, &format!("{}/alt-svc?q=1", https(tcp))).await.expect("response");
    assert_eq!(first.proto, Proto::Http2, "the first request goes over TCP, like a browser");
    assert!(first.headers.iter().any(|(n, _)| n == "alt-svc"), "{:?}", first.headers);
    assert_eq!(engine.h3_origins(), 1, "the origin is now known to speak HTTP/3");

    let second = get(&engine, &format!("{}/attr?q=%3Cb%3E", https(tcp))).await.expect("response");
    assert_eq!(second.proto, Proto::Http3, "the origin was switched to HTTP/3");
    assert!(second.body.contains("<input value=\"<b>\">"));
    assert_eq!(engine.h3_origins(), 1);
    assert_eq!(engine.stats().h3_fallbacks, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alt_svc_is_ignored_when_http3_is_off() {
    let app = App::new();
    let id = self_signed();
    let h3_port = start_h3(app.clone(), &id).await;
    let tcp = start_tls(app.clone(), &id, &[b"h2"]).await;
    app.h3_port.store(h3_port, Ordering::SeqCst);

    let engine = new_engine(engine_config(Http3Mode::Off));
    get(&engine, &format!("{}/alt-svc?q=1", https(tcp))).await.expect("response");
    let second = get(&engine, &format!("{}/attr?q=2", https(tcp))).await.expect("response");
    assert_eq!(second.proto, Proto::Http2);
    assert_eq!(engine.stats().http3, 0);
}

// ── The same application over every protocol ─────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redirects_are_followed_and_every_hop_is_kept() {
    let (_, origins) = one_origin_per_protocol().await;
    for origin in &origins {
        let fetched = get(&engine_for(origin), &format!("{}/redir?to=%3Cb%3E%26x", origin.base)).await.expect("response");
        assert_eq!(fetched.redirects, 1, "{}", origin.label);
        assert_eq!(fetched.final_url, format!("{}/attr?q=%3Cb%3E%26x", origin.base), "{}", origin.label);
        assert!(fetched.body.contains("<input value=\"<b>&x\">"), "{}", origin.label);
        // The `Location` of the first hop is kept next to the second hop's headers.
        let location = fetched.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case("location")).map(|(_, v)| v.as_str());
        assert_eq!(location, Some("/attr?q=%3Cb%3E%26x"), "{}: {:?}", origin.label, fetched.headers);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_compression_is_decoded() {
    let (_, origins) = one_origin_per_protocol().await;
    for origin in &origins {
        let engine = engine_for(origin);
        for route in ["gzip", "br", "zstd", "deflate"] {
            let fetched = get(&engine, &format!("{}/{route}?q=%3Cb%3E", origin.base)).await.unwrap_or_else(|e| panic!("{} {route}: {e:?}", origin.label));
            assert!(fetched.body.contains("<input value=\"<b>\">"), "{} {route}: {:?}", origin.label, fetched.body);
            assert_eq!(fetched.body_bytes, fetched.body.len(), "{} {route}: counted after decompression", origin.label);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn charsets_are_decoded() {
    let (_, origins) = one_origin_per_protocol().await;
    for origin in &origins {
        let engine = engine_for(origin);
        let latin1 = get(&engine, &format!("{}/latin1?q=ok", origin.base)).await.expect("response");
        assert!(latin1.body.contains("Caf\u{e9} cr\u{e8}me"), "{}: {:?}", origin.label, latin1.body);
        assert!(latin1.body.contains("<input value=\"ok\">"), "{}", origin.label);
        // ISO-8859-1 is what browsers call windows-1252.
        assert_eq!(latin1.charset, "windows-1252", "{}", origin.label);

        let utf16 = get(&engine, &format!("{}/utf16?q=ok", origin.base)).await.expect("response");
        assert!(utf16.body.contains("<input value=\"ok\">"), "{}: {:?}", origin.label, utf16.body);
        assert_eq!(utf16.charset, "UTF-16LE", "{}", origin.label);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_pages_are_read_to_the_end() {
    let (_, origins) = one_origin_per_protocol().await;
    for origin in &origins {
        let fetched = get(&engine_for(origin), &format!("{}/big?q=%3Ci%3E", origin.base)).await.expect("response");
        assert!(!fetched.truncated, "{}", origin.label);
        assert!(fetched.body.len() > 1_400_000, "{}: {} bytes", origin.label, fetched.body.len());
        let at = fetched.body.find("<input value=\"<i>\">").unwrap_or_else(|| panic!("{label}: reflection not found in {} bytes", fetched.body.len(), label = origin.label));
        assert!(at > 1_400_000, "{}: reflection at {at}", origin.label);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_are_cut_at_the_configured_limit() {
    let app = App::new();
    let addr = start_h1(app).await;
    let cfg = EngineConfig { max_body: 100_000, ..engine_config(Http3Mode::Off) };
    let fetched = get(&new_engine(cfg), &format!("{}/big?q=%3Ci%3E", http(addr))).await.expect("response");

    assert!(fetched.truncated);
    assert!(fetched.body_bytes <= 100_000, "{}", fetched.body_bytes);
    assert!(!fetched.body.contains("<i>"), "the reflection lies beyond the limit");
}

// ── Reliability ──────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transient_statuses_are_retried() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let engine = new_engine(EngineConfig { retries: 2, ..engine_config(Http3Mode::Off) });
    let fetched = get(&engine, &format!("{}/retry?q=%3Cb%3E", http(addr))).await.expect("response");

    assert_eq!(fetched.status, 200);
    assert!(fetched.body.contains("<input value=\"<b>\">"));
    assert_eq!((engine.stats().requests, engine.stats().retries), (2, 1));
    assert_eq!(engine.stats().errors, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeouts_are_reported_as_such() {
    let app = App::new();
    let addr = start_h1(app).await;
    let cfg = EngineConfig { timeout: Duration::from_millis(300), ..engine_config(Http3Mode::Off) };
    let started = Instant::now();
    let err = get(&new_engine(cfg), &format!("{}/slow?q=1", http(addr))).await.expect_err("too slow");

    assert_eq!(err.kind, ErrorKind::Timeout, "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_failures_are_reported_as_such() {
    // A port with nothing listening: bind and drop a listener to reserve one.
    let port = {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        listener.local_addr().expect("address").port()
    };
    let err = get(&new_engine(engine_config(Http3Mode::Off)), &format!("http://127.0.0.1:{port}/")).await.expect_err("refused");
    // Windows refuses a connection slowly: there the connect timeout may run out first.
    assert!(matches!(err.kind, ErrorKind::Connect | ErrorKind::Timeout), "{err:?}");
    if !cfg!(windows) {
        assert_eq!(err.kind, ErrorKind::Connect, "{err:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_line_break_in_a_header_breaks_the_response() {
    let addr = start_raw_header_echo().await;
    let engine = new_engine(engine_config(Http3Mode::Off));
    let fetched = get(&engine, &format!("{}/?q=a%3Cb", http(addr))).await.expect("response");
    assert!(fetched.headers.iter().any(|(n, v)| n.eq_ignore_ascii_case("x-echo") && v == "a<b"), "{:?}", fetched.headers);

    // The server copies the value into the response head unchecked: the line
    // break splits it, and the response cannot be parsed.
    let err = get(&engine, &format!("{}/?q=123%0A456", http(addr))).await.expect_err("unparsable response");
    assert_eq!(err.kind, ErrorKind::BadResponse, "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cookies_are_kept_across_requests() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let engine = new_engine(engine_config(Http3Mode::Off));
    get(&engine, &format!("{}/sticky?q=first", http(addr))).await.expect("response");
    let second = get(&engine, &format!("{}/sticky?q=second", http(addr))).await.expect("response");
    assert!(second.body.contains("<input value=\"first\">"), "the cookie set by the first response came back: {}", second.body);
    assert!(app.requests()[1].headers.iter().any(|(n, v)| n == "cookie" && v == "sid=first"), "{:?}", app.requests()[1].headers);

    let engine = new_engine(EngineConfig { cookies: false, ..engine_config(Http3Mode::Off) });
    get(&engine, &format!("{}/sticky?q=one", http(addr))).await.expect("response");
    get(&engine, &format!("{}/sticky?q=two", http(addr))).await.expect("response");
    assert!(app.requests()[3].headers.iter().all(|(n, _)| n != "cookie"), "no cookies when disabled");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_compression_is_offered_and_custom_headers_sent() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let engine = new_engine(engine_config(Http3Mode::Off));
    get(&engine, &format!("{}/echo-headers", http(addr))).await.expect("response");
    let accept_encoding = app.request_header(0, "accept-encoding").expect("accept-encoding sent");
    for coding in ["gzip", "deflate", "br", "zstd"] {
        assert!(accept_encoding.contains(coding), "{accept_encoding} lacks {coding}");
    }

    let mut spec = RequestSpec::get(format!("{}/echo-headers", http(addr)));
    spec.headers.insert("x-token", http::HeaderValue::from_static("s3cret"));
    spec.headers.insert("USER-AGENT", http::HeaderValue::from_static("reflector-test"));
    engine.fetch(&spec).await.expect("response");
    assert_eq!(app.request_header(1, "x-token").as_deref(), Some("s3cret"));
    assert_eq!(app.request_header(1, "user-agent").as_deref(), Some("reflector-test"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_verification_and_private_cas() {
    let (id, ca_pem) = signed_by_private_ca();
    let app = App::new();
    let h2 = start_tls(app.clone(), &id, &[b"h2"]).await;
    let h3 = start_h3(app.clone(), &id).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle = dir.path().join("ca.pem");
    std::fs::write(&bundle, ca_pem).expect("write bundle");

    // Default, as v5: certificates are not verified.
    get(&new_engine(engine_config(Http3Mode::Off)), &format!("{}/attr?q=1", https(h2))).await.expect("unverified");

    // Verification against the system store only: the private CA is unknown.
    let strict = EngineConfig { verify_tls: true, ..engine_config(Http3Mode::Off) };
    let err = get(&new_engine(strict), &format!("{}/attr?q=1", https(h2))).await.expect_err("private CA");
    assert_eq!(err.kind, ErrorKind::Tls, "{err:?}");

    // With the CA in the bundle it is trusted, over TCP and over QUIC alike.
    let trusting = EngineConfig { verify_tls: true, ca_bundle: Some(bundle.clone()), ..engine_config(Http3Mode::Off) };
    let fetched = get(&new_engine(trusting), &format!("{}/attr?q=1", https(h2))).await.expect("trusted CA");
    assert_eq!(fetched.proto, Proto::Http2);
    let trusting = EngineConfig { verify_tls: true, ca_bundle: Some(bundle.clone()), ..engine_config(Http3Mode::Only) };
    let fetched = get(&new_engine(trusting), &format!("https://127.0.0.1:{h3}/attr?q=1")).await.expect("trusted CA over QUIC");
    assert_eq!(fetched.proto, Proto::Http3);

    // A bundle that is missing or unreadable is an error, not a silent fall-through.
    let broken = EngineConfig { ca_bundle: Some(dir.path().join("missing.pem")), ..engine_config(Http3Mode::Off) };
    assert!(reflector::http::Engine::new(broken, Arc::new(RateLimiter::new(0.0))).is_err());
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, b"not a certificate").expect("write");
    let broken = EngineConfig { ca_bundle: Some(empty), ..engine_config(Http3Mode::Off) };
    let built = reflector::http::Engine::new(broken, Arc::new(RateLimiter::new(0.0)));
    let message = built.err().map(|e| e.message).unwrap_or_default();
    assert!(message.contains("CA bundle"), "{message}");
}
