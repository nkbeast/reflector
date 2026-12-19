//! The binary, run the way a user runs it.

mod common;

use std::process::Stdio;

use common::*;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_reflector");

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

/// Runs the scanner with `args`, fast and without decorations, feeding `stdin`
/// to it. Blocking is fine here: the test servers run on the other workers.
fn scanner(extra: &[&str], stdin: Option<&str>) -> Run {
    let mut command = std::process::Command::new(BIN);
    command.args(["--no-banner", "--no-color", "-q", "--rate-limit", "0"]).args(extra).stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("start the binary");
    if let Some(input) = stdin {
        use std::io::Write;
        // Small enough to fit the pipe: writing cannot block on the child.
        child.stdin.take().unwrap().write_all(input.as_bytes()).expect("write stdin");
    }
    let output = child.wait_with_output().expect("the binary finishes");
    Run { code: output.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&output.stdout).into_owned(), stderr: String::from_utf8_lossy(&output.stderr).into_owned() }
}

/// The JSON finding lines of a run, in order.
fn findings(run: &Run) -> Vec<Value> {
    run.stdout.lines().map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("not JSON: {line:?} ({e})\nstderr:\n{}", run.stderr))).collect()
}

fn by<'a>(findings: &'a [Value], name: &str, location: &str) -> &'a Value {
    findings.iter().find(|f| f["param"] == name && f["param_location"] == location).unwrap_or_else(|| panic!("no {location} finding for {name}: {findings:?}"))
}

fn of<'a>(findings: &'a [Value], route: &str) -> &'a Value {
    findings.iter().find(|f| f["url"].as_str().unwrap_or("").contains(route)).unwrap_or_else(|| panic!("no finding for {route}: {findings:?}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn json_is_the_only_thing_on_stdout() {
    let addr = start_h1(App::new()).await;
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "-d", &format!("http://{addr}/attr?q=1&other=2")], None);

    assert_eq!(run.code, 0, "{}", run.stderr);
    let findings = findings(&run);
    assert_eq!(findings.len(), 1, "the parameter the page does not reflect is not a finding");
    assert_eq!(findings[0]["param"], "q");
    for key in ["url", "param", "param_location", "confidence", "unfiltered_chars", "line_number", "waf", "reflections", "payload_checks"] {
        assert!(findings[0].get(key).is_some(), "missing {key}");
    }
    assert_eq!(findings[0]["waf"], serde_json::Value::Null);
    assert_eq!(findings[0]["confidence"], "high");
    assert_eq!(findings[0]["payload_checks"][0]["outcome"], "passed");
    // Everything that is not a finding went to stderr.
    assert!(run.stderr.contains("Scan Summary") && run.stderr.contains("Scan complete."), "{}", run.stderr);
    assert!(!run.stdout.contains("Scan"), "{}", run.stdout);
    assert!(!run.stdout.contains('\x1b'), "colours are off");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn human_output_and_a_results_file() {
    let addr = start_h1(App::new()).await;
    let out = std::env::temp_dir().join(format!("reflector-cli-{}.jsonl", std::process::id()));
    let out_arg = out.to_string_lossy().into_owned();
    let run = scanner(&["--http3", "off", "--no-waf", "-o", &out_arg, "-d", &format!("http://{addr}/sanitize?q=1")], None);

    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stdout.contains("Unfiltered Chars:"), "{}", run.stdout);
    assert!(run.stdout.contains("attribute value (double-quoted) value of <input>"), "{}", run.stdout);
    // What the filter did to the classic payloads, and the note it earns.
    assert!(run.stdout.contains("Whole payloads: 0 of 6 come back intact  6 rewritten"), "{}", run.stdout);
    assert!(run.stdout.contains("<img src=x onerror=alert(1)>   came back as <img src=x aler(1)>"), "{}", run.stdout);
    assert!(run.stdout.contains("not one of 6 classic payloads comes back whole"), "{}", run.stdout);
    assert!(run.stderr.contains("Results saved to:"), "{}", run.stderr);
    assert!(!run.stderr.contains("Unfiltered Chars"), "findings are not repeated on stderr");

    let saved = std::fs::read_to_string(&out).expect("results file");
    let _ = std::fs::remove_file(&out);
    let lines: Vec<&str> = saved.lines().collect();
    assert_eq!(lines.len(), 1, "{saved}");
    let finding: Value = serde_json::from_str(lines[0]).expect("a JSON line");
    assert_eq!(finding["payload_checks"].as_array().unwrap().len(), 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn urls_from_stdin_and_from_a_list() {
    let addr = start_h1(App::new()).await;
    let base = format!("http://{addr}");
    let run = scanner(&["--json", "--http3", "off", "--no-waf"], Some(&format!("{base}/attr?q=1\n\nnot a url at all\n{base}/static?q=1\n")));
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(findings(&run).len(), 1, "{:?}", run.stdout);
    assert!(run.stderr.contains("could not be used"), "{}", run.stderr);

    let list = std::env::temp_dir().join(format!("reflector-cli-{}.txt", std::process::id()));
    std::fs::write(&list, format!("{base}/event?q=1\n{base}/attr?q=1\n")).expect("write the list");
    let list_arg = list.to_string_lossy().into_owned();
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "-l", &list_arg], None);
    let _ = std::fs::remove_file(&list);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let findings = findings(&run);
    assert_eq!(findings.len(), 2, "{findings:?}");
    let handler = findings.iter().find(|f| f["url"].as_str().unwrap().contains("/event?")).expect("the handler finding");
    assert_eq!((handler["reflections"][0]["context"]["role"].as_str(), handler["reflections"][0]["context"]["script"].as_str()), (Some("event_handler"), Some("js_string_sq")));
    assert_eq!(handler["confidence"], "high");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_saved_request_is_tested_all_over() {
    let addr = start_h1(App::new()).await;
    let dir = std::env::temp_dir();
    let path = |name: &str| dir.join(format!("reflector-cli-{}-{name}", std::process::id()));
    let (query_and_cookies, headers) = (path("qc.txt"), path("h.txt"));
    std::fs::write(&query_and_cookies, format!("GET /sticky?q=1 HTTP/1.1\nHost: {addr}\nCookie: theme=dark; sid=abc\nReferer: http://example.invalid/\n\n")).expect("write the request");
    std::fs::write(&headers, format!("GET /echo-headers HTTP/1.1\nHost: {addr}\nReferer: http://example.invalid/page\nX-Webhook: https://example.invalid/cb\n\n")).expect("write the request");
    let (qc, h) = (query_and_cookies.to_string_lossy().into_owned(), headers.to_string_lossy().into_owned());
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--scheme", "http", "-r", &qc, "--inject-cookies"], None);
    let run_headers = scanner(&["--json", "--http3", "off", "--no-waf", "--scheme", "http", "-r", &h, "--inject-headers"], None);
    let _ = (std::fs::remove_file(&query_and_cookies), std::fs::remove_file(&headers));

    assert_eq!((run.code, run_headers.code), (0, 0), "{}\n{}", run.stderr, run_headers.stderr);
    let query_and_cookie = findings(&run);
    by(&query_and_cookie, "q", "query");
    by(&query_and_cookie, "sid", "cookie");
    // Only the cookies were asked for: the Referer of the request is left alone.
    assert!(query_and_cookie.iter().all(|f| f["param_location"] != "header"), "{query_and_cookie:?}");

    // Without a list, the default headers are tested.
    let header_findings = findings(&run_headers);
    by(&header_findings, "referer", "header");
    by(&header_findings, "user-agent", "header");
    by(&header_findings, "x-forwarded-for", "header");
    assert!(header_findings.iter().all(|f| f["param"] != "x-webhook"), "{header_findings:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everything_the_binary_can_do_over_http3() {
    let port = start_h3(App::new(), &self_signed()).await;
    let base = format!("https://127.0.0.1:{port}");
    let run = scanner(&["--json", "--http3", "only", "--no-waf", "--poc", "-d", &format!("{base}/url?q=1")], None);

    assert_eq!(run.code, 0, "{}", run.stderr);
    let findings = findings(&run);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["http_version"], "HTTP/3");
    assert_eq!(findings[0]["poc"]["payload"], "javascript:alert(1)//");
    let url = findings[0]["poc"]["url"].as_str().unwrap();
    assert!(url.starts_with(&format!("{base}/url?q=")) && url.contains("javascript%3Aalert"), "{url}");
    let curl = findings[0]["poc"]["curl"].as_str().unwrap();
    assert!(curl.contains("--http3-only") && curl.contains("javascript%3Aalert%281%29%2F%2F"), "{curl}");
    assert_eq!(findings[0]["confidence"], "high");
    assert!(findings[0]["reflections"][0]["context"]["at_value_start"] == true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn confidence_filters_and_the_parameter_filters() {
    let addr = start_h1(App::new()).await;
    let base = format!("http://{addr}");
    let input = format!("{base}/attr?q=1\n{base}/filter?q=1\n{base}/json?cb=1\n{base}/event-enc?q=1\n{base}/url-enc?q=1\n");

    let run = scanner(&["--json", "--http3", "off", "--no-waf"], Some(&input));
    let all = findings(&run);
    assert_eq!(all.len(), 5, "{all:?}");
    let level = |route: &str| of(&all, route)["confidence"].as_str().unwrap();
    assert_eq!([level("/attr"), level("/filter"), level("/json"), level("/event-enc"), level("/url-enc")], ["high", "low", "low", "medium", "medium"]);

    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--min-confidence", "medium"], Some(&input));
    let kept = findings(&run);
    assert_eq!(kept.len(), 3, "{kept:?}");
    assert!(kept.iter().all(|f| matches!(f["confidence"].as_str(), Some("high" | "medium"))));

    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--only-params", "name"], Some(&format!("{base}/attr?q=1\n{base}/js?name=1\n")));
    assert_eq!(findings(&run).len(), 1);

    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--skip-params", "q,name"], Some(&format!("{base}/attr?q=1\n{base}/js?name=1\n")));
    assert!(findings(&run).is_empty());
    assert!(run.stderr.contains("Scan complete."), "{}", run.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encoded_values_need_the_decoders_flag() {
    let addr = start_h1(App::new()).await;
    let url = format!("http://{addr}/b64?d=SGVsbG8=");
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--poc", "-d", &url], None);
    assert!(findings(&run).is_empty(), "not reflected as it is sent: {}", run.stdout);

    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--poc", "--decoders", "hex,base64", "-d", &url], None);
    let findings = findings(&run);
    assert_eq!(findings.len(), 1, "{}", run.stderr);
    assert_eq!(findings[0]["decoder"], "base64");
    // The PoC replaces the value, so it is the encoded payload alone.
    assert_eq!(findings[0]["poc"]["payload"], "\"><svg onload=alert(1)>");
    let poc_url = findings[0]["poc"]["url"].as_str().unwrap();
    assert!(poc_url.contains("d=Ij48c3ZnIG9ubG9hZD1hbGVydCgxKT4"), "{poc_url}");
    assert!(run.stderr.contains("Decoder probes"), "{}", run.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payload_checks_can_be_switched_off() {
    let addr = start_h1(App::new()).await;
    let url = format!("http://{addr}/attr?q=1");
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--no-payloads", "-d", &url], None);
    let findings = findings(&run);
    assert_eq!(findings.len(), 1);
    assert!(findings[0].get("payload_checks").is_none(), "{}", findings[0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn v5_rate_limit_flag_and_configuration_errors() {
    let addr = start_h1(App::new()).await;
    // v5's `-rl 0` is two characters and takes a value.
    let output = std::process::Command::new(BIN)
        .args(["--no-banner", "--no-color", "-q", "--json", "--http3", "off", "--no-waf", "-rl", "0", "-d", &format!("http://{addr}/attr?q=1")])
        .stdin(Stdio::null())
        .output()
        .expect("the binary finishes");
    let run = Run { code: output.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&output.stdout).into_owned(), stderr: String::from_utf8_lossy(&output.stderr).into_owned() };
    assert_eq!((run.code, findings(&run).len()), (0, 1), "{}", run.stderr);
    // The glued form too.
    let output = std::process::Command::new(BIN)
        .args(["--no-banner", "--no-color", "-q", "--json", "--http3", "off", "--no-waf", "-rl=0", "-d", &format!("http://{addr}/attr?q=1")])
        .stdin(Stdio::null())
        .output()
        .expect("the binary finishes");
    let run = Run { code: output.status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&output.stdout).into_owned(), stderr: String::from_utf8_lossy(&output.stderr).into_owned() };
    assert_eq!((run.code, findings(&run).len()), (0, 1), "{}", run.stderr);

    // A malformed option is refused before anything is sent.
    let run = scanner(&["--http3", "off", "-H", "no colon here", "-d", &format!("http://{addr}/attr?q=1")], None);
    assert_eq!(run.code, 2, "{}", run.stderr);
    assert!(run.stderr.contains("--header expects"), "{}", run.stderr);
    assert!(run.stdout.is_empty());

    // A float that is not a number is refused like any other bad value, not a panic.
    let run = scanner(&["--http3", "off", "--timeout", "nan", "-d", &format!("http://{addr}/attr?q=1")], None);
    assert_eq!((run.code, run.stdout.as_str()), (2, ""), "{}", run.stderr);
    assert!(run.stderr.contains("--timeout must be between"), "{}", run.stderr);

    let run = scanner(&["--http3", "off", "--min-confidence", "nope", "-d", "x"], None);
    assert_ne!(run.code, 0);
    let run = scanner(&["--http3", "off", "--decoders", "rot13", "-d", &format!("http://{addr}/attr?q=1")], None);
    assert_eq!((run.code, run.stdout.as_str()), (2, ""), "{}", run.stderr);
    assert!(run.stderr.contains("unknown decoder \"rot13\""), "{}", run.stderr);

    // Nothing to do is not an error.
    let run = scanner(&["--http3", "off"], Some(""));
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stdout.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dom_sinks_of_a_page_without_parameters() {
    // Nothing is injected: the page is fetched for what its script does.
    let addr = start_h1(App::new()).await;
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "-d", &format!("http://{addr}/dom")], None);
    assert_eq!(run.code, 0, "{}", run.stderr);
    let lines = findings(&run);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["type"], "dom");
    assert!(lines[0].get("param").is_none(), "not a parameter finding: {lines:?}");
    assert_eq!(lines[0]["flows"][0]["source"], "location.hash");
    assert_eq!(lines[0]["flows"][0]["sink"], "innerHTML");
    assert_eq!(lines[0]["confidence"], "high");
    assert_eq!(lines[0]["scripts"]["inline"], 1);
    assert!(run.stderr.contains("Pages read for DOM sinks") && run.stderr.contains("DOM flows reported"), "{}", run.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dom_sinks_can_be_switched_off_and_extended() {
    let addr = start_h1(App::new()).await;
    // Off: a page without a value to test has nothing to be asked for.
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--no-dom", "-d", &format!("http://{addr}/dom")], None);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stdout.is_empty(), "{}", run.stdout);
    assert!(run.stderr.contains("No testable value found"), "{}", run.stderr);

    // The server encodes the value it reflects into a hidden input. Without reading
    // the page that is as far as it goes…
    let encoded = format!("http://{addr}/dom-gadget-enc?q=1");
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--no-dom", "-d", &encoded], None);
    let lines = findings(&run);
    assert!(lines.iter().all(|f| f["confidence"] != "high" && f.get("dom").is_none()), "{lines:?}");

    // …with the page's script, which copies the input into the document as HTML,
    // the same reflection runs: the browser decodes the value when it reads it.
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "-d", &encoded], None);
    let lines = findings(&run);
    // Two lines: the page, for what its script does, and the parameter it makes dangerous.
    assert_eq!(lines.len(), 2, "{lines:?}");
    let page = lines.iter().find(|f| f["type"] == "dom").expect("the page");
    let finding = lines.iter().find(|f| f["param"] == "q").expect("the parameter");
    assert_eq!(page["flows"][0]["element"], "query");
    assert_eq!(finding["confidence"], "high");
    assert_eq!(finding["dom"][0]["element"], "query");
    assert!(finding["notes"].to_string().contains("reflected DOM XSS"), "{finding}");

    // The scripts a page references are fetched only when asked for.
    let plain = scanner(&["--json", "--http3", "off", "--no-waf", "-d", &format!("http://{addr}/dom-external")], None);
    assert!(findings(&plain).is_empty(), "{}", plain.stdout);
    let run = scanner(&["--json", "--http3", "off", "--no-waf", "--dom-external", "-d", &format!("http://{addr}/dom-external")], None);
    let lines = findings(&run);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["flows"][0]["script"], format!("http://{addr}/assets/app.js"));
    assert_eq!(lines[0]["flows"][0]["source"], "window.name");
    assert!(run.stderr.contains("Script fetches (DOM)"), "{}", run.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dom_sinks_in_the_human_output() {
    let addr = start_h1(App::new()).await;
    let run = scanner(&["--http3", "off", "--no-waf", "-d", &format!("http://{addr}/dom-message")], None);
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert!(run.stdout.contains("Potential XSS Found! (High Confidence)"), "{}", run.stdout);
    assert!(run.stdout.contains("DOM:") && run.stdout.contains("Flow:") && run.stdout.contains("postMessage (event.data)") && run.stdout.contains("innerHTML"), "{}", run.stdout);
    assert!(run.stdout.contains("inline #1 line 7"), "{}", run.stdout);
    // The reflected value that the page's script carries on is explained with the parameter.
    let run = scanner(&["--http3", "off", "--no-waf", "-d", &format!("http://{addr}/dom-gadget?q=1")], None);
    assert!(run.stdout.contains("reflected DOM XSS") && run.stdout.contains("#query"), "{}", run.stdout);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_mode_sends_one_batched_probe_per_parameter() {
    let app = App::new();
    let addr = start_h1(app.clone()).await;
    let url = format!("http://{addr}/attr?q=1&name=2");
    let plain = scanner(&["--json", "--http3", "off", "--no-waf", "--no-payloads", "-d", &url], None);
    let sent_plain = app.requests().len();
    let fast = scanner(&["--json", "--http3", "off", "--no-waf", "--no-payloads", "--fast", "-d", &url], None);
    assert_eq!((plain.code, fast.code), (0, 0), "{}\n{}", plain.stderr, fast.stderr);
    // The reflected parameter: 18 requests without fast mode, 3 with it; plus the baseline of the one the page does not reflect.
    assert_eq!((sent_plain, app.requests().len() - sent_plain), (19, 4));
    let strip = |run: &Run| -> Vec<Value> {
        findings(run)
            .into_iter()
            .map(|mut finding| {
                finding.as_object_mut().expect("a finding").remove("final_url");
                finding
            })
            .collect()
    };
    assert_eq!(strip(&plain), strip(&fast));
    assert!(fast.stderr.contains("Batched probes (fast mode)"), "{}", fast.stderr);

    // Said at startup, next to the pace the scan keeps.
    let output = std::process::Command::new(BIN)
        .args(["--no-color", "--http3", "off", "--no-waf", "--no-payloads", "--fast", "-d", &url])
        .stdin(Stdio::null())
        .output()
        .expect("the binary finishes");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Fast mode") && stderr.contains("No rate limit: at most 60 requests in flight"), "{stderr}");
}
