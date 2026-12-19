//! Output: console findings, JSON Lines, the summary and Discord notifications.
//!
//! Results go to stdout and everything else (banner, progress, diagnostics,
//! summary) to stderr, so `reflector -l urls.txt 2>/dev/null` yields clean
//! findings. v5 interleaved all of it on stdout.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Duration;

use anstyle::{AnsiColor, Style};
use serde_json::json;

use crate::classify::Confidence;
use crate::model::{DomFinding, Finding};
use crate::payloads::Outcome as PayloadOutcome;
use crate::probe::{char_label, CharStatus, Where};
use crate::scanner::Outcome;

/// The banner: the mark, the version and what the tool does, centred in a box.
/// Only narrow characters, so the border lines up in every terminal.
pub fn banner() -> String {
    const WIDTH: usize = 62;
    let lines = [
        format!("< REFLECTOR /> {}", env!("CARGO_PKG_VERSION")),
        "reflected values, DOM sinks, HTTP/1.1, HTTP/2, HTTP/3".to_string(),
        "by nkbeast  |  github.com/nkbeast/reflector".to_string(),
    ];
    let mut out = String::from("┌");
    out.push_str(&"─".repeat(WIDTH));
    out.push_str("┐\n");
    for line in &lines {
        let pad = WIDTH.saturating_sub(line.chars().count());
        out.push('│');
        out.push_str(&" ".repeat(pad / 2));
        out.push_str(line);
        out.push_str(&" ".repeat(pad - pad / 2));
        out.push_str("│\n");
    }
    out.push('└');
    out.push_str(&"─".repeat(WIDTH));
    out.push('┘');
    out
}

fn dim() -> Style {
    Style::new().fg_color(Some(AnsiColor::BrightBlack.into()))
}

fn red() -> Style {
    Style::new().fg_color(Some(AnsiColor::Red.into()))
}

fn yellow() -> Style {
    Style::new().fg_color(Some(AnsiColor::Yellow.into()))
}

fn cyan() -> Style {
    Style::new().fg_color(Some(AnsiColor::Cyan.into()))
}

fn green() -> Style {
    Style::new().bold().fg_color(Some(AnsiColor::Green.into()))
}

fn paint(style: Style, text: &str) -> String {
    // `{style}` writes the escape sequence, `{style:#}` the matching reset.
    format!("{style}{text}{style:#}")
}

fn confidence_style(confidence: Confidence) -> Style {
    match confidence {
        Confidence::High => Style::new().bold().fg_color(Some(AnsiColor::Yellow.into())),
        Confidence::Medium => Style::new().fg_color(Some(AnsiColor::Yellow.into())),
        Confidence::Low => Style::new().fg_color(Some(AnsiColor::Cyan.into())),
        Confidence::Info => dim(),
    }
}

/// Thousands separators, as v5's summary used.
pub fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn human_bytes(n: u64) -> String {
    match n {
        0..=1023 => format!("{n} B"),
        1024..=1_048_575 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

/// A simple box table, in the spirit of v5's `rich.Table`.
fn table(title: &str, columns: &[&str], rows: &[Vec<String>], align_right: &[bool]) -> String {
    let mut widths: Vec<usize> = columns.iter().map(|c| c.chars().count()).collect();
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    // Every line is `│` + for each column (space, cell, space, `│`) = Σ(w + 3) + 1 characters.
    let line_width: usize = widths.iter().sum::<usize>() + 3 * widths.len() + 1;
    let rule = |left: &str, mid: &str, right: &str| {
        let mut s = String::from(left);
        for w in &widths {
            s.push_str(&"─".repeat(w + 2));
            s.push_str(mid);
        }
        s.truncate(s.len() - mid.len());
        s.push_str(right);
        s
    };
    let line = |cells: &[String]| {
        let mut s = String::from("│");
        for ((cell, w), right) in cells.iter().zip(&widths).zip(align_right) {
            let pad = w - cell.chars().count();
            if *right {
                s.push_str(&format!(" {}{} │", " ".repeat(pad), cell));
            } else {
                s.push_str(&format!(" {}{} │", cell, " ".repeat(pad)));
            }
        }
        s
    };
    let mut out = String::new();
    out.push_str(&format!("{}\n", rule("┌", "┬", "┐")));
    out.push_str(&format!("│{:^inner$}│\n", title, inner = line_width - 2));
    out.push_str(&format!("{}\n", rule("├", "┼", "┤")));
    out.push_str(&format!("{}\n", line(&columns.iter().map(|c| c.to_string()).collect::<Vec<_>>())));
    out.push_str(&format!("{}\n", rule("├", "┼", "┤")));
    for (i, row) in rows.iter().enumerate() {
        out.push_str(&format!("{}\n", line(row)));
        if i + 1 < rows.len() {
            out.push_str(&format!("{}\n", rule("├", "┼", "┤")));
        }
    }
    out.push_str(&rule("└", "┴", "┘"));
    out
}

fn site_line(site: &crate::probe::Site) -> String {
    let place = match site.where_ {
        Where::Body => format!("body {}:{}", site.line, site.col),
        Where::Header => format!("header {}", site.header.as_deref().unwrap_or("?")),
    };
    match &site.context {
        Some(context) => format!("{} {place}  {}", paint(dim(), "↳"), context.describe()),
        None => format!("{} {place}", paint(dim(), "↳")),
    }
}

/// v5's block, followed by what the Rust edition found out about the reflection.
fn print_human(finding: &Finding) {
    anstream::println!("{}", paint(confidence_style(finding.confidence), finding.confidence.label()));
    if let Some(waf) = &finding.waf {
        anstream::println!("{} {}", paint(red(), "Web Application Firewall:"), waf);
    }
    anstream::println!("URL: {}", finding.url);
    anstream::println!("Param: {}", paint(yellow(), &finding.param));
    anstream::println!("Line: {}", paint(cyan(), &finding.line_number.to_string()));
    anstream::println!("Unfiltered Chars: {}", paint(red(), &finding.unfiltered_display()));
    for site in &finding.reflections {
        anstream::println!("{}", site_line(site));
    }
    let filtered: Vec<String> = finding
        .char_status
        .iter()
        .filter(|(ch, status)| **status != CharStatus::Unfiltered && !finding.char_encoding.contains_key(ch))
        .map(|(ch, status)| {
            let transform = finding.transforms.get(ch).filter(|t| !t.is_empty()).map(|t| format!(" {t}")).unwrap_or_default();
            format!("{}{} ({})", char_label(*ch), transform, status.label())
        })
        .collect();
    if !filtered.is_empty() {
        anstream::println!("{} {}", paint(dim(), "Filtered:"), filtered.join("  "));
    }
    if !finding.char_encoding.is_empty() {
        let via: Vec<String> = finding.char_encoding.iter().map(|(ch, enc)| format!("{} ({})", char_label(*ch), enc.name())).collect();
        anstream::println!("{} {}   {}", paint(yellow(), "Filter bypass:"), via.join("  "), paint(dim(), "— only with this request encoding"));
    }
    print_payload_checks(finding);
    for note in &finding.notes {
        anstream::println!("{} {}", paint(yellow(), "Note:"), note);
    }
    if let Some(poc) = &finding.poc {
        anstream::println!("{} {}", paint(green(), "PoC:"), poc.url);
        anstream::println!("{} payload {}  ({})", paint(dim(), "     "), poc.payload, poc.context);
    }
    anstream::println!();
}

/// What the application made of the classic payloads sent whole.
fn print_payload_checks(finding: &Finding) {
    let checks = &finding.payload_checks;
    if checks.is_empty() {
        return;
    }
    let count = |outcome| checks.iter().filter(|c| c.outcome == outcome).count();
    let (altered, blocked, dropped) = (count(PayloadOutcome::Altered), count(PayloadOutcome::Blocked), count(PayloadOutcome::Dropped));
    let passed = count(PayloadOutcome::Passed);
    let mut tally = format!("{passed} of {} come back intact", checks.len());
    for (n, word) in [(blocked, "refused"), (altered, "rewritten"), (dropped, "dropped")] {
        if n > 0 {
            tally.push_str(&format!("  {n} {word}"));
        }
    }
    let style = if passed > 0 { yellow() } else { dim() };
    anstream::println!("{} {}", paint(style, "Whole payloads:"), tally);
    for check in checks.iter().filter(|c| c.outcome != PayloadOutcome::Passed) {
        let fate = match (&check.outcome, &check.shown) {
            (PayloadOutcome::Altered, Some(shown)) => format!("{} {shown}", paint(dim(), "came back as")),
            (PayloadOutcome::Altered, None) => paint(dim(), "cut off entirely").to_string(),
            (PayloadOutcome::Blocked, _) => paint(red(), "refused").to_string(),
            _ => paint(dim(), "dropped").to_string(),
        };
        anstream::println!("{} {}   {}", paint(dim(), "  ✗"), check.payload, fate);
    }
}

/// A page whose script carries attacker-controlled values to a sink.
fn print_dom(finding: &DomFinding) {
    anstream::println!("{}", paint(confidence_style(finding.confidence), finding.confidence.label()));
    anstream::println!("URL: {}", finding.url);
    anstream::println!("{} {}", paint(yellow(), "DOM:"), "the value reaches a sink in the browser without the server seeing any of it");
    for flow in &finding.flows {
        anstream::println!("{} {} {} {}", paint(yellow(), "Flow:"), paint(cyan(), &flow.source), paint(dim(), "→"), flow.sink);
        anstream::println!("{} {} line {}  {}", paint(dim(), "↳"), flow.script, flow.line, flow.snippet);
        for step in &flow.via {
            anstream::println!("{} carried by  {}", paint(dim(), "↳"), step);
        }
        if let Some(element) = &flow.element {
            anstream::println!("{} read from #{element} of the page: it runs when the server reflects into that element", paint(dim(), "↳"));
        }
        if flow.origin_checked {
            anstream::println!("{} the handler compares where the message comes from", paint(dim(), "↳"));
        }
    }
    for binding in &finding.bindings {
        anstream::println!("{} {} = {:?} (line {})", paint(yellow(), "Binding:"), binding.directive, binding.expression, binding.line);
        anstream::println!("{} the framework writes this as HTML: check what feeds the expression", paint(dim(), "↳"));
    }
    if !finding.sources.is_empty() {
        anstream::println!("{} {}", paint(dim(), "Reads:"), finding.sources.join(", "));
    }
    if finding.scripts.unfetched > 0 {
        anstream::println!("{} {} external script(s) were not read; --dom-external reads them", paint(yellow(), "Note:"), finding.scripts.unfetched);
    }
    anstream::println!();
}

/// Plain text of a DOM finding, for the Discord webhook.
fn discord_dom(finding: &DomFinding) -> String {
    let mut text = format!("{} (DOM)\nURL: {}\n", finding.confidence.label(), finding.url);
    for flow in finding.flows.iter().take(12) {
        text.push_str(&format!("Flow: {} -> {}  ({} line {})\n", flow.source, flow.sink, flow.script, flow.line));
    }
    for binding in finding.bindings.iter().take(12) {
        text.push_str(&format!("Binding: {} = {:?} (line {})\n", binding.directive, binding.expression, binding.line));
    }
    format!("````text\n{text}````")
}

/// Plain text of a finding, for the Discord webhook (v5's format plus context).
fn discord_message(finding: &Finding) -> String {
    let mut text = format!("{}\n", finding.confidence.label());
    if let Some(waf) = &finding.waf {
        text.push_str(&format!("Web Application Firewall: {waf}\n"));
    }
    text.push_str(&format!("URL: {}\nParam: {}\nLine: {}\nUnfiltered Chars: {}\n", finding.url, finding.param, finding.line_number, finding.unfiltered_display()));
    let contexts: Vec<String> = finding.reflections.iter().filter_map(|s| s.context.as_ref().map(|c| c.describe())).collect();
    if !contexts.is_empty() {
        text.push_str(&format!("Context: {}\n", contexts.join("; ")));
    }
    for note in &finding.notes {
        text.push_str(&format!("Note: {note}\n"));
    }
    if !finding.payload_checks.is_empty() {
        let passed = finding.payload_checks.iter().filter(|c| c.outcome == PayloadOutcome::Passed).count();
        text.push_str(&format!("Whole payloads: {passed} of {} come back intact\n", finding.payload_checks.len()));
    }
    if let Some(poc) = &finding.poc {
        text.push_str(&format!("PoC: {}\n", poc.url));
    }
    // A code block keeps URLs and the backtick among the characters from being
    // read as Discord markdown; four backticks survive any triple backtick in a URL.
    format!("````text\n{text}````")
}

/// Delivers findings to the configured destinations.
pub struct Reporter {
    json: bool,
    file: Option<BufWriter<File>>,
    discord: Option<tokio::sync::mpsc::Sender<String>>,
    by_confidence: [u64; 4],
}

impl Reporter {
    pub fn new(json: bool, output: Option<&Path>, discord: Option<tokio::sync::mpsc::Sender<String>>) -> std::io::Result<Reporter> {
        let file = match output {
            Some(path) => Some(BufWriter::new(File::create(path)?)),
            None => None,
        };
        Ok(Reporter { json, file, discord, by_confidence: [0; 4] })
    }

    pub fn finding(&mut self, finding: &Finding) {
        self.by_confidence[[Confidence::High, Confidence::Medium, Confidence::Low, Confidence::Info]
            .iter()
            .position(|level| *level == finding.confidence)
            .unwrap_or(3)] += 1;
        let line = serde_json::to_string(finding).unwrap_or_else(|e| {
            anstream::eprintln!("{} could not serialize a finding: {e}", paint(red(), "!"));
            String::new()
        });
        self.write(&line);
        if self.json {
            println!("{line}");
        } else {
            print_human(finding);
        }
        if let Some(discord) = &self.discord {
            let _ = discord.try_send(discord_message(finding));
        }
    }

    /// A page whose script carries attacker-controlled values to a sink.
    pub fn dom(&mut self, finding: &DomFinding) {
        self.by_confidence[[Confidence::High, Confidence::Medium, Confidence::Low, Confidence::Info]
            .iter()
            .position(|level| *level == finding.confidence)
            .unwrap_or(3)] += 1;
        let line = serde_json::to_string(finding).unwrap_or_else(|e| {
            anstream::eprintln!("{} could not serialize a finding: {e}", paint(red(), "!"));
            String::new()
        });
        self.write(&line);
        if self.json {
            println!("{line}");
        } else {
            print_dom(finding);
        }
        if let Some(discord) = &self.discord {
            let _ = discord.try_send(discord_dom(finding));
        }
    }

    /// Appends a JSON line to the output file, if there is one.
    fn write(&mut self, line: &str) {
        if let Some(file) = self.file.as_mut() {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }

    pub fn waf(&self, origin: &str, verdict: &crate::waf::WafVerdict) {
        let text = verdict.summary().unwrap_or_else(|| "none detected".to_string());
        anstream::eprintln!("{} {} {}", paint(dim(), "[waf]"), origin, text);
    }

    pub fn debug(&self, message: &str) {
        anstream::eprintln!("{}", paint(dim(), message));
    }

    pub fn interrupted(&self) {
        anstream::eprintln!("{}", paint(red(), "[!] Scan interrupted by user."));
    }

    pub fn summary(&self, outcome: &Outcome, output: Option<&Path>) {
        let stats = &outcome.stats;
        let row = |metric: &str, value: String| vec![metric.to_string(), value];
        let mut rows = vec![
            row("Parameters queued", thousands(stats.total_params)),
            row("Parameters tested", thousands(stats.tested)),
            row("Dynamically reflecting", thousands(stats.dynamic)),
            row("Not reflecting", thousands(stats.not_dynamic)),
            row("Findings", thousands(stats.findings)),
            row("Errors (baseline requests)", thousands(stats.errors)),
        ];
        if stats.dom_pages > 0 {
            rows.push(row("Pages read for DOM sinks", thousands(stats.dom_pages)));
            rows.push(row("DOM flows reported", thousands(stats.dom_flows)));
        }
        if stats.probe_errors > 0 {
            rows.push(row("Probe request errors", thousands(stats.probe_errors)));
        }
        if stats.below_threshold > 0 {
            rows.push(row("Below confidence threshold", thousands(stats.below_threshold)));
        }
        if stats.duplicates > 0 {
            rows.push(row("Duplicates skipped", thousands(stats.duplicates)));
        }
        rows.push(row("Elapsed", format!("{:.1}s", outcome.elapsed.as_secs_f64())));
        anstream::eprintln!("{}", table("Scan Summary", &["Metric", "Value"], &rows, &[false, true]));

        let requests = &outcome.http;
        let mut request_rows = vec![
            row("Requests sent", format!("{} ({})", thousands(requests.requests), thousands(requests.retries) + " retries")),
            row("HTTP/1.1 · HTTP/2 · HTTP/3", format!("{} · {} · {}", thousands(requests.http1), thousands(requests.http2), thousands(requests.http3))),
            row("Response data", human_bytes(requests.bytes)),
        ];
        if stats.decoder_requests > 0 {
            request_rows.push(row("Decoder probes", thousands(stats.decoder_requests)));
        }
        if stats.batch_requests > 0 {
            request_rows.push(row("Batched probes (fast mode)", thousands(stats.batch_requests)));
        }
        if stats.dom_requests > 0 {
            request_rows.push(row("Script fetches (DOM)", thousands(stats.dom_requests)));
        }
        if stats.encoding_requests > 0 {
            request_rows.push(row("Encoding probes", thousands(stats.encoding_requests)));
        }
        if stats.payload_requests > 0 {
            request_rows.push(row("Whole-payload checks", thousands(stats.payload_requests)));
        }
        if stats.poc_requests > 0 {
            request_rows.push(row("PoC requests (verified)", format!("{} ({})", thousands(stats.poc_requests), thousands(stats.pocs))));
        }
        if requests.h3_fallbacks > 0 {
            request_rows.push(row("HTTP/3 → TCP fallbacks", thousands(requests.h3_fallbacks)));
        }
        anstream::eprintln!();
        anstream::eprintln!("{}", table("HTTP", &["Metric", "Value"], &request_rows, &[false, true]));

        let levels = [("high", self.by_confidence[0]), ("medium", self.by_confidence[1]), ("low", self.by_confidence[2]), ("info", self.by_confidence[3])];
        let confidence_rows: Vec<Vec<String>> = levels.iter().filter(|(_, n)| *n > 0).map(|(level, n)| row(level, thousands(*n))).collect();
        if !confidence_rows.is_empty() {
            anstream::eprintln!();
            anstream::eprintln!("{}", table("Findings by Confidence", &["Confidence", "Count"], &confidence_rows, &[false, true]));
        }

        if !outcome.waf_checks.is_empty() {
            let waf_rows: Vec<Vec<String>> = outcome
                .waf_checks
                .iter()
                .map(|(origin, verdict)| row(origin, verdict.summary().unwrap_or_else(|| "not detected".into())))
                .collect();
            anstream::eprintln!();
            anstream::eprintln!("{}", table("WAF per origin (with findings)", &["Origin", "WAF"], &waf_rows, &[false, false]));
        }

        if let Some(output) = output {
            anstream::eprintln!();
            anstream::eprintln!("{} {}", paint(yellow(), "Results saved to:"), output.display());
        }
        if outcome.interrupted {
            anstream::eprintln!("{}", paint(red(), "Scan stopped early; unreported results may be incomplete."));
        } else {
            anstream::eprintln!("{}", paint(green(), "Scan complete."));
        }
    }
}

/// Posts Discord notifications one at a time, honouring rate limits.
pub async fn discord_sender(webhook: String, mut queue: tokio::sync::mpsc::Receiver<String>) {
    let client = match reqwest::Client::builder().use_rustls_tls().timeout(Duration::from_secs(10)).build() {
        Ok(client) => client,
        Err(e) => {
            anstream::eprintln!("{} Discord client: {e}", paint(red(), "!"));
            let _ = queue.recv().await;
            return;
        }
    };
    while let Some(message) = queue.recv().await {
        let body = json!({ "content": message }).to_string();
        let mut attempt = 0;
        loop {
            let request = client.post(&webhook).header(reqwest::header::CONTENT_TYPE, "application/json").body(body.clone());
            match request.send().await {
                Ok(response) if response.status().as_u16() == 429 && attempt < 3 => {
                    let retry_after = response
                        .text()
                        .await
                        .ok()
                        .and_then(|body| serde_json::from_str::<serde_json::Value>(&body).ok())
                        .and_then(|v| v["retry_after"].as_f64())
                        .unwrap_or(1.0);
                    tokio::time::sleep(Duration::from_secs_f64(retry_after.max(0.5))).await;
                    attempt += 1;
                }
                Ok(response) if !response.status().is_success() => {
                    anstream::eprintln!("{} Discord webhook returned HTTP {}: {}", paint(red(), "!"), response.status(), response.text().await.unwrap_or_default());
                    break;
                }
                Ok(_) => break,
                Err(e) => {
                    anstream::eprintln!("{} Failed to send Discord webhook: {e}", paint(red(), "!"));
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_000), "1,000");
        assert_eq!(thousands(1_234_567), "1,234,567");
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(10_000), "9.8 KB");
        assert_eq!(human_bytes(5 * 1_048_576), "5.0 MB");
    }

    #[test]
    fn the_banner_is_a_closed_box_with_the_version() {
        let b = banner();
        let widths: Vec<usize> = b.lines().map(|l| l.chars().count()).collect();
        assert!(widths.windows(2).all(|w| w[0] == w[1]), "{b}");
        assert!(b.starts_with('┌') && b.ends_with('┘') && b.lines().count() == 5, "{b}");
        assert!(b.contains(&format!("< REFLECTOR /> {}", env!("CARGO_PKG_VERSION"))), "{b}");
        assert!(b.is_ascii() || !b.chars().any(|c| ('\u{1100}'..='\u{115f}').contains(&c)), "no wide characters");
    }

    #[test]
    fn tables_have_consistent_width() {
        let t = table("T", &["Metric", "Value"], &[vec!["Parameters".into(), "1,000".into()], vec!["X".into(), "7".into()]], &[false, true]);
        let widths: Vec<usize> = t.lines().map(|l| l.chars().count()).collect();
        assert!(widths.windows(2).all(|w| w[0] == w[1]), "{t}");
        assert!(t.contains("│ Parameters │ 1,000 │") && t.contains("│ X          │     7 │"), "{t}");
    }

    fn sample() -> Finding {
        let char_status = [('<', CharStatus::Unfiltered), ('"', CharStatus::HtmlEncoded), (' ', CharStatus::Stripped)].into_iter().collect();
        Finding {
            url: "https://h/s?q=x".into(),
            param: "q".into(),
            param_location: "query",
            confidence: Confidence::Medium,
            unfiltered_chars: vec!['<', '>'],
            line_number: 3,
            waf: Some("BlockDoS".into()),
            final_url: "https://h/s?q=x".into(),
            status: 200,
            content_type: Some("text/html".into()),
            http_version: "HTTP/2",
            reflections: vec![],
            char_status,
            transforms: [('"', "&quot;".to_string())].into_iter().collect(),
            char_encoding: Default::default(),
            bypasses: vec![],
            decoder: None,
            notes: vec![],
            payload_checks: vec![
                crate::payloads::PayloadCheck { payload: "<svg onload=alert(1)>", outcome: PayloadOutcome::Passed, shown: None },
                crate::payloads::PayloadCheck { payload: "<img src=x onerror=alert(1)>", outcome: PayloadOutcome::Altered, shown: Some("<img src=x alert(1)>".into()) },
                crate::payloads::PayloadCheck { payload: "<script>alert(1)</script>", outcome: PayloadOutcome::Blocked, shown: None },
            ],
            poc: None,
            dom: vec![],
            replace: false,
        }
    }

    #[test]
    fn json_keeps_v5_fields_and_types() {
        let value: serde_json::Value = serde_json::to_value(sample()).unwrap();
        for key in ["url", "param", "confidence", "unfiltered_chars", "line_number", "waf"] {
            assert!(value.get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["confidence"], "medium");
        assert_eq!(value["unfiltered_chars"], serde_json::json!(["<", ">"]));
        assert_eq!(value["line_number"], 3);
        assert_eq!(value["waf"], "BlockDoS");
        assert_eq!(value["http_version"], "HTTP/2");
        assert_eq!(value["char_status"]["\""], "html_encoded");
        assert_eq!(value["transforms"]["\""], "&quot;");
        assert!(value.get("poc").is_none() && value.get("bypasses").is_none(), "empty optional fields are omitted");
        assert_eq!(value["payload_checks"][0], serde_json::json!({"payload": "<svg onload=alert(1)>", "outcome": "passed"}));
        assert_eq!(value["payload_checks"][1]["outcome"], "altered");
        assert_eq!(value["payload_checks"][1]["shown"], "<img src=x alert(1)>");
        assert_eq!(value["payload_checks"][2]["outcome"], "blocked");
    }

    #[test]
    fn discord_message_is_fenced_and_complete() {
        let text = discord_message(&sample());
        assert!(text.starts_with("````text\n") && text.ends_with("````"));
        assert!(text.contains("Param: q\n") && text.contains("Web Application Firewall: BlockDoS"));
        assert!(text.contains("Unfiltered Chars: < >"));
        assert!(text.contains("Whole payloads: 1 of 3 come back intact"));
    }
}
