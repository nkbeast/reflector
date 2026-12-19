//! Reflector — entry point.

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{BufRead, IsTerminal};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tokio::sync::mpsc;

use reflector::cli::Cli;
use reflector::http::Engine;
use reflector::output::{banner, thousands, Reporter};
use reflector::ratelimit::RateLimiter;
use reflector::scanner::{run_scan, Counters, Event, StopSignal};
use reflector::target::{parse_raw_request, OriginalRequest, ParamLocation, ParamTarget};
use reflector::url::normalize_input_url;

fn main() -> ExitCode {
    // v5's rate limit flag is `-rl`, two characters: no argument parser takes that
    // as a short flag, so rewrite it before parsing (`-rl 50` and `-rl=50`).
    let args: Vec<OsString> = std::env::args_os()
        .map(|a| match a.to_str() {
            Some("-rl") => OsString::from("--rate-limit"),
            Some(rest) if rest.starts_with("-rl=") => OsString::from(format!("--rate-limit={}", &rest[4..])),
            _ => a,
        })
        .collect();
    let cli = Cli::parse_from(args);
    if cli.no_color {
        // `anstream` honours NO_COLOR for every stream it wraps.
        std::env::set_var("NO_COLOR", "1");
    }
    let scan_config = match cli.scan_config() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Error: {error}");
            return ExitCode::from(2);
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
    match runtime.block_on(run(cli, scan_config)) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("Error: {message}");
            ExitCode::from(1)
        }
    }
}

/// Reads the target lines from `-d`, `-l` or stdin.
fn read_input(cli: &Cli) -> Result<Vec<String>, String> {
    if let Some(url) = &cli.domain {
        return Ok(vec![url.clone()]);
    }
    if let Some(path) = &cli.list {
        let file = std::fs::File::open(path).map_err(|_| format!("File not found: {}", path.display()))?;
        return Ok(std::io::BufReader::new(file).lines().map_while(Result::ok).collect());
    }
    if !std::io::stdin().is_terminal() {
        return Ok(std::io::stdin().lock().lines().map_while(Result::ok).collect());
    }
    if !cli.request.is_empty() {
        return Ok(Vec::new());
    }
    Err("No input specified. Use -d, -l, --request, or pipe URLs via stdin.".into())
}

/// Turns the input into targets: a URL becomes its query parameters (and whatever
/// else the `--inject-*` flags ask for), a saved request every value it carries.
/// The same value listed twice is tested once.
fn collect_targets(lines: &[String], cli: &Cli, extra_headers: &[(String, String)], dom: bool) -> (Vec<ParamTarget>, usize, usize, usize) {
    let (mut inputs, mut without_values, mut invalid) = (0usize, 0usize, 0usize);
    let mut targets: Vec<ParamTarget> = Vec::new();
    let mut seen: HashSet<(String, String, ParamLocation)> = HashSet::new();
    let mut add = |request: OriginalRequest, label: &str| {
        inputs += 1;
        let found = request.targets();
        // A page without a value to test is still fetched for what its script does.
        if found.is_empty() && dom {
            let page = request.page_target();
            if seen.insert((page.url.to_string(), String::new(), ParamLocation::Page)) {
                targets.push(page);
            }
            return;
        }
        if found.is_empty() {
            without_values += 1;
            if cli.verbose {
                eprintln!("- no testable value in {label}");
            }
            return;
        }
        for target in found {
            if seen.insert((target.url.to_string(), target.name.clone(), target.location)) {
                targets.push(target);
            }
        }
    };

    for line in lines {
        let url = match normalize_input_url(line, &cli.scheme) {
            Ok(url) => url,
            Err(reason) => {
                invalid += 1;
                eprintln!("! skipping {:?}: {reason}", line.trim());
                continue;
            }
        };
        let mut request = match OriginalRequest::with_body(&url, cli.method.clone(), cli.data.clone(), cli.json_body.clone(), cli.target_options()) {
            Ok(request) => request,
            Err(reason) => {
                invalid += 1;
                eprintln!("! skipping {url}: {reason}");
                continue;
            }
        };
        // Cookies and headers given on the command line belong to the request.
        request.headers.extend(extra_headers.iter().cloned());
        add(request, &url);
    }

    for path in &cli.request {
        let parsed = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read it: {e}"))
            .and_then(|text| parse_raw_request(&text))
            .and_then(|raw| OriginalRequest::from_raw(&raw, &cli.scheme, cli.target_options()));
        match parsed {
            Ok(request) => {
                let label = path.display().to_string();
                add(request, &label);
            }
            Err(reason) => {
                invalid += 1;
                eprintln!("! {}: {reason}", path.display());
            }
        }
    }
    (targets, inputs, without_values, invalid)
}

async fn run(cli: Cli, scan_config: reflector::scanner::ScanConfig) -> Result<ExitCode, String> {
    let lines = read_input(&cli)?;
    if lines.is_empty() && cli.request.is_empty() {
        eprintln!("No URLs to process.");
        return Ok(ExitCode::SUCCESS);
    }
    let (targets, inputs, without_values, invalid) = collect_targets(&lines, &cli, &scan_config.extra_headers, scan_config.dom);
    let output = cli.output.as_deref().map(Path::new);

    if !cli.no_banner {
        eprintln!("{}", banner());
    }
    if targets.is_empty() {
        eprintln!("No testable value found. Give URLs with a query string, a --request file, a --data/--json-body body, or --inject-path.");
        return Ok(ExitCode::from(u8::from(invalid > 0)));
    }
    eprintln!(
        "[+] STARTING SCAN — {} value(s) across {} request(s){}",
        thousands(targets.len() as u64),
        thousands(inputs as u64),
        if without_values > 0 { format!(" ({without_values} request(s) without a testable value skipped)") } else { String::new() }
    );
    if !scan_config.waf {
        eprintln!("    WAF fingerprinting is off (--no-waf).");
    }
    if cli.rate_limit == 0.0 {
        eprintln!(
            "    No rate limit: at most {} requests in flight ({} parameters, {} probes each). --rate-limit for a target that needs gentler pacing.",
            thousands((scan_config.concurrency * scan_config.fuzz_concurrency) as u64),
            scan_config.concurrency,
            scan_config.fuzz_concurrency
        );
    }
    if scan_config.fast {
        eprintln!("    Fast mode: all characters but the line break share one request per parameter.");
    }
    // What is read for DOM-based XSS, which costs nothing unless scripts are fetched.
    match (scan_config.dom, scan_config.dom_external) {
        (true, false) => eprintln!("    DOM sinks: the script of each page is read; --dom-external also fetches the scripts pages reference."),
        (true, true) => eprintln!("    DOM sinks: the script of each page is read, and the scripts the pages reference are fetched."),
        (false, _) => eprintln!("    DOM sinks are not read (--no-dom)."),
    }
    if !cli.http1_only && cli.http3 != reflector::cli::Http3Arg::Off && cli.proxy.is_none() {
        eprintln!("    HTTP/3: {}.", http3_note(cli.http3));
    }

    let limiter = Arc::new(RateLimiter::new(cli.rate_limit));
    let engine = Arc::new(Engine::new(cli.engine_config(), limiter).map_err(|e| format!("cannot start the HTTP engine: {}", e.message))?);
    let counters = Arc::new(Counters::default());
    let stop = Arc::new(StopSignal::default());
    tokio::spawn(signals(stop.clone()));

    let (discord_tx, discord_rx) = mpsc::channel::<String>(64);
    if let Some(webhook) = cli.discord.clone() {
        tokio::spawn(reflector::output::discord_sender(webhook, discord_rx));
    }

    let reporter = Arc::new(std::sync::Mutex::new(
        Reporter::new(cli.json, output, cli.discord.as_ref().map(|_| discord_tx)).map_err(|e| format!("cannot open the output file: {e}"))?,
    ));
    let (events, mut received) = mpsc::channel::<Event>(256);
    let printing = {
        let reporter = reporter.clone();
        tokio::spawn(async move {
            while let Some(event) = received.recv().await {
                let mut reporter = reporter.lock().unwrap_or_else(|e| e.into_inner());
                match event {
                    Event::Debug(message) => reporter.debug(&message),
                    Event::Waf { origin, verdict } => reporter.waf(&origin, &verdict),
                    Event::Finding(finding) => reporter.finding(&finding),
                    Event::Dom(finding) => reporter.dom(&finding),
                }
            }
        })
    };

    let progress = tokio::spawn(progress_bar(targets.len() as u64, cli.quiet, counters.clone(), engine.clone()));

    let outcome = run_scan(&targets, scan_config, engine.clone(), events, counters, stop.clone()).await;
    progress.abort();
    // Dropping the sender above closed the channel; let the printer drain it.
    let _ = printing.await;
    if outcome.interrupted {
        reporter.lock().unwrap_or_else(|e| e.into_inner()).interrupted();
    }
    reporter.lock().unwrap_or_else(|e| e.into_inner()).summary(&outcome, output);
    if invalid > 0 && !cli.verbose {
        eprintln!("{} input line(s) could not be used (run with --verbose to see why).", invalid);
    }
    Ok(if outcome.interrupted { ExitCode::from(130) } else { ExitCode::SUCCESS })
}

fn http3_note(mode: reflector::cli::Http3Arg) -> &'static str {
    match mode {
        reflector::cli::Http3Arg::Auto => "used for origins that advertise it (Alt-Svc), as browsers do",
        reflector::cli::Http3Arg::Prefer => "tried first for every origin, falling back to TCP",
        reflector::cli::Http3Arg::Only => "HTTP/3 only, no fallback (plain http:// targets need TCP and still use it)",
        reflector::cli::Http3Arg::Off => "off",
    }
}

/// Ctrl-C (and SIGTERM) stop the scan gracefully: findings already buffered are
/// still reported and the summary is printed.
async fn signals(stop: Arc<StopSignal>) {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    loop {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => stop.stop(),
                _ = async { match terminate.as_mut() { Some(signal) => signal.recv().await, None => std::future::pending().await } } => stop.stop(),
            }
        }
        #[cfg(not(unix))]
        {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop.stop();
            }
        }
    }
}

/// Reflects progress on stderr and relays notices from the HTTP engine.
async fn progress_bar(total: u64, quiet: bool, counters: Arc<Counters>, engine: Arc<Engine>) {
    use indicatif::{ProgressBar, ProgressStyle};
    let bar = ProgressBar::new(total);
    if quiet {
        bar.set_draw_target(indicatif::ProgressDrawTarget::hidden());
    }
    let style = ProgressStyle::with_template("{spinner:.cyan} {msg} {pos}/{len} ({eta}) [{bar:36.cyan/dim}] {per_sec}/s").unwrap_or_else(|_| ProgressStyle::default_bar());
    bar.set_style(style);
    bar.set_message("Scanning");
    loop {
        bar.set_position(counters.tested.load(std::sync::atomic::Ordering::Relaxed));
        if engine.take_h3_disabled_notice() {
            bar.suspend(|| {
                eprintln!("! HTTP/3 did not work for several origins (UDP blocked?); using TCP for the rest of the scan.");
            });
        }
        if bar.position() >= total {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    bar.finish_and_clear();
}
