//! Command line definition.
//!
//! v5's flags are kept with the same names and defaults, except that no rate
//! limit is imposed unless one is asked for. `-rl` is two
//! characters, which no argument parser accepts as a short flag, so `main`
//! rewrites it to `--rate-limit` before parsing.

use std::path::PathBuf;

use clap::{Parser, ValueEnum};

use crate::classify::Confidence;
use crate::encoding::{Decoder, PayloadEncoding};
use crate::http::{EngineConfig, Http3Mode};
use crate::scanner::ScanConfig;
use crate::target::{TargetOptions, DEFAULT_INJECTED_HEADERS};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Http3Arg {
    /// Use HTTP/3 for origins that advertise it (default; like a browser).
    Auto,
    /// Try HTTP/3 first for every origin, fall back to TCP.
    Prefer,
    /// HTTP/3 only, no fallback.
    Only,
    /// Never use HTTP/3.
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ConfidenceArg {
    Info,
    Low,
    Medium,
    High,
}

impl From<ConfidenceArg> for Confidence {
    fn from(value: ConfidenceArg) -> Self {
        match value {
            ConfidenceArg::Info => Confidence::Info,
            ConfidenceArg::Low => Confidence::Low,
            ConfidenceArg::Medium => Confidence::Medium,
            ConfidenceArg::High => Confidence::High,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "reflector",
    version,
    about = concat!("Reflector ", env!("CARGO_PKG_VERSION"), " — fast scanner for reflected values and DOM sinks (reflected XSS) over HTTP/1.1, HTTP/2 and HTTP/3."),
    long_about = None,
    disable_help_flag = false,
    after_help = "Input: -d URL, -l FILE, or URLs on stdin (one per line).\n\
                  Findings go to stdout; progress, diagnostics and the summary go to stderr."
)]
pub struct Cli {
    /// Single target URL to scan.
    #[arg(short = 'd', long = "domain", value_name = "URL")]
    pub domain: Option<String>,

    /// File containing a list of URLs to scan.
    #[arg(short = 'l', long = "list", value_name = "FILE")]
    pub list: Option<PathBuf>,

    /// Saved raw HTTP request whose values are tested: query, cookies (with
    /// --inject-cookies), headers (--inject-headers) and form or JSON body fields.
    /// Repeatable.
    #[arg(short = 'r', long = "request", value_name = "FILE")]
    pub request: Vec<PathBuf>,

    /// Method for URLs given with -d, -l or stdin (default GET; POST with a body).
    #[arg(long = "method", value_name = "VERB")]
    pub method: Option<String>,

    /// Form body sent with the URLs (`a=1&b=2`); its fields are tested too.
    #[arg(long = "data", value_name = "DATA")]
    pub data: Option<String>,

    /// JSON body sent with the URLs; its string values are tested too.
    #[arg(long = "json-body", value_name = "JSON")]
    pub json_body: Option<String>,

    /// Also test the reflection of the URL path (its last segment).
    #[arg(long = "inject-path")]
    pub inject_path: bool,

    /// Also test the value of every cookie of the request.
    #[arg(long = "inject-cookies")]
    pub inject_cookies: bool,

    /// Also test the value of these headers (comma-separated). Without a list:
    /// user-agent, referer, x-forwarded-for, x-forwarded-host.
    #[arg(long = "inject-headers", num_args = 0..=1, value_delimiter = ',', value_name = "NAMES")]
    pub inject_headers: Option<Vec<String>>,

    /// File to save results as JSON Lines (one finding per line).
    #[arg(short = 'o', long = "output", value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Print findings as JSON Lines on stdout instead of human-readable text.
    #[arg(long = "json")]
    pub json: bool,

    /// Discord webhook URL for notifications.
    #[arg(long = "discord", value_name = "URL")]
    pub discord: Option<String>,

    /// Use a random User-Agent for each parameter tested.
    #[arg(long = "random-agent")]
    pub random_agent: bool,

    /// Skip WAF fingerprinting on findings (fewer requests, less noise).
    #[arg(long = "no-waf")]
    pub no_waf: bool,

    /// Enable verbose output for debugging.
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,

    /// Number of parameters tested concurrently.
    #[arg(short = 'c', long = "concurrency", default_value_t = 10, value_name = "N")]
    pub concurrency: usize,

    /// Concurrent character probes per parameter.
    #[arg(long = "fuzz-concurrency", default_value_t = 6, value_name = "N")]
    pub fuzz_concurrency: usize,

    /// Maximum requests per second (0 = unlimited, the default: speed is
    /// bounded only by --concurrency times --fuzz-concurrency requests in flight).
    #[arg(long = "rate-limit", default_value_t = 0.0, value_name = "RPS")]
    pub rate_limit: f64,

    /// Per-request timeout in seconds.
    #[arg(short = 't', long = "timeout", default_value_t = 10.0, value_name = "SEC")]
    pub timeout: f64,

    /// Retries for transient failures (timeouts, resets, 429, 502-504).
    #[arg(long = "retries", default_value_t = 2, value_name = "N")]
    pub retries: u32,

    /// Proxy for all requests (http://, https://, socks5://).
    #[arg(long = "proxy", value_name = "URL")]
    pub proxy: Option<String>,

    /// Extra request header ('Name: value'); repeatable.
    #[arg(short = 'H', long = "header", value_name = "'Name: value'")]
    pub header: Vec<String>,

    /// Cookie header sent with every request.
    #[arg(short = 'b', long = "cookie", value_name = "COOKIE")]
    pub cookie: Option<String>,

    /// Fixed User-Agent instead of the default one.
    #[arg(short = 'A', long = "user-agent", value_name = "UA")]
    pub user_agent: Option<String>,

    /// Accept header (some applications only reflect for certain content types).
    #[arg(long = "accept", value_name = "VALUE")]
    pub accept: Option<String>,

    /// HTTP/3 usage.
    #[arg(long = "http3", value_enum, default_value_t = Http3Arg::Auto)]
    pub http3: Http3Arg,

    /// Force HTTP/1.1 (no HTTP/2, no HTTP/3).
    #[arg(long = "http1-only")]
    pub http1_only: bool,

    /// Verify TLS certificates (off by default: v5 ran with ssl=False).
    #[arg(long = "verify-tls")]
    pub verify_tls: bool,

    /// PEM file with certificate authorities to trust besides the system ones
    /// (private CAs, interception proxies); turns certificate verification on.
    #[arg(long = "ca-bundle", value_name = "FILE")]
    pub ca_bundle: Option<PathBuf>,

    /// Neither send nor store cookies.
    #[arg(long = "no-cookies")]
    pub no_cookies: bool,

    /// Lowest confidence to report.
    #[arg(long = "min-confidence", value_enum, default_value_t = ConfidenceArg::Low)]
    pub min_confidence: ConfidenceArg,

    /// Build and verify a PoC request for each finding.
    #[arg(long = "poc")]
    pub poc: bool,

    /// Do not send the classic XSS payloads whole (six extra requests per finding).
    #[arg(long = "no-payloads")]
    pub no_payloads: bool,

    /// Encodings the application may decode a value from before reflecting it,
    /// tried for values that do not reflect as they are (base64, hex)
    #[arg(long = "decoders", value_delimiter = ',', value_name = "LIST")]
    pub decoders: Vec<String>,

    /// Do not read pages for DOM-based XSS: script that writes location.hash, window.name, a postMessage or the like
    /// into innerHTML, document.write, eval… Nothing of that passes through the server
    #[arg(long = "no-dom")]
    pub no_dom: bool,

    /// Also fetch the scripts pages reference and read them for DOM-based XSS (one request per script)
    #[arg(long = "dom-external")]
    pub dom_external: bool,

    /// Request encodings to try when a character is filtered, comma-separated
    /// (standard, lowerhex, double, unicode, overlong, entity). Default: all.
    #[arg(long = "encodings", value_delimiter = ',', value_name = "LIST")]
    pub encodings: Option<Vec<String>>,

    /// Probe all characters but the line break with one request per parameter
    /// instead of one request each; only those the batch does not show verbatim
    /// are probed on their own. Up to 15 requests fewer per parameter. A filter
    /// that reacts to a value with many special characters refuses the batch,
    /// which costs one request, after which every character is probed on its own.
    #[arg(long = "fast")]
    pub fast: bool,

    /// Only probe v5's 12 characters (skip space, /, =, &, newline).
    #[arg(long = "classic-chars")]
    pub classic_chars: bool,

    /// Parameter names to skip, comma-separated.
    #[arg(long = "skip-params", value_delimiter = ',', value_name = "NAMES")]
    pub skip_params: Vec<String>,

    /// Only test these parameter names, comma-separated.
    #[arg(long = "only-params", value_delimiter = ',', value_name = "NAMES")]
    pub only_params: Vec<String>,

    /// Most response body to read, in megabytes.
    #[arg(long = "max-body", default_value_t = 5, value_name = "MB")]
    pub max_body: usize,

    /// Scheme added to input lines that have none.
    #[arg(long = "scheme", default_value = "https", value_name = "SCHEME")]
    pub scheme: String,

    /// Hide the progress bar.
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,

    /// Disable colours.
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// Do not print the banner.
    #[arg(long = "no-banner")]
    pub no_banner: bool,
}

impl Cli {
    /// Builds the scan configuration, validating option combinations.
    pub fn scan_config(&self) -> Result<ScanConfig, String> {
        let encodings = match &self.encodings {
            None => PayloadEncoding::ALTERNATIVES.to_vec(),
            Some(names) if names.iter().any(|n| n.is_empty()) => Vec::new(),
            Some(names) => names
                .iter()
                .map(|n| PayloadEncoding::parse(n.trim()).ok_or_else(|| format!("unknown encoding '{n}' (use: standard, lowerhex, double, unicode, overlong, entity)")))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .filter(|e| *e != PayloadEncoding::Standard)
                .collect(),
        };
        if self.concurrency == 0 || self.fuzz_concurrency == 0 {
            return Err("--concurrency and --fuzz-concurrency must be at least 1".into());
        }
        // `nan` parses as a float and compares false to everything; left through,
        // it would panic when turned into a Duration.
        if !self.timeout.is_finite() || self.timeout <= 0.0 || self.timeout > 3600.0 {
            return Err("--timeout must be between 0 and 3600 seconds".into());
        }
        if self.rate_limit < 0.0 || !self.rate_limit.is_finite() {
            return Err("--rate-limit must be 0 (unlimited) or a positive number".into());
        }
        if self.max_body == 0 || self.max_body > 1024 {
            return Err("--max-body must be between 1 and 1024 MB".into());
        }
        if !matches!(self.scheme.as_str(), "http" | "https") {
            return Err("--scheme must be http or https".into());
        }
        if self.http1_only && self.http3 != Http3Arg::Off {
            return Err("--http1-only cannot be combined with HTTP/3".into());
        }
        if self.http3 == Http3Arg::Only && self.proxy.is_some() {
            return Err("--http3 only cannot be combined with --proxy: HTTP/3 does not go through a proxy (use --http3 off, or drop --proxy)".into());
        }
        if !self.request.is_empty() && (self.data.is_some() || self.json_body.is_some()) {
            return Err("--data/--json-body apply to URLs; a --request file carries its own body".into());
        }
        if let Some(discord) = &self.discord {
            if !(discord.starts_with("https://") || discord.starts_with("http://")) {
                return Err("--discord must be an http(s) webhook URL".into());
            }
        }
        let mut decoders = Vec::new();
        for name in &self.decoders {
            let decoder = Decoder::parse(name.trim()).ok_or_else(|| {
                format!("unknown decoder {name:?}: choose from {}", Decoder::ALL.iter().map(|d| d.name()).collect::<Vec<_>>().join(", "))
            })?;
            if !decoders.contains(&decoder) {
                decoders.push(decoder);
            }
        }
        let mut extra_headers = Vec::new();
        if let Some(cookie) = &self.cookie {
            extra_headers.push(("cookie".to_string(), cookie.clone()));
        }
        for header in &self.header {
            let (name, value) = header.split_once(':').ok_or_else(|| format!("--header expects 'Name: value', got {header:?}"))?;
            if name.trim().is_empty() {
                return Err(format!("--header has an empty name: {header:?}"));
            }
            // Header names are case-insensitive; HTTP/2 even requires lowercase on the wire.
            extra_headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
        // The scan's own `Accept` goes with URLs given on the command line; a
        // saved request keeps its own unless another is asked for.
        if let Some(accept) = &self.accept {
            extra_headers.push(("accept".to_string(), accept.clone()));
        }

        Ok(ScanConfig {
            concurrency: self.concurrency,
            fuzz_concurrency: self.fuzz_concurrency,
            chars: if self.classic_chars { crate::probe::CLASSIC_CHARS.to_vec() } else { [crate::probe::CLASSIC_CHARS, crate::probe::EXTRA_CHARS].concat() },
            encodings,
            waf: !self.no_waf,
            min_confidence: self.min_confidence.into(),
            poc: self.poc,
            payload_checks: !self.no_payloads,
            decoders,
            dom: !self.no_dom,
            dom_external: self.dom_external,
            fast: self.fast,
            verbose: self.verbose,
            random_agent: self.random_agent,
            user_agent: self.user_agent.clone(),
            extra_headers,
            skip_params: self.skip_params.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            only_params: (!self.only_params.is_empty()).then(|| self.only_params.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()),
            max_sites: crate::probe::MAX_SITES,
        })
    }

    /// Which values besides the query parameters are tested.
    pub fn target_options(&self) -> TargetOptions {
        let headers = match &self.inject_headers {
            Some(names) if names.iter().any(|n| !n.trim().is_empty()) => names.iter().map(|n| n.trim().to_string()).filter(|n| !n.is_empty()).collect(),
            Some(_) => DEFAULT_INJECTED_HEADERS.iter().map(|n| n.to_string()).collect(),
            None => Vec::new(),
        };
        TargetOptions { path: self.inject_path, cookies: self.inject_cookies, headers }
    }

    pub fn engine_config(&self) -> EngineConfig {
        EngineConfig {
            timeout: std::time::Duration::from_secs_f64(self.timeout),
            connect_timeout: std::time::Duration::from_secs_f64(self.timeout.min(10.0)),
            retries: self.retries.min(10),
            max_body: self.max_body * 1024 * 1024,
            max_redirects: 10,
            http1_only: self.http1_only,
            http3: match self.http3 {
                Http3Arg::Auto => Http3Mode::Auto,
                Http3Arg::Prefer => Http3Mode::Prefer,
                Http3Arg::Only => Http3Mode::Only,
                Http3Arg::Off => Http3Mode::Off,
            },
            verify_tls: self.verify_tls || self.ca_bundle.is_some(),
            ca_bundle: self.ca_bundle.clone(),
            proxy: self.proxy.clone(),
            cookies: !self.no_cookies,
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("reflector").chain(args.iter().copied())).expect("valid arguments")
    }

    #[test]
    fn v5_defaults_are_kept_except_the_rate_limit() {
        let cli = parse(&[]);
        let scan = cli.scan_config().unwrap();
        assert_eq!((scan.concurrency, scan.fuzz_concurrency, scan.waf, scan.min_confidence), (10, 6, true, Confidence::Low));
        // v5 asked for 50 requests a second, which held the scanner back far
        // more than the network did: unlimited, and bounded by the concurrency.
        assert_eq!(cli.rate_limit, 0.0);
        assert!(!scan.fast && !scan.dom_external);
        assert!(parse(&["--fast"]).scan_config().unwrap().fast);
        assert_eq!(cli.timeout, 10.0);
        assert_eq!(scan.chars.len(), 17);
        assert_eq!(scan.encodings.len(), 5);
    }

    #[test]
    fn v5_flags_parse() {
        let cli = parse(&["-d", "https://h/?a=1", "-o", "out.jsonl", "--discord", "https://x/y", "--random-agent", "--no-waf", "-v", "-c", "20", "--fuzz-concurrency", "8", "-t", "5"]);
        assert_eq!(cli.domain.as_deref(), Some("https://h/?a=1"));
        assert_eq!(cli.concurrency, 20);
        assert_eq!(cli.timeout, 5.0);
        assert!(cli.no_waf && cli.verbose && cli.random_agent);
        let scan = cli.scan_config().unwrap();
        assert_eq!(scan.chars.len(), 17, "all characters are probed by default");
        assert!(!scan.poc && scan.verbose);
    }

    #[test]
    fn classic_chars_and_encodings() {
        let scan = parse(&["--classic-chars", "--encodings", "standard"]).scan_config().unwrap();
        assert_eq!(scan.chars.len(), 12);
        assert!(scan.encodings.is_empty());
        let scan = parse(&["--encodings", "double, unicode"]).scan_config().unwrap();
        assert_eq!(scan.encodings, vec![PayloadEncoding::Double, PayloadEncoding::Unicode]);
        let err = parse(&["--encodings", "rot13"]).scan_config().unwrap_err();
        assert!(err.contains("rot13"), "{err}");
    }

    #[test]
    fn header_and_param_filters() {
        let scan = parse(&["-H", "X-Api: 1", "--header", "X-Other:2", "--skip-params", "csrf, token", "--only-params", "q", "-b", "a=b"])
            .scan_config()
            .unwrap();
        let names: Vec<&str> = scan.extra_headers.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["cookie", "x-api", "x-other"]);
        assert_eq!(scan.extra_headers[2].1, "2");
        // Sets: check membership, since iteration order is randomised.
        assert_eq!(scan.skip_params.len(), 2);
        assert!(scan.skip_params.contains("csrf") && scan.skip_params.contains("token"));
        assert!(scan.only_params.as_ref().unwrap().contains("q"));
        assert!(parse(&["-H", "broken"]).scan_config().is_err());
    }

    #[test]
    fn invalid_values_are_rejected() {
        assert!(parse(&["-c", "0"]).scan_config().is_err());
        assert!(parse(&["-t", "0"]).scan_config().is_err());
        assert!(parse(&["--rate-limit=-1"]).scan_config().is_err());
        assert!(parse(&["--rate-limit=nan"]).scan_config().is_err());
        assert!(parse(&["-t", "nan"]).scan_config().is_err(), "not a number is not a timeout");
        assert!(parse(&["-t", "inf"]).scan_config().is_err());
        // v5's two-character `-rl` is rewritten to `--rate-limit` by `main` before parsing.
        assert!(Cli::try_parse_from(["reflector", "-rl", "5"]).is_err());
        assert!(parse(&["--max-body", "0"]).scan_config().is_err());
        assert!(parse(&["--scheme", "ftp"]).scan_config().is_err());
        assert!(parse(&["--discord", "notaurl"]).scan_config().is_err());
    }

    #[test]
    fn http_versions_map_to_the_engine() {
        let cli = parse(&["--http1-only", "--http3", "off", "--verify-tls", "--no-cookies"]);
        let engine = cli.engine_config();
        assert!(engine.http1_only && engine.verify_tls && !engine.cookies);
        assert_eq!(engine.http3, Http3Mode::Off);
        for (arg, mode) in [(Http3Arg::Auto, Http3Mode::Auto), (Http3Arg::Prefer, Http3Mode::Prefer), (Http3Arg::Only, Http3Mode::Only)] {
            let value = format!("{arg:?}").to_lowercase();
            assert_eq!(parse(&["--http3", value.as_str()]).engine_config().http3, mode);
        }
        assert!(parse(&["--http1-only"]).engine_config().http3 == Http3Mode::Auto, "http1-only keeps the mode; the engine ignores it");
    }

    #[test]
    fn injection_points_are_chosen_by_flags() {
        let options = parse(&[]).target_options();
        assert_eq!(options, TargetOptions::default());
        let options = parse(&["--inject-path", "--inject-cookies"]).target_options();
        assert!(options.path && options.cookies && options.headers.is_empty());
        let options = parse(&["--inject-headers"]).target_options();
        assert_eq!(options.headers, DEFAULT_INJECTED_HEADERS);
        let options = parse(&["--inject-headers", "Referer, X-Forwarded-For", "--inject-headers", "origin"]).target_options();
        assert_eq!(options.headers, ["Referer", "X-Forwarded-For", "origin"]);
        // Bodies go with URLs, not with saved requests.
        assert!(parse(&["-r", "req.txt", "--data", "a=1"]).scan_config().is_err());
    }

    #[test]
    fn a_ca_bundle_turns_verification_on() {
        let plain = parse(&[]).engine_config();
        assert!(!plain.verify_tls && plain.ca_bundle.is_none());
        let with_ca = parse(&["--ca-bundle", "ca.pem"]).engine_config();
        assert!(with_ca.verify_tls);
        assert_eq!(with_ca.ca_bundle.as_deref(), Some(std::path::Path::new("ca.pem")));
    }
}
