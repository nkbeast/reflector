//! The scan pipeline.
//!
//! * `concurrency` workers take parameters from a shared lock-free cursor.
//! * Each parameter test sends one baseline request, then probes every character
//!   with `fuzz_concurrency` requests in flight, then (if anything was filtered)
//!   tries the alternative request encodings, then classifies and — on request —
//!   verifies a PoC payload.
//! * WAF fingerprinting is deliberately deferred: v5 sent its noisy attack strings
//!   as soon as a finding appeared, for every finding, which could get the scanner
//!   blocked in the middle of testing that host. Here it runs once per origin,
//!   after all of that origin's parameters are done, and the origin's findings
//!   are reported together with the result.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt};
use http::{HeaderMap, HeaderName, HeaderValue};
use rand::seq::IndexedRandom;
use tokio::sync::{mpsc, Notify};

use crate::classify::{classify_confidence, Confidence};
use crate::encoding::{encode_payload, percent_encode, Decoder, PayloadEncoding};
use crate::http::{Engine, FetchError, Fetched, RequestSpec};
use crate::dom::{self, Flow as DomFlowFound, SinkKind};
use crate::model::{DomFinding, DomFlow, DomLink, DomScripts, Finding, Poc};
use crate::payloads::{self, PayloadCheck};
use crate::poc;
use crate::probe::{
    analyze_probe, common_prefix_len, find_sites, marker_cut_off, nonce, Area, Batch, CharStatus, Found, Probe, ProbeAnalysis, Site, SiteKey, SiteMap, Tails, Where,
    KEY_ORDER, MARKER_LEN, MAX_SITES,
};
use crate::context::Role;
use crate::verdict;
use crate::target::{curl_command, ParamLocation, ParamTarget};
use crate::url::origin_of;
use crate::waf::{self, WafVerdict};

/// v5's user agents, in v5's order (the first is the default).
pub const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.5735.131 Mobile Safari/537.36",
    "Googlebot/2.1 (+http://www.google.com/bot.html)",
];

pub const CRLF_NOTE: &str = "a line break in the value made the response unparsable: possible CRLF injection into a response header";

/// At most this many PoC payloads are sent per finding.
const MAX_POC_REQUESTS: usize = 4;

/// At most this many external scripts are fetched for one page.
const MAX_EXTERNAL_SCRIPTS: usize = 20;

/// In fast mode, an origin whose batches are refused this many times more often
/// than they are accepted is probed one character at a time again.
const BATCH_REFUSALS: i32 = 2;

/// Findings whose whole payloads and PoCs are checked at the same time.
const LOUD_CONCURRENCY: usize = 4;

/// Sent unless overridden: v5's aiohttp session sent `Accept: */*`, but a browser
/// agent that asks for nothing specific is an easy bot signal for WAFs.
pub const DEFAULT_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub concurrency: usize,
    pub fuzz_concurrency: usize,
    /// Characters to probe.
    pub chars: Vec<char>,
    /// Alternative request encodings for the bypass stage; empty turns it off.
    pub encodings: Vec<PayloadEncoding>,
    pub waf: bool,
    pub min_confidence: Confidence,
    pub poc: bool,
    pub verbose: bool,
    pub random_agent: bool,
    pub user_agent: Option<String>,
    /// Extra request headers, overriding the defaults.
    pub extra_headers: Vec<(String, String)>,
    pub skip_params: HashSet<String>,
    pub only_params: Option<HashSet<String>>,
    pub max_sites: usize,
    /// Send the classic payloads whole and report what the application makes of them.
    pub payload_checks: bool,
    /// Forms the application may decode a value from before reflecting it, tried
    /// for values that do not reflect as they are.
    pub decoders: Vec<Decoder>,
    /// Read the script of each page for values it carries from a source to a
    /// sink (DOM-based XSS). Costs no request.
    pub dom: bool,
    /// Also fetch the scripts pages reference and read them: one request per script.
    pub dom_external: bool,
    /// Probe all characters but the line break with one request per parameter,
    /// and on their own only those it does not show verbatim everywhere.
    pub fast: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            concurrency: 10,
            fuzz_concurrency: 6,
            chars: [crate::probe::CLASSIC_CHARS, crate::probe::EXTRA_CHARS].concat(),
            encodings: PayloadEncoding::ALTERNATIVES.to_vec(),
            waf: true,
            min_confidence: Confidence::Low,
            poc: false,
            verbose: false,
            random_agent: false,
            user_agent: None,
            extra_headers: Vec::new(),
            skip_params: HashSet::new(),
            only_params: None,
            max_sites: MAX_SITES,
            payload_checks: true,
            decoders: Vec::new(),
            dom: true,
            dom_external: false,
            fast: false,
        }
    }
}

/// Cooperative cancellation, set once by Ctrl-C.
#[derive(Debug, Default)]
pub struct StopSignal {
    stopped: AtomicBool,
    notify: Notify,
}

impl StopSignal {
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Resolves once [`StopSignal::stop`] has been called (also if it already was).
    pub async fn wait(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if self.is_stopped() {
            return;
        }
        notified.await;
    }
}

/// Everything the scanner reports back to the output layer.
#[derive(Debug)]
pub enum Event {
    /// Diagnostic line (shown with `--verbose`).
    Debug(String),
    /// A finding, with its WAF information resolved.
    Finding(Box<Finding>),
    /// A page whose script carries attacker-controlled values to a sink.
    Dom(Box<DomFinding>),
    /// WAF fingerprint of an origin that has findings.
    Waf { origin: String, verdict: WafVerdict },
}

macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        #[derive(Debug, Default)]
        pub struct Counters { $(pub $name: AtomicU64,)* }
        #[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
        pub struct ScanStats { $(pub $name: u64,)* }
        impl Counters {
            pub fn snapshot(&self) -> ScanStats { ScanStats { $($name: self.$name.load(Ordering::Relaxed)),* } }
        }
    };
}

counters!(total_params, tested, dynamic, not_dynamic, findings, errors, probe_errors, below_threshold, duplicates, decoder_requests, encoding_requests, payload_requests, poc_requests, pocs, dom_pages, dom_flows, dom_requests, batch_requests);

/// Result of a finished scan.
#[derive(Debug)]
pub struct Outcome {
    pub stats: ScanStats,
    pub http: crate::http::StatsSnapshot,
    pub elapsed: Duration,
    pub interrupted: bool,
    /// Distinct origins scanned.
    pub origins: usize,
    /// Origins with findings whose WAF was fingerprinted.
    pub waf_checks: Vec<(String, WafVerdict)>,
}

/// The baseline response of a parameter, with what its page showed behind the marker.
struct Baseline {
    response: Fetched,
    tails: Tails,
    /// Whether probes and payloads take the place of the original value: the
    /// application cuts the value off before a payload appended to it fits.
    replace: bool,
}

impl std::ops::Deref for Baseline {
    type Target = Fetched;

    fn deref(&self) -> &Fetched {
        &self.response
    }
}

/// What one script does with attacker-controlled values.
struct ScriptDom {
    flows: Vec<DomFlowFound>,
    /// The sources it reads.
    sources: Vec<String>,
}

/// A flow that reads an element of the page: what a value reflected into that
/// element is carried on by.
#[derive(Clone)]
struct DomRead {
    link: DomLink,
    kind: dom::SinkKind,
    /// The read decodes HTML entities, so an encoded character is as good as raw.
    decodes: bool,
}

/// What the script of a page reads from the page itself, kept for its parameters.
#[derive(Default)]
struct PageDom {
    /// The flows that read an element of the page.
    reads: Vec<DomRead>,
}

struct HostState {
    remaining: u64,
    /// Each finding with the target that produced it: the later checks need its request.
    findings: Vec<(ParamTarget, Finding)>,
}

struct Scanner {
    cfg: ScanConfig,
    engine: Arc<Engine>,
    events: mpsc::Sender<Event>,
    seen: Mutex<HashSet<u64>>,
    hosts: Mutex<HashMap<String, HostState>>,
    /// Headers of the original request of each origin, for WAF fingerprinting.
    templates: Mutex<HashMap<String, Vec<(String, String)>>>,
    waf_results: Mutex<Vec<(String, WafVerdict)>>,
    /// What each page's script reads from the page, by page.
    dom: Mutex<HashMap<String, Arc<PageDom>>>,
    /// One per page, so that a page is read once while its parameters arrive together.
    dom_reading: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// What external scripts do with attacker-controlled values, by URL; `None` when one could not be read.
    dom_scripts: Mutex<HashMap<String, Option<Arc<ScriptDom>>>>,
    /// One per script, so that pages that share it fetch it once.
    dom_fetching: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Per origin, how many more fast-mode batches were refused than accepted.
    batches: Mutex<HashMap<String, i32>>,
    counters: Arc<Counters>,
    stop: Arc<StopSignal>,
}

/// Runs the whole scan and returns once every parameter has been handled or the
/// scan was stopped. Findings are delivered through `events`.
pub async fn run_scan(
    targets: &[ParamTarget],
    cfg: ScanConfig,
    engine: Arc<Engine>,
    events: mpsc::Sender<Event>,
    counters: Arc<Counters>,
    stop: Arc<StopSignal>,
) -> Outcome {
    let started = Instant::now();
    let scanner = Arc::new(Scanner {
        cfg,
        engine: engine.clone(),
        events,
        seen: Mutex::new(HashSet::new()),
        hosts: Mutex::new(HashMap::new()),
        templates: Mutex::new(HashMap::new()),
        waf_results: Mutex::new(Vec::new()),
        dom: Mutex::new(HashMap::new()),
        dom_reading: Mutex::new(HashMap::new()),
        dom_scripts: Mutex::new(HashMap::new()),
        dom_fetching: Mutex::new(HashMap::new()),
        batches: Mutex::new(HashMap::new()),
        counters: counters.clone(),
        stop: stop.clone(),
    });

    // Apply the parameter filters and count what is left per origin.
    let order: Vec<usize> = (0..targets.len())
        .filter(|&i| {
            let t = &targets[i];
            !scanner.cfg.skip_params.contains(&t.name) && scanner.cfg.only_params.as_ref().is_none_or(|o| o.contains(&t.name))
        })
        .collect();
    {
        let mut hosts = scanner.hosts.lock().unwrap_or_else(|e| e.into_inner());
        for &i in &order {
            let origin = origin_of(&targets[i].url).unwrap_or_default();
            hosts.entry(origin).or_insert_with(|| HostState { remaining: 0, findings: Vec::new() }).remaining += 1;
        }
        let parameters = order.iter().filter(|&&i| targets[i].location != ParamLocation::Page).count();
        scanner.counters.total_params.store(parameters as u64, Ordering::SeqCst);
    }
    let origins = scanner.hosts.lock().map(|h| h.len()).unwrap_or(0);
    // The workers own the selected targets (spawned tasks cannot borrow arguments).
    let selected: Arc<Vec<ParamTarget>> = Arc::new(order.iter().map(|&i| targets[i].clone()).collect());

    let cursor = Arc::new(AtomicUsize::new(0));
    let workers = scanner.cfg.concurrency.clamp(1, 4096);
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let scanner = scanner.clone();
        let cursor = cursor.clone();
        let selected = selected.clone();
        handles.push(tokio::spawn(async move {
            loop {
                if scanner.stop.is_stopped() {
                    break;
                }
                let i = cursor.fetch_add(1, Ordering::Relaxed);
                let Some(target) = selected.get(i) else { break };
                let origin = origin_of(&target.url).unwrap_or_default();
                let result = tokio::select! {
                    _ = scanner.stop.wait() => break,
                    finding = scanner.test_param(target) => finding,
                };
                if target.location != ParamLocation::Page {
                    scanner.counters.tested.fetch_add(1, Ordering::Relaxed);
                }
                scanner.host_finished(&origin, result).await;
            }
        }));
    }
    for handle in handles {
        let _ = handle.await;
    }

    // Anything still buffered belongs to origins that were not finished (stopped early).
    let leftover: Vec<(String, Vec<(ParamTarget, Finding)>)> = {
        let mut hosts = scanner.hosts.lock().unwrap_or_else(|e| e.into_inner());
        hosts.iter_mut().filter(|(_, h)| !h.findings.is_empty()).map(|(o, h)| (o.clone(), std::mem::take(&mut h.findings))).collect()
    };
    for (origin, findings) in leftover {
        scanner.flush_host(&origin, findings.into_iter().map(|(_, finding)| finding).collect(), None).await;
    }

    let waf_checks = scanner.waf_results.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Outcome {
        stats: scanner.counters.snapshot(),
        http: scanner.engine.stats(),
        elapsed: started.elapsed(),
        interrupted: scanner.stop.is_stopped(),
        origins,
        waf_checks,
    }
}

impl Scanner {
    fn debug(&self, message: impl Into<String>) {
        if self.cfg.verbose {
            let _ = self.events.try_send(Event::Debug(message.into()));
        }
    }

    /// Headers every request carries. A browser-like `Accept`/`Accept-Language`
    /// pair goes with the browser user agent; v5 sent the agent alone.
    fn request_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let put = |headers: &mut HeaderMap, name: &str, value: &str| {
            if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value)) {
                headers.insert(name, value);
            }
        };
        let agent = match (&self.cfg.user_agent, self.cfg.random_agent) {
            (Some(agent), _) => agent.clone(),
            (None, true) => USER_AGENTS.choose(&mut rand::rng()).unwrap_or(&USER_AGENTS[0]).to_string(),
            (None, false) => USER_AGENTS[0].to_string(),
        };
        put(&mut headers, "user-agent", &agent);
        put(&mut headers, "accept", DEFAULT_ACCEPT);
        put(&mut headers, "accept-language", "en-US,en;q=0.9");
        for (name, value) in &self.cfg.extra_headers {
            put(&mut headers, name, value);
        }
        headers
    }

    /// A plain `GET` of `url` with the scan's headers (the baseline of WAF fingerprinting).
    async fn get(&self, url: &str, headers: &HeaderMap) -> Result<Fetched, FetchError> {
        let mut spec = RequestSpec::get(url);
        spec.headers = headers.clone();
        self.engine.fetch(&spec).await
    }

    /// The target's request with `payload` — already encoded for the wire — in the
    /// target's place, on top of the scan's headers. With `replace` the payload is
    /// the whole value; otherwise it follows the original one.
    fn build_request(&self, target: &ParamTarget, payload: &str, replace: bool) -> RequestSpec {
        let mut spec = target.request(payload, replace);
        // The injected header always wins over the scan's own.
        spec.headers = self.layered_headers(spec.headers, target.header_name());
        spec
    }

    /// The scan's own headers (agent, accept, extra headers) layered over those of
    /// the original request — except that a request saved with its own agent,
    /// `Accept` or `Accept-Language` keeps them unless others were asked for.
    /// `skip` names a header the scan must not set.
    fn layered_headers(&self, mut headers: HeaderMap, skip: Option<&str>) -> HeaderMap {
        let keep_agent = !self.explicit_agent() && headers.contains_key("user-agent");
        for (name, value) in &self.request_headers() {
            if Some(name.as_str()) == skip || (keep_agent && name == "user-agent") {
                continue;
            }
            // A request saved with its own `Accept` or `Accept-Language` keeps
            // them, like a browser's; one given with --header replaces them.
            let given = self.cfg.extra_headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name.as_str()));
            if !given && matches!(name.as_str(), "accept" | "accept-language") {
                headers.entry(name.clone()).or_insert_with(|| value.clone());
            } else {
                headers.insert(name.clone(), value.clone());
            }
        }
        headers
    }

    /// Whether the user chose a user agent for this scan.
    fn explicit_agent(&self) -> bool {
        self.cfg.user_agent.is_some() || self.cfg.random_agent || self.cfg.extra_headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    }

    /// Sends the target's request. `retries` of `Some(0)` sends it once: for
    /// opportunistic probes, where a server that drops this payload drops it again.
    async fn send(&self, target: &ParamTarget, payload: &str, replace: bool, retries: Option<u32>) -> Result<Fetched, FetchError> {
        let mut spec = self.build_request(target, payload, replace);
        spec.retries = retries;
        let mut fetched = self.engine.fetch(&spec).await?;
        fetched.final_url = served_url(&fetched.final_url, &spec.url, target, payload, replace);
        Ok(fetched)
    }

    /// The characters that can be put on the wire for this target.
    fn chars_for(&self, target: &ParamTarget) -> Vec<char> {
        self.cfg.chars.iter().copied().filter(|c| target.location.allows(*c)).collect()
    }

    /// Tests one parameter; returns a finding when characters survive unfiltered.
    async fn test_param(&self, target: &ParamTarget) -> Option<(ParamTarget, Finding)> {
        // A value that turns out to be decoded first gets its decoder attached.
        let mut decoder = None;
        let mut decoded_target: Option<ParamTarget> = None;
        // Remember the original request's headers: WAF fingerprinting replays them.
        if !target.request_headers().is_empty() {
            self.templates.lock().unwrap_or_else(|e| e.into_inner()).entry(origin_of(&target.url).unwrap_or_default()).or_insert_with(|| target.request_headers().to_vec());
        }

        // 1. Baseline: is the value reflected at all, and where?
        let marker = nonce(&mut rand::rng());
        let mut response = match self.send(target, &marker, false, None).await {
            Ok(response) => response,
            Err(e) => {
                self.counters.errors.fetch_add(1, Ordering::Relaxed);
                self.debug(format!("- {} on {}: request failed ({})", target.name, target.url, e.message));
                return None;
            }
        };
        // Still busy after the engine's retries: there is no page to read, so
        // nothing can be said of the parameter. A failed request, not a verdict.
        if response.is_busy() {
            self.counters.errors.fetch_add(1, Ordering::Relaxed);
            self.debug(format!("- {} on {}: no answer, the server is busy (HTTP {})", target.name, target.url, response.status));
            return None;
        }
        // A page without a value to test is fetched for its script alone.
        if target.location == ParamLocation::Page {
            self.check_dom(target, &response).await;
            return None;
        }
        let (mut found, mut sites_truncated) = find_sites(&response.parts(), &marker, self.cfg.max_sites);
        // Not reflected as it is: some applications decode a value (base64, hex)
        // first. The marker is then sent in that form, replacing the value.
        if found.is_empty() && !self.cfg.decoders.is_empty() && !self.stop.is_stopped() {
            if let Some((decoded, fresh)) = self.find_decoder(target, &marker).await {
                self.debug(format!("* {} on {}: the value is {}-decoded before it is reflected", target.name, target.url, decoded.decoder().map(|d| d.name()).unwrap_or("?")));
                decoder = decoded.decoder();
                decoded_target = Some(decoded);
                let (refound, more) = find_sites(&fresh.parts(), &marker, self.cfg.max_sites);
                found = refound;
                sites_truncated = more;
                response = fresh;
            }
        }
        // Not reflected as it is, but its beginning is: the application cuts the
        // value off before the marker ends, so nothing appended to the value
        // could ever show. Every probe then takes the place of the value, as
        // short a payload as the cut leaves room for would have to.
        let mut replace = false;
        if found.is_empty() && marker_cut_off(&response.parts(), &marker, &target.value_decoded()) && !self.stop.is_stopped() {
            self.debug(format!("* {} on {}: cut off before the marker ends, taking the baseline with the value replaced", target.name, target.url));
            response = match self.send(target, &marker, true, None).await {
                Ok(fresh) => fresh,
                Err(e) => {
                    self.counters.errors.fetch_add(1, Ordering::Relaxed);
                    self.debug(format!("- {} on {}: request failed ({})", target.name, target.url, e.message));
                    return None;
                }
            };
            if !response.is_busy() {
                let (refound, more) = find_sites(&response.parts(), &marker, self.cfg.max_sites);
                found = refound;
                sites_truncated = more;
                replace = !found.is_empty();
            }
        }
        let target = decoded_target.as_ref().unwrap_or(target);
        // The marker follows the original value, a PoC replaces that value: whether
        // a payload would begin the value (and a URL) is decided where the value
        // itself begins, not where the marker does.
        let value = target.value_decoded();
        let doc = response.doc.unwrap_or(crate::context::DocKind::Text);
        for site in &mut found {
            let Some(ctx) = &mut site.key.context else { continue };
            if !matches!(ctx.role, Some(Role::Url | Role::MetaRefresh)) || ctx.at_value_start || value.is_empty() || !response.body[..site.at].ends_with(&value) {
                continue;
            }
            let at_value = site.at - value.len();
            let there = crate::context::analyze(doc, &response.body, &[at_value]).remove(0);
            if there.kind == ctx.kind && there.attr == ctx.attr && there.tag == ctx.tag && there.at_value_start {
                ctx.at_value_start = true;
            }
        }
        // What the page's script does with attacker-controlled values does not
        // depend on this value: the page is read once, by whoever gets here first.
        let page_dom = self.check_dom(target, &response).await;
        let dom_links = reflected_dom(page_dom.as_deref(), &response.body, &found);
        if found.is_empty() {
            self.counters.not_dynamic.fetch_add(1, Ordering::Relaxed);
            self.debug(format!("- {} on {}: not dynamic (HTTP {})", target.name, target.url, response.status));
            return None;
        }
        self.counters.dynamic.fetch_add(1, Ordering::Relaxed);
        if sites_truncated {
            self.debug(format!("! {} on {}: more than {} reflection sites, only the first ones are reported", target.name, target.url, self.cfg.max_sites));
        }
        // A body cut at the read limit has no reliable page behind the marker.
        let tails = if response.truncated { Tails::default() } else { Tails::of(&response.parts(), &found, marker.len()) };
        let baseline = Baseline { tails, response, replace };
        let site_count = found.len();
        let mut map = SiteMap::default();
        map.seed(found);
        self.debug(format!(
            "+ {} on {}: dynamic, {} site(s), HTTP {} via {}",
            target.name,
            target.url,
            site_count,
            baseline.status,
            baseline.proto.label()
        ));

        // 2. Probe every character with the standard encoding. In fast mode all
        //    of them but the line break share one request first.
        let mut char_status: BTreeMap<char, CharStatus> = BTreeMap::new();
        let mut transforms: BTreeMap<char, String> = BTreeMap::new();
        let mut probe_seen = false;
        let standard = target.wire_encoding();
        let chars = self.chars_for(target);
        let mut alone = chars.clone();
        if self.cfg.fast {
            if let Some(probed) = self.probe_batch(target, &baseline, &chars, &map, standard).await {
                for (ch, analysis) in &probed {
                    probe_seen |= !analysis.not_found;
                    merge_analysis(&mut map, &mut char_status, &mut transforms, *ch, analysis);
                }
                alone = chars.into_iter().filter(|ch| !probed.iter().any(|(c, _)| c == ch)).collect();
            }
        }
        for (ch, analysis) in self.probe_chars(target, &baseline, &alone, standard, baseline.replace).await {
            probe_seen |= !analysis.not_found;
            merge_analysis(&mut map, &mut char_status, &mut transforms, ch, &analysis);
        }

        // A probe that failed for reasons of its own (overloaded, dropped) gets one
        // more chance before its character is written off.
        let failed = chars_with(&char_status, CharStatus::Error);
        if !failed.is_empty() {
            self.debug(format!("  {} on {}: {} probe(s) failed, trying them once more", target.name, target.url, failed.len()));
            for (ch, analysis) in self.probe_chars(target, &baseline, &failed, standard, baseline.replace).await {
                merge_analysis(&mut map, &mut char_status, &mut transforms, ch, &analysis);
            }
            let unresolved = chars_with(&char_status, CharStatus::Error);
            if !unresolved.is_empty() {
                self.debug(format!("  {} on {}: no result for {} (requests kept failing)", target.name, target.url, describe_chars(&unresolved)));
            }
        }

        // A value the application cuts off hides every character behind the cut.
        // With the original value out of the way the probe usually fits.
        let cut = chars_with(&char_status, CharStatus::Truncated);
        let mut cut_note = None;
        if !cut.is_empty() {
            self.debug(format!("  {} on {}: {} cut off behind the marker, probing again with the value replaced", target.name, target.url, describe_chars(&cut)));
            for (ch, analysis) in self.probe_chars(target, &baseline, &cut, standard, true).await {
                if !analysis.not_found {
                    merge_analysis(&mut map, &mut char_status, &mut transforms, ch, &analysis);
                }
            }
            // The marker itself takes nine of the characters that get through.
            if !replace {
                cut_note = match self.reflection_limit(target, &baseline).await {
                    Some(kept) => Some(format!("the application cuts the value off after about {} characters of input, so a payload has to fit", value.chars().count() + MARKER_LEN + kept)),
                    None if !chars_with(&char_status, CharStatus::Truncated).is_empty() => {
                        Some("the application cuts the value off at some characters: nothing behind them is reflected".to_string())
                    }
                    None => None,
                };
            }
        }
        if replace {
            // How much room a payload has, behind the marker, in place of the value.
            cut_note = Some(match self.reflection_limit(target, &baseline).await {
                Some(kept) => format!(
                    "the application cuts the value off after about {} characters of input, too few for the original value ({} characters) and a payload together: every probe and PoC of this finding replaced the value",
                    MARKER_LEN + kept,
                    value.chars().count()
                ),
                None => "the application cuts the value off behind the original value: every probe and PoC of this finding replaced the value".to_string(),
            });
        }

        // Characters that only a position's payload needs — the colon of a
        // `javascript:` URL — are probed where that position exists.
        let mut needed = lazy_chars(&map, &char_status, target);
        // The scheme of a `javascript:` URL the page's script writes the value into.
        if dom_links.iter().any(|(_, read)| read.kind == SinkKind::Url) && target.location.allows(':') && !char_status.contains_key(&':') && !needed.contains(&':') {
            needed.push(':');
        }
        if !needed.is_empty() {
            self.debug(format!("  {} on {}: probing {} for this position", target.name, target.url, describe_chars(&needed)));
            for (ch, analysis) in self.probe_chars(target, &baseline, &needed, standard, baseline.replace).await {
                merge_analysis(&mut map, &mut char_status, &mut transforms, ch, &analysis);
            }
        }

        // 3. Filter-bypass stage: other encodings of the same characters.
        let mut char_encoding: BTreeMap<char, PayloadEncoding> = BTreeMap::new();
        let mut bypasses: Vec<&'static str> = Vec::new();
        if probe_seen {
            self.bypass_stage(target, &baseline, &mut char_status, &mut map, &mut char_encoding, &mut bypasses, &mut transforms).await;
        }

        // 4. Classify.
        let sites: Vec<Site> = map.sites().to_vec();
        let mut unfiltered: Vec<char> = char_status.iter().filter(|(_, s)| **s == CharStatus::Unfiltered).map(|(c, _)| *c).collect();
        unfiltered.extend(char_encoding.keys().copied());
        unfiltered.sort_unstable();
        unfiltered.dedup();
        let mut notes = Vec::new();
        // A line break in a value that ends up in a response header makes the
        // response unparsable: that is what CRLF injection looks like.
        let crlf = sites.iter().any(|s| s.where_ == Where::Header) && char_status.get(&'\n') == Some(&CharStatus::InvalidResponse);
        if crlf {
            notes.push(CRLF_NOTE.to_string());
        }
        if let Some(note) = cut_note {
            notes.push(note);
        }
        if let Some(decoder) = decoder {
            notes.push(format!("the value is {}-decoded before it is reflected: every probe and PoC of this finding was sent {}-encoded", decoder.name(), decoder.name()));
        }
        notes.extend(verdict::site_notes(&sites, &baseline.body));

        // v5's character sets, then what the positions themselves allow: a
        // handler's script or a `javascript:` URL needs none of `<`, `>` and a quote.
        let mut confidence = classify_confidence(&unfiltered).unwrap_or(Confidence::Info);
        for site in &sites {
            let Some(context) = &site.context else { continue };
            for (candidate, by_decoding) in live_candidates(site, &char_status, &char_encoding) {
                if !candidate.inside {
                    continue;
                }
                confidence = confidence.max(poc::floor(context).unwrap_or(Confidence::Info));
                if by_decoding {
                    push_unique(&mut notes, format!("HTML-encoded characters are decoded again by the browser in this position ({}): encoding them protects nothing here", context.describe()));
                }
            }
        }
        if crlf {
            confidence = confidence.max(Confidence::Medium);
        }
        // The page's script reads the value out of the element it lands in and
        // writes it to a sink: it then runs without ever leaving its own context.
        // What it takes depends on the sink, and on how the value was read: where
        // the browser decodes entities first, characters the server encoded are
        // as good as raw.
        for (key, read) in &dom_links {
            let Some(site) = map.get(key) else { continue };
            let status = |c: char| site.chars.get(&c).copied().or_else(|| char_status.get(&c).copied()).unwrap_or(CharStatus::Unknown);
            let raw = |c: char| status(c) == CharStatus::Unfiltered || char_encoding.contains_key(&c);
            let soft = |c: char| raw(c) || (read.decodes && status(c) == CharStatus::HtmlEncoded);
            let calls = raw('(') && raw(')') || raw('&') && raw(';');
            let (runs, needs) = match read.kind {
                // A tag with an event handler in it.
                SinkKind::Html => (soft('<') && soft('>') && soft('=') && calls, "a tag with an event handler"),
                SinkKind::Eval | SinkKind::Script => (calls || raw('=') && raw('.') && raw('/'), "code"),
                // `javascript:alert(1)`.
                SinkKind::Url => (soft(':') && raw('(') && raw(')'), "`javascript:` code"),
                // Dangerous only together with something else: not a flow of its own.
                SinkKind::Weak => continue,
            };
            let what = format!("the page's script writes the value of #{} into {} ({} line {})", read.link.element, read.link.sink, read.link.script, read.link.line);
            if runs {
                confidence = confidence.max(if read.kind == SinkKind::Url { Confidence::Medium } else { Confidence::High });
                push_unique(&mut notes, format!("{what}: reflected DOM XSS, the value does not have to leave this context to run"));
            } else {
                push_unique(&mut notes, format!("{what}, but not enough of {needs} survives in this reflection to run there"));
            }
        }
        // The response itself sets the ceiling: no browser renders JSON as a page.
        let verdict = verdict::assess(&baseline.response, &sites);
        confidence = confidence.min(verdict.ceiling);
        notes.extend(verdict.notes);
        if (unfiltered.is_empty() && !crlf) || confidence < self.cfg.min_confidence {
            self.counters.below_threshold.fetch_add(1, Ordering::Relaxed);
            if unfiltered.is_empty() && !crlf {
                self.debug(format!("- {} on {}: dynamic, but no character survives", target.name, target.url));
            } else {
                self.debug(format!("- {} on {}: only [{}] survive, below the confidence threshold", target.name, target.url, describe_chars(&unfiltered)));
            }
            return None;
        }

        let finding = Finding {
            url: crate::url::redact(&target.url),
            param: target.name.clone(),
            param_location: target.location.label(),
            confidence,
            unfiltered_chars: unfiltered,
            line_number: sites.iter().find(|s| s.where_ == Where::Body).map_or(0, |s| s.line),
            waf: None,
            final_url: baseline.final_url.clone(),
            status: baseline.status,
            content_type: baseline.content_type.clone(),
            http_version: baseline.proto.label(),
            reflections: sites.clone(),
            char_status,
            transforms,
            char_encoding,
            bypasses,
            decoder,
            poc: None,
            notes,
            payload_checks: Vec::new(),
            dom: dom_links.iter().map(|(_, read)| read.link.clone()).collect(),
            replace,
        };

        // 5. De-duplicate exactly like v5.
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        finding.url.hash(&mut hasher);
        finding.param.hash(&mut hasher);
        finding.param_location.hash(&mut hasher);
        finding.unfiltered_chars.hash(&mut hasher);
        // Two saved requests for the same URL and parameter can be answered
        // differently (as another role, with other headers): kept apart.
        finding.confidence.hash(&mut hasher);
        let key = hasher.finish();
        if !self.seen.lock().unwrap_or_else(|e| e.into_inner()).insert(key) {
            self.counters.duplicates.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        // 6. Payloads and PoC wait until the host's quiet probing is over. They
        // need the target as it was tested, decoder included.
        self.counters.findings.fetch_add(1, Ordering::Relaxed);
        Some((target.clone(), finding))
    }

    /// Reads the script of a page for the values it carries from a source to a
    /// sink, and keeps what it reads from the page itself for the page's
    /// parameters. The first to reach a page reports it.
    async fn check_dom(&self, target: &ParamTarget, response: &Fetched) -> Option<Arc<PageDom>> {
        // A browser runs the script of an HTML or XML page only: shown as text
        // or as JSON, the same markup does nothing.
        if !self.cfg.dom || response.body.is_empty() || self.stop.is_stopped() || !matches!(response.doc, Some(crate::context::DocKind::Html | crate::context::DocKind::Xml)) {
            return None;
        }
        let (key, place) = page_key(&response.final_url, &response.body)?;
        // The parameters of a page arrive together: the first reads it, the others wait.
        let turn = self.dom_reading.lock().unwrap_or_else(|e| e.into_inner()).entry(key.clone()).or_default().clone();
        let _turn = tokio::select! {
            turn = turn.lock() => turn,
            _ = self.stop.wait() => return None,
        };
        if let Some(page) = self.dom.lock().unwrap_or_else(|e| e.into_inner()).get(&key).cloned() {
            return Some(page);
        }
        self.counters.dom_pages.fetch_add(1, Ordering::Relaxed);
        let body = &response.body;
        let mut finding = DomFinding {
            kind: "dom",
            url: crate::url::redact(&target.url),
            final_url: place,
            status: response.status,
            http_version: response.proto.label(),
            confidence: Confidence::Info,
            flows: Vec::new(),
            bindings: Vec::new(),
            sources: Vec::new(),
            scripts: DomScripts::default(),
        };
        let mut page = PageDom::default();
        let mut sources: Vec<String> = Vec::new();
        let mut inline = 0usize;
        let headers = self.layered_headers(HeaderMap::new(), None);
        for script in dom::scripts(body) {
            match &script.src {
                Some(src) => {
                    finding.scripts.unfetched += 1;
                    if !self.cfg.dom_external || finding.scripts.external >= MAX_EXTERNAL_SCRIPTS || self.stop.is_stopped() {
                        continue;
                    }
                    let Some(url) = resolve_script(&response.final_url, src) else { continue };
                    // A script that cannot be read is not held against the page.
                    let Some((script, first)) = self.script_flows(&url, &response.final_url, &headers).await else {
                        continue;
                    };
                    finding.scripts.external += 1;
                    finding.scripts.unfetched -= 1;
                    if first {
                        for source in &script.sources {
                            if !sources.contains(source) {
                                sources.push(source.clone());
                            }
                        }
                    }
                    add_flows(script.flows.clone(), &url, 0, first, &mut finding, &mut page);
                }
                // Not JavaScript: JSON, an import map, a template.
                None if script.not_javascript => finding.scripts.skipped += 1,
                None => {
                    inline += 1;
                    finding.scripts.inline += 1;
                    let analysis = dom::analyze(&body[script.start..script.end]);
                    for source in &analysis.sources {
                        if !sources.contains(source) {
                            sources.push(source.clone());
                        }
                    }
                    add_flows(analysis.flows, &format!("inline #{inline}"), script.line - 1, true, &mut finding, &mut page);
                }
            }
        }
        finding.sources = sources.into_iter().take(12).collect();
        finding.bindings = dom::bindings(body);
        if finding.confidence == Confidence::Info && !finding.bindings.is_empty() {
            finding.confidence = Confidence::Low;
        }
        let page = Arc::new(page);
        let first = {
            let mut pages = self.dom.lock().unwrap_or_else(|e| e.into_inner());
            let first = !pages.contains_key(&key);
            pages.entry(key.clone()).or_insert_with(|| page.clone());
            first
        };
        if first {
            if finding.flows.is_empty() && finding.bindings.is_empty() {
                if !finding.sources.is_empty() {
                    self.debug(format!("- {}: script reads {} and writes none of it to a sink", key, finding.sources.join(", ")));
                }
            } else if finding.confidence >= self.cfg.min_confidence {
                self.counters.dom_flows.fetch_add(finding.flows.len() as u64, Ordering::Relaxed);
                let _ = self.events.send(Event::Dom(Box::new(finding))).await;
            }
        }
        Some(page)
    }

    /// What an external script does with attacker-controlled values. It is fetched
    /// once, and reported with the first page that refers to it; the pages after
    /// that only use what it reads from the page.
    async fn script_flows(&self, url: &str, page: &str, headers: &HeaderMap) -> Option<(Arc<ScriptDom>, bool)> {
        let turn = self.dom_fetching.lock().unwrap_or_else(|e| e.into_inner()).entry(url.to_string()).or_default().clone();
        let _turn = tokio::select! {
            turn = turn.lock() => turn,
            _ = self.stop.wait() => return None,
        };
        if let Some(cached) = self.dom_scripts.lock().unwrap_or_else(|e| e.into_inner()).get(url).cloned() {
            return cached.map(|flows| (flows, false));
        }
        self.counters.dom_requests.fetch_add(1, Ordering::Relaxed);
        let mut spec = RequestSpec::get(url);
        // A script from another origin is fetched the way a browser fetches it:
        // with the agent and what it accepts, and none of the user's own headers
        // and cookies, which belong to the page's origin alone.
        spec.headers = if origin_of(url) == origin_of(page) {
            headers.clone()
        } else {
            headers.iter().filter(|(name, _)| matches!(name.as_str(), "user-agent" | "accept" | "accept-language")).map(|(name, value)| (name.clone(), value.clone())).collect()
        };
        if let Ok(value) = HeaderValue::from_str(page) {
            spec.headers.insert(HeaderName::from_static("referer"), value);
        }
        let response = match self.engine.fetch(&spec).await {
            Ok(response) => response,
            Err(e) => {
                self.debug(format!("- script {url}: request failed ({})", e.message));
                self.dom_scripts.lock().unwrap_or_else(|e| e.into_inner()).entry(url.to_string()).or_insert(None);
                return None;
            }
        };
        let analysis = script_code(&response).map(dom::analyze);
        if analysis.is_none() {
            self.debug(format!("- script {url}: not script (HTTP {}, {})", response.status, response.content_type.as_deref().unwrap_or("no content type")));
        }
        let mut first = false;
        let stored = self
            .dom_scripts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(url.to_string())
            .or_insert_with(|| {
                first = true;
                analysis.as_ref().map(|a| Arc::new(ScriptDom { flows: a.flows.clone(), sources: a.sources.clone() }))
            })
            .clone();
        stored.map(|script| (script, first))
    }

    /// Sends the marker in each decoder's form, the value replaced by it, and
    /// keeps the first one the application reflects — with a fresh baseline for
    /// that target, taken the way every other parameter's is.
    async fn find_decoder(&self, target: &ParamTarget, marker: &str) -> Option<(ParamTarget, Fetched)> {
        let tries: Vec<Option<(ParamTarget, Fetched)>> = stream::iter(0..self.cfg.decoders.len())
            .map(|i| async move {
                let decoded = target.with_decoder(self.cfg.decoders[i]);
                let response = self.send(&decoded, marker, true, None).await.ok()?;
                self.counters.decoder_requests.fetch_add(1, Ordering::Relaxed);
                let (found, _) = find_sites(&response.parts(), marker, self.cfg.max_sites);
                (!found.is_empty()).then_some((decoded, response))
            })
            .buffer_unordered(self.cfg.fuzz_concurrency.max(1))
            .collect()
            .await;
        let (decoded, _) = tries.into_iter().flatten().next()?;
        let baseline = self.send(&decoded, marker, false, None).await.ok()?;
        let (found, _) = find_sites(&baseline.parts(), marker, self.cfg.max_sites);
        (!found.is_empty()).then_some((decoded, baseline))
    }

    /// How many characters the application still reflects behind the marker
    /// when it cuts the value off: `None` when a probe of ordinary length gets
    /// through, meaning the cut depends on the character rather than the length.
    async fn reflection_limit(&self, target: &ParamTarget, baseline: &Baseline) -> Option<usize> {
        const RUN: &str = "012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789";
        let probe = Probe::new(&mut rand::rng());
        let response = self.send(target, &format!("{}{RUN}{}", probe.nonce, probe.suffix), baseline.replace, None).await.ok()?;
        if response.status != baseline.status {
            return None;
        }
        let (found, _) = find_sites(&response.parts(), &probe.nonce, 1);
        let found = found.first()?;
        let text = match found.area {
            Area::Body => &response.body,
            Area::Header(idx) => &response.headers[idx].1,
        };
        let kept = common_prefix_len(&text.as_bytes()[found.at + probe.nonce.len()..], RUN.as_bytes());
        (kept < RUN.len()).then_some(kept)
    }

    /// Probes `chars` concurrently and analyses each response.
    async fn probe_chars(
        &self,
        target: &ParamTarget,
        baseline: &Baseline,
        chars: &[char],
        encoding: PayloadEncoding,
        replace: bool,
    ) -> Vec<(char, ProbeAnalysis)> {
        stream::iter(chars.iter().copied())
            .map(|ch| async move {
                let probe = Probe::new(&mut rand::rng());
                (ch, self.probe_once(target, baseline, &probe, ch, encoding, replace).await)
            })
            .buffer_unordered(self.cfg.fuzz_concurrency.max(1))
            .collect()
            .await
    }

    /// Sends one probe and analyses its response.
    async fn probe_once(
        &self,
        target: &ParamTarget,
        baseline: &Baseline,
        probe: &Probe,
        ch: char,
        encoding: PayloadEncoding,
        replace: bool,
    ) -> ProbeAnalysis {
        match self.send(target, &probe.wire(ch, encoding), replace, None).await {
            Ok(response) => {
                let tails = if response.truncated { None } else { Some(&baseline.tails) };
                analyze_probe(&response.parts(), probe, ch, baseline.status, &baseline.final_url, self.cfg.max_sites, tails)
            }
            Err(e) => {
                // An unparsable response is a result in its own right, not a failure.
                let missing = if e.kind == crate::http::ErrorKind::BadResponse { CharStatus::InvalidResponse } else { CharStatus::Error };
                if missing == CharStatus::Error {
                    self.counters.probe_errors.fetch_add(1, Ordering::Relaxed);
                }
                self.debug(format!("  probe for {ch:?} on {} failed ({}): {}", target.name, target.url, e.message));
                ProbeAnalysis { sites: Vec::new(), not_found: true, missing: Some(missing) }
            }
        }
    }

    /// Fast mode: every character but the line break in one request, the line
    /// break on its own at the same time (it can change the response itself).
    /// The batch is one probe per character, end to end, each between two
    /// nonces of its own, and it is read as such. Only a character that comes
    /// back verbatim at every site of the baseline is returned as probed: the
    /// others are left to [`Scanner::probe_chars`], exactly as without fast
    /// mode. `None` when there is nothing to batch, or the origin refuses batches.
    async fn probe_batch(
        &self,
        target: &ParamTarget,
        baseline: &Baseline,
        chars: &[char],
        map: &SiteMap,
        encoding: PayloadEncoding,
    ) -> Option<Vec<(char, ProbeAnalysis)>> {
        let (batched, alone): (Vec<char>, Vec<char>) = chars.iter().copied().partition(|ch| *ch != '\n');
        if batched.len() < 2 {
            return None;
        }
        let origin = origin_of(&target.url).unwrap_or_default();
        let refused_before = self.batches.lock().unwrap_or_else(|e| e.into_inner()).get(&origin).is_some_and(|r| *r >= BATCH_REFUSALS);
        if refused_before {
            return None;
        }
        let batch = Batch::new(&mut rand::rng(), &batched);
        let wire = batch.wire(encoding);
        let (response, alone) = tokio::join!(self.send(target, &wire, baseline.replace, None), self.probe_chars(target, baseline, &alone, encoding, baseline.replace));
        let response = match response {
            Ok(response) => response,
            Err(e) => {
                self.counters.probe_errors.fetch_add(1, Ordering::Relaxed);
                self.debug(format!("  batch on {} failed ({}): {}", target.url, e.message, describe_chars(&batched)));
                return Some(alone);
            }
        };
        self.counters.batch_requests.fetch_add(1, Ordering::Relaxed);
        let tails = if response.truncated { None } else { Some(&baseline.tails) };
        let analyses = batch.analyze(&response.parts(), baseline.status, &baseline.final_url, self.cfg.max_sites, tails, map.keys());
        // A batch that was refused as a whole (blocked, or the application drops
        // such a value) says nothing about its characters; one that merely
        // failed does not count against the origin.
        let mut probed: Vec<(char, ProbeAnalysis)> = analyses.iter().filter(|(_, a)| a.verbatim_everywhere(map.keys())).cloned().collect();
        if probed.is_empty()
            && analyses.iter().all(|(_, a)| a.not_found && matches!(a.missing, Some(CharStatus::Blocked | CharStatus::NotReflected)))
        {
            self.debug(format!("  {} on {}: the batched probe was refused, probing one character at a time", target.name, target.url));
            *self.batches.lock().unwrap_or_else(|e| e.into_inner()).entry(origin).or_default() += 1;
        }
        probed.extend(alone);
        Some(probed)
    }

    /// Tries the alternative request encodings for the first filtered key
    /// character; when one gets through, the remaining filtered characters are
    /// re-probed with it.
    #[allow(clippy::too_many_arguments)]
    async fn bypass_stage(
        &self,
        target: &ParamTarget,
        baseline: &Baseline,
        char_status: &mut BTreeMap<char, CharStatus>,
        map: &mut SiteMap,
        char_encoding: &mut BTreeMap<char, PayloadEncoding>,
        bypasses: &mut Vec<&'static str>,
        transforms: &mut BTreeMap<char, String>,
    ) {
        // Only a definite filter counts: a character whose standard probe merely failed
        // (overloaded, dropped connection) must not be "bypassed" by a later retry.
        let Some(canary) = KEY_ORDER.iter().copied().find(|c| char_status.contains_key(c) && is_filtered(char_status, *c)) else { return };
        // Inside a value that is decoded first there is no second decoding to abuse.
        let encodings = if target.decoder().is_some() { Vec::new() } else { PayloadEncoding::alternatives_for(target.location, &self.cfg.encodings) };

        // One canary per encoding, all in flight together, each sent once: a
        // malformed-encoding payload that the server rejects is rejected every time.
        let canaries: Vec<(PayloadEncoding, Option<ProbeAnalysis>)> = stream::iter(encodings)
            .map(|encoding| async move {
                let probe = Probe::new(&mut rand::rng());
                let analysis = match self.send(target, &probe.wire(canary, encoding), baseline.replace, Some(0)).await {
                    Ok(response) => {
                        self.counters.encoding_requests.fetch_add(1, Ordering::Relaxed);
                        Some(analyze_probe(&response.parts(), &probe, canary, baseline.status, &baseline.final_url, self.cfg.max_sites, Some(&baseline.tails)))
                    }
                    Err(e) => {
                        self.debug(format!("  {} canary for {canary:?} on {} failed ({}): {}", encoding.name(), target.name, target.url, e.message));
                        None
                    }
                };
                (encoding, analysis)
            })
            .buffer_unordered(self.cfg.fuzz_concurrency.max(1))
            .collect()
            .await;

        let mut working: Option<PayloadEncoding> = None;
        for (encoding, analysis) in canaries {
            let Some(analysis) = analysis else { continue };
            if !analysis.sites.iter().any(|s| s.1 == CharStatus::Unfiltered) {
                continue;
            }
            // Confirm the standard form really is filtered before calling it a bypass:
            // the standard probe may just have failed transiently a moment ago.
            let standard = self.standard_probe(target, baseline, canary).await;
            if self.standard_settled(map, char_status, transforms, target, canary, &standard).is_none() {
                return;
            }
            bypasses.push(encoding.name());
            record_bypass(map, char_encoding, transforms, &analysis, canary, encoding);
            working = working.or(Some(encoding));
            self.debug(format!("* {} on {}: {canary:?} comes through with {} encoding", target.name, target.url, encoding.name()));
        }
        // Re-probe the remaining filtered characters with the first encoding that worked.
        let Some(encoding) = working else { return };
        let still_filtered: Vec<char> = KEY_ORDER.iter().copied().filter(|c| char_status.contains_key(c) && is_filtered(char_status, *c) && *c != canary).collect();
        if still_filtered.is_empty() {
            return;
        }
        self.counters.encoding_requests.fetch_add(still_filtered.len() as u64, Ordering::Relaxed);
        let sent: Vec<(char, ProbeAnalysis)> = self.probe_chars(target, baseline, &still_filtered, encoding, baseline.replace).await.into_iter().filter(|(_, a)| a.sites.iter().any(|s| s.1 == CharStatus::Unfiltered)).collect();
        // The standard form of each is confirmed, all at once, before any is called a bypass.
        let mut checks = Vec::with_capacity(sent.len());
        for (ch, _) in &sent {
            checks.push(async move {
                let analysis = self.standard_probe(target, baseline, *ch).await;
                (*ch, analysis)
            });
        }
        let confirmations: Vec<(char, ProbeAnalysis)> = stream::iter(checks).buffer_unordered(self.cfg.fuzz_concurrency.max(1)).collect().await;
        for (ch, analysis) in &confirmations {
            if self.standard_settled(map, char_status, transforms, target, *ch, analysis).is_none() {
                return;
            }
        }
        for (ch, analysis) in sent {
            record_bypass(map, char_encoding, transforms, &analysis, ch, encoding);
        }
    }

    /// Re-probes `ch` with the standard encoding before a bypass is reported.
    async fn standard_probe(&self, target: &ParamTarget, baseline: &Baseline, ch: char) -> ProbeAnalysis {
        let probe = Probe::new(&mut rand::rng());
        let analysis = self.probe_once(target, baseline, &probe, ch, target.wire_encoding(), baseline.replace).await;
        self.counters.encoding_requests.fetch_add(1, Ordering::Relaxed);
        analysis
    }

    /// Judges that re-probe: `Some(())` when `ch` is still filtered. When it
    /// comes through raw this time, the earlier probe was a transient failure:
    /// the status is corrected and `None` is returned.
    #[allow(clippy::too_many_arguments)]
    fn standard_settled(
        &self,
        map: &mut SiteMap,
        char_status: &mut BTreeMap<char, CharStatus>,
        transforms: &mut BTreeMap<char, String>,
        target: &ParamTarget,
        ch: char,
        analysis: &ProbeAnalysis,
    ) -> Option<()> {
        if !analysis.sites.iter().any(|s| s.1 == CharStatus::Unfiltered) {
            return Some(());
        }
        self.debug(format!("  {ch:?} on {}: the earlier probe failed transiently, it is not filtered", target.name));
        map.merge_probe(analysis, ch);
        char_status.insert(ch, CharStatus::Unfiltered);
        transforms.remove(&ch);
        None
    }

    /// Sends the best payload each reflection site allows and keeps the first one
    /// that comes back usable. The payload replaces the whole value, which is what
    /// a real exploit request looks like; when the application needs its original
    /// value to reach the reflection, the payload is appended to it instead.
    async fn verify_poc(&self, target: &ParamTarget, finding: &Finding) -> Option<Poc> {
        let standard = target.wire_encoding();
        let mut sent = 0usize;
        for site in &finding.reflections {
            let Some(context) = &site.context else { continue };
            let live = live_candidates(site, &finding.char_status, &finding.char_encoding);
            for (candidate, _) in live {
                let wire = encode_payload(&candidate.payload, |c| finding.char_encoding.get(&c).copied().unwrap_or(standard));
                    // A path segment is always replaced, and so is a value the application cuts off.
                    let ways = if finding.replace || target.location == ParamLocation::Path { vec![true] } else { vec![true, false] };
                    for replace in ways {
                    if sent >= MAX_POC_REQUESTS || self.stop.is_stopped() {
                        return None;
                    }
                    sent += 1;
                    let Ok(response) = self.send(target, &wire, replace, None).await else { continue };
                    self.counters.poc_requests.fetch_add(1, Ordering::Relaxed);
                    // Where the browser decodes entities before running the value,
                    // an entity-encoded payload has arrived just the same.
                    if !poc::reflected(&response.body, &candidate.payload, context.decodes_entities()) {
                        continue;
                    }
                    self.counters.pocs.fetch_add(1, Ordering::Relaxed);
                    let request = self.build_request(target, &wire, replace);
                    return Some(Poc { payload: candidate.payload, url: crate::url::redact(&request.url), curl: curl_command(&request, response.proto), reflected: true, context: context.describe() });
                }
            }
        }
        None
    }

    /// Sends the classic payloads whole, each between two nonces, and records
    /// what the application made of it: a filter that removes `<script>` or
    /// `onerror=` as a word is invisible to single-character probes.
    async fn payload_checks(&self, target: &ParamTarget, finding: &mut Finding) {
        let standard = target.wire_encoding();
        let baseline_status = finding.status;
        let encoding = &finding.char_encoding;
        let replace = finding.replace;
        // Where the browser decodes entities before using the value, a payload
        // that arrives HTML-encoded is as good as intact.
        let decodes = finding.reflections.iter().any(|s| s.context.as_ref().is_some_and(crate::context::Context::decodes_entities));
        // By index: a future that borrows its argument does not survive `spawn`.
        let checks: Vec<Option<PayloadCheck>> = stream::iter(0..payloads::CLASSIC.len())
            .map(|i| async move {
                let payload = payloads::CLASSIC[i];
                let probe = Probe::new(&mut rand::rng());
                let wire = format!("{}{}{}", probe.nonce, encode_payload(payload, |c| encoding.get(&c).copied().unwrap_or(standard)), probe.suffix);
                let Ok(response) = self.send(target, &wire, replace, None).await else { return None };
                self.counters.payload_requests.fetch_add(1, Ordering::Relaxed);
                Some(payloads::judge(payload, &response.parts(), &probe, baseline_status, decodes))
            })
            .buffered(self.cfg.fuzz_concurrency.max(1))
            .collect()
            .await;
        let checks: Vec<PayloadCheck> = checks.into_iter().flatten().collect();
        let count = |outcome| checks.iter().filter(|c| c.outcome == outcome).count();
        // A payload behind which the reflection is cut off is not a rewrite.
        let rewritten = checks.iter().filter(|c| c.outcome == payloads::Outcome::Altered && c.shown.is_some()).count();
        let (passed, blocked, cut) = (count(payloads::Outcome::Passed), count(payloads::Outcome::Blocked), count(payloads::Outcome::Altered) - rewritten);
        let altered = rewritten;
        self.debug(format!("  {} on {}: classic payloads: {passed} passed, {altered} rewritten, {blocked} refused, {cut} cut off", target.name, target.url));
        if passed == 0 && altered + blocked > 0 {
            finding.notes.push(format!(
                "not one of {} classic payloads comes back whole ({blocked} refused, {altered} rewritten): the filter works on whole tags or keywords, not only on single characters",
                checks.len()
            ));
        }
        finding.payload_checks = checks;
    }

    /// Called for every finished parameter. A host's findings are held back
    /// until its last parameter is done, then the requests that look like an
    /// attack — whole payloads, PoCs, WAF fingerprints — are sent once, at the
    /// end, so that a filter waking up to them cannot spoil the quiet probing.
    async fn host_finished(&self, origin: &str, finding: Option<(ParamTarget, Finding)>) {
        let due = {
            let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
            let state = hosts.entry(origin.to_string()).or_insert_with(|| HostState { remaining: 0, findings: Vec::new() });
            state.remaining = state.remaining.saturating_sub(1);
            if let Some(finding) = finding {
                state.findings.push(finding);
            }
            state.remaining == 0 && !state.findings.is_empty()
        };
        if !due {
            return;
        }
        let mut findings = self.take_findings(origin);
        if !self.stop.is_stopped() {
            tokio::select! {
                _ = self.stop.wait() => {}
                _ = self.loud_checks(&mut findings) => {}
            }
        }
        // Fingerprint on a page that already refused a probe, when there is one: the
        // attack strings are most likely to draw the block page there.
        let probe_url = findings.iter().find(|(_, f)| f.char_status.values().any(|s| *s == CharStatus::Blocked)).map_or(&findings[0].1.url, |(_, f)| &f.url);
        let verdict = if self.cfg.waf && !self.stop.is_stopped() { Some(self.detect_waf(probe_url).await) } else { None };
        self.flush_host(origin, findings.into_iter().map(|(_, finding)| finding).collect(), verdict).await;
    }

    /// The classic payloads and the PoC of every finding, a few findings at a
    /// time and in no particular order. They are all requests that look like an
    /// attack, so they still wait for the origin's quiet probing to be over.
    async fn loud_checks(&self, findings: &mut [(ParamTarget, Finding)]) {
        let mut checks = Vec::with_capacity(findings.len());
        for entry in findings.iter_mut() {
            let (target, finding) = (&entry.0, &mut entry.1);
            checks.push(async move {
                if self.cfg.payload_checks {
                    self.payload_checks(target, finding).await;
                }
                if self.cfg.poc && !self.stop.is_stopped() {
                    finding.poc = self.verify_poc(target, finding).await;
                }
            });
        }
        stream::iter(checks).buffer_unordered(LOUD_CONCURRENCY).for_each(|()| async {}).await;
    }

    fn take_findings(&self, origin: &str) -> Vec<(ParamTarget, Finding)> {
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        hosts.get_mut(origin).map(|h| std::mem::take(&mut h.findings)).unwrap_or_default()
    }

    /// Fingerprint the WAF of an origin: one benign request, then the attack strings.
    /// The original request's headers are replayed, so an authenticated request is
    /// fingerprinted in its authenticated form.
    async fn detect_waf(&self, url: &str) -> WafVerdict {
        let template = self.templates.lock().ok().and_then(|t| t.get(&origin_of(url).unwrap_or_default()).cloned()).unwrap_or_default();
        let headers = self.layered_headers(header_list(&template), None);
        let benign = self.get(url, &headers).await.ok();
        let benign_block = benign.as_ref().map(Fetched::header_block);
        let benign_view = benign.as_ref().map(|b| waf::ResponseView { status: b.status, headers: benign_block.as_deref().unwrap_or(""), body: &b.body, final_url: &b.final_url });

        let mut attacks: Vec<Result<(Fetched, String), String>> = Vec::new();
        let mut verdict = WafVerdict::default();
        for payload in waf::NOISE_PAYLOADS {
            if self.stop.is_stopped() {
                break;
            }
            let test_url = crate::url::with_param(url, "reflector_waf_check", &percent_encode(payload, true));
            let outcome = match self.get(&test_url, &headers).await {
                Ok(response) => {
                    let block = response.header_block();
                    Ok((response, block))
                }
                Err(e) => Err(format!("{}: {}", e.label(), e.message)),
            };
            attacks.push(outcome);
            let views: Vec<waf::Attack> = attacks
                .iter()
                .map(|a| match a {
                    Ok((response, block)) => Ok(waf::ResponseView { status: response.status, headers: block, body: &response.body, final_url: &response.final_url }),
                    Err(message) => Err(message.as_str()),
                })
                .collect();
            verdict = waf::evaluate(benign_view.as_ref(), &views);
            if verdict.name.is_some() {
                break;
            }
        }
        verdict
    }

    async fn flush_host(&self, origin: &str, findings: Vec<Finding>, verdict: Option<WafVerdict>) {
        if let Some(verdict) = verdict.as_ref().filter(|v| v.is_present()) {
            {
                let mut results = self.waf_results.lock().unwrap_or_else(|e| e.into_inner());
                results.push((origin.to_string(), verdict.clone()));
            }
            let _ = self.events.send(Event::Waf { origin: origin.to_string(), verdict: verdict.clone() }).await;
        }
        let summary = verdict.as_ref().and_then(|v| v.summary());
        for finding in findings {
            let _ = self.events.send(Event::Finding(Box::new(Finding { waf: summary.clone(), ..finding }))).await;
        }
    }
}

/// Identifies a page for what it is: its origin and path, and a digest of the
/// script it carries. Two views behind one path (`?page=…`) are two pages; one
/// page reached with any values of its parameters is one. Returns the key and,
/// for the report, the place itself.
fn page_key(url: &str, body: &str) -> Option<(String, String)> {
    let parsed = url::Url::parse(url).ok()?;
    let place = format!("{}{}", parsed.origin().ascii_serialization(), parsed.path());
    let mut digest = std::collections::hash_map::DefaultHasher::new();
    for script in dom::scripts(body) {
        body.as_bytes()[script.start..script.end].hash(&mut digest);
        script.src.hash(&mut digest);
        script.not_javascript.hash(&mut digest);
    }
    Some((format!("{place}#{:016x}", digest.finish()), place))
}

/// Where a `<script src>` points, as an absolute HTTP(S) URL.
fn resolve_script(page: &str, src: &str) -> Option<String> {
    let url = url::Url::parse(page).ok()?.join(src.trim()).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.to_string())
}

/// The code of a fetched script, when the response is one: an HTML error page
/// served in place of a missing script is not.
fn script_code(response: &Fetched) -> Option<&str> {
    let kind = response.content_type.as_deref().unwrap_or_default().to_ascii_lowercase();
    let other = ["text/html", "image/", "video/", "audio/", "font/", "application/pdf", "text/css"].iter().any(|part| kind.contains(part));
    let code = response.body.trim_start();
    let markup = code.starts_with('<') && !code.starts_with("<!--");
    ((200..300).contains(&response.status) && !other && !markup && !code.is_empty()).then_some(response.body.as_str())
}

/// Adds the flows of one script to the report of the page and to what the page's
/// script reads from the page itself.
fn add_flows(flows: Vec<DomFlowFound>, script: &str, offset: usize, report: bool, finding: &mut DomFinding, page: &mut PageDom) {
    for flow in flows {
        if let Some(element) = &flow.element {
            // Reading markup back (`innerHTML`) gets what the page holds, entities and all; the other reads decode first.
            let link = DomLink { element: element.clone(), sink: flow.sink.clone(), script: script.to_string(), line: flow.line + offset };
            let decodes = !matches!(flow.read.as_deref(), Some("innerHTML" | "outerHTML" | "html" | "srcdoc"));
            if !page.reads.iter().any(|kept| kept.link == link) {
                page.reads.push(DomRead { link, kind: flow.kind, decodes });
            }
        }
        if !report {
            continue;
        }
        finding.confidence = finding.confidence.max(flow.severity);
        finding.flows.push(DomFlow {
            source: flow.source,
            sink: flow.sink,
            severity: flow.severity,
            script: script.to_string(),
            line: flow.line + offset,
            snippet: flow.snippet,
            via: flow.via,
            element: flow.element,
            origin_checked: flow.origin_checked,
        });
    }
}

/// The flows of the page's script that read a value out of the element it is
/// reflected into, or out of one that encloses it. Such a value runs without
/// ever leaving its own context. A value in an attribute is held by its own
/// element alone: what encloses it does not carry the attribute on.
fn reflected_dom(page: Option<&PageDom>, body: &str, sites: &[Found]) -> Vec<(SiteKey, DomRead)> {
    let Some(page) = page else { return Vec::new() };
    let mut links: Vec<(SiteKey, DomRead)> = Vec::new();
    for site in sites {
        if !matches!(site.area, Area::Body) {
            continue;
        }
        let in_attribute = site.key.context.as_ref().is_some_and(|ctx| matches!(ctx.kind, crate::context::ContextKind::AttrDouble | crate::context::ContextKind::AttrSingle | crate::context::ContextKind::AttrUnquoted));
        for id in dom::element_ids_at(body, site.at) {
            for read in page.reads.iter().filter(|read| read.link.element == id) {
                if in_attribute && !read.decodes {
                    continue;
                }
                if !links.iter().any(|(_, kept)| kept.link == read.link) {
                    links.push((site.key.clone(), read.clone()));
                }
            }
        }
    }
    links
}

fn header_list(headers: &[(String, String)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value)) {
            map.insert(name, value);
        }
    }
    map
}

/// Folds one probed character's result into the per-parameter state.
fn merge_analysis(
    map: &mut SiteMap,
    char_status: &mut BTreeMap<char, CharStatus>,
    transforms: &mut BTreeMap<char, String>,
    ch: char,
    analysis: &ProbeAnalysis,
) {
    map.merge_probe(analysis, ch);
    char_status.insert(ch, overall_status(analysis));
    match analysis.sites.iter().find(|s| s.1 != CharStatus::Unfiltered && !s.2.is_empty()) {
        Some((_, _, text)) => {
            transforms.insert(ch, text.clone());
        }
        None => {
            transforms.remove(&ch);
        }
    }
}

/// A character the application definitely treats differently from the others:
/// not raw, and not merely the victim of a failed request.
fn is_filtered(char_status: &BTreeMap<char, CharStatus>, c: char) -> bool {
    // A cut-off value says nothing about the character; no encoding can help it.
    matches!(char_status.get(&c), Some(s) if !matches!(s, CharStatus::Unfiltered | CharStatus::Error | CharStatus::Truncated))
}

/// The characters that ended up with `status`.
fn chars_with(char_status: &BTreeMap<char, CharStatus>, status: CharStatus) -> Vec<char> {
    char_status.iter().filter(|(_, s)| **s == status).map(|(c, _)| *c).collect()
}

/// Characters no probe has covered yet that a reflection site's payloads depend
/// on: the colon of a `javascript:` URL, the brace of a template expression.
fn lazy_chars(map: &SiteMap, char_status: &BTreeMap<char, CharStatus>, target: &ParamTarget) -> Vec<char> {
    let mut needed: Vec<char> = map
        .sites()
        .iter()
        .filter_map(|s| s.context.as_ref())
        .flat_map(poc::candidates)
        .flat_map(|cand| cand.requires)
        .filter(|c| !char_status.contains_key(c) && !crate::probe::CLASSIC_CHARS.contains(c) && !crate::probe::EXTRA_CHARS.contains(c) && target.location.allows(*c))
        .collect();
    needed.sort_unstable();
    needed.dedup();
    needed
}

/// The payloads of one site that would reach the page in a usable form, most
/// promising first, each with a flag telling whether it only does so because
/// the browser decodes HTML entities in that position.
fn live_candidates<K>(site: &Site, char_status: &BTreeMap<char, CharStatus>, bypassed: &BTreeMap<char, K>) -> Vec<(poc::Candidate, bool)> {
    let Some(context) = &site.context else { return Vec::new() };
    // What the application makes of a character *at this site*, where it is known.
    let status = |c: char| site.chars.get(&c).copied().or_else(|| char_status.get(&c).copied()).unwrap_or(CharStatus::Unknown);
    let raw = |c: char| status(c) == CharStatus::Unfiltered || bypassed.contains_key(&c);
    let encoded = |c: char| status(c) == CharStatus::HtmlEncoded;
    let never = |_| false;
    poc::candidates(context)
        .into_iter()
        .filter_map(|cand| {
            let live = poc::feasible(&cand, context, &raw, &encoded);
            live.then(|| {
                let plain = poc::feasible(&cand, context, &raw, &never);
                (cand, !plain)
            })
        })
        .collect()
}

fn push_unique(notes: &mut Vec<String>, note: String) {
    if !notes.contains(&note) {
        notes.push(note);
    }
}

/// Notes that `ch` reached the page verbatim thanks to `encoding`.
fn record_bypass(
    map: &mut SiteMap,
    char_encoding: &mut BTreeMap<char, PayloadEncoding>,
    transforms: &mut BTreeMap<char, String>,
    analysis: &ProbeAnalysis,
    ch: char,
    encoding: PayloadEncoding,
) {
    char_encoding.entry(ch).or_insert(encoding);
    transforms.remove(&ch);
    for (found, status, _) in &analysis.sites {
        if *status == CharStatus::Unfiltered {
            map.set_char(found, ch);
        }
    }
}

/// The status to report for a character across all of its sites: verbatim wins,
/// otherwise the most telling transformation.
fn overall_status(analysis: &ProbeAnalysis) -> CharStatus {
    if analysis.not_found {
        return analysis.missing.unwrap_or(CharStatus::NotReflected);
    }
    analysis.sites.iter().map(|s| s.1).min().unwrap_or(CharStatus::Unknown)
}

fn describe_chars(chars: &[char]) -> String {
    chars.iter().map(|c| crate::probe::char_label(*c)).collect::<Vec<_>>().join(" ")
}

/// The URL finally served, as the reader should see it. The scan asks for the
/// request with a marker in place of the value: a page that answers the request
/// as it was made is reported with the URL the user gave, and after a redirect
/// that carries the marker along, the value stands in its place.
fn served_url(served: &str, asked: &str, target: &ParamTarget, payload: &str, replace: bool) -> String {
    let value = target.value_decoded();
    if served == asked {
        return crate::url::redact(&target.url);
    }
    if payload.is_empty() || !served.contains(payload) || !payload.bytes().all(|b| b.is_ascii_digit()) {
        return served.to_string();
    }
    // The marker's place in the request is where two requests that differ in
    // nothing else differ. What the application carried along with the marker
    // is the value as it stands in the request.
    let other: String = payload.bytes().map(|b| char::from(b'0' + (b - b'0' + 1) % 10)).collect();
    let with_other = target.request(&other, replace).url;
    let head = asked.bytes().zip(with_other.bytes()).take_while(|(a, b)| a == b).count();
    let tail = asked[head..].bytes().rev().zip(with_other[head..].bytes().rev()).take_while(|(a, b)| a == b).count();
    if &asked[head..asked.len() - tail] == payload {
        let end = head + payload.len();
        for (at, _) in asked[..head].char_indices().rev() {
            let carried = &asked[at..head];
            if served.contains(&asked[at..end]) && target.read_value(carried) == value {
                return served.replace(&asked[at..end], carried);
            }
        }
    }
    served.replace(payload, &percent_encode(&value, true))
}

#[cfg(test)]
mod url_tests {
    use super::*;
    use crate::target::build_targets;

    #[test]
    fn a_served_url_shows_the_value_the_request_was_made_with() {
        let target = build_targets("https://h/attr?q=1").remove(0);
        let asked = target.request("123456789", false).url;
        assert!(asked.ends_with("q=1123456789"), "{asked}");
        // Served as it was asked: the user's URL, marker and all taken out.
        assert_eq!(served_url(&asked, &asked, &target, "123456789", false), "https://h/attr?q=1");
        // Carried along by a redirect, with the value in front as the request has
        // it or alone: what is left is the value.
        assert_eq!(served_url("https://h/next?to=1123456789", &asked, &target, "123456789", false), "https://h/next?to=1");
        assert_eq!(served_url("https://h/next?to=123456789", &asked, &target, "123456789", false), "https://h/next?to=1");
        // A redirect that drops it, an empty marker, a marker that is not only
        // digits: as served.
        assert_eq!(served_url("https://h/login", &asked, &target, "123456789", false), "https://h/login");
        assert_eq!(served_url("https://h/next", &asked, &target, "", false), "https://h/next");
        assert_eq!(served_url("https://h/next?x=1%3C2", &asked, &target, "1<2", false), "https://h/next?x=1%3C2");

        let target = build_targets("https://h/redir?to=a%20b").remove(0);
        let asked = target.request("123456789", false).url;
        assert!(asked.ends_with("to=a%20b123456789"), "{asked}");
        assert_eq!(served_url("https://h/next?to=a%20b123456789", &asked, &target, "123456789", false), "https://h/next?to=a%20b");
        assert_eq!(served_url("https://h/next?to=123456789", &asked, &target, "123456789", false), "https://h/next?to=a%20b");
        // The value replaced by the marker: only the marker can come back.
        let asked = target.request("123456789", true).url;
        assert_eq!(served_url("https://h/next?to=123456789", &asked, &target, "123456789", true), "https://h/next?to=a%20b");
        // Credentials never come back with it.
        let target = build_targets("https://user:pass@h/attr?q=1").remove(0);
        let asked = target.request("123456789", false).url;
        assert_eq!(served_url(&asked, &asked, &target, "123456789", false), "https://h/attr?q=1");
    }
}

#[cfg(test)]
mod dom_tests {
    use super::*;

    #[test]
    fn a_page_is_its_place_and_its_script() {
        let home = "<html><body><p>Home</p><script>init('home');</script></body></html>";
        let profile = "<html><body><p>Profile</p><script>document.getElementById('out').innerHTML = location.hash;</script></body></html>";
        let key = |url: &str, body: &str| page_key(url, body).map(|(key, _)| key);
        let place = |url: &str, body: &str| page_key(url, body).map(|(_, place)| place);
        // Two views behind one path are two pages …
        assert_ne!(key("https://example.com/index.php?page=home&q=1", home), key("https://example.com/index.php?page=profile&q=1", profile));
        // … and one page reached with any values of its parameters is one, marker included.
        assert_eq!(key("https://example.com/index.php?page=home&a=1", home), key("https://example.com/index.php?page=home&a=2&b=3", home));
        let marked = "<html><body><p>Home 1483920174</p><script>init('home');</script></body></html>";
        assert_eq!(key("https://example.com/index.php?a=1483920174", marked), key("https://example.com/index.php?a=1", home));
        // A page without script is known by its path alone.
        assert_eq!(key("https://example.com/a/b?x=1#frag", "<p>nothing</p>"), key("https://example.com/a/b?x=2", "<p>nothing else</p>"));
        assert_ne!(key("https://example.com/a", ""), key("https://example.com/b", ""));
        assert_ne!(key("https://example.com/a", "<script src=\"/x.js\"></script>"), key("https://example.com/a", "<script src=\"/y.js\"></script>"));
        assert_eq!(place("https://example.com/a/b?x=1#frag", "").as_deref(), Some("https://example.com/a/b"));
        assert!(page_key("not a url", "").is_none());
    }

    #[test]
    fn script_addresses_are_resolved_like_a_browser_would() {
        let page = "https://example.com/app/page?q=1";
        let resolved = |src: &str| resolve_script(page, src);
        assert_eq!(resolved("/assets/app.js").as_deref(), Some("https://example.com/assets/app.js"));
        assert_eq!(resolved("js/app.js").as_deref(), Some("https://example.com/app/js/app.js"));
        assert_eq!(resolved("../shared.js").as_deref(), Some("https://example.com/shared.js"));
        assert_eq!(resolved("//cdn.example.com/lib.js").as_deref(), Some("https://cdn.example.com/lib.js"));
        // Anything that is not fetched over HTTP(S) is not a script to read.
        assert_eq!(resolved("data:text/javascript,alert(1)"), None);
        assert_eq!(resolved("javascript:void(0)"), None);
        assert_eq!(resolve_script("not a page", "app.js"), None);
    }

    #[test]
    fn only_what_is_script_is_read_as_script() {
        let fetched = |status: u16, content_type: Option<&str>, body: &str| Fetched {
            status,
            headers: Vec::new(),
            final_url: "https://example.com/a.js".to_string(),
            body: body.to_string(),
            doc: None,
            content_type: content_type.map(str::to_string),
            charset: String::new(),
            proto: crate::http::Proto::Http1,
            redirects: 0,
            body_bytes: body.len(),
            truncated: false,
            final_header_start: 0,
        };
        assert_eq!(script_code(&fetched(200, Some("application/javascript"), "var a = 1;")), Some("var a = 1;"));
        // A script served without a content type, and one that begins with the old comment that hides it.
        assert_eq!(script_code(&fetched(200, None, "<!--\nvar a = 1;")), Some("<!--\nvar a = 1;"));
        // The HTML page an application serves in place of a missing script is not script.
        assert_eq!(script_code(&fetched(404, Some("application/javascript"), "<!doctype html><h1>Not found</h1>")), None);
        assert_eq!(script_code(&fetched(200, Some("text/html"), "<h1>Not found</h1>")), None);
        assert_eq!(script_code(&fetched(200, Some("image/png"), "x")), None);
        assert_eq!(script_code(&fetched(200, Some("application/javascript"), "   ")), None);
    }
}
