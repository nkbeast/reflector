//! WAF fingerprinting.
//!
//! The signature table is v5's (originally wafw00f's), but the matching logic is
//! stricter. v5 named a WAF from any single clue — a bare `403` was enough to
//! report "Amazon", page patterns that merely occur in ordinary page text
//! matched, and header patterns ending in `=` or `:` could never match the
//! string form aiohttp produced. Now:
//!
//! * a product is only named on page or header evidence; a status code alone
//!   adds weight but never identifies,
//! * page evidence needs an error status or a change caused by the attack, so
//!   ordinary page text cannot trigger it,
//! * headers are matched in wire format (`Name: value`), so cookie and header
//!   signatures with `=` / `:` work,
//! * a block that matches no product is reported as an unknown WAF/filter
//!   instead of silently being "not detected".

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

/// `(name, status codes, page pattern, header pattern)` — empty string = no pattern.
const RAW_SIGNATURES: &[(&str, &str, &str, &str)] = &[
    ("360 Web Application Firewall (360)", "493", "/wzws-waf-cgi/", "X-Powered-By-360wzb"),
    ("aeSecure", "", "aesecure_denied.png", "aeSecure-code"),
    ("Airlock (Phion/Ergon)", "", "", "AL[_-]?(SESS|LB)"),
    ("Anquanbao Web Application Firewall (Anquanbao)", "405", "/aqb_cc/error/|hidden_intercept_time", "X-Powered-By-Anquanbao"),
    ("Armor Protection (Armor Defense)", "", "This request has been blocked by website protection from Armor", ""),
    ("Application Security Manager (F5 Networks)", "", r"The requested URL was rejected\. Please consult with your administrator\.", ""),
    ("Amazon Web Services Web Application Firewall (Amazon)", "403", "", r"\bAWS"),
    ("Yunjiasu Web Application Firewall (Baidu)", "", "", "yunjiasu-nginx"),
    ("Barracuda Web Application Firewall (Barracuda Networks)", "", "", "barra_counter_session=|(|\\b)barracuda_"),
    ("BIG-IP Application Security Manager (F5 Networks)", "", "", // `\Z` (end of string in Python/PCRE) is spelled `\z` in Rust's regex engine.
        r"BigIP|F5\z|\bTS[0-9a-f]+=|X-WA-Info:|X-Cection:"),
    ("BinarySEC Web Application Firewall (BinarySEC)", "", "", "binarysec"),
    ("BlockDoS", "", "", r"BlockDos\.net"),
    ("ChinaCache (ChinaCache Networks)", "400", "", "Powered-By-ChinaCache"),
    ("Cisco ACE XML Gateway (Cisco Systems)", "", "", "ACE XML Gateway"),
    ("Cloudbric Web Application Firewall (Cloudbric)", "", "Cloudbric|Malicious Code Detected", ""),
    (
        "CloudFlare Web Application Firewall (CloudFlare)",
        "",
        r"Attention Required! \| Cloudflare|CloudFlare Ray ID:|var CloudFlare=|CLOUDFLARE_ERROR_500S_BOX",
        "cloudflare|__cfduid=|cf-ray",
    ),
    ("CloudFront (Amazon)", "", "", "Error from cloudfront"),
    ("Comodo Web Application Firewall (Comodo)", "", "", "Protected by COMODO WAF"),
    ("CrawlProtect (Jean-Denis Brun)", "", "This site is protected by CrawlProtect", ""),
    ("IBM WebSphere DataPower (IBM)", "", "", "X-Backside-Transport.*?(OK|FAIL)"),
    ("Deny All Web Application Firewall (DenyAll)", "", "Condition Intercepted", "sessioncookie"),
    ("Distil Web Application Firewall Security (Distil Networks)", "", "", "x-distil-cs"),
    ("DOSarrest (DOSarrest Internet Security)", "", "", "DOSarrest|X-DIS-Request-ID"),
    (
        "dotDefender (Applicure Technologies)",
        "",
        // v5 carried a wafw00f copy/paste artefact here: the EdgeCast entry was glued onto
        // this pattern, which made everything after "Reference ID:" unmatchable.
        r"dotDefender Blocked Your Request|<meta name=\.description\. content=\.Applicure is the leading provider of web application security|Please contact the site administrator, and provide the following Reference ID:",
        "X-dotDefender-denied",
    ),
    ("EdgeCast Web Application Firewall (Verizon)", "400", "", "SERVER.*?ECDF"),
    ("ExpressionEngine (EllisLab)", "", "Invalid (GET|POST) Data", ""),
    ("FortiWeb Web Application Firewall (Fortinet)", "", r"\.fgd_icon|\.blocked|\.authenticate", "FORTIWAFSID=|cookiesession1="),
    ("Hyperguard Web Application Firewall (art of defence)", "", "", "ODSESSION="),
    (
        "Incapsula Web Application Firewall (Incapsula/Imperva)",
        "",
        "Incapsula incident ID|_Incapsula_Resource|subject=WAF Block Page|If you feel you have been blocked in error, please contact Customer Support",
        "X-Iinfo|incap_ses|visid_incap",
    ),
    ("ISA Server (Microsoft)", "", r"The server denied the specified Uniform Resource Locator (URL)\. Contact the server administrator\.", ""),
    ("Jiasule Web Application Firewall (Jiasule)", "403", r"static\.jiasule\.com/static/js/http_error\.js|notice-jiasule", "jiasule-WAF|__jsluid=|jsl_tracking"),
    ("KS-WAF (Knownsec)", "", "ks-waf-error\\.png'", ""),
    ("KONA Security Solutions (Akamai Technologies)", "400|403|501", "", "AkamaiGHost"),
    (
        "ModSecurity: Open Source Web Application Firewall (Trustwave)",
        "",
        "This error was generated by Mod_Security|One or more things in your request were suspicious|rules of the mod_security module",
        "Mod_Security|NOYB",
    ),
    ("NAXSI (NBS System)", "", "", "naxsi/waf"),
    ("NetContinuum Web Application Firewall (NetContinuum/Barracuda Networks)", "", "", "NCI__SessionId="),
    ("NetScaler (Citrix Systems)", "", "", "ns_af=|citrix_ns_id|NSC_|NS-CACHE"),
    ("Newdefend Web Application Firewall (Newdefend)", "", "", "newdefend"),
    ("NSFOCUS Web Application Firewall (NSFOCUS)", "", "", "NSFocus"),
    ("Palo Alto Firewall (Palo Alto Networks)", "", "has been blocked in accordance with company policy", ""),
    ("Profense Web Application Firewall (Armorlogic)", "", "", "PLBSID=|Profense"),
    ("AppWall (Radware)", "", "Unauthorized Activity Has Been Detected.*?Case Number:", "X-SL-CompState"),
    ("Reblaze Web Application Firewall (Reblaze)", "", "", "rbzid=|Reblaze Secure Web Gateway"),
    (
        "ASP.NET RequestValidationMode (Microsoft)",
        "500",
        r"ASP\.NET has detected data in the request that is potentially dangerous|Request Validation has detected a potentially dangerous client input value|HttpRequestValidationException",
        "",
    ),
    ("Safe3 Web Application Firewall", "", "", "Safe3"),
    ("Safedog Web Application Firewall (Safedog)", "", "", r"WAF/2\.0|safedog"),
    ("SecureIIS Web Server Security (BeyondTrust)", "", r"SecureIIS.*?Web Server Protection|http://www\.eeye\.com/SecureIIS/|\?subject=[^>]*SecureIIS Error", ""),
    ("SEnginx (Neusoft Corporation)", "", "SENGINX-ROBOT-MITIGATION", ""),
    ("TrueShield Web Application Firewall (SiteLock)", "", "SiteLock Incident ID|sitelock-site-verification|sitelock_shield_logo", ""),
    ("SonicWALL (Dell)", "", r"This request is blocked by the SonicWALL|#shd|#nsa_banner|Web Site Blocked.*?\bnsa_banner", "SonicWALL"),
    ("UTM Web Protection (Sophos)", "", "Powered by UTM Web Protection", ""),
    ("Stingray Application Firewall (Riverbed / Brocade)", "403|500", "", "X-Mapping-"),
    (
        "CloudProxy WebSite Firewall (Sucuri)",
        "403",
        r"Access Denied.*?Sucuri Website Firewall|Sucuri WebSite Firewall.*?Access Denied|Questions\?.*?cloudproxy@sucuri\.net",
        "Sucuri/Cloudproxy|X-Sucuri",
    ),
    ("Tencent Cloud Web Application Firewall (Tencent Cloud Computing)", "405", r"waf\.tencent-cloud\.com", ""),
    ("Teros/Citrix Application Firewall Enterprise (Teros/Citrix Systems)", "", "", "st8(id|_wat|_wlf)"),
    ("TrafficShield (F5 Networks)", "", "", "F5-TrafficShield|ASINFO="),
    ("UrlScan (Microsoft)", "", "Rejected-By-UrlScan", "Rejected-By-UrlScan"),
    ("USP Secure Entry Server (United Security Providers)", "", "", "Secure Entry Server"),
    ("Varnish FireWall (OWASP)", "", r"Request rejected by xVarnish-WAF|\bXID: \d+", ""),
    ("Wallarm Web Application Firewall (Wallarm)", "", "", "nginx-wallarm"),
    ("WatchGuard (WatchGuard Technologies)", "", "", "WatchGuard"),
    ("WebKnight Application Firewall (AQTRONIX)", "999", "WebKnight Application Firewall Alert|AQTRONIX WebKnight", "WebKnight"),
    ("Wordfence (Feedjit)", "", "This response was generated by Wordfence|Your access to this site has been limited", ""),
    ("Zenedge Web Application Firewall (Zenedge)", "", "zenedge/assets/", "ZENEDGE"),
    ("Yundun Web Application Firewall (Yundun)", "", "", "YUNDUN"),
    ("Yunsuo Web Application Firewall (Yunsuo)", "", "<img class=.yunsuologo.", "yunsuo_session"),
];

/// Attack strings sent to provoke a WAF, in v5's order (least to most exotic).
pub const NOISE_PAYLOADS: &[&str] =
    &["<script>alert(\"XSS\")</script>", "1' OR '1'='1", "../../../../etc/passwd", "eval(String.fromCharCode(88))"];

struct Signature {
    name: &'static str,
    code: Option<Regex>,
    page: Option<Regex>,
    headers: Option<Regex>,
}

fn compile(pattern: &str) -> Option<Regex> {
    if pattern.is_empty() {
        return None;
    }
    Some(Regex::new(&format!("(?i){pattern}")).unwrap_or_else(|e| panic!("bad WAF signature {pattern:?}: {e}")))
}

static SIGNATURES: LazyLock<Vec<Signature>> = LazyLock::new(|| {
    RAW_SIGNATURES
        .iter()
        .map(|(name, code, page, headers)| Signature {
            name,
            code: compile(code),
            page: compile(page),
            headers: compile(headers),
        })
        .collect()
});

/// A response as the fingerprinter sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseView<'a> {
    pub status: u16,
    /// Header block in wire format: one `Name: value` line per header.
    pub headers: &'a str,
    pub body: &'a str,
    pub final_url: &'a str,
}

/// One attack request's outcome: the response, or why it never produced one.
pub type Attack<'a> = Result<ResponseView<'a>, &'a str>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WafVerdict {
    /// The identified product.
    pub name: Option<&'static str>,
    /// Set when requests were clearly blocked but no known product matched.
    pub generic: Option<String>,
    pub benign_status: Option<u16>,
    pub attack_status: Option<u16>,
}

impl WafVerdict {
    pub fn is_present(&self) -> bool {
        self.name.is_some() || self.generic.is_some()
    }

    /// Text for the `waf` field of a finding; `None` when nothing was detected.
    pub fn summary(&self) -> Option<String> {
        match (self.name, &self.generic) {
            (Some(name), _) => Some(name.to_string()),
            (None, Some(generic)) => Some(format!("Unknown WAF/filter ({generic})")),
            (None, None) => None,
        }
    }
}

fn responses<'a>(benign: Option<&'a ResponseView<'a>>, attacks: &'a [Attack<'a>]) -> impl Iterator<Item = &'a ResponseView<'a>> {
    benign.into_iter().chain(attacks.iter().filter_map(|a| a.as_ref().ok()))
}

/// Whether the attack response differs from the benign one.
fn differs(attack: &ResponseView, benign: Option<&ResponseView>) -> bool {
    match benign {
        None => true,
        Some(b) => attack.status != b.status || attack.body != b.body || attack.final_url != b.final_url,
    }
}

/// Fingerprints the WAF from a benign request and the attack requests sent after it.
pub fn evaluate<'a>(benign: Option<&'a ResponseView<'a>>, attacks: &'a [Attack<'a>]) -> WafVerdict {
    let mut verdict = WafVerdict {
        name: None,
        generic: None,
        benign_status: benign.map(|b| b.status),
        attack_status: attacks.first().and_then(|a| a.as_ref().ok()).map(|r| r.status),
    };

    let mut best: Option<(f32, &'static str)> = None;
    for sig in SIGNATURES.iter() {
        let mut score = 0.0f32;
        let mut identified = false;

        if let Some(page) = &sig.page {
            let attack_page = attacks.iter().filter_map(|a| a.as_ref().ok()).any(|r| page.is_match(r.body) && (r.status >= 400 || differs(r, benign)));
            // A block page shown even for the benign request identifies the WAF too.
            let benign_page = benign.is_some_and(|b| page.is_match(b.body) && b.status >= 400);
            if attack_page || benign_page {
                score += 1.0;
                identified = true;
            }
        }

        if let Some(headers) = &sig.headers {
            if responses(benign, attacks).any(|r| headers.is_match(r.headers)) {
                score += 1.0;
                identified = true;
            }
        }

        if let Some(code) = &sig.code {
            if attacks.iter().filter_map(|a| a.as_ref().ok()).any(|r| code.is_match(&r.status.to_string())) {
                score += 0.5;
            }
        }

        // A status code alone is weak evidence: never name a product on it.
        if identified && best.is_none_or(|(best_score, _)| score > best_score) {
            best = Some((score, sig.name));
        }
    }
    verdict.name = best.map(|(_, name)| name);

    if verdict.name.is_none() {
        verdict.generic = generic_block(benign, attacks);
    }
    verdict
}

/// Describes a block that matched no known product.
fn generic_block<'a>(benign: Option<&'a ResponseView<'a>>, attacks: &'a [Attack<'a>]) -> Option<String> {
    for attack in attacks {
        match (attack, benign) {
            // The target answered the benign request but dropped the attack.
            (Err(_), Some(_)) => return Some("connection dropped on attack payload".into()),
            (Ok(r), Some(b)) => {
                if r.status != b.status && r.status >= 400 {
                    return Some(format!("HTTP {} on attack payload, HTTP {} on benign request", r.status, b.status));
                }
                // Same status, but a different page: the payload was bounced to an error page.
                if path_of(r.final_url) != path_of(b.final_url) {
                    return Some(format!("attack payload redirected to {}", shorten(r.final_url, 120)));
                }
            }
            // No baseline to compare with: only a classic block status is worth reporting.
            (Ok(r), None) => {
                if matches!(r.status, 403 | 406 | 429 | 444 | 499 | 501 | 999) {
                    return Some(format!("HTTP {} on attack payload", r.status));
                }
            }
            (Err(_), None) => {}
        }
    }
    None
}

/// URL without its query and fragment, so an echoed query string is not a "different page".
fn path_of(url: &str) -> &str {
    let start = url.find("://").map(|p| p + 3).unwrap_or(0);
    let end = url[start..].find(['?', '#']).map(|e| start + e).unwrap_or(url.len());
    &url[..end]
}

fn shorten(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max).collect();
    format!("{cut}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view<'a>(status: u16, headers: &'a str, body: &'a str) -> ResponseView<'a> {
        ResponseView { status, headers, body, final_url: "https://h/" }
    }

    #[test]
    fn every_signature_compiles() {
        assert_eq!(SIGNATURES.len(), RAW_SIGNATURES.len());
        assert_eq!(SIGNATURES.len(), 66, "same table as v5");
    }

    #[test]
    fn a_bare_status_code_never_names_a_product() {
        // v5 reported "Amazon" for any 403 because the status alone scored 0.5.
        let benign = view(200, "", "<html>ok</html>");
        let attack = view(403, "Server: nginx", "<html>Forbidden</html>");
        let v = evaluate(Some(&benign), &[Ok(attack)]);
        assert_eq!(v.name, None);
        assert!(v.generic.as_deref().unwrap().contains("HTTP 403 on attack payload"));
    }

    #[test]
    fn headers_with_equals_and_colon_match_in_wire_format() {
        let benign = view(200, "Server: Apache", "<html>ok</html>");
        let attack = view(200, "Server: BigIP\nSet-Cookie: TS0123456789=abc; Path=/; Secure\nX-WA-Info: https://h", "<html>ok</html>");
        let v = evaluate(Some(&benign), &[Ok(attack)]);
        assert_eq!(v.name, Some("BIG-IP Application Security Manager (F5 Networks)"));
    }

    #[test]
    fn cloudflare_is_identified_from_headers_even_without_a_block() {
        let benign = view(200, "Server: cloudflare\nCf-Ray: 8a1b2c3d4e5f-FRA", "<html>ok</html>");
        let v = evaluate(Some(&benign), &[Ok(view(200, "Server: cloudflare\nCf-Ray: 8a1b2c3d4e5f-FRA", "<html>ok</html>"))]);
        assert_eq!(v.name, Some("CloudFlare Web Application Firewall (CloudFlare)"));
        assert_eq!(v.generic, None);
    }

    #[test]
    fn cloudflare_block_page_beats_header_only_match() {
        let benign = view(200, "Server: cloudflare\nCf-Ray: 1", "<html>ok</html>");
        let attack = view(403, "Server: cloudflare\nCf-Ray: 2", "Attention Required! | Cloudflare<br>CloudFlare Ray ID: 2");
        let v = evaluate(Some(&benign), &[Ok(attack)]);
        assert_eq!(v.name, Some("CloudFlare Web Application Firewall (CloudFlare)"));
    }

    #[test]
    fn page_text_that_is_also_in_the_benign_page_is_not_evidence() {
        // `#shd` / `.blocked` occur in ordinary pages; identical bodies mean no block happened.
        let body = "<html><div class='blocked'>user.blocked = true #shd</div></html>";
        let benign = view(200, "", body);
        let v = evaluate(Some(&benign), &[Ok(view(200, "", body))]);
        assert_eq!(v.name, None, "must not be reported as SonicWALL/FortiWeb");
        assert_eq!(v.generic, None);
    }

    #[test]
    fn a_changed_error_page_is_evidence() {
        let benign = view(200, "", "<html>ok</html>");
        let attack = view(403, "", "<html>This request is blocked by the SonicWALL</html>");
        let v = evaluate(Some(&benign), &[Ok(attack)]);
        assert_eq!(v.name, Some("SonicWALL (Dell)"));
    }

    #[test]
    fn a_block_page_served_for_the_benign_request_still_identifies() {
        let page = "This error was generated by Mod_Security";
        let benign = view(403, "", page);
        let attack = view(403, "", page);
        let v = evaluate(Some(&benign), &[Ok(attack)]);
        assert_eq!(v.name, Some("ModSecurity: Open Source Web Application Firewall (Trustwave)"));
    }

    #[test]
    fn status_adds_weight_and_breaks_ties() {
        // Both have header evidence; AWS additionally matches the 403 code.
        let benign = view(200, "", "ok");
        let attack = view(403, "Server: AWS\nX-Iinfo: 1-2", "denied");
        let v = evaluate(Some(&benign), &[Ok(attack)]);
        assert_eq!(v.name, Some("Amazon Web Services Web Application Firewall (Amazon)"));
    }

    #[test]
    fn dropped_connection_is_reported_as_unknown_waf() {
        let benign = view(200, "", "ok");
        let v = evaluate(Some(&benign), &[Err("connection reset")]);
        assert_eq!(v.name, None);
        assert_eq!(v.generic.as_deref(), Some("connection dropped on attack payload"));
    }

    #[test]
    fn nothing_detected_and_no_baseline() {
        let benign = view(200, "", "ok");
        let v = evaluate(Some(&benign), &[Ok(view(200, "", "ok")), Ok(view(200, "", "ok"))]);
        assert_eq!(v, WafVerdict { name: None, generic: None, benign_status: Some(200), attack_status: Some(200) });
        assert!(v.summary().is_none());
        let v = evaluate(None, &[Ok(view(200, "", "ok"))]);
        assert!(!v.is_present());
        let v = evaluate(None, &[Ok(view(403, "", "denied"))]);
        assert!(v.generic.as_deref().unwrap().contains("HTTP 403"));
    }

    #[test]
    fn redirect_to_an_error_page_is_reported() {
        let benign = view(200, "", "ok");
        let mut attack = view(200, "", "<html>Invalid input</html>");
        attack.final_url = "https://h/error?code=invalid";
        let v = evaluate(Some(&benign), &[Ok(attack)]);
        assert!(v.generic.as_deref().unwrap().contains("redirected"));
    }

    #[test]
    fn known_block_pages() {
        let benign = view(200, "", "ok");
        let cases: &[(&str, u16, &str, &str)] = &[
            ("Sucuri", 403, "", "Access Denied | Sucuri Website Firewall"),
            ("CloudFront", 403, "X-Cache: Error from cloudfront\n", ""),
            ("Amazon Web Services", 403, "Server: AWSApp\n", ""),
            ("ASP.NET RequestValidationMode", 500, "", "HttpRequestValidationException: A potentially dangerous Request.QueryString value was detected"),
            ("FortiWeb", 0, "Set-Cookie: FORTIWAFSID=abc", "x"),
            ("Incapsula", 0, "X-Iinfo: 5-6", "x"),
            ("NetScaler", 0, "Set-Cookie: NSC_=1", "x"),
            ("Stingray", 0, "X-Mapping-abc", "x"),
        ];
        for (expect, status, headers, body) in cases {
            let attack = ResponseView { status: *status, headers, body, final_url: "https://h/" };
            let name = evaluate(Some(&benign), &[Ok(attack)]).name.unwrap_or("");
            assert!(name.contains(expect), "{expect}: got {name}");
        }
    }

    #[test]
    fn an_echoed_query_string_is_not_a_redirect_to_another_page() {
        let benign = view(200, "", "ok");
        let mut attack = view(200, "", "ok");
        attack.final_url = "https://h/?reflector_waf_check=1";
        let v = evaluate(Some(&benign), &[Ok(attack)]);
        assert_eq!(v.generic, None);
    }

    #[test]
    fn summary_texts() {
        let mut v = WafVerdict::default();
        assert_eq!(v.summary(), None);
        v.generic = Some("HTTP 403 on attack payload, HTTP 200 on benign request".into());
        assert_eq!(v.summary().as_deref(), Some("Unknown WAF/filter (HTTP 403 on attack payload, HTTP 200 on benign request)"));
        v.name = Some("BlockDoS");
        assert_eq!(v.summary().as_deref(), Some("BlockDoS"));
    }
}
