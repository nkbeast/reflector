//! URL handling: splitting without normalizing, percent-decoding, origins.
//!
//! v5 rebuilt the whole query with `urlencode`, which silently re-encoded every
//! other parameter (breaking signed URLs). Here the URL is split without being
//! normalized and rebuilt byte-for-byte, with only the tested parameter's value
//! replaced.

/// One `name=value` pair of a query string, kept in its raw (still encoded) form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawPair<'a> {
    pub raw: &'a str,
    pub name_raw: &'a str,
    pub value_raw: &'a str,
}

/// Splits a query string into pairs the way a browser would (`&` separated, first `=` wins).
pub fn split_pairs(query: &str) -> Vec<RawPair<'_>> {
    query
        .split('&')
        .filter(|raw| !raw.is_empty())
        .map(|raw| match raw.find('=') {
            Some(eq) => RawPair { raw, name_raw: &raw[..eq], value_raw: &raw[eq + 1..] },
            None => RawPair { raw, name_raw: raw, value_raw: "" },
        })
        .collect()
}

/// Percent-decodes a query component. Invalid `%XX` sequences are left untouched.
/// `plus_as_space` applies the form-encoding convention (`+` means space).
pub fn percent_decode(s: &str, plus_as_space: bool) -> String {
    if !s.contains(['%', '+']) {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = if b[i] == b'%' && i + 2 < b.len() {
            match (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                (Some(hi), Some(lo)) => Some(hi << 4 | lo),
                _ => None,
            }
        } else {
            None
        };
        match hex {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(if plus_as_space && b[i] == b'+' { b' ' } else { b[i] });
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_upper(v: u8) -> [u8; 2] {
    const D: &[u8; 16] = b"0123456789ABCDEF";
    [D[(v >> 4) as usize], D[(v & 0xf) as usize]]
}

/// Encodes the bytes that may not appear raw in a request target (controls, space,
/// non-ASCII, `#`). Already-encoded sequences are preserved as they are.
pub(crate) fn sanitize_raw_component(s: &str) -> String {
    if s.bytes().all(|b| (0x21..0x7f).contains(&b) && b != b'#') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for &b in s.as_bytes() {
        if (0x21..0x7f).contains(&b) && b != b'#' {
            out.push(b as char);
        } else {
            let h = hex_upper(b);
            out.push('%');
            out.push(h[0] as char);
            out.push(h[1] as char);
        }
    }
    out
}

/// A URL split into the parts around its query string. Nothing is normalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitUrl<'a> {
    /// `scheme://authority/path`
    pub pre: &'a str,
    pub query: Option<&'a str>,
    /// Empty, or the fragment including its leading `#`.
    pub fragment: &'a str,
}

pub fn split_url(url: &str) -> SplitUrl<'_> {
    // Only look for `?`/`#` once the authority has ended, so a stray `?` or `#` in
    // the input before the first path segment is still handled like browsers do.
    let after_authority = match url.find("://") {
        Some(p) => {
            let rest_start = p + 3;
            rest_start + url[rest_start..].find(['/', '?', '#']).unwrap_or(url.len() - rest_start)
        }
        None => url.find(['/', '?', '#']).unwrap_or(url.len()),
    };
    match url[after_authority..].find(['?', '#']) {
        Some(off) if url.as_bytes()[after_authority + off] == b'?' => {
            let q_start = after_authority + off + 1;
            match url[q_start..].find('#') {
                Some(frag) => SplitUrl {
                    pre: &url[..q_start - 1],
                    query: Some(&url[q_start..q_start + frag]),
                    fragment: &url[q_start + frag..],
                },
                None => SplitUrl { pre: &url[..q_start - 1], query: Some(&url[q_start..]), fragment: "" },
            }
        }
        Some(off) => SplitUrl { pre: &url[..after_authority + off], query: None, fragment: &url[after_authority + off..] },
        None => SplitUrl { pre: url, query: None, fragment: "" },
    }
}

/// Returns `(scheme, rest)` when the input starts with `scheme://`.
fn split_scheme(s: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = s.split_once("://")?;
    let mut bytes = scheme.bytes();
    (matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
    .then_some((scheme, rest))
}

/// Cleans up one input line: trims it and adds the default scheme when missing.
pub fn normalize_input_url(input: &str, default_scheme: &str) -> Result<String, String> {
    let u = input.trim();
    if u.is_empty() {
        return Err("empty URL".into());
    }
    let owned;
    let u = match split_scheme(u) {
        Some(_) => u,
        None => {
            // `ftp://…` is refused below; a scheme that is not even spelled like
            // one is a typo, not a host name.
            if let Some((scheme, _)) = u.split_once("://").filter(|(scheme, _)| !scheme.contains(['/', '?', '#'])) {
                return Err(format!("unsupported scheme '{scheme}'"));
            }
            owned = format!("{default_scheme}://{u}");
            &owned
        }
    };
    let (scheme, rest) = split_scheme(u).expect("scheme present");
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(format!("unsupported scheme '{scheme}'"));
    }
    let authority_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if authority_len == 0 {
        return Err("URL has no host".into());
    }
    if let Some(reason) = authority_problem(&rest[..authority_len]) {
        return Err(format!("not a URL ({reason})"));
    }
    Ok(u.to_string())
}

/// What is wrong with a URL's authority, when something is: a typo is best
/// reported where it is made, not as a request that fails later. Everything
/// else is kept as given, so nothing of an unusual but valid URL is lost.
fn authority_problem(authority: &str) -> Option<&'static str> {
    let host = match authority.rsplit_once('@') {
        Some((_, host)) => host,
        None => authority,
    };
    let bracketed = host.starts_with('[');
    let (host, port) = if bracketed {
        let Some((inner, after)) = host.split_once(']') else {
            return Some("the address in brackets is never closed");
        };
        (&inner[1..], after.strip_prefix(':').unwrap_or(after))
    } else if host.contains(':') {
        host.rsplit_once(':')?
    } else {
        (host, "")
    };
    if !port.is_empty() && port.parse::<u16>().is_err() {
        return Some("the port is not a number between 0 and 65535");
    }
    if bracketed {
        // An IPv6 address, with or without a zone (`[fe80::1%25eth0]`).
        let address = host.split_once('%').map_or(host, |(address, _)| address);
        return address.parse::<std::net::Ipv6Addr>().is_err().then_some("the address in brackets is not a valid IPv6 address");
    }
    if host.is_empty() {
        return Some("there is no host");
    }
    // What no host name may contain; whether it resolves is left to the resolver.
    host.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f || b"\"#/:<>@[\\]^`{|}".contains(&b)).then_some("a character no host name has")
}

/// Extracts `scheme://host[:port]` — the key WAF results and HTTP/3 state are cached by.
pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = split_scheme(url.trim())?;
    let authority_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if authority_len == 0 {
        return None;
    }
    let authority = &rest[..authority_len];
    // Credentials in the URL are no part of the origin, and are never reported.
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    Some(format!("{}://{}", scheme.to_ascii_lowercase(), authority))
}

/// The URL without the credentials of its authority (`https://user:pass@host/`
/// becomes `https://host/`), for everything that is reported.
pub fn redact(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let authority_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            match rest[..authority_len].rsplit_once('@') {
                Some((_, host)) => format!("{scheme}://{host}{}", &rest[authority_len..]),
                None => url.to_string(),
            }
        }
        None => url.to_string(),
    }
}

/// Appends a parameter to a URL's query (the fragment is dropped).
/// `value_encoded` must already be encoded for the wire.
pub fn with_param(url: &str, name: &str, value_encoded: &str) -> String {
    let parts = split_url(url);
    let query = parts.query.unwrap_or("");
    let separator = if query.is_empty() { "" } else { "&" };
    format!("{}?{query}{separator}{name}={value_encoded}", parts.pre)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_url_that_cannot_be_one_is_refused_at_the_door() {
        let ok = |u: &str| normalize_input_url(u, "https").is_ok();
        for good in ["h", "h.example", "h.example:8443/x?y=1", "127.0.0.1:8080", "[::1]:8080/x", "[fe80::1%25eth0]/", "user:p@ss@h/x", "ht!tp.example/x", "ünicode.example/x", "localhost:/x", "HTTP://H.EXAMPLE/x"] {
            assert!(ok(good), "{good}");
        }
        for bad in ["http://[", "http://[::1/x", "http://[zz]/x", "http://h:abc/x", "http://h:123456/x", "http://h x/x", "http://h\\x", "http://fe80::1/x", "http://", "http://:80/x", "http://h<script>/x", "ht!tp://x"] {
            assert!(normalize_input_url(bad, "https").is_err(), "{bad}");
        }
        assert!(normalize_input_url("http://[:80/x", "https").unwrap_err().contains("brackets"));
    }
    #[test]
    fn splits_without_normalizing() {
        let s = split_url("https://h.example/a/b%2Fc?x=1&y=%7Ez#frag%20");
        assert_eq!(s.pre, "https://h.example/a/b%2Fc");
        assert_eq!(s.query, Some("x=1&y=%7Ez"));
        assert_eq!(s.fragment, "#frag%20");
    }

    #[test]
    fn splits_edge_cases() {
        assert_eq!(split_url("https://h"), SplitUrl { pre: "https://h", query: None, fragment: "" });
        assert_eq!(split_url("https://h?a=1"), SplitUrl { pre: "https://h", query: Some("a=1"), fragment: "" });
        assert_eq!(split_url("https://h#f"), SplitUrl { pre: "https://h", query: None, fragment: "#f" });
        assert_eq!(split_url("https://h/p?q=a%23b#x"), SplitUrl { pre: "https://h/p", query: Some("q=a%23b"), fragment: "#x" });
        assert_eq!(split_url("http://h:8080/?"), SplitUrl { pre: "http://h:8080/", query: Some(""), fragment: "" });
    }

    #[test]
    fn pairs_follow_browser_rules() {
        let p = split_pairs("a=1&&b=&c&=d&e=f=g");
        let names: Vec<&str> = p.iter().map(|x| x.name_raw).collect();
        assert_eq!(names, ["a", "b", "c", "", "e"]);
        assert_eq!((p[1].value_raw, p[2].value_raw, p[4].value_raw), ("", "", "f=g"));
    }

    #[test]
    fn percent_decode_is_lenient() {
        assert_eq!(percent_decode("a%20b+c%2Bd", true), "a b c+d");
        assert_eq!(percent_decode("a+b", false), "a+b");
        assert_eq!(percent_decode("100%25+%zz%4", true), "100% %zz%4");
        assert_eq!(percent_decode("%e2%82%ac", false), "€");
    }

    #[test]
    fn normalizes_schemeless_input() {
        assert_eq!(normalize_input_url("  example.com/?q=1 ", "https").unwrap(), "https://example.com/?q=1");
        assert_eq!(normalize_input_url("localhost:8080/?q=1", "http").unwrap(), "http://localhost:8080/?q=1");
        assert_eq!(normalize_input_url("HTTPS://Example.com/", "https").unwrap(), "HTTPS://Example.com/");
        assert_eq!(normalize_input_url("ftp://x/?a=1", "https").unwrap_err(), "unsupported scheme 'ftp'");
        assert!(normalize_input_url("https://", "https").is_err());
        assert!(normalize_input_url("   ", "https").is_err());
    }

    #[test]
    fn origin_is_scheme_host_port() {
        assert_eq!(origin_of("https://EXample.com/a/b?x#y").as_deref(), Some("https://EXample.com"));
        assert_eq!(origin_of("http://h:8080/").as_deref(), Some("http://h:8080"));
        assert_eq!(origin_of("nonsense").as_deref(), None);
    }

    #[test]
    fn appends_a_parameter() {
        assert_eq!(with_param("https://h/p?a=1", "reflector_waf_check", "%3Cscript%3E"), "https://h/p?a=1&reflector_waf_check=%3Cscript%3E");
        assert_eq!(with_param("https://h/p", "x", "1"), "https://h/p?x=1");
        assert_eq!(with_param("https://h/p?", "x", "1"), "https://h/p?x=1");
        assert_eq!(with_param("https://h/p?a=1#frag", "x", "1"), "https://h/p?a=1&x=1");
    }
}
