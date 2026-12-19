//! Wire encodings for probe payloads.
//!
//! `Standard` is what v5 sent (`urlencode`-style percent encoding). The others exist
//! for the filter-bypass stage: if the usual `%3C` is filtered but one of these
//! variants comes back as a raw `<`, the application decodes input more than once
//! or in a non-standard way — a classic reflection-filter bypass.
//!
//! Where the value travels decides which encodings apply: a query, path or form
//! value is percent-encoded; a cookie value only where the cookie syntax forces it
//! (most frameworks do not decode cookies, so `<` goes out as `<`); a JSON body
//! value is escaped the way JSON needs (`\u003c` being the bypass form); a header
//! value is sent as it is.

use crate::target::ParamLocation;

/// A transformation the application applies to a whole value before it reflects
/// it. A marker then has to arrive in that form, and so does every payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Decoder {
    /// Base64 (`NDgzOTIwMTc0`).
    Base64,
    /// Lower-case hexadecimal (`343833393230313734`).
    Hex,
}

impl Decoder {
    pub const ALL: &'static [Decoder] = &[Decoder::Base64, Decoder::Hex];

    pub fn name(self) -> &'static str {
        match self {
            Decoder::Base64 => "base64",
            Decoder::Hex => "hex",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|d| d.name() == name)
    }

    /// The wire form of `value`, before the value's own place adds its encoding.
    pub fn encode(self, value: &str) -> String {
        match self {
            Decoder::Base64 => base64(value.as_bytes()),
            Decoder::Hex => value.bytes().map(|b| format!("{b:02x}")).collect(),
        }
    }

    /// What an application reads in the encoded `wire` value, the way lenient
    /// server libraries decode it. `None` when it is not in this decoder's form.
    pub fn decode(self, wire: &str) -> Option<String> {
        let bytes = match self {
            Decoder::Base64 => unbase64(wire)?,
            Decoder::Hex => unhex(wire)?,
        };
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// Standard or URL-safe Base64, padded or not, as `base64.b64decode` reads it.
fn unbase64(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut group, mut have) = ([0u8; 4], 0);
    for byte in text.bytes() {
        if byte == b'=' {
            break;
        }
        group[have] = value(byte)?;
        have += 1;
        if have == 4 {
            out.extend_from_slice(&[group[0] << 2 | group[1] >> 4, group[1] << 4 | group[2] >> 2, group[2] << 6 | group[3]]);
            have = 0;
        }
    }
    match have {
        0 => Some(out),
        2 => {
            out.extend_from_slice(&[group[0] << 2 | group[1] >> 4]);
            Some(out)
        }
        3 => {
            out.extend_from_slice(&[group[0] << 2 | group[1] >> 4, group[1] << 4 | group[2] >> 2]);
            Some(out)
        }
        // One character on its own is not a valid length.
        _ => None,
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    (text.len().is_multiple_of(2)).then(|| {
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect::<Option<Vec<u8>>>()
    })?
}

/// Standard Base64 with padding (`RFC 4648`).
pub fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(ALPHABET[(n >> 18 & 63) as usize] as char);
        out.push(ALPHABET[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 { ALPHABET[(n >> 6 & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { ALPHABET[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// How a probe character is encoded on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PayloadEncoding {
    /// Uppercase-hex percent encoding (`%3C`).
    Standard,
    /// Lowercase-hex percent encoding (`%3c`); slips past filters that only match `%3C`.
    LowerHex,
    /// Encoded twice (`%253C`); finds double-decoding bugs.
    Double,
    /// IIS-style `%u` escapes (`%u003C`).
    Unicode,
    /// Overlong 2-byte UTF-8 (`%C0%BC`); only lenient legacy decoders accept it.
    Overlong,
    /// HTML entity (`&lt;`), itself percent-encoded; finds input that is entity-decoded.
    Entity,
    /// A JSON string value, escaped only where the syntax requires it (`\"`, `\\`).
    Json,
    /// A JSON string value with every special character written `\u003c`; slips past
    /// filters that inspect the raw body instead of the parsed value.
    JsonUnicode,
    /// As it is: header values are not decoded on the way in. Also the first thing to
    /// try for a cookie character that had to be encoded.
    Raw,
    /// A cookie value: raw where the cookie syntax allows it (`<`, `'`, `{` …),
    /// percent-encoded where it does not (`"`, `,`, `;`, space, `\`).
    Cookie,
}

/// Its name, as the JSON output shows it.
impl serde::Serialize for PayloadEncoding {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl PayloadEncoding {
    pub const ALL: &'static [PayloadEncoding] = &[
        PayloadEncoding::Standard,
        PayloadEncoding::LowerHex,
        PayloadEncoding::Double,
        PayloadEncoding::Unicode,
        PayloadEncoding::Overlong,
        PayloadEncoding::Entity,
    ];

    /// Variants tried when the standard form of a character is filtered.
    pub const ALTERNATIVES: &'static [PayloadEncoding] = &[
        PayloadEncoding::LowerHex,
        PayloadEncoding::Double,
        PayloadEncoding::Unicode,
        PayloadEncoding::Overlong,
        PayloadEncoding::Entity,
    ];

    pub fn name(self) -> &'static str {
        match self {
            PayloadEncoding::Standard => "standard",
            PayloadEncoding::LowerHex => "lowerhex",
            PayloadEncoding::Double => "double",
            PayloadEncoding::Unicode => "unicode",
            PayloadEncoding::Overlong => "overlong",
            PayloadEncoding::Entity => "entity",
            PayloadEncoding::Json => "json",
            PayloadEncoding::JsonUnicode => "json-unicode",
            PayloadEncoding::Raw => "raw",
            PayloadEncoding::Cookie => "cookie",
        }
    }

    /// Only the percent-encoding variants can be chosen on the command line.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|e| e.name() == name)
    }

    /// The encoding a value takes by default at `location`.
    pub fn standard_for(location: ParamLocation) -> PayloadEncoding {
        match location {
            ParamLocation::Json => PayloadEncoding::Json,
            ParamLocation::Header => PayloadEncoding::Raw,
            ParamLocation::Cookie => PayloadEncoding::Cookie,
            _ => PayloadEncoding::Standard,
        }
    }

    /// What is worth trying when the standard form of a character is filtered at
    /// `location`. `configured` are the percent-encoding variants the scan allows;
    /// an empty list switches the bypass stage off everywhere.
    pub fn alternatives_for(location: ParamLocation, configured: &[PayloadEncoding]) -> Vec<PayloadEncoding> {
        match location {
            // A JSON parser runs before the application sees the value.
            ParamLocation::Json if !configured.is_empty() => vec![PayloadEncoding::JsonUnicode],
            // Nothing decodes a header value; there is no other form to try.
            ParamLocation::Header => Vec::new(),
            // A framework that does not decode cookies may still take the raw form of
            // a character the cookie syntax asks to be encoded.
            ParamLocation::Cookie => {
                let mut alternatives = vec![PayloadEncoding::Raw];
                alternatives.extend(configured.iter().copied());
                alternatives
            }
            ParamLocation::Json => Vec::new(),
            _ => configured.to_vec(),
        }
    }
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Percent-encodes every byte that is not RFC 3986 "unreserved".
/// Space becomes `%20` (never `+`, which strict parsers keep as a literal plus).
pub fn percent_encode(s: &str, upper: bool) -> String {
    if s.bytes().all(is_unreserved) {
        return s.to_string();
    }
    const UP: &[u8; 16] = b"0123456789ABCDEF";
    const LO: &[u8; 16] = b"0123456789abcdef";
    let digits = if upper { UP } else { LO };
    let mut out = String::with_capacity(s.len() * 3);
    for &b in s.as_bytes() {
        if is_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(digits[(b >> 4) as usize] as char);
            out.push(digits[(b & 0xf) as usize] as char);
        }
    }
    out
}

fn hex_bytes(bytes: &[u8], upper: bool) -> String {
    const UP: &[u8; 16] = b"0123456789ABCDEF";
    const LO: &[u8; 16] = b"0123456789abcdef";
    let digits = if upper { UP } else { LO };
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        out.push('%');
        out.push(digits[(b >> 4) as usize] as char);
        out.push(digits[(b & 0xf) as usize] as char);
    }
    out
}

/// Encodes a single probe character for the wire.
pub fn encode_char(enc: PayloadEncoding, ch: char) -> String {
    let mut buf = [0u8; 4];
    let raw = ch.encode_utf8(&mut buf);
    match enc {
        PayloadEncoding::Standard => percent_encode(raw, true),
        PayloadEncoding::LowerHex => percent_encode(raw, false),
        // Encoding the `%` again yields the twice-encoded form of the character.
        PayloadEncoding::Double => percent_encode(&percent_encode(raw, true), true),
        PayloadEncoding::Unicode => match ch as u32 {
            cp if cp < 0x10000 => format!("%u{cp:04X}"),
            _ => percent_encode(raw, true),
        },
        PayloadEncoding::Overlong => {
            let cp = ch as u32;
            if cp < 0x800 {
                // Two-byte sequence with a leading zero that a strict UTF-8 decoder rejects.
                hex_bytes(&[(0xc0 | (cp >> 6)) as u8, (0x80 | (cp & 0x3f)) as u8], true)
            } else {
                percent_encode(raw, true)
            }
        }
        PayloadEncoding::Entity => {
            let entity = match ch {
                '&' => "&amp;".to_string(),
                '<' => "&lt;".to_string(),
                '>' => "&gt;".to_string(),
                '"' => "&quot;".to_string(),
                '\'' => "&apos;".to_string(),
                _ => format!("&#{};", ch as u32),
            };
            // `&` and `;` must not appear raw, or they would split the query string.
            percent_encode(&entity, true)
        }
        PayloadEncoding::Json => json_escape(ch),
        PayloadEncoding::JsonUnicode if ch.is_ascii_alphanumeric() => ch.to_string(),
        PayloadEncoding::JsonUnicode if (ch as u32) < 0x10000 => format!("\\u{:04x}", ch as u32),
        PayloadEncoding::JsonUnicode => json_escape(ch),
        PayloadEncoding::Raw => ch.to_string(),
        PayloadEncoding::Cookie if is_cookie_octet(ch) => ch.to_string(),
        PayloadEncoding::Cookie => percent_encode(raw, true),
    }
}

/// Whether a character may appear raw in a cookie value (RFC 6265 `cookie-octet`).
fn is_cookie_octet(ch: char) -> bool {
    let byte = ch as u32;
    ch.is_ascii() && (byte == 0x21 || (0x23..=0x2b).contains(&byte) || (0x2d..=0x3a).contains(&byte) || (0x3c..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte))
}

/// Escapes a character the way a JSON string needs it, and nothing more.
fn json_escape(ch: char) -> String {
    match ch {
        '"' => "\\\"".to_string(),
        '\\' => "\\\\".to_string(),
        '\n' => "\\n".to_string(),
        '\r' => "\\r".to_string(),
        '\t' => "\\t".to_string(),
        c if c.is_control() => format!("\\u{:04x}", c as u32),
        c => c.to_string(),
    }
}

/// Encodes a whole payload, choosing the encoding per character.
/// Used for PoC payloads that mix normally-injected and bypass-only characters.
pub fn encode_payload(payload: &str, encoding_for: impl Fn(char) -> PayloadEncoding) -> String {
    let mut out = String::with_capacity(payload.len() * 3);
    for ch in payload.chars() {
        let enc = encoding_for(ch);
        if enc == PayloadEncoding::Standard {
            percent_encode_into(&mut out, ch.encode_utf8(&mut [0u8; 4]));
        } else {
            out.push_str(&encode_char(enc, ch));
        }
    }
    out
}

fn percent_encode_into(out: &mut String, s: &str) {
    if s.bytes().all(is_unreserved) {
        out.push_str(s);
        return;
    }
    const UP: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s.as_bytes() {
        if is_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(UP[(b >> 4) as usize] as char);
            out.push(UP[(b & 0xf) as usize] as char);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_matches_python_urlencode_for_symbols() {
        // Python: urllib.parse.urlencode({'q': "reflector<v5"}) -> q=reflector%3Cv5
        assert_eq!(encode_char(PayloadEncoding::Standard, '<'), "%3C");
        assert_eq!(encode_char(PayloadEncoding::Standard, '"'), "%22");
        assert_eq!(encode_char(PayloadEncoding::Standard, '\''), "%27");
        assert_eq!(encode_char(PayloadEncoding::Standard, '`'), "%60");
        assert_eq!(encode_char(PayloadEncoding::Standard, ';'), "%3B");
        assert_eq!(encode_char(PayloadEncoding::Standard, '|'), "%7C");
        assert_eq!(encode_char(PayloadEncoding::Standard, '('), "%28");
        assert_eq!(encode_char(PayloadEncoding::Standard, ')'), "%29");
        assert_eq!(encode_char(PayloadEncoding::Standard, '{'), "%7B");
        assert_eq!(encode_char(PayloadEncoding::Standard, '}'), "%7D");
        assert_eq!(encode_char(PayloadEncoding::Standard, '\\'), "%5C");
        assert_eq!(encode_char(PayloadEncoding::Standard, ' '), "%20");
        assert_eq!(encode_char(PayloadEncoding::Standard, '\n'), "%0A");
        assert_eq!(encode_char(PayloadEncoding::Standard, '/'), "%2F");
        assert_eq!(encode_char(PayloadEncoding::Standard, '='), "%3D");
        assert_eq!(encode_char(PayloadEncoding::Standard, '&'), "%26");
        assert_eq!(encode_char(PayloadEncoding::Standard, '>'), "%3E");
    }

    #[test]
    fn alternative_encodings_of_less_than() {
        assert_eq!(encode_char(PayloadEncoding::LowerHex, '<'), "%3c");
        assert_eq!(encode_char(PayloadEncoding::Double, '<'), "%253C");
        assert_eq!(encode_char(PayloadEncoding::Double, ' '), "%2520");
        assert_eq!(encode_char(PayloadEncoding::Unicode, '<'), "%u003C");
        assert_eq!(encode_char(PayloadEncoding::Unicode, '€'), "%u20AC");
        assert_eq!(encode_char(PayloadEncoding::Overlong, '<'), "%C0%BC");
        assert_eq!(encode_char(PayloadEncoding::Overlong, '"'), "%C0%A2");
        // Only ASCII probes use the overlong form; others fall back to standard encoding.
        assert_eq!(encode_char(PayloadEncoding::Overlong, '€'), "%E2%82%AC");
        assert_eq!(encode_char(PayloadEncoding::Entity, '<'), "%26lt%3B");
        assert_eq!(encode_char(PayloadEncoding::Entity, '&'), "%26amp%3B");
        assert_eq!(encode_char(PayloadEncoding::Entity, '"'), "%26quot%3B");
        assert_eq!(encode_char(PayloadEncoding::Entity, '{'), "%26%23123%3B");
    }

    #[test]
    fn percent_encode_keeps_unreserved_and_uses_utf8() {
        assert_eq!(percent_encode("aZ0-._~", true), "aZ0-._~");
        assert_eq!(percent_encode("a b+c/é", true), "a%20b%2Bc%2F%C3%A9");
        assert_eq!(percent_encode("a b", false), "a%20b");
        assert_eq!(percent_encode("", true), "");
    }

    #[test]
    fn whole_payload_uses_per_char_encoding() {
        let out = encode_payload("<sv g>", |c| if c == '<' { PayloadEncoding::Double } else { PayloadEncoding::Standard });
        assert_eq!(out, "%253Csv%20g%3E");
    }

    #[test]
    fn json_and_raw_encodings() {
        assert_eq!(encode_char(PayloadEncoding::Json, '"'), "\\\"");
        assert_eq!(encode_char(PayloadEncoding::Json, '\\'), "\\\\");
        assert_eq!(encode_char(PayloadEncoding::Json, '\n'), "\\n");
        assert_eq!(encode_char(PayloadEncoding::Json, '<'), "<");
        assert_eq!(encode_char(PayloadEncoding::Json, '7'), "7");
        assert_eq!(encode_char(PayloadEncoding::JsonUnicode, '<'), "\\u003c");
        assert_eq!(encode_char(PayloadEncoding::JsonUnicode, '"'), "\\u0022");
        assert_eq!(encode_char(PayloadEncoding::JsonUnicode, 'a'), "a");
        assert_eq!(encode_char(PayloadEncoding::JsonUnicode, '\u{1f600}'), "\u{1f600}");
        assert_eq!(encode_char(PayloadEncoding::Raw, '<'), "<");
        assert_eq!(encode_char(PayloadEncoding::Raw, '\u{e9}'), "\u{e9}");
        assert_eq!(PayloadEncoding::parse("json"), None, "not selectable on the command line");
    }

    #[test]
    fn encodings_follow_the_location() {
        use crate::target::ParamLocation::*;
        for location in [Query, Path, Form] {
            assert_eq!(PayloadEncoding::standard_for(location), PayloadEncoding::Standard);
            assert_eq!(PayloadEncoding::alternatives_for(location, PayloadEncoding::ALTERNATIVES), PayloadEncoding::ALTERNATIVES);
        }
        assert_eq!(PayloadEncoding::standard_for(Json), PayloadEncoding::Json);
        assert_eq!(PayloadEncoding::alternatives_for(Json, PayloadEncoding::ALTERNATIVES), [PayloadEncoding::JsonUnicode]);
        assert_eq!(PayloadEncoding::standard_for(Header), PayloadEncoding::Raw);
        assert!(PayloadEncoding::alternatives_for(Header, PayloadEncoding::ALTERNATIVES).is_empty());
        assert_eq!(PayloadEncoding::standard_for(Cookie), PayloadEncoding::Cookie);
        let mut expected = vec![PayloadEncoding::Raw];
        expected.extend(PayloadEncoding::ALTERNATIVES);
        assert_eq!(PayloadEncoding::alternatives_for(Cookie, PayloadEncoding::ALTERNATIVES), expected);
        // Off means off: only the raw form is still tried for a cookie.
        assert_eq!(PayloadEncoding::alternatives_for(Cookie, &[]), [PayloadEncoding::Raw]);
        // An empty list means the bypass stage is off, for JSON too.
        assert!(PayloadEncoding::alternatives_for(Json, &[]).is_empty());
    }

    #[test]
    fn cookie_values_are_raw_where_the_syntax_allows() {
        for ch in ['<', '>', '\'', '`', '|', '{', '}', '=', '/', '&', '-', '(', ')', '*', '+', ':', '@', '[', ']', '~'] {
            assert_eq!(encode_char(PayloadEncoding::Cookie, ch), ch.to_string(), "{ch:?}");
        }
        assert_eq!(encode_char(PayloadEncoding::Cookie, '"'), "%22");
        assert_eq!(encode_char(PayloadEncoding::Cookie, ','), "%2C");
        assert_eq!(encode_char(PayloadEncoding::Cookie, ';'), "%3B");
        assert_eq!(encode_char(PayloadEncoding::Cookie, ' '), "%20");
        assert_eq!(encode_char(PayloadEncoding::Cookie, '\\'), "%5C");
        assert_eq!(encode_char(PayloadEncoding::Cookie, '\u{e9}'), "%C3%A9");
        assert_eq!(PayloadEncoding::parse("cookie"), None, "not selectable on the command line");
    }

    #[test]
    fn decoders_encode_whole_values() {
        // RFC 4648 test vectors.
        for (text, encoded) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(text.as_bytes()), encoded, "{text}");
        }
        assert_eq!(base64("€".as_bytes()), "4oKs");
        assert_eq!(Decoder::Base64.encode("483920174"), "NDgzOTIwMTc0");
        assert_eq!(Decoder::Base64.encode("<svg"), "PHN2Zw==");
        assert_eq!(Decoder::Hex.encode("483920174"), "343833393230313734");
        assert_eq!(Decoder::Hex.encode("<"), "3c");
        for decoder in Decoder::ALL {
            assert_eq!(Decoder::parse(decoder.name()), Some(*decoder));
        }
        assert_eq!(Decoder::parse("rot13"), None);
        // Decoding round-trips, and reads what a server library would read.
        for text in ["", "f", "fo", "foo", "Hello 483920174", "\"><svg onload=alert(1)>", "héllo €"] {
            assert_eq!(Decoder::Base64.decode(&Decoder::Base64.encode(text)).as_deref(), Some(text), "{text}");
            assert_eq!(Decoder::Hex.decode(&Decoder::Hex.encode(text)).as_deref(), Some(text), "{text}");
        }
        assert_eq!(Decoder::Base64.decode("NDgzOTIwMTc0").as_deref(), Some("483920174"));
        assert_eq!(Decoder::Base64.decode("SGVsbG8=").as_deref(), Some("Hello"));
        assert_eq!(Decoder::Base64.decode("SGVsbG8").as_deref(), Some("Hello"), "unpadded");
        assert_eq!(Decoder::Base64.decode("-_8").as_deref(), Some("\u{FFFD}\u{FFFD}"), "URL-safe alphabet, bytes that are not text");
        // Lenient, as server libraries are: what follows the padding is ignored.
        assert_eq!(Decoder::Base64.decode("aGVsbG8gd29ybGQ=extra").as_deref(), Some("hello world"));
        assert_eq!(Decoder::Base64.decode("not base64!"), None);
        assert_eq!(Decoder::Base64.decode("A"), None);
        assert_eq!(Decoder::Hex.decode("48656C6C6F").as_deref(), Some("Hello"));
        assert_eq!(Decoder::Hex.decode("abc"), None);
        assert_eq!(Decoder::Hex.decode("zz"), None);
    }

    #[test]
    fn names_round_trip() {
        for e in PayloadEncoding::ALL {
            assert_eq!(PayloadEncoding::parse(e.name()), Some(*e));
        }
        assert_eq!(PayloadEncoding::parse("nope"), None);
    }
}
