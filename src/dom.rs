//! DOM-based XSS: values the browser takes from the URL, `window.name`, the
//! referrer, a `postMessage` or the page itself, and the places script writes
//! them where markup or code runs. None of it passes through the server, so no
//! reflection test can see it; the page's script is read instead and followed
//! from each source to each sink.
//!
//! This is a static read of minified or hand-written script, without running
//! it: a tokenizer that knows strings, templates, regular expressions and
//! comments, then a pass that keeps track of which variable holds a source.

use std::collections::HashMap;

use memchr::memchr;
use once_cell::sync::Lazy;
use regex::Regex;

use crate::classify::Confidence;

/// Scripts larger than this are left alone.
const MAX_SCRIPT: usize = 4 << 20;

/// A place script writes a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinkKind {
    /// Parsed as HTML.
    Html,
    /// Run as JavaScript.
    Eval,
    /// Loaded as a script.
    Script,
    /// Followed as a URL: dangerous when the value can begin with `javascript:`.
    Url,
    /// Dangerous only together with something else (a template binding, a parser).
    Weak,
}

/// How much of a source an attacker controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Weight {
    /// The fragment or the query string, which begins with `#` or `?`.
    Part,
    /// All of it: `window.name`, the referrer, a cookie, a message, a route parameter, the page.
    Own,
    /// The page's own URL: the origin is the application's.
    PageUrl,
    /// Storage, which needs another weakness to be written.
    Storage,
}

/// A value that comes from a source.
#[derive(Debug, Clone)]
struct Taint {
    source: String,
    weight: Weight,
    /// The element a read from the page takes the value from, when it has an id.
    element: Option<String>,
    /// The value was read out of the page: attacker-controlled only where the
    /// server reflects into what was read.
    from_page: bool,
    /// An element of the page itself rather than what it holds: `[object…]`
    /// wherever it is written, so not a value.
    bare: bool,
    /// `#` or `?` was cut off before the value reached the sink.
    stripped: bool,
    /// The lines that carried the value, in order.
    chain: Vec<String>,
    /// The property an element's value was read through (`value`, `innerHTML`…).
    read: Option<String>,
    /// The value went through something that escapes markup but not a URL's
    /// scheme: it still cannot be HTML, but `javascript:` survives it.
    escaped: bool,
}

impl Taint {
    fn post_message() -> Taint {
        Taint { source: "postMessage (event.data)".into(), weight: Weight::Own, element: None, from_page: false, bare: false, stripped: true, chain: Vec::new(), read: None, escaped: false }
    }
}

/// One flow from a source to a sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    /// `location.hash`, `window.name`, `postMessage (event.data)`, `#query`…
    pub source: String,
    /// `innerHTML`, `document.write`, `.attr(…)`, `href`…
    pub sink: String,
    pub severity: Confidence,
    /// 1-based line in the script.
    pub line: usize,
    /// The line the sink is on.
    pub snippet: String,
    /// The lines that carried the value from the source.
    pub via: Vec<String>,
    /// The element whose content the value comes from, when it is read from the page.
    pub element: Option<String>,
    /// A `postMessage` handler that compares the origin of the message.
    pub origin_checked: bool,
    /// What the sink does with the value.
    pub kind: SinkKind,
    /// The property the value was read through when it comes from an element
    /// of the page: what an HTML-encoded character means depends on it.
    pub read: Option<String>,
}

/// What a script does with attacker-controlled values.
#[derive(Debug, Clone, Default)]
pub struct Analysis {
    pub flows: Vec<Flow>,
    /// The sources the script reads, whether or not a sink was found for them.
    pub sources: Vec<String>,
}

/// Follows every source in a script to its sinks.
pub fn analyze(code: &str) -> Analysis {
    let code = code.trim_start_matches('\u{feff}');
    if code.len() > MAX_SCRIPT {
        return Analysis::default();
    }
    let tokens = tokenize(code);
    let mut a = Analyzer::new(code, tokens);
    a.mark_safe();
    a.run();
    a.finish();
    Analysis { flows: a.flows, sources: a.sources }
}

// ── Tokens ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ident,
    Str,
    /// Numbers and regular expressions: inert.
    Num,
    Punct,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: Kind,
    start: usize,
    end: usize,
    line: usize,
}

/// Longest first.
const PUNCTUATORS: &[&str] = &[
    ">>>=", "...", "===", "!==", "**=", ">>>", "<<=", ">>=", "&&=", "||=", "??=", "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=",
    "*=", "/=", "%=", "&=", "|=", "^=", "**", "<<", ">>",
];

/// After these a `/` begins a regular expression.
const BEFORE_REGEX: &[&str] = &["return", "typeof", "case", "in", "of", "new", "delete", "void", "instanceof", "do", "else", "yield", "await", "throw"];

/// Statements that are not function calls.
const NOT_CALLS: &[&str] = &["if", "for", "while", "switch", "catch", "with", "function"];

const LOCATION_PARTS: &[&str] = &["hash", "search", "href", "pathname", "hostname", "host", "origin", "protocol", "port"];

/// Calls whose result cannot carry markup: what they wrap is not a flow.
const SANITIZERS: &[&str] = &[
    "encodeURIComponent", "escape", "parseInt", "parseFloat", "Number", "Boolean", "createTextNode", "createComment",
    "floor", "round", "ceil", "trunc", "abs", "max", "min", "toFixed",
];

/// Calls that stop markup but leave a URL's scheme alone: `encodeURI` keeps
/// `javascript:alert(1)` as it is, and so does anything that only escapes
/// `<`, `>`, quotes and `&`, or strips tags.
const NOT_URL_SAFE: &[&str] = &[
    "encodeURI", "sanitize", "sanitizeHtml", "sanitizeHTML", "escapeHtml", "escapeHTML", "encodeHtml", "encodeHTML", "htmlEncode", "stripTags", "strip_tags", "filterXSS", "filterXss", "xss",
    "clean", "encode", "escapeExpression",
];

/// What is read from an element of the page.
const READS: &[&str] = &[
    "value", "textContent", "innerText", "innerHTML", "outerHTML", "dataset", "getAttribute", "title", "alt", "id", "className", "src", "href", "action", "data",
    "srcdoc", "html", "text", "val",
];

/// Members that are a count or an index: nothing of a value survives them.
const COUNT_PROPERTIES: &[&str] = &["length", "size", "nodetype", "childelementcount"];

/// Methods that return a count, an index or a yes or no about a value.
const COUNT_METHODS: &[&str] = &[
    "indexof", "lastindexof", "charcodeat", "codepointat", "localecompare", "includes", "startswith", "endswith", "hasownproperty", "contains", "gettime",
];

/// The HTML properties that run markup.
const HTML_PROPERTIES: &[&str] = &["innerHTML", "outerHTML", "srcdoc"];

/// The HTML properties that are followed as a URL.
const URL_PROPERTIES: &[&str] = &["href", "action", "formAction", "xlink:href", "data", "poster", "background", "codeBase", "formaction"];

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b >= 0x80
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Length of the UTF-8 character that begins with `b`.
fn char_len(b: u8) -> usize {
    match b {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

struct Frame {
    /// Inside the text of a template literal.
    template: bool,
    /// Braces opened in this frame that are still open.
    depth: usize,
}

/// Splits script into tokens. A template literal becomes its backticks, its text
/// as strings and `${` … `}` around the tokens of each expression.
fn tokenize(code: &str) -> Vec<Token> {
    let b = code.as_bytes();
    let mut out: Vec<Token> = Vec::with_capacity(b.len() / 5);
    let mut frames: Vec<Frame> = vec![Frame { template: false, depth: 0 }];
    let (mut i, mut line) = (0usize, 1usize);
    // A leading `#!` line is not script.
    if b.starts_with(b"#!") {
        while i < b.len() && b[i] != b'\n' {
            i += 1;
        }
    }
    let push = |out: &mut Vec<Token>, kind: Kind, start: usize, end: usize, line: usize| {
        out.push(Token { kind, start, end, line });
    };
    while i < b.len() {
        let at_line = line;
        if frames.last().map(|f| f.template).unwrap_or(false) {
            let start = i;
            while i < b.len() && b[i] != b'`' && !(b[i] == b'$' && b.get(i + 1) == Some(&b'{')) {
                if b[i] == b'\\' {
                    i += char_len(b.get(i + 1).copied().unwrap_or(b' '));
                }
                if i < b.len() && b[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            if i > start {
                push(&mut out, Kind::Str, start, i, at_line);
            }
            if i >= b.len() {
                break;
            }
            push(&mut out, Kind::Punct, i, i + if b[i] == b'$' { 2 } else { 1 }, line);
            if b[i] == b'$' {
                frames.push(Frame { template: false, depth: 0 });
                i += 2;
            } else {
                frames.pop();
                i += 1;
            }
            continue;
        }
        match b[i] {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' | 0x0b | 0x0c => i += 1,
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    if b[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                i = (i + 2).min(b.len());
            }
            b'\'' | b'"' => {
                let (quote, start) = (b[i], i);
                i += 1;
                while i < b.len() && b[i] != quote && b[i] != b'\n' {
                    i += if b[i] == b'\\' { 1 + char_len(b.get(i + 1).copied().unwrap_or(b' ')) } else { char_len(b[i]) };
                }
                if i < b.len() && b[i] == quote {
                    i += 1;
                }
                push(&mut out, Kind::Str, start, i, at_line);
            }
            b'`' => {
                push(&mut out, Kind::Punct, i, i + 1, at_line);
                frames.push(Frame { template: true, depth: 0 });
                i += 1;
            }
            b'{' => {
                push(&mut out, Kind::Punct, i, i + 1, at_line);
                if let Some(top) = frames.last_mut() {
                    top.depth += 1;
                }
                i += 1;
            }
            b'}' => {
                push(&mut out, Kind::Punct, i, i + 1, at_line);
                // The brace that closes a `${` expression belongs to the template.
                let top = frames.last().expect("always one frame");
                if top.depth == 0 && frames.len() > 1 {
                    frames.pop();
                } else {
                    let depth = top.depth.saturating_sub(1);
                    frames.last_mut().expect("always one frame").depth = depth;
                }
                i += 1;
            }
            _ if is_ident_start(b[i]) => {
                let start = i;
                while i < b.len() && is_ident(b[i]) {
                    i += 1;
                }
                push(&mut out, Kind::Ident, start, i, at_line);
            }
            b'0'..=b'9' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.' || b[i] == b'_') {
                    i += 1;
                }
                push(&mut out, Kind::Num, start, i, at_line);
            }
            b'.' if b.get(i + 1).is_some_and(|c| c.is_ascii_digit()) => {
                let start = i;
                i += 1;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'.') {
                    i += 1;
                }
                push(&mut out, Kind::Num, start, i, at_line);
            }
            b'/' => {
                let start = i;
                let regex = out.last().is_none_or(|t| match t.kind {
                    Kind::Ident => BEFORE_REGEX.contains(&&code[t.start..t.end]),
                    Kind::Num | Kind::Str => false,
                    Kind::Punct => !matches!(&code[t.start..t.end], ")" | "]" | "}" | "`"),
                });
                let mut end = start + 1;
                let mut closed = false;
                if regex {
                    while end < b.len() {
                        match b[end] {
                            b'\\' => end += 1,
                            b'[' => {
                                end += 1;
                                while end < b.len() && b[end] != b']' {
                                    end += if b[end] == b'\\' { 2 } else { 1 };
                                }
                            }
                            b'/' => {
                                closed = true;
                                end += 1;
                                break;
                            }
                            b'\n' => break,
                            _ => {}
                        }
                        end += 1;
                    }
                    if closed {
                        while end < b.len() && is_ident(b[end]) {
                            end += 1;
                        }
                    }
                }
                if closed {
                    push(&mut out, Kind::Num, start, end, at_line);
                    i = end;
                } else {
                    push(&mut out, Kind::Punct, start, start + 1, at_line);
                    i = start + 1;
                }
            }
            _ => {
                let rest = &code[i..];
                let hit = PUNCTUATORS.iter().copied().find(|p| rest.starts_with(p));
                let len = hit.map_or(char_len(b[i]), str::len);
                push(&mut out, Kind::Punct, i, i + len, at_line);
                i += len;
            }
        }
    }
    out
}

// ── Following the value ──────────────────────────────────────────────────────

/// Names a function's parameters declare.
struct Params {
    /// Where the function expression begins, for `message` handlers.
    start: Option<usize>,
    names: Vec<usize>,
}

struct Scope {
    /// `None` for a name that is declared but holds no source.
    vars: HashMap<String, Option<Taint>>,
    handler: Option<usize>,
}

type Range = (usize, usize);

struct Analyzer<'a> {
    code: &'a str,
    tokens: Vec<Token>,
    /// For each bracket, the token of its partner.
    pair: Vec<Option<usize>>,
    /// Tokens inside a sanitising call.
    safe: Vec<bool>,
    /// Inside a call that escapes markup but not a URL's scheme.
    weak: Vec<bool>,
    line_starts: Vec<usize>,
    scopes: Vec<Scope>,
    /// For each open brace, whether it opens a function body.
    fn_braces: Vec<bool>,
    /// Token range of each `message` handler, the end filled in when it closes.
    handlers: Vec<Option<Range>>,
    /// Names a short arrow function borrowed from the enclosing scope, to give back at a token.
    restores: Vec<(usize, String, Option<Taint>)>,
    flows: Vec<Flow>,
    flow_handler: Vec<Option<usize>>,
    sources: Vec<String>,
}

impl<'a> Analyzer<'a> {
    fn new(code: &'a str, tokens: Vec<Token>) -> Analyzer<'a> {
        let count = tokens.len();
        let mut pair = vec![None; count];
        let mut open: Vec<usize> = Vec::new();
        for (i, t) in tokens.iter().enumerate() {
            if t.kind != Kind::Punct {
                continue;
            }
            match &code[t.start..t.end] {
                "(" | "[" | "{" | "${" => open.push(i),
                ")" | "]" | "}" => {
                    if let Some(&o) = open.last() {
                        let matches = matches!(
                            (&code[tokens[o].start..tokens[o].end], &code[t.start..t.end]),
                            ("(", ")") | ("[", "]") | ("{", "}") | ("${", "}")
                        );
                        if matches {
                            pair[o] = Some(i);
                            pair[i] = Some(o);
                            open.pop();
                        }
                    }
                }
                _ => {}
            }
        }
        let line_starts: Vec<usize> = std::iter::once(0).chain(memchr::memchr_iter(b'\n', code.as_bytes()).map(|i| i + 1)).collect();
        Analyzer {
            code,
            tokens,
            pair,
            safe: vec![false; count],
            weak: vec![false; count],
            line_starts,
            scopes: vec![Scope { vars: HashMap::new(), handler: None }],
            fn_braces: Vec::new(),
            handlers: Vec::new(),
            restores: Vec::new(),
            flows: Vec::new(),
            flow_handler: Vec::new(),
            sources: Vec::new(),
        }
    }

    fn text(&self, i: usize) -> &'a str {
        match self.tokens.get(i) {
            Some(t) => &self.code[t.start..t.end],
            None => "",
        }
    }

    /// Whether token `i` is the punctuator `text`.
    fn is(&self, i: usize, text: &str) -> bool {
        self.tokens.get(i).is_some_and(|t| t.kind == Kind::Punct && &self.code[t.start..t.end] == text)
    }

    /// The identifier at `i`, or nothing.
    fn word(&self, i: usize) -> &'a str {
        match self.tokens.get(i) {
            Some(t) if t.kind == Kind::Ident => &self.code[t.start..t.end],
            _ => "",
        }
    }

    fn snippet(&self, line: usize) -> String {
        let start = self.line_starts.get(line.wrapping_sub(1)).copied().unwrap_or(0);
        let end = self.line_starts.get(line).copied().unwrap_or(self.code.len());
        let text = self.code[start..end].trim();
        match text.char_indices().nth(200) {
            Some((cut, _)) => format!("{}…", &text[..cut]),
            None => text.to_string(),
        }
    }

    /// Everything a call wraps in a sanitising function is left out of flows.
    fn mark_safe(&mut self) {
        let (mut sites, mut weak) = (Vec::new(), Vec::new());
        for i in 0..self.tokens.len() {
            if self.is(i, "(") {
                if let (Some(c), Some(name)) = (self.pair[i], self.callee(i)) {
                    let called = &self.code[self.tokens[name].start..self.tokens[name].end];
                    if SANITIZERS.contains(&called) {
                        sites.push((i + 1, c));
                    } else if NOT_URL_SAFE.contains(&called) {
                        weak.push((i + 1, c));
                    }
                }
            }
        }
        for (from, to) in sites {
            self.safe[from..to].fill(true);
        }
        for (from, to) in weak {
            self.weak[from..to].fill(true);
        }
    }

    /// The name a `(` at `open` calls, if it is a call.
    fn callee(&self, open: usize) -> Option<usize> {
        let t = self.tokens.get(open.checked_sub(1)?)?;
        if t.kind != Kind::Ident || NOT_CALLS.contains(&&self.code[t.start..t.end]) || self.word(open.wrapping_sub(2)) == "function" {
            return None;
        }
        Some(open - 1)
    }

    /// The arguments of a call, as token ranges.
    fn args(&self, open: usize, close: usize) -> Vec<Range> {
        let (mut out, mut depth, mut start) = (Vec::new(), 0usize, open + 1);
        for j in open + 1..close {
            if self.tokens[j].kind != Kind::Punct {
                continue;
            }
            match self.text(j) {
                "(" | "[" | "{" | "${" => depth += 1,
                ")" | "]" | "}" => depth = depth.saturating_sub(1),
                "," if depth == 0 => {
                    out.push((start, j));
                    start = j + 1;
                }
                _ => {}
            }
        }
        if start < close {
            out.push((start, close));
        }
        out
    }

    /// The first token that does not belong to the expression beginning at `from`.
    fn expr_end(&self, from: usize) -> usize {
        let (mut depth, mut template, mut complete, mut j) = (0usize, false, false, from);
        while j < self.tokens.len() {
            let t = self.tokens[j];
            // A statement ends at a line break once the expression could be complete.
            if !template && depth == 0 && j > from && complete && t.line > self.tokens[j - 1].line {
                let continues = t.kind == Kind::Punct && !matches!(self.text(j), ")" | "]" | "}" | "`");
                if !continues {
                    break;
                }
            }
            complete = if t.kind != Kind::Punct {
                // A name, a string, a number, a regular expression.
                true
            } else {
                match self.text(j) {
                    // The backtick that ends a template literal completes a value.
                    "`" => {
                        let closing = template;
                        template = !template;
                        closing
                    }
                    "(" | "[" | "{" | "${" => {
                        depth += 1;
                        false
                    }
                    ")" | "]" | "}" => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                        true
                    }
                    ";" | "," if depth == 0 => break,
                    _ => false,
                }
            };
            j += 1;
        }
        j
    }

    /// The value of a name, in the innermost scope that has it.
    fn lookup(&self, name: &str) -> Option<Option<Taint>> {
        self.scopes.iter().rev().find_map(|s| s.vars.get(name).cloned())
    }

    /// Declares a name in the scope it is written in, whatever a scope around
    /// it holds under the same name: an inner `var` shadows, it does not
    /// overwrite.
    fn declare(&mut self, name: &str, taint: Option<Taint>) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.vars.insert(name.to_string(), taint);
        }
    }

    /// Gives a name its value, where it is declared or else where it appears.
    fn set_var(&mut self, name: &str, taint: Option<Taint>) {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(slot) = scope.vars.get_mut(name) {
                *slot = taint;
                return;
            }
        }
        if let Some(scope) = self.scopes.last_mut() {
            scope.vars.insert(name.to_string(), taint);
        }
    }

    /// The same value after the line that carried it.
    fn hopped(&self, taint: Taint, line: usize) -> Taint {
        let mut chain = taint.chain.clone();
        let hop = self.snippet(line);
        if chain.len() < 4 {
            chain.push(hop);
        } else {
            chain[3] = hop;
        }
        Taint { chain, ..taint }
    }

    fn remember(&mut self, source: &str) {
        if !self.sources.iter().any(|s| s == source) {
            self.sources.push(source.to_string());
        }
    }

    /// The source a token begins, if it begins one.
    fn source_at(&self, j: usize) -> Option<Taint> {
        let w = |k: usize| self.word(j + k);
        let is = |k: usize, text: &str| self.is(j + k, text);
        // The content of the string literal at `k`.
        let literal = |k: usize| -> Option<&'a str> {
            let t = self.tokens.get(j + k)?;
            (t.kind == Kind::Str).then(|| &self.code[t.start..t.end])
        };
        let make = |source: String, weight: Weight, element: Option<String>| {
            // Whether `#`/`?` was cut off on this line before the value went on.
            let text = self.snippet(self.tokens[j].line);
            let stripped = [".slice(", ".substr(", ".substring(", ".replace(", ".split(", "URLSearchParams"].iter().any(|call| text.contains(call));
            Taint { source, weight, element, from_page: false, bare: false, stripped, chain: Vec::new(), read: None, escaped: false }
        };

        // `location`, `window.location`, `document.location`…
        let base = if w(0) == "location" {
            Some(0)
        } else if is(1, ".") && w(2) == "location" && matches!(w(0), "window" | "document" | "self" | "top" | "parent" | "globalThis") {
            Some(2)
        } else {
            None
        };
        if let Some(o) = base {
            return Some(if is(o + 1, ".") && LOCATION_PARTS.contains(&w(o + 2)) {
                let part = w(o + 2);
                let weight = if matches!(part, "hash" | "search") { Weight::Part } else { Weight::PageUrl };
                make(format!("location.{part}"), weight, None)
            } else {
                make("location".into(), Weight::PageUrl, None)
            });
        }
        if w(0) == "document" && is(1, ".") {
            return match w(2) {
                "URL" | "documentURI" | "baseURI" => Some(make(format!("document.{}", w(2)), Weight::PageUrl, None)),
                "referrer" | "cookie" => Some(make(format!("document.{}", w(2)), Weight::Own, None)),
                "getElementById" | "querySelector" | "getElementsByName" | "getElementsByClassName" if is(3, "(") => {
                    let selector = literal(4).map(|s| s.trim_matches(['\'', '"'])).unwrap_or_default();
                    let element = selector.strip_prefix('#').or(if w(2) == "getElementsByName" { None } else { Some(selector) }).filter(|s| is_identifier(s)).map(str::to_string);
                    // `document.getElementById("x").value` reads a value; the element alone is not one.
                    let bare = !(is(6, ".") && READS.contains(&w(7)));
                    // `document.getElementById("x").value` reads a value; the element alone is not one.
                    let name = if bare { format!("document.{}({})", w(2), quote(selector)) } else { format!("document.{}({}).{}", w(2), quote(selector), w(7)) };
                    let mut taint = make(name, Weight::Own, element);
                    taint.from_page = true;
                    taint.bare = bare;
                    taint.read = (!bare).then(|| w(7).to_string());
                    Some(taint)
                }
                _ => None,
            };
        }
        if is(1, ".") && w(2) == "name" && matches!(w(0), "window" | "top" | "self" | "parent" | "globalThis") {
            return Some(make("window.name".into(), Weight::Own, None));
        }
        if w(0) == "history" && is(1, ".") && w(2) == "state" {
            return Some(make("history.state".into(), Weight::Own, None));
        }
        if matches!(w(0), "localStorage" | "sessionStorage") {
            return Some(make(format!("{}.getItem(…)", w(0)), Weight::Storage, None));
        }
        if matches!(w(0), "$routeParams" | "$stateParams") {
            return Some(make(w(0).to_string(), Weight::Own, None));
        }
        if w(0) == "$route" && is(1, ".") && matches!(w(2), "params" | "query") {
            return Some(make(format!("$route.{}", w(2)), Weight::Own, None));
        }
        if w(0) == "$location" && is(1, ".") && matches!(w(2), "search" | "hash" | "path" | "url") && is(3, "(") {
            return Some(make(format!("$location.{}(…)", w(2)), Weight::Own, None));
        }
        // `$("#query").val()` and the like: a value read from the page. `$("<div>")`
        // and `$("#x").text("…")` make one instead.
        if matches!(w(0), "$" | "jQuery") && is(1, "(") && is(3, ")") && is(4, ".") && matches!(w(5), "val" | "text" | "html" | "data" | "attr" | "prop") && is(6, "(") && is(7, ")") {
            let selector = literal(2).map(|s| s.trim_matches(['\'', '"']).to_string()).unwrap_or_default();
            if selector.is_empty() || selector.starts_with('<') || selector.contains("=>") || selector.starts_with("function") {
                return None;
            }
            let element = selector.strip_prefix('#').filter(|s| is_identifier(s)).map(str::to_string);
            let mut taint = make(format!("{}({}).{}(…)", w(0), quote(&selector), w(5)), Weight::Own, element);
            taint.from_page = true;
            taint.read = Some(w(5).to_string());
            return Some(taint);
        }
        None
    }

    /// Whether a chain of member reads and calls ends in a count, an index or a yes
    /// or no: `slides.length`, `deck.querySelectorAll('.slide').length`,
    /// `location.hash.indexOf('x')`. What comes out is not a value markup could
    /// survive in.
    fn is_count(&self, j: usize) -> bool {
        let lower = |at: usize| self.word(at).to_ascii_lowercase();
        let mut k = j;
        while self.is(k + 1, ".") && self.tokens.get(k + 2).is_some_and(|t| t.kind == Kind::Ident) {
            let property = k + 2;
            // A method: what it returns is what the chain goes on with.
            if self.is(property + 1, "(") {
                if COUNT_METHODS.contains(&lower(property).as_str()) {
                    return true;
                }
                let Some(Some(close)) = self.pair.get(property + 1) else { break };
                k = *close;
                continue;
            }
            k = property;
        }
        k > j && COUNT_PROPERTIES.contains(&lower(k).as_str())
    }

    /// Whether an expression holds a source, and which.
    fn taint(&mut self, from: usize, to: usize) -> Option<Taint> {
        // A function is not a value: what its body reads is followed where the
        // body is, not wherever the function's name turns up.
        if self.is_function(from, to) {
            return None;
        }
        let mut j = from;
        while j < to.min(self.tokens.len()) {
            let t = self.tokens[j];
            if !self.safe[j] && t.kind == Kind::Ident {
                let after_dot = j > 0 && self.is(j - 1, ".");
                let object_key = self.is(j + 1, ":") && matches!(self.text(j - 1), "{" | "," | "(");
                if !after_dot && !object_key {
                    if self.is_count(j) {
                        j += 1;
                        continue;
                    }
                    if let Some(mut taint) = self.source_at(j) {
                        taint.escaped |= self.weak[j];
                        return Some(taint);
                    }
                    // A name that is called is a function, not a value.
                    if !self.is(j + 1, "(") {
                        if let Some(Some(mut own)) = self.lookup(self.text(j)) {
                            // An element read through a member gives what it holds.
                            if own.bare && self.is(j + 1, ".") && self.tokens.get(j + 2).is_some_and(|t| t.kind == Kind::Ident) {
                                own.bare = false;
                                own.source = format!("{}.{}", own.source, self.text(j + 2));
                                own.read = Some(self.text(j + 2).to_string());
                            }
                            return Some(own);
                        }
                    }
                }
            }
            j += 1;
        }
        None
    }

    fn run(&mut self) {
        let mut i = 0;
        while i < self.tokens.len() {
            // A short arrow function gives back the names it borrowed once it is over.
            let mut k = 0;
            while k < self.restores.len() {
                if self.restores[k].0 <= i {
                    let (_, name, was) = self.restores.remove(k);
                    self.set_var(&name, was);
                } else {
                    k += 1;
                }
            }
            let t = self.tokens[i];
            if t.kind != Kind::Punct {
                if t.kind == Kind::Ident {
                    if !self.is(i.wrapping_sub(1), ".") {
                        if matches!(self.text(i), "var" | "let" | "const") {
                            self.declaration(i);
                        } else if let Some(taint) = self.source_at(i) {
                            // An element that is only written to — `document.getElementById("x").innerHTML = …` — is not a source.
                            let written = taint.element.is_some() && self.is(i + 6, ".") && self.is(i + 8, "=");
                            if !written {
                                self.remember(&taint.source);
                            }
                        }
                    }
                    // `innerHTML: value` in an object (React's `__html`, a Vue `domProps`).
                    if self.is(i + 1, ":") && i > 0 && matches!(self.text(i - 1), "{" | "," | "(") {
                        self.object_key(i);
                    }
                }
                i += 1;
                continue;
            }
            match self.text(i) {
                "{" => self.open_brace(i),
                "}" => self.close_brace(i),
                "=>" if !self.is(i + 1, "{") => self.arrow_expression(i),
                "(" => self.call(i),
                "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "||=" | "&&=" | "??=" => self.assignment(i),
                _ => {}
            }
            i += 1;
        }
    }

    /// `var`/`let`/`const`: declares each name and gives it its value.
    fn declaration(&mut self, keyword: usize) {
        let mut j = keyword + 1;
        loop {
            let (mut names, mut init) = (Vec::new(), None);
            let object;
            if self.tokens.get(j).is_some_and(|t| t.kind == Kind::Ident) {
                names.push((j, self.text(j).to_string()));
                object = false;
                // `for (const part of source)` gives the name each of its items.
                if self.is(j + 1, "=") || matches!(self.word(j + 1), "of" | "in") {
                    init = Some(j + 2);
                }
                j += 1 + usize::from(init.is_some());
            } else if self.is(j, "{") || self.is(j, "[") {
                let Some(close) = self.pair[j] else { break };
                names = self.pattern_names(j + 1, close);
                object = self.is(j, "{");
                if self.is(close + 1, "=") || self.word(close + 1) == "of" {
                    init = Some(close + 2);
                }
                j = close + 1;
            } else {
                break;
            }
            let value = init.and_then(|from| {
                let end = self.expr_end(from);
                self.taint(from, end).map(|t| self.hopped(t, self.tokens[from - 2].line))
            });
            for (at, name) in names {
                // `const { length } = location.hash` binds a count, which is not a value.
                let count = object && !self.is(at + 1, ":") && COUNT_PROPERTIES.contains(&name.to_ascii_lowercase().as_str());
                self.declare(&name, if count { None } else { value.clone() });
            }
            if self.is(j, ",") {
                j += 1;
                continue;
            }
            break;
        }
    }

    /// The names a destructuring pattern binds.
    fn pattern_names(&self, from: usize, to: usize) -> Vec<(usize, String)> {
        let (mut names, mut depth) = (Vec::new(), 0usize);
        for j in from..to {
            if self.tokens[j].kind != Kind::Ident {
                match self.text(j) {
                    "(" | "[" | "{" | "${" => depth += 1,
                    ")" | "]" | "}" => depth = depth.saturating_sub(1),
                    _ => {}
                }
                continue;
            }
            if depth > 0 {
                continue;
            }
            let shorthand = matches!(self.text(j - 1), "{" | "[" | ",") && matches!(self.text(j + 1), "," | "}" | "]" | "=");
            let renamed = self.is(j - 1, ":");
            if shorthand || renamed {
                names.push((j, self.text(j).to_string()));
            }
        }
        names
    }

    fn assignment(&mut self, op: usize) {
        let Some(prev) = op.checked_sub(1) else { return };
        if self.tokens[prev].kind != Kind::Ident {
            return;
        }
        let member = prev > 0 && self.is(prev - 1, ".");
        let end = self.expr_end(op + 1);
        let compound = !self.is(op, "=");
        if !member {
            // `var name = …` belongs to its declaration; a name or a type before
            // this one means it is not a plain variable.
            if prev > 0 && (self.tokens[prev - 1].kind == Kind::Ident || self.is(prev - 1, ":")) {
                return;
            }
            let name = self.text(prev);
            let mut value = self.taint(op + 1, end);
            if compound && value.is_none() {
                value = self.lookup(name).flatten();
            }
            // `location = value` navigates.
            if name == "location" && !compound {
                if let Some(taint) = &value {
                    self.report(SinkKind::Url, "location", taint, op);
                }
            }
            let value = value.map(|t| self.hopped(t, self.tokens[op].line));
            self.set_var(name, value);
            return;
        }
        let prop = self.text(prev);
        let (chain_start, receiver) = self.receiver(prev - 1);
        let receiver: &str = if chain_start == prev - 1 { "" } else { &receiver };
        let Some(taint) = self.taint(op + 1, end) else { return };
        // `location.href = …`, and `window.location = …` as a whole.
        let location = matches!(receiver, "location" | "window.location" | "document.location" | "top.location" | "parent.location" | "self.location")
            || (prop == "location" && matches!(receiver, "" | "window" | "document" | "top" | "parent" | "self" | "globalThis"));
        let script_element = receiver.to_ascii_lowercase().contains("script") || receiver.to_ascii_lowercase().contains("iframe");
        let (kind, sink) = if location && (prop == "location" || LOCATION_PARTS.contains(&prop)) {
            (SinkKind::Url, if prop == "location" { "location".to_string() } else { format!("location.{prop}") })
        } else if HTML_PROPERTIES.contains(&prop) {
            (SinkKind::Html, prop.to_string())
        } else if prop == "src" && script_element {
            (SinkKind::Script, "script.src".to_string())
        } else if prop == "src" || URL_PROPERTIES.contains(&prop) {
            (SinkKind::Url, prop.to_string())
        } else {
            return;
        };
        self.report(kind, &sink, &taint, op);
    }

    /// Where the object of a member access begins, and its name:
    /// `document` in `document.body.innerHTML`. The index is that of the `.`.
    fn receiver(&self, dot: usize) -> (usize, String) {
        let mut k = dot;
        while k >= 2 && self.is(k, ".") && self.tokens[k - 1].kind == Kind::Ident {
            k -= 2;
        }
        let names: Vec<&str> = (k + 1..dot).step_by(2).map(|i| self.text(i)).collect();
        (k + 1, names.join("."))
    }

    /// `innerHTML: value` in an object literal.
    fn object_key(&mut self, key: usize) {
        let name = self.text(key);
        // `data` is left out here: as a key of an object it is more often a payload than an attribute.
        let kind = if HTML_PROPERTIES.contains(&name) || name == "__html" {
            SinkKind::Html
        } else if matches!(name, "href" | "src" | "action" | "formAction" | "formaction") {
            SinkKind::Url
        } else {
            return;
        };
        let end = self.expr_end(key + 2);
        if let Some(taint) = self.taint(key + 2, end) {
            self.report(kind, name, &taint, key);
        }
    }

    fn call(&mut self, open: usize) {
        let Some(name_at) = self.callee(open) else { return };
        let Some(close) = self.pair[open] else { return };
        let name = self.text(name_at);
        let method = name_at > 0 && self.is(name_at - 1, ".");
        let receiver = if method && name_at >= 2 && self.tokens[name_at - 2].kind == Kind::Ident { self.text(name_at - 2) } else { "" };
        let global = matches!(receiver, "" | "window" | "globalThis" | "top" | "parent" | "self");
        let args = self.args(open, close);
        let literal = |k: usize| -> Option<&'a str> {
            args.get(k).and_then(|&(f, _)| {
                let t = self.tokens.get(f)?;
                (t.kind == Kind::Str).then(|| &self.code[t.start..t.end])
            })
        };
        let event_handler = |k: usize| literal(k).is_some_and(|s| s.trim_matches(['\'', '"']).to_ascii_lowercase().starts_with("on"));
        // (what the sink does, how it is named, the argument that carries the value)
        let mut hits: Vec<(SinkKind, String, usize)> = Vec::new();
        match name {
            "insertAdjacentHTML" => hits.push((SinkKind::Html, format!(".{name}(…)"), 1)),
            "createContextualFragment" | "parseHTML" | "trustAsHtml" | "html" | "wrap" | "wrapAll" | "wrapInner" => {
                hits.push((SinkKind::Html, format!(".{name}(…)"), 0));
            }
            "globalEval" => hits.push((SinkKind::Eval, "$.globalEval(…)".into(), 0)),
            "eval" | "execScript" if global => hits.push((SinkKind::Eval, format!("{name}(…)"), 0)),
            "Function" if global => (0..args.len()).for_each(|k| hits.push((SinkKind::Eval, "Function(…)".into(), k))),
            "write" | "writeln" if receiver == "document" => (0..args.len()).for_each(|k| hits.push((SinkKind::Html, format!("document.{name}(…)"), k))),
            "append" | "prepend" | "after" | "before" | "replaceWith" | "replaceAll" | "insertAfter" | "insertBefore" if method && self.jquery_receiver(name_at - 1) => {
                hits.push((SinkKind::Html, format!("jQuery .{name}(…)"), 0));
            }
            "attr" | "prop" => {
                let handler = event_handler(0);
                for k in 0..args.len() {
                    let kind = if handler && k == 1 { SinkKind::Html } else { SinkKind::Url };
                    hits.push((kind, format!("jQuery .{name}(…)"), k));
                }
            }
            "setAttribute" | "setAttributeNS" => {
                let handler = event_handler(0);
                for k in 0..args.len().min(2) {
                    let kind = if handler && k == 1 { SinkKind::Html } else { SinkKind::Url };
                    hits.push((kind, format!("{name}(…)"), k));
                }
            }
            "setTimeout" | "setInterval" => {
                if args.first().is_some_and(|&(f, t)| !self.is_function(f, t)) {
                    hits.push((SinkKind::Eval, format!("{name}(…)"), 0));
                }
            }
            "$" | "jQuery" if !method => hits.push((SinkKind::Html, format!("{name}(…)"), 0)),
            "open" if global => hits.push((SinkKind::Url, "window.open(…)".into(), 0)),
            "replace" | "assign" if receiver == "location" => hits.push((SinkKind::Url, format!("location.{name}(…)"), 0)),
            "element" if receiver == "angular" => hits.push((SinkKind::Html, "angular.element(…)".into(), 0)),
            "getScript" => hits.push((SinkKind::Script, "$.getScript(…)".into(), 0)),
            "parseFromString" => hits.push((SinkKind::Weak, "DOMParser.parseFromString(…)".into(), 0)),
            "load" if method && self.jquery_receiver(name_at - 1) => hits.push((SinkKind::Url, "jQuery .load(…)".into(), 0)),
            _ => {}
        }
        for (kind, sink, k) in hits {
            let Some(&(from, to)) = args.get(k) else { continue };
            if self.is_function(from, to) {
                continue;
            }
            if let Some(taint) = self.taint(from, to) {
                self.report(kind, &sink, &taint, name_at);
            }
        }
    }

    /// Whether an argument is a function: `$(function () {…})`, jQuery's "when the
    /// page is ready", is not markup given to `$()`.
    fn is_function(&self, from: usize, to: usize) -> bool {
        if self.text(from) == "function" {
            return true;
        }
        // An arrow function: `x => …`, `(x) => …`, `async x => …`.
        let mut at = from;
        if self.word(at) == "async" {
            at += 1;
            if self.word(at) == "function" {
                return true;
            }
        }
        (self.tokens.get(at).is_some_and(|t| t.kind == Kind::Ident) && self.is(at + 1, "=>")) ||
            (self.is(at, "(") && self.pair.get(at).copied().flatten().is_some_and(|close| self.is(close + 1, "=>"))) ||
            // Anything that begins with a function expression, wrapped or not.
            (at > from && self.is(from, "(") && to > from && (from..to).take(4).any(|k| self.word(k) == "function"))
    }

    /// Whether a method is called on a jQuery selection: `$(…).find(…).method(…)`.
    fn jquery_receiver(&self, dot: usize) -> bool {
        let mut k = dot;
        loop {
            let Some(prev) = k.checked_sub(1) else { return false };
            let t = self.tokens[prev];
            if t.kind == Kind::Ident {
                if matches!(self.text(prev), "$" | "jQuery") {
                    return true;
                }
                if prev >= 2 && self.is(prev - 1, ".") {
                    k = prev - 1;
                    continue;
                }
                return false;
            }
            if !self.is(prev, ")") {
                return false;
            }
            let Some(open) = self.pair[prev] else { return false };
            let Some(callee) = open.checked_sub(1) else { return false };
            if self.tokens[callee].kind != Kind::Ident {
                return false;
            }
            if matches!(self.text(callee), "$" | "jQuery") {
                return true;
            }
            if callee >= 2 && self.is(callee - 1, ".") {
                k = callee - 1;
                continue;
            }
            return false;
        }
    }

    /// A `{`: the body of a function brings its parameters into a scope of their own.
    fn open_brace(&mut self, brace: usize) {
        let mut function = false;
        if brace > 0 && self.tokens[brace - 1].kind == Kind::Punct {
            let params = match self.text(brace - 1) {
                "=>" => self.arrow_params(brace - 1),
                ")" => self.paren_params(brace - 1),
                _ => Params { start: None, names: Vec::new() },
            };
            if let Some(start) = params.start {
                function = true;
                let handler = self.message_handler(start).then(|| {
                    self.handlers.push(Some((brace, brace)));
                    self.handlers.len() - 1
                });
                // A function declaration also names itself where it is declared.
                if self.word(start) == "function" && self.tokens.get(start + 1).is_some_and(|t| t.kind == Kind::Ident) {
                    self.set_var(self.text(start + 1), None);
                }
                self.scopes.push(Scope { vars: HashMap::new(), handler });
                let mut declared = Vec::new();
                for (position, &name) in params.names.iter().enumerate() {
                    let value = if position == 0 && handler.is_some() { Some(Taint::post_message()) } else { self.default_value(name) };
                    declared.push((self.text(name).to_string(), value));
                }
                let scope = self.scopes.last_mut().expect("pushed above");
                for (name, value) in declared {
                    scope.vars.insert(name, value);
                }
            } else {
                // `catch (error)`: the name is shadowed for the rest of the function.
                for &name in &params.names {
                    self.set_var(self.text(name), None);
                }
            }
        }
        self.fn_braces.push(function);
    }

    fn close_brace(&mut self, brace: usize) {
        // The brace that ends a `${` expression belongs to a template.
        if self.pair[brace].is_some_and(|open| self.is(open, "${")) || self.fn_braces.pop() != Some(true) {
            return;
        }
        if self.scopes.len() <= 1 {
            return;
        }
        let scope = self.scopes.pop().expect("checked above");
        if let Some(Some(range)) = scope.handler.and_then(|h| self.handlers.get_mut(h)) {
            range.1 = brace;
        }
    }

    /// The parameters of an arrow function whose `=>` is at `arrow`.
    fn arrow_params(&self, arrow: usize) -> Params {
        let mut params = Params { start: None, names: Vec::new() };
        let Some(prev) = arrow.checked_sub(1) else { return params };
        if self.is(prev, ")") {
            if let Some(open) = self.pair[prev] {
                params.names = self.param_names(open, prev);
                params.start = Some(if self.word(open.wrapping_sub(1)) == "async" { open - 1 } else { open });
            }
        } else if self.tokens[prev].kind == Kind::Ident {
            params.names.push(prev);
            params.start = Some(prev);
        }
        params
    }

    /// The parameters declared by the parentheses that end at `close`.
    fn paren_params(&self, close: usize) -> Params {
        let mut params = Params { start: None, names: Vec::new() };
        let Some(open) = self.pair[close] else { return params };
        let names = self.param_names(open, close);
        params.names = names;
        match self.word(open.wrapping_sub(1)) {
            // The condition of a statement declares nothing.
            "if" | "for" | "while" | "switch" | "with" => params.names = Vec::new(),
            // `catch (error)` shadows the name without opening a function.
            "catch" => {}
            // A function, a method, a getter, a generator: `name(…) {`; `async` belongs to its start.
            // `async` belongs to the function's start. The `(` can be the very first token.
            _ => params.start = if self.word(open.wrapping_sub(2)) == "async" { open.checked_sub(2) } else { open.checked_sub(1) },
        }
        params
    }

    /// The names in a parameter list.
    fn param_names(&self, open: usize, close: usize) -> Vec<usize> {
        let (mut names, mut depth) = (Vec::new(), 0usize);
        for j in open + 1..close {
            if self.tokens[j].kind != Kind::Ident {
                match self.text(j) {
                    "(" | "[" | "{" | "${" => depth += 1,
                    ")" | "]" | "}" => depth = depth.saturating_sub(1),
                    _ => {}
                }
                continue;
            }
            // The type of an annotated parameter, or a member, is not a name.
            if depth == 0 && !matches!(self.text(j - 1), "." | ":") && matches!(self.text(j + 1), "," | "=" | ":" | "?" | ")") {
                names.push(j);
            }
        }
        names
    }

    /// The default value of a parameter.
    fn default_value(&mut self, name: usize) -> Option<Taint> {
        if !self.is(name + 1, "=") {
            return None;
        }
        let (mut end, mut depth) = (name + 2, 0usize);
        while end < self.tokens.len() {
            match self.text(end) {
                "(" | "[" | "{" | "${" => depth += 1,
                ")" | "]" | "}" => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                }
                "," if depth == 0 => break,
                _ => {}
            }
            end += 1;
        }
        self.taint(name + 2, end).map(|t| self.hopped(t, self.tokens[name].line))
    }

    /// Whether a function receives `message` events.
    fn message_handler(&self, start: usize) -> bool {
        let Some(prev) = start.checked_sub(1) else { return false };
        // `onmessage = function (event) {…}`
        if self.is(prev, "=") {
            return prev > 0 && self.tokens[prev - 1].kind == Kind::Ident && self.text(prev - 1).eq_ignore_ascii_case("onmessage");
        }
        // `addEventListener("message", function (event) {…})`, `socket.on("message", …)`
        if self.is(prev, ",") && prev >= 3 {
            let (event, open) = (prev - 1, prev - 2);
            return self.tokens[event].kind == Kind::Str &&
                self.text(event).trim_matches(['\'', '"']).eq_ignore_ascii_case("message") &&
                self.is(open, "(") &&
                self.tokens[open - 1].kind == Kind::Ident &&
                matches!(self.text(open - 1), "addEventListener" | "on" | "addListener" | "one");
        }
        false
    }

    /// An arrow function whose body is one expression: its parameters stand in
    /// for the expression, then give way to the names of the enclosing scope.
    fn arrow_expression(&mut self, arrow: usize) {
        let params = self.arrow_params(arrow);
        let handler = self.message_handler(params.start.unwrap_or(usize::MAX));
        let end = self.expr_end(arrow + 1);
        for (position, &name) in params.names.iter().enumerate() {
            let value = if position == 0 && handler { Some(Taint::post_message()) } else { self.default_value(name) };
            let was = self.lookup(self.text(name)).flatten();
            self.set_var(self.text(name), value);
            self.restores.push((end, self.text(name).to_string(), was));
        }
    }

    fn report(&mut self, kind: SinkKind, sink: &str, taint: &Taint, at: usize) {
        // An element of the page written anywhere becomes `[object…]`.
        if taint.bare {
            return;
        }
        // What escapes markup does not stop a URL's scheme, but it does stop HTML and script.
        if taint.escaped && !matches!(kind, SinkKind::Url | SinkKind::Weak) {
            return;
        }
        let line = self.tokens[at].line;
        if self.flows.iter().any(|f| f.line == line && f.sink == sink && f.source == taint.source) {
            return;
        }
        let severity = match kind {
            SinkKind::Html | SinkKind::Eval | SinkKind::Script => match taint.weight {
                Weight::Storage => Confidence::Medium,
                // A value read from the page matters only if the server reflects into what was read.
                Weight::Own if taint.from_page => Confidence::Medium,
                _ => Confidence::High,
            },
            SinkKind::Url => match taint.weight {
                Weight::Part if taint.stripped => Confidence::Medium,
                Weight::Part => Confidence::Low,
                Weight::Own if taint.from_page => Confidence::Low,
                Weight::Own => Confidence::Medium,
                Weight::PageUrl if taint.stripped => Confidence::Medium,
                Weight::PageUrl | Weight::Storage => Confidence::Low,
            },
            SinkKind::Weak => Confidence::Low,
        };
        let handler = self.scopes.iter().rev().find_map(|s| s.handler);
        self.flows.push(Flow {
            source: taint.source.clone(),
            sink: sink.to_string(),
            severity,
            line,
            snippet: self.snippet(line),
            via: taint.chain.clone(),
            element: taint.element.clone(),
            origin_checked: false,
            kind,
            read: taint.read.clone(),
        });
        self.flow_handler.push(handler);
    }

    /// A `message` handler that compares the origin of what it receives is harder to reach.
    fn finish(&mut self) {
        for (flow, handler) in self.flows.iter_mut().zip(&self.flow_handler) {
            let Some((from, to)) = handler.and_then(|h| self.handlers[h]) else { continue };
            let checked = (from..=to).any(|k| {
                self.tokens[k].kind == Kind::Ident && matches!(&self.code[self.tokens[k].start..self.tokens[k].end], "origin" | "source")
            });
            if checked && flow.severity == Confidence::High {
                flow.severity = Confidence::Medium;
                flow.origin_checked = true;
            }
        }
    }
}

// ── The markup ───────────────────────────────────────────────────────────────

/// A `<script>` element of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Script {
    /// Where its code is in the page; empty for a script that is only referenced.
    pub start: usize,
    pub end: usize,
    /// 1-based line of the page where the code begins.
    pub line: usize,
    /// The `src` attribute, as written.
    pub src: Option<String>,
    /// Its `type` says it is not JavaScript (JSON, an import map, a template).
    pub not_javascript: bool,
}

/// The scripts of a page, inline code and references alike.
pub fn scripts(body: &str) -> Vec<Script> {
    let b = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(lt) = memchr(b'<', &b[i..]) {
        let at = i + lt;
        i = at + 1;
        let rest = &b[at + 1..];
        if rest.len() < 7 || !rest[..6].eq_ignore_ascii_case(b"script") || !(rest[6].is_ascii_whitespace() || matches!(rest[6], b'>' | b'/')) {
            continue;
        }
        let Some((tag_end, attributes)) = start_tag(&rest[6..]) else { continue };
        let content = at + 7 + tag_end + 1;
        let close = closing_script(b, content);
        let attribute = |name: &str| attributes.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
        match attribute("src").filter(|s| !s.trim().is_empty()) {
            Some(src) => out.push(Script { start: content, end: content, line: 0, src: Some(src), not_javascript: false }),
            None if content < close && !b[content..close].iter().all(u8::is_ascii_whitespace) => out.push(Script {
                start: content,
                end: close,
                line: 1 + memchr::memchr_iter(b'\n', &b[..content]).count(),
                src: None,
                not_javascript: attribute("type").or_else(|| attribute("language")).is_some_and(|k| !is_javascript(&k)),
            }),
            None => {}
        }
        i = close.max(at + 1);
    }
    out
}

/// Reads a start tag after its `<`: the offset of its `>` and its attributes, names in lowercase.
fn start_tag(b: &[u8]) -> Option<(usize, Vec<(String, String)>)> {
    const BLANK: &[u8] = b" \t\n\r\x0c";
    let (mut i, mut attributes) = (0usize, Vec::new());
    while i < b.len() {
        if b[i] == b'>' {
            return Some((i, attributes));
        }
        if b[i] == b'/' || BLANK.contains(&b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && !matches!(b[i], b'=' | b'>' | b'/') && !BLANK.contains(&b[i]) {
            i += 1;
        }
        let name = b[start..i].to_ascii_lowercase();
        while b.get(i).is_some_and(|c| BLANK.contains(c)) {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while b.get(i).is_some_and(|c| BLANK.contains(c)) {
            i += 1;
        }
        let start = i;
        let value = if matches!(b.get(i), Some(b'"' | b'\'')) {
            let quote = b[i];
            i += 1;
            while i < b.len() && b[i] != quote {
                i += 1;
            }
            let value = &b[start + 1..i];
            i += 1;
            value
        } else {
            while i < b.len() && b[i] != b'>' && !BLANK.contains(&b[i]) {
                i += 1;
            }
            &b[start..i]
        };
        if !name.is_empty() {
            attributes.push((String::from_utf8_lossy(&name).into_owned(), String::from_utf8_lossy(value).into_owned()));
        }
    }
    None
}

fn is_javascript(kind: &str) -> bool {
    let kind = kind.to_ascii_lowercase();
    kind.contains("javascript") || kind.contains("ecmascript") || kind.contains("module") || kind.contains("babel") || kind.trim() == "text/jscript"
}

/// Where the `</script` that ends the element at `from` begins, or the end of the page.
fn closing_script(b: &[u8], from: usize) -> usize {
    let mut i = from;
    while let Some(lt) = memchr(b'<', &b[i..]) {
        let at = i + lt;
        if b.len() - at >= 8 && b[at + 1] == b'/' && b[at + 2..at + 8].eq_ignore_ascii_case(b"script") {
            let next = b.get(at + 8).copied().unwrap_or(b'>');
            if next.is_ascii_whitespace() || matches!(next, b'>' | b'/') {
                return at;
            }
        }
        i = at + 1;
    }
    b.len()
}

/// An attribute of the markup that writes HTML: a framework binding.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Binding {
    /// `v-html`, `ng-bind-html`, `[innerHTML]`, `data-bind="html: …"`, `{{{ … }}}`…
    pub directive: String,
    pub expression: String,
    /// 1-based line of the page.
    pub line: usize,
}

static BINDINGS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)(?:^|\s)(?P<directive>v-html(?:\.[\w]+)*|v-bind:innerhtml(?:\.[\w]+)*|:innerhtml(?:\.[\w]+)*|\[innerhtml\]|ng-bind-html-unsafe|ng-bind-html|x-html|bind-html-unsafe|bind-html|data-bind-html|innerhtml\.innerhtml)\s*=\s*(?:\"(?P<double>[^\"]*)\"|'(?P<single>[^']*)')"#,
    )
    .expect("a valid pattern")
});

static KNOCKOUT: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?i)\bdata-bind\s*=\s*(["'])[^"']*?\bhtml\s*:\s*(?P<expression>[^,"']*)"#).expect("a valid pattern"));

static UNESCAPED: Lazy<Regex> = Lazy::new(|| Regex::new(r"\{\{\{\s*(?P<expression>[^{}]{0,160}?)\s*\}\}\}").expect("a valid pattern"));

/// The most such bindings are listed.
const MAX_BINDINGS: usize = 50;

/// The bindings of a page that write HTML without encoding it.
pub fn bindings(body: &str) -> Vec<Binding> {
    let b = body.as_bytes();
    let line_at = |at: usize| 1 + memchr::memchr_iter(b'\n', &b[..at]).count();
    let mut found: Vec<(usize, Binding)> = Vec::new();
    for captures in BINDINGS.captures_iter(body).chain(KNOCKOUT.captures_iter(body).chain(UNESCAPED.captures_iter(body))) {
        let Some(whole) = captures.get(0) else { continue };
        let expression = captures
            .name("expression")
            .or_else(|| captures.name("double"))
            .or_else(|| captures.name("single"))
            .map(|m| m.as_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        let directive = match captures.name("directive") {
            Some(d) => d.as_str().to_ascii_lowercase(),
            None if whole.as_str().starts_with("{{{") => "{{{ … }}} (unescaped)".to_string(),
            None => "data-bind=\"html: …\"".to_string(),
        };
        let binding = Binding { directive, expression: cut(&expression, 120), line: line_at(whole.start()) };
        if !found.iter().any(|(_, b)| b == &binding) {
            found.push((whole.start(), binding));
        }
        if found.len() >= MAX_BINDINGS * 3 {
            break;
        }
    }
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, binding)| binding).take(MAX_BINDINGS).collect()
}

fn cut(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_string(),
    }
}

fn is_identifier(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '-'))
}

/// A value as it is shown: in double quotes, or in single ones when it has those.
fn quote(text: &str) -> String {
    let text = text.replace(['\n', '\r'], " ");
    if text.contains('"') {
        if text.contains('\'') {
            format!("\"{}\"", text.replace('"', ""))
        } else {
            format!("'{text}'")
        }
    } else {
        format!("\"{text}\"")
    }
}

/// Elements that have no closing tag.
const VOID: &[&str] = &["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"];

/// How many earlier tags are examined for the one that encloses a position.
const MAX_ANCESTORS: usize = 64;

/// The `id`s of the elements that enclose byte `at` of a page, innermost
/// first: the tag itself when `at` is inside it. Reads the markup the way a
/// browser groups it, by start tags, closing tags and void elements. A value
/// in a child of `#box` is carried on by whoever reads `#box`.
pub fn element_ids_at(body: &str, at: usize) -> Vec<String> {
    let b = body.as_bytes();
    let at = at.min(b.len());
    let mut ids = Vec::new();
    let mut i = at;
    let mut examined = 0;
    while let Some(lt) = memchr::memrchr(b'<', &b[..i]) {
        i = lt;
        examined += 1;
        if examined > MAX_ANCESTORS {
            break;
        }
        if !b.get(lt + 1).copied().is_some_and(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let Some((tag_end, attributes)) = start_tag(&b[lt + 1..]) else { continue };
        let mut name_end = lt + 1;
        while name_end < b.len() && (b[name_end].is_ascii_alphanumeric() || matches!(b[name_end], b'-' | b'_' | b':')) {
            name_end += 1;
        }
        let name = body[lt + 1..name_end].to_ascii_lowercase();
        let tag = lt + 1 + tag_end;
        let id = || attributes.iter().find(|(n, _)| n == "id").map(|(_, v)| v.trim()).filter(|v| is_identifier(v)).map(str::to_string);
        let keep = |ids: &mut Vec<String>, id: Option<String>| {
            if let Some(id) = id.filter(|id| !ids.contains(id)) {
                ids.push(id);
            }
        };
        // Inside the tag itself: one of its attributes, which only this element holds.
        if tag >= at {
            keep(&mut ids, id());
            break;
        }
        let empty = VOID.contains(&name.as_str()) || b[tag - 1] == b'/';
        if !empty && !closed_between(b, tag + 1, at, &name) {
            keep(&mut ids, id());
        }
    }
    ids
}

/// The `id` of the innermost element that encloses byte `at` of a page.
pub fn element_id_at(body: &str, at: usize) -> Option<String> {
    element_ids_at(body, at).into_iter().next()
}

/// Whether the element named `name`, opened just before `from`, is closed before `to`.
fn closed_between(b: &[u8], from: usize, to: usize, name: &str) -> bool {
    let mut i = from;
    let mut nested = 0usize;
    while let Some(lt) = memchr(b'<', &b[i..to]) {
        let at = i + lt;
        i = at + 1;
        let closing = b.get(at + 1) == Some(&b'/');
        let start = at + 1 + usize::from(closing);
        let mut k = start;
        while k < b.len() && (b[k].is_ascii_alphanumeric() || matches!(b[k], b'-' | b'_' | b':')) {
            k += 1;
        }
        if !b[start..k].eq_ignore_ascii_case(name.as_bytes()) {
            continue;
        }
        if closing {
            if nested == 0 {
                return true;
            }
            nested -= 1;
        } else if b.get(k) != Some(&b'/') {
            nested += 1;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources(code: &str) -> Vec<(String, String)> {
        analyze(code).flows.into_iter().map(|f| (f.source, f.sink)).collect()
    }

    fn one(code: &str) -> Flow {
        let flows = analyze(code).flows;
        assert_eq!(flows.len(), 1, "flows: {flows:?}");
        flows.into_iter().next().expect("one flow")
    }

    #[test]
    fn fragment_into_html() {
        let flow = one("var q = location.hash.substr(1);\ndocument.getElementById('out').innerHTML = q;");
        assert_eq!(flow.source, "location.hash");
        assert_eq!(flow.sink, "innerHTML");
        assert_eq!(flow.severity, Confidence::High);
        assert_eq!(flow.line, 2);
        assert_eq!(flow.via, vec!["var q = location.hash.substr(1);"]);
    }

    #[test]
    fn through_several_names_and_a_template() {
        let flow = one("const raw = window.location.search; let q = decodeURIComponent(raw.slice(1)); out.innerHTML = `<b>${q}</b>`;");
        assert_eq!((flow.source.as_str(), flow.sink.as_str(), flow.severity), ("location.search", "innerHTML", Confidence::High));
        assert_eq!(flow.via.len(), 2);
    }

    #[test]
    fn sink_names() {
        assert_eq!(sources("document.write(location.hash);"), [("location.hash".to_string(), "document.write(…)".to_string())]);
        assert_eq!(sources("setTimeout('x' + location.hash, 10);"), [("location.hash".to_string(), "setTimeout(…)".to_string())]);
        assert_eq!(sources("$('<b>' + location.hash).appendTo('body');"), [("location.hash".to_string(), "$(…)".to_string())]);
        assert_eq!(sources("$('#out').html(location.search);"), [("location.search".to_string(), ".html(…)".to_string())]);
        assert_eq!(sources("el.insertAdjacentHTML('beforeend', window.name);"), [("window.name".to_string(), ".insertAdjacentHTML(…)".to_string())]);
        assert_eq!(sources("eval(document.referrer);"), [("document.referrer".to_string(), "eval(…)".to_string())]);
        assert_eq!(sources("new Function(document.cookie)();"), [("document.cookie".to_string(), "Function(…)".to_string())]);
        assert_eq!(sources("return { __html: localStorage.getItem('x') };"), [("localStorage.getItem(…)".to_string(), "__html".to_string())]);
        // A timer that is given a function is not a sink.
        assert!(sources("setTimeout(() => el.innerHTML = 'static', 10);").is_empty());
    }

    #[test]
    fn the_object_matters() {
        assert!(sources("logger.write(location.hash);").is_empty(), "only document.write writes markup");
        assert!(sources("x.open(location.hash);").is_empty(), "window.open is followed");
        assert!(sources("window.open(location.hash);").len() == 1);
        // The DOM's `append` takes text as text; jQuery's parses it.
        assert!(sources("node.append(location.hash);").is_empty());
        assert_eq!(sources("$('#x').append(location.hash);").len(), 1);
        assert_eq!(sources("$(this).find('.a').append(location.hash);").len(), 1);
    }

    #[test]
    fn a_statement_ends_where_its_template_does() {
        // The literal completes the expression: the statement on the next line is not part of it.
        let code = "const setMsg = (msg) => app.innerHTML = `<b>${msg}</b>`\nconst url = new URL(location.href);\nconsole.log(url);";
        assert!(sources(code).is_empty(), "{:?}", sources(code));
        // …and a value that continues on the next line is still followed.
        assert_eq!(sources("var q = location.hash +\n  ' more'; out.innerHTML = q;").len(), 1);
        assert_eq!(sources("var q = `x${location.hash}`\n  .slice(1); out.innerHTML = q;").len(), 1);
    }

    #[test]
    fn a_function_is_not_a_value() {
        // jQuery's "when the page is ready" is not markup handed to `$()`.
        assert!(sources("$(function () { var url = location.href; init(url); });").is_empty(), "{:?}", sources("$(function () {})"));
        assert!(sources("$(async () => { go(location.hash); });").is_empty());
        assert!(sources("$(document).ready(function () { el.href = location.href; });").len() == 1, "the assignment inside still counts once");
        // …while markup that merely contains an arrow function is still a value.
        assert_eq!(sources("$('#out').html(items.map(x => x).join('') + location.hash);").len(), 1);
        assert_eq!(sources("$('<b>' + location.hash + '</b>').appendTo('body');").len(), 1);
    }

    #[test]
    fn what_is_read_from_the_page_is_judged_alike() {
        // With or without an id to name, a value read from the page is controlled
        // only where the server reflects into what was read.
        let flow = one("var btn = document.querySelector('.alert-info .btn'); var saved = btn.innerHTML; btn.innerHTML = saved;");
        assert_eq!(flow.severity, Confidence::Medium);
        assert_eq!(flow.element, None);
        assert_eq!(one("$('#save').val(); out.innerHTML = $('#save').val();").severity, Confidence::Medium);
        assert_eq!(one("a.href = $('.x').text();").severity, Confidence::Low);
    }

    #[test]
    fn counts_are_not_values() {
        // `slides.length` is a number, whatever `slides` holds.
        let deck = "var deck = document.getElementById('deck'); var slides = deck.querySelectorAll('.slide'); var total = slides.length; head.innerHTML = '<b>' + total + '</b>');";
        assert!(sources(deck).is_empty(), "{:?}", sources(deck));
        assert!(sources("out.innerHTML = location.hash.length + q.length;").is_empty());
        assert!(sources("out.innerHTML = document.referrer.indexOf('x');").is_empty());
        // What is cut out of a value still is one.
        assert_eq!(sources("out.innerHTML = location.hash.slice(1) + q.indexOf('x');").len(), 1);
        // A name is not a count because it is called `length`.
        assert_eq!(sources("var length = location.hash; out.innerHTML = length;").len(), 1);
    }

    #[test]
    fn a_sanitiser_ends_the_flow() {
        assert!(sources("a.href = '/go?u=' + encodeURIComponent(location.hash);").is_empty());
        assert!(sources("el.innerHTML = DOMPurify.sanitize(q); var q = location.hash;").is_empty());
        assert!(sources("el.innerHTML = escapeHtml(location.hash);").is_empty());
        assert!(sources("out.textContent = location.hash;").is_empty(), "text is not markup");
        assert!(sources("el.appendChild(document.createTextNode(location.hash));").is_empty());
    }

    #[test]
    fn url_sinks_are_weighed() {
        // `#…` cannot begin with `javascript:`…
        assert_eq!(one("a.href = location.hash;").severity, Confidence::Low);
        // …until the `#` is cut off.
        assert_eq!(one("a.href = location.hash.slice(1);").severity, Confidence::Medium);
        assert_eq!(one("a.href = window.name;").severity, Confidence::Medium);
        assert_eq!(one("location.href = document.URL;").severity, Confidence::Low);
        assert_eq!(one("location = window.name;").sink, "location");
        assert_eq!(one("iframe.src = window.name;").sink, "src");
        assert_eq!(one("tag.setAttribute('onclick', window.name);").sink, "setAttribute(…)");
        assert_eq!(one("tag.setAttribute('onclick', window.name);").severity, Confidence::High);
    }

    #[test]
    fn messages() {
        let flow = one("window.addEventListener('message', e => out.innerHTML = e.data);");
        assert_eq!((flow.source.as_str(), flow.sink.as_str()), ("postMessage (event.data)", "innerHTML"));
        assert_eq!(flow.severity, Confidence::High);
        // Comparing the origin makes the handler harder to reach.
        let flow = one("onmessage = function (event) { if (event.origin !== 'https://x') return; out.innerHTML = event.data; };");
        assert_eq!(flow.severity, Confidence::Medium);
        assert!(flow.origin_checked);
        assert!(sources("el.addEventListener('click', e => out.innerHTML = e.target.value);").is_empty(), "not a message event");
    }

    #[test]
    fn scopes_do_not_leak() {
        // A parameter shadows a name that holds a source outside the function.
        assert!(sources("var hash = location.hash; render(function (hash) { out.innerHTML = hash; });").is_empty());
        assert!(sources("var hash = location.hash; items.forEach(hash => { out.innerHTML = hash; });").is_empty());
        // …and the name comes back afterwards.
        assert_eq!(sources("var hash = location.hash; items.forEach(x => x); out.innerHTML = hash;").len(), 1);
        // A value given later replaces the source.
        assert!(sources("let q = location.hash; q = 'safe'; out.innerHTML = q;").is_empty());
        // Destructuring.
        assert_eq!(sources("const [a, q] = location.search.split('='); out.innerHTML = q;").len(), 1);
        assert_eq!(sources("const { hash } = window.location; out.innerHTML = hash;").len(), 1);
    }

    #[test]
    fn values_read_from_the_page() {
        let flow = one("const input = document.getElementById('query'); out.innerHTML = input.value;");
        assert_eq!((flow.source.as_str(), flow.element.as_deref()), ("document.getElementById(\"query\").value", Some("query")));
        // The element alone, where that is all that is read.
        assert_eq!(analyze("var el = document.getElementById('out');").sources, ["document.getElementById(\"out\")".to_string()]);
        assert_eq!(flow.severity, Confidence::Medium);
        assert_eq!(one("$('#out').html($('#name').val());").source, "$(\"#name\").val(…)");
        assert_eq!(sources("var q = document.getElementById('q').value; out.innerHTML = q;").len(), 1);
    }

    #[test]
    fn elements_are_not_values() {
        // Wrapping or appending an element of the page does not parse anything.
        assert!(sources("this.$iframe = $(document.getElementsByClassName('ze_area')[0]);").is_empty());
        assert!(sources("var el = document.getElementById('q'); $('#out').append(el); out.innerHTML = el;").is_empty());
        assert_eq!(sources("var el = document.getElementById('q'); out.innerHTML = el.innerHTML;").len(), 1);
        assert_eq!(sources("out.innerHTML = document.getElementById('q').value;").len(), 1);
        // Markup given to jQuery makes an element; nothing is read from the page.
        assert!(sources("$('<div>').text('x').appendTo('body');").is_empty());
        assert!(sources("$('<img>').attr('src', 'x.png');").is_empty());
        assert!(sources("$('').attr('href', 'x');").is_empty());
        assert!(sources("$('#box').text('<b>static</b>');").is_empty(), "a string is written, not read");
    }

    #[test]
    fn what_is_read_is_listed() {
        let read = analyze("ga('send', 'pageview', location.pathname); var r = document.referrer;").sources;
        assert_eq!(read, ["location.pathname".to_string(), "document.referrer".to_string()]);
        // An element that is only written to is not a value that was read.
        let read = analyze("document.getElementById('out').innerHTML = document.getElementById('query').value;").sources;
        assert_eq!(read, ["document.getElementById(\"query\").value".to_string()]);
    }

    #[test]
    fn tokenizer_keeps_code_and_text_apart() {
        // Braces, quotes and slashes inside strings, comments, regular
        // expressions and templates are not code.
        let code = r#"
            // if (x) { location.hash }
            const s = "location.hash = } {"; /* } */ const t = 'it\'s {';
            const ratio = a / b / c; const re = /location\.hash/g; const half = (a + b) / 2;
            const tpl = `a ${ q } b ${ `c ${ r }` }`;
            q = location.hash.slice(1); out.innerHTML = q;
        "#;
        assert_eq!(sources(code).len(), 1);
        let tokens = tokenize("a / b\nconst x = { y: 1 };");
        assert_eq!(tokens.iter().filter(|t| t.kind == Kind::Punct).count(), 6);
    }

    #[test]
    fn minified_and_odd_code_do_not_panic() {
        for code in ["", "((((", "}}}}", "`${${", "var x=/unclosed", "a?.b:c", "</script>", "x = y => z => { ", "let a={b:{c:[1,2]}}", "'"] {
            analyze(code);
        }
        analyze(&"var a = 1;".repeat(50_000));
    }

    /// A small deterministic generator: the test has to fail the same way twice.
    fn xorshift(seed: u64) -> impl FnMut() -> u64 {
        let mut state = seed;
        move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        }
    }

    #[test]
    fn no_input_makes_it_panic() {
        // Pseudo-random text made of the pieces that make script hard to read:
        // every offset a reader slices at has to be a character boundary, and no
        // position may be assumed to exist. Pages come from anywhere.
        let pieces: [&str; 40] = [
            "{", "}", "(", ")", "[", "]", "${", "`", "'", "\"", "\\\"", "<", ">", "/", "//", "/*", "*/", "=", "=>", "==", ".", ",", ";", ":", "function", "var",
            "location.hash", "innerHTML", "élément", "日本語", "\u{1F600}", "\n", "\t", "e", "$", "#x", "setTimeout(", "0", "€", "\\",
        ];
        for seed in 0..6u64 {
            let mut next = xorshift(0x9e37_79b9_7f4a_7c15u64.rotate_left((seed * 11) as u32));
            for round in 0..3000 {
                let length = 1 + (next() % 90) as usize;
                let code: String = (0..length).map(|_| pieces[(next() % pieces.len() as u64) as usize]).collect();
                analyze(&code);
                tokenize(&code);
                // The readers of the markup get the same treatment.
                if round % 3 == 0 {
                    let page = format!("<div id=\"a\"><script>{code}</script><p v-html=\"x\">{{{{ y }}}}</div>");
                    for script in scripts(&page) {
                        if script.src.is_none() {
                            analyze(&page[script.start..script.end]);
                        }
                    }
                    bindings(&page);
                    for at in (0..=page.len()).step_by(3) {
                        if page.is_char_boundary(at) {
                            element_id_at(&page, at);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn script_elements() {
        let page = "<html>\n<script src=\"/app.js\" defer></script>\n<script type=\"application/json\">{\"a\":1}</script>\n<script>\nvar a = 1;</SCRIPT>\n<script>var b = 2;</script>";
        let found = scripts(page);
        assert_eq!(found.len(), 4);
        assert_eq!((found[0].src.as_deref(), found[0].line), (Some("/app.js"), 0));
        assert!(found[1].not_javascript);
        assert_eq!((&page[found[2].start..found[2].end], found[2].line), ("\nvar a = 1;", 4));
        assert_eq!(&page[found[3].start..found[3].end], "var b = 2;");
        // `<scriptx` and tags without an end are not scripts.
        assert!(scripts("<scriptx>alert(1)</scriptx>").is_empty());
        assert!(scripts("<script").is_empty());
    }

    #[test]
    fn bindings_in_markup() {
        let found = bindings("<div v-html=\"message\" class=\"x\"></div>\n<span [innerHTML]=\"html\"></span>\n<p data-bind=\"html: body, attr: {x: 1}\"></p>\n<b>{{{ post.content }}}</b>\n<i v-html.once=\"msg\"></i>");
        let shown: Vec<(&str, &str)> = found.iter().map(|b| (b.directive.as_str(), b.expression.as_str())).collect();
        assert_eq!(shown, [("v-html", "message"), ("[innerhtml]", "html"), ("data-bind=\"html: …\"", "body"), ("{{{ … }}} (unescaped)", "post.content"), ("v-html.once", "msg")]);
        assert_eq!((found[0].line, found[1].line), (1, 2));
        assert!(bindings("<div v-text=\"message\"></div>").is_empty());
    }

    #[test]
    fn enclosing_element() {
        let page = "<div id=\"wrap\">\n<input type=\"text\" id=\"query\" value=\"MARKER_A\">\n<p id=\"old\">closed</p>\nMARKER_B\n<br id=\"br\">\nMARKER_C\n<span>MARKER_D</span>\n</div>";
        let at = |needle: &str| page.find(needle).expect("in page") + 3;
        assert_eq!(element_id_at(page, at("MARKER_A")), Some("query".to_string()), "inside the tag itself");
        assert_eq!(element_id_at(page, at("MARKER_B")), Some("wrap".to_string()), "past a closed sibling");
        assert_eq!(element_id_at(page, at("MARKER_C")), Some("wrap".to_string()), "past a void element");
        // In a child of `#wrap`: whoever reads `#wrap` carries it on.
        assert_eq!(element_id_at(page, at("MARKER_D")), Some("wrap".to_string()), "an element without an id of its own");
        assert_eq!(element_id_at(page, page.len()), None, "everything is closed");
        assert_eq!(element_id_at("<textarea id='t'>a < b</textarea>", 20), Some("t".to_string()));
        let nested = "<form id=\"form\"><div id=\"box\"><span>x</span>HERE</div></form>";
        assert_eq!(element_ids_at(nested, nested.find("HERE").expect("in page")), ["box", "form"]);
        assert_eq!(element_ids_at(nested, nested.find("x</span>").expect("in page") + 3), ["box", "form"]);
        assert!(element_ids_at("<div><b>HERE</b></div>", 10).is_empty());
        // An attribute belongs to its own element only.
        assert_eq!(element_ids_at("<form id=\"form\"><input id=\"q\" value=\"HERE\"></form>", 38), ["q"]);
    }

    #[test]
    fn a_function_held_by_a_name_is_not_a_value_either() {
        // Handing `init` to a timer or to jQuery calls it; nothing of it is written.
        assert!(sources("const init = () => { out.innerHTML = 'x'; }; setTimeout(init, 0);").is_empty());
        assert!(sources("function init() { go(location.hash); } setTimeout(init, 0); $(init);").is_empty());
        assert!(sources("const init = function () { out.innerHTML = 'static'; }; setInterval(init, 10);").is_empty());
        // … while what its body reads is still followed where the body is.
        assert_eq!(sources("const init = () => { out.innerHTML = location.hash; }; setTimeout(init, 0);"), [("location.hash".to_string(), "innerHTML".to_string())]);
    }

    #[test]
    fn a_declaration_shadows_and_does_not_overwrite() {
        // The inner `q` is safe, and the outer one keeps its taint for later lines.
        let lines = |code: &str| analyze(code).flows.iter().map(|f| (f.source.clone(), f.line)).collect::<Vec<_>>();
        // Only the line after the function writes the outer `q`.
        assert_eq!(lines("let q = location.hash; function render() { const q = 'safe'; el.innerHTML = q; }\nother.innerHTML = q;"), [("location.hash".to_string(), 2)]);
        // A tainted inner name does not reach the line after the function.
        assert_eq!(lines("let q = 'safe'; function render() { const q = location.hash; el.innerHTML = q; }\nother.innerHTML = q;"), [("location.hash".to_string(), 1)]);
        // An assignment, as opposed to a declaration, still writes where the name is declared.
        assert_eq!(sources("let q = 'safe'; function render() { q = location.hash; } other.innerHTML = q;").len(), 1);
    }

    #[test]
    fn navigating_through_the_location_object() {
        assert_eq!(one("window.location = location.hash;").sink, "location");
        assert_eq!(one("top.location = location.hash;").sink, "location");
        assert_eq!(one("window.location.href = location.hash;").sink, "location.href");
        assert_eq!(one("document.location.hash = location.hash;").sink, "location.hash");
        // An object of the page's own named `location` is not the browser's.
        assert!(sources("const state = { location: 'x' }; state.location = location.hash;").is_empty());
    }

    #[test]
    fn loop_items_and_spread_values_carry_the_taint() {
        assert_eq!(sources("for (const part of location.hash.split('/')) { out.innerHTML = part; }").len(), 1);
        assert_eq!(sources("for (const c of [...location.hash]) { out.innerHTML = c; }").len(), 1);
        assert_eq!(sources("const chars = [...location.hash]; out.innerHTML = chars.join('');").len(), 1);
        assert_eq!(sources("out.innerHTML = String.fromCharCode(...location.hash);").len(), 1);
        assert_eq!(sources("const { length } = location.hash; out.innerHTML = length;").len(), 0, "a count is not a value");
    }

    #[test]
    fn what_escapes_markup_does_not_make_a_url_safe() {
        // `encodeURI` keeps `javascript:alert(1)`: still a URL sink, no longer an HTML one.
        assert_eq!(one("a.href = encodeURI(location.hash);").kind, SinkKind::Url);
        assert!(sources("out.innerHTML = encodeURI(location.hash);").is_empty());
        assert_eq!(one("link.setAttribute('href', escapeHtml(location.hash));").kind, SinkKind::Url);
        assert!(sources("out.innerHTML = escapeHtml(location.hash);").is_empty());
        // Through a name, and through a sanitiser of markup.
        assert_eq!(one("const s = escapeHtml(location.hash); a.href = s;").kind, SinkKind::Url);
        assert_eq!(one("a.href = DOMPurify.sanitize(location.hash);").kind, SinkKind::Url);
        // A real encoding of the value still ends the flow.
        assert!(sources("a.href = encodeURIComponent(location.hash);").is_empty());
        assert!(sources("a.href = escape(location.hash);").is_empty());
    }

    #[test]
    fn a_flow_says_how_the_page_was_read() {
        let flow = one("document.getElementById('out').innerHTML = document.getElementById('query').value;");
        assert_eq!((flow.kind, flow.read.as_deref()), (SinkKind::Html, Some("value")));
        let flow = one("out.innerHTML = document.getElementById('box').innerHTML;");
        assert_eq!((flow.element.as_deref(), flow.read.as_deref()), (Some("box"), Some("innerHTML")));
        let flow = one("const box = document.getElementById('box'); out.innerHTML = box.textContent;");
        assert_eq!((flow.element.as_deref(), flow.read.as_deref()), (Some("box"), Some("textContent")));
        let flow = one("$('#out').html($('#query').val());");
        assert_eq!((flow.element.as_deref(), flow.read.as_deref()), (Some("query"), Some("val")));
        assert_eq!(one("location.hash.substr(1); a.href = location.hash;").kind, SinkKind::Url);
    }
}

