//! Reflector — async reflected-parameter scanner with WAF fingerprinting.
//!
//! Detects unfiltered/unescaped characters reflected back from URL query
//! parameters (a precursor signal for reflected XSS), then optionally
//! fingerprints any WAF guarding the target. Intended for authorized testing
//! only — you must have permission to scan the targets you point this at.

pub mod classify;
pub mod cli;
pub mod context;
pub mod encoding;
pub mod url;
pub mod ratelimit;
pub mod waf;
pub mod probe;
pub mod http;
pub mod model;
pub mod poc;
pub mod scanner;
pub mod target;
pub mod output;
pub mod verdict;
pub mod payloads;
pub mod dom;
