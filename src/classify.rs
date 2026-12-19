//! Confidence classification, carried over unchanged from v5 so results stay
//! comparable with the Python tool.

/// HIGH: a quote/backtick escaper plus enough tag-construction characters to
/// realistically break out of an HTML attribute or inline script context.
const HIGH_CONFIDENCE_SETS: &[&[char]] = &[
    &['\'', '>', '<', '(', ')', ';'],
    &['"', '>', '<', '(', ')', ';'],
    &['`', '>', '<', '(', ')', ';'],
    &['\'', '>', '<', '(', ')'],
    &['"', '>', '<', '(', ')'],
    &['`', '>', '<', '(', ')'],
];

/// MEDIUM: an escaper plus at least one tag-creator character.
const MEDIUM_CONFIDENCE_SETS: &[&[char]] =
    &[&['\'', '>'], &['\'', '<'], &['"', '>'], &['"', '<'], &['`', '>'], &['`', '<']];

/// LOW: interesting combinations, not necessarily exploitable on their own.
const LOW_CONFIDENCE_SETS: &[&[char]] = &[
    &['\'', '{', '}', ';', '(', ')'],
    &['\'', '{', '}', '(', ')'],
    &['"', '{', '}', '(', ')'],
    &['"', '{', '}', ';', '(', ')'],
    &['`', '{', '}', ';', '(', ')'],
    &['`', '{', '}', '(', ')'],
    &['{', '}', ';', '(', ')'],
    &['<', '>', '(', ')', ';'],
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Special characters survive, but no known combination. v5 dropped these.
    Info,
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::High => "Potential XSS Found! (High Confidence)",
            Confidence::Medium => "Chance of XSS Found (Medium Confidence)",
            Confidence::Low => "Interesting Reflection Found (Low Confidence)",
            Confidence::Info => "Reflection Found (Info)",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "info" => Confidence::Info,
            "low" => Confidence::Low,
            "medium" | "med" => Confidence::Medium,
            "high" => Confidence::High,
            _ => return None,
        })
    }
}

/// v5 semantics exactly: the highest tier whose character combination is fully present.
pub fn classify_confidence(unfiltered: &[char]) -> Option<Confidence> {
    let has = |set: &[char]| set.iter().all(|c| unfiltered.contains(c));
    if HIGH_CONFIDENCE_SETS.iter().any(|s| has(s)) {
        return Some(Confidence::High);
    }
    if MEDIUM_CONFIDENCE_SETS.iter().any(|s| has(s)) {
        return Some(Confidence::Medium);
    }
    if LOW_CONFIDENCE_SETS.iter().any(|s| has(s)) {
        return Some(Confidence::Low);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn level(chars: &str) -> Option<Confidence> {
        classify_confidence(&chars.chars().collect::<Vec<_>>())
    }

    #[test]
    fn v5_tiers() {
        // Full sets from v5's FULL_FUZZ_LIST minus one quote family.
        assert_eq!(level("\"'<>`;|(){}"), Some(Confidence::High));
        assert_eq!(level("\"<>();"), Some(Confidence::High));
        assert_eq!(level("'<>();"), Some(Confidence::High));
        assert_eq!(level("`<>();"), Some(Confidence::High));
        assert_eq!(level("\"<>()"), Some(Confidence::High));
        assert_eq!(level("'<>"), Some(Confidence::Medium));
        assert_eq!(level("\">"), Some(Confidence::Medium));
        assert_eq!(level("\"{}()"), Some(Confidence::Low));
        assert_eq!(level("<>();"), Some(Confidence::Low));
        assert_eq!(level("<>"), None);
        assert_eq!(level("{ }"), None);
        assert_eq!(level("|"), None);
        assert_eq!(level(""), None);
    }

    #[test]
    fn medium_needs_both_quote_and_angle_bracket() {
        assert_eq!(level("\""), None);
        assert_eq!(level("<"), None);
        assert_eq!(level("\"{}()"), Some(Confidence::Low));
    }

    #[test]
    fn extra_probed_chars_do_not_change_tiers() {
        // Space, '/', '=', '&' and newline are probed in addition to v5's list.
        assert_eq!(level("\"<>()=/ &"), Some(Confidence::High));
        assert_eq!(level("<>/= "), None);
    }

    #[test]
    fn ordering_and_labels() {
        assert!(Confidence::High > Confidence::Medium && Confidence::Medium > Confidence::Low && Confidence::Low > Confidence::Info);
        assert_eq!(Confidence::parse("HIGH"), Some(Confidence::High));
        assert_eq!(Confidence::parse("nope"), None);
        assert!(Confidence::High.label().contains("High"));
    }
}
