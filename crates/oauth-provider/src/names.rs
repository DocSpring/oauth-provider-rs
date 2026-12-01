//! Cleaning the names apps register with, and spotting names made to look like a trusted app's.
//!
//! An app's name is whatever it sent, so a consent page shows it cleaned (`clean`) and warns when an app that isn't
//! verified is named like one that is ("Claude" that isn't from claude.ai), after folding letters that look alike
//! (`lookalike_of`).

use unicode_normalization::UnicodeNormalization;

/// The longest name kept, in characters.
pub const MAX_CHARS: usize = 100;

/// Letters from other scripts that look like Latin ones, and characters that pass for Latin letters (the Unicode TR39
/// confusables that matter for app names). NFKC already folds fullwidth and mathematical letters.
const CONFUSABLES: [(char, char); 51] = [
    ('а', 'a'),
    ('в', 'b'),
    ('е', 'e'),
    ('к', 'k'),
    ('м', 'm'),
    ('н', 'h'),
    ('о', 'o'),
    ('р', 'p'),
    ('с', 'c'),
    ('т', 't'),
    ('у', 'y'),
    ('х', 'x'),
    ('ѕ', 's'),
    ('і', 'i'),
    ('ј', 'j'),
    ('ԁ', 'd'),
    ('ӏ', 'l'),
    ('ԛ', 'q'),
    ('ԝ', 'w'),
    ('А', 'a'),
    ('В', 'b'),
    ('Е', 'e'),
    ('К', 'k'),
    ('М', 'm'),
    ('Н', 'h'),
    ('О', 'o'),
    ('Р', 'p'),
    ('С', 'c'),
    ('Т', 't'),
    ('Х', 'x'),
    ('У', 'y'),
    ('І', 'l'),
    ('Ј', 'j'),
    ('Ѕ', 's'),
    ('Ӏ', 'l'),
    ('α', 'a'),
    ('ο', 'o'),
    ('ρ', 'p'),
    ('ν', 'v'),
    ('κ', 'k'),
    ('ι', 'i'),
    ('υ', 'u'),
    ('Α', 'a'),
    ('Β', 'b'),
    ('Ε', 'e'),
    ('Ο', 'o'),
    ('Ρ', 'p'),
    ('Τ', 't'),
    ('Χ', 'x'),
    ('1', 'l'),
    ('|', 'l'),
];

/// The name as it should be stored and shown: control and format characters (right-to-left overrides, which can make
/// "edualC" display as "Claude", zero-width spaces) become spaces, runs of whitespace one space, cut to `MAX_CHARS`.
/// `None` when nothing is left.
#[must_use]
pub fn clean(name: &str) -> Option<String> {
    let spaced: String = name.chars().map(|c| if c.is_control() || is_format(c) { ' ' } else { c }).collect();
    let joined = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    let cut: String = joined.chars().take(MAX_CHARS).collect();
    let cut = cut.trim().to_string();
    (!cut.is_empty()).then_some(cut)
}

/// Unicode's format characters (category Cf) that matter here: bidi controls, zero-width characters, the BOM, the soft
/// hyphen and the invisible operators.
fn is_format(c: char) -> bool {
    matches!(c,
        '\u{AD}' | '\u{600}'..='\u{605}' | '\u{61C}' | '\u{6DD}' | '\u{70F}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
        | '\u{E0001}' | '\u{E0020}'..='\u{E007F}')
}

/// "C L A U D E", "claude.ai", "Claude-Code" and "Сlaude" with a Cyrillic С all become "claude...".
fn normalize(name: &str) -> String {
    name.nfkc()
        .map(|c| CONFUSABLES.iter().find(|(k, _)| *k == c).map_or(c, |(_, v)| *v))
        .flat_map(char::to_lowercase)
        // "I" lowercases to "i", but a capital I passes for an l: "CIaude".
        .filter(char::is_ascii_alphanumeric)
        .map(|c| if c == '0' { 'o' } else { c })
        .collect()
}

/// The protected name that `name` looks like ("Claude Code" for "claude-code helper"), checking a capital I as an l
/// too. The longest match wins, so "Claude Code" beats "Claude".
#[must_use]
pub fn lookalike_of<'a>(name: &str, protected: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let forms = [normalize(name), normalize(&name.replace('I', "l"))];
    protected
        .into_iter()
        .filter(|known| {
            let k = normalize(known);
            !k.is_empty() && forms.iter().any(|f| !f.is_empty() && f.contains(&k))
        })
        .max_by_key(|known| normalize(known).len())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROTECTED: [&str; 8] =
        ["Claude", "Claude Code", "ChatGPT", "Codex", "Visual Studio Code", "OpenAI", "Anthropic", "Acme"];

    #[test]
    fn names_lose_invisible_characters_and_are_cut() {
        assert_eq!(clean("  My\u{0} app\n ").as_deref(), Some("My app"));
        assert_eq!(clean("edual\u{202E}C").as_deref(), Some("edual C"));
        assert_eq!(clean("a\u{200B}\u{FEFF}b").as_deref(), Some("a b"));
        assert_eq!(clean("\u{200B} \t"), None);
        assert_eq!(clean(&"x".repeat(500)).unwrap().chars().count(), MAX_CHARS);
    }

    #[test]
    fn lookalikes_of_protected_names_are_caught() {
        for (name, known) in [
            ("Claude", "Claude"),
            ("claude-code helper", "Claude Code"),
            ("C L A U D E", "Claude"),
            ("Сlaude", "Claude"),
            ("CIaude", "Claude"),
            ("C1aude", "Claude"),
            ("Ｃｌａｕｄｅ", "Claude"),
            ("chatgpt.com", "ChatGPT"),
            ("C0dex", "Codex"),
            ("Codex CLI", "Codex"),
            ("Сodex", "Codex"),
            ("OpenAI Codex", "OpenAI"),
            ("Visual Studio Code Insiders", "Visual Studio Code"),
            ("Acme Official", "Acme"),
        ] {
            assert_eq!(lookalike_of(name, PROTECTED), Some(known), "{name}");
        }
        for name in ["Cursor", "Zed", "My research agent", ""] {
            assert_eq!(lookalike_of(name, PROTECTED), None, "{name}");
        }
    }
}
