//! Cleaning of text that comes from outside the process before the TUI stores
//! or draws it.
//!
//! ratatui draws a `Span`'s characters into cells as-is and the crossterm
//! backend prints them raw, so a control character in a finding, a log line or
//! job output reaches the operator's terminal and is executed there (OSC 52
//! clipboard writes, cursor moves that hide other text). Everything external is
//! passed through [`sanitize`] once, where it enters TUI state, so render code
//! only ever sees clean text.

use crate::core::{Finding, strip_ansi};

/// Strip ANSI escape sequences, turn tabs into a space, and replace every other
/// control character (C0, DEL, C1) with U+FFFD so it is visible but inert.
pub fn sanitize(s: &str) -> String {
    let stripped = strip_ansi(s);
    if !stripped.chars().any(char::is_control) {
        return stripped;
    }
    stripped
        .chars()
        .map(|c| match c {
            '\t' => ' ',
            c if c.is_control() => char::REPLACEMENT_CHARACTER,
            c => c,
        })
        .collect()
}

/// Sanitize every free-text field of a finding in place.
///
/// `path` is left untouched because actions use it to name the real file;
/// render code shows it through [`sanitize`] instead.
pub fn sanitize_finding(f: &mut Finding) {
    f.summary = sanitize(&f.summary);
    f.detail = sanitize(&f.detail);
    f.recommendation = sanitize(&f.recommendation);
    for (_, v) in &mut f.context {
        *v = sanitize(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_osc52_and_csi() {
        let evil = "job # \x1b]52;c;ZWNobyBwd24=\x07tail \x1b[2J\x1b[Hend";
        assert_eq!(sanitize(evil), "job # tail end");
    }

    #[test]
    fn replaces_bare_controls_and_c1() {
        assert_eq!(
            sanitize("a\rb\x08c\u{9b}31md"),
            "a\u{fffd}b\u{fffd}c\u{fffd}31md"
        );
        assert_eq!(sanitize("a\tb\nc"), "a b\u{fffd}c");
    }

    #[test]
    fn leaves_clean_text_alone() {
        assert_eq!(
            sanitize("sshd[812]: Failed password ✓ €"),
            "sshd[812]: Failed password ✓ €"
        );
    }
}
