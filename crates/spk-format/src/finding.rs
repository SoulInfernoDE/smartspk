use serde::Serialize;

/// How serious a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth knowing, nothing to fix.
    Info,
    /// Probably a mistake.
    Warning,
    /// The package is broken, ambiguous or cannot be installed. Servers must
    /// not offer it.
    Error,
}

/// One result of reading or linting an SPK. `code` is stable and can be used
/// as a key for translated texts; `args` fill their placeholders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub code: &'static str,
    pub severity: Severity,
    pub args: Vec<(&'static str, String)>,
}

impl Finding {
    pub(crate) fn new(
        code: &'static str,
        severity: Severity,
        args: &[(&'static str, &str)],
    ) -> Self {
        Self {
            code,
            severity,
            args: args
                .iter()
                .map(|(name, value)| (*name, printable(value)))
                .collect(),
        }
    }

    pub(crate) fn error(code: &'static str, args: &[(&'static str, &str)]) -> Self {
        Self::new(code, Severity::Error, args)
    }

    pub(crate) fn warning(code: &'static str, args: &[(&'static str, &str)]) -> Self {
        Self::new(code, Severity::Warning, args)
    }

    pub(crate) fn info(code: &'static str, args: &[(&'static str, &str)]) -> Self {
        Self::new(code, Severity::Info, args)
    }
}

/// Shortens a value from a package and escapes everything that could disturb a
/// terminal or a log or hide text from a reader (control characters,
/// bidirectional overrides, invisible characters).
pub fn printable(value: &str) -> String {
    const MAX: usize = 120;
    let mut out = String::new();
    for (count, c) in value.chars().enumerate() {
        if count >= MAX {
            out.push('…');
            break;
        }
        let hidden = c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}');
        if hidden {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_from_packages_cannot_disturb_a_terminal() {
        assert_eq!(printable("a\x1b[31mb"), "a\\u{1b}[31mb");
        assert_eq!(printable("x\u{202e}y"), "x\\u{202e}y");
        assert_eq!(printable(&"ä".repeat(500)).chars().count(), 121);
    }
}
