use serde::{Deserialize, Serialize};

/// How serious a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

/// Names of all arguments a finding can have.
const ARGS: &[&str] = &[
    "actual", "expected", "key", "limit", "line", "path", "stated", "value",
];

impl Finding {
    /// Rebuilds a finding that was stored somewhere. `None` if it is none of
    /// this library, for example of another version.
    pub fn restore<'a>(
        code: &str,
        severity: Severity,
        args: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Option<Self> {
        let code = crate::lint::CODES.iter().find(|known| **known == code)?;
        let args = args
            .into_iter()
            .map(|(name, value)| {
                let name = ARGS.iter().find(|known| **known == name)?;
                Some((*name, value.to_owned()))
            })
            .collect::<Option<_>>()?;
        Some(Self {
            code,
            severity,
            args,
        })
    }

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
    escape(value, MAX)
}

/// Like [`printable`], but hardly shortened: for paths, which are useless if
/// their end is missing.
pub fn printable_path(path: &std::path::Path) -> String {
    const MAX: usize = 4096;
    escape(&path.display().to_string(), MAX)
}

/// Like [`printable`], with a limit of one's own: for texts people want to read.
pub fn printable_to(value: &str, most: usize) -> String {
    escape(value, most)
}

fn escape(value: &str, max: usize) -> String {
    let mut out = String::new();
    for (count, c) in value.chars().enumerate() {
        if count >= max {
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
        let path = "/x/".repeat(100) + "\x1b\u{202e}";
        let shown = printable_path(path.as_ref());
        assert!(shown.ends_with("/x/\\u{1b}\\u{202e}"), "{shown}");
    }
}
