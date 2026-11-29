//! The `INFO` file: `key="value"` lines.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::finding::Finding;

/// Fields of an `INFO` file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Info {
    fields: BTreeMap<String, String>,
}

impl Info {
    /// Parses an `INFO` file. Lines that programs could understand differently
    /// are reported; for a duplicate key the first value is kept.
    pub fn parse(bytes: &[u8], findings: &mut Vec<Finding>) -> Self {
        let mut info = Self::default();
        let text = if let Ok(text) = std::str::from_utf8(bytes) {
            std::borrow::Cow::Borrowed(text)
        } else {
            findings.push(Finding::error("info-encoding", &[]));
            String::from_utf8_lossy(bytes)
        };
        if text.contains('\r') {
            findings.push(Finding::error("info-line-ending", &[]));
        }
        for (index, line) in text.split('\n').enumerate() {
            let number = index.saturating_add(1).to_string();
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            if line.chars().any(char::is_control) {
                findings.push(Finding::error("info-control-char", &[("line", &number)]));
                continue;
            }
            let Some((key, raw)) = line.split_once('=') else {
                findings.push(Finding::error("info-line", &[("line", &number)]));
                continue;
            };
            if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                findings.push(Finding::error("info-line", &[("line", &number)]));
                continue;
            }
            let Some(value) = unquote(raw.trim_end(), key, findings) else {
                findings.push(Finding::error("info-quoting", &[("key", key)]));
                continue;
            };
            if info.fields.contains_key(key) {
                findings.push(Finding::error("duplicate-key", &[("key", key)]));
                continue;
            }
            info.fields.insert(key.to_owned(), value);
        }
        info
    }

    /// Value of `key`. Empty values count as absent.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Value of `key_<language>` (for example `description_ger`), else `key`.
    pub fn localized(&self, key: &str, language: &str) -> Option<&str> {
        self.get(&format!("{key}_{language}"))
            .or_else(|| self.get(key))
    }

    /// Value of a `yes`/`no` field.
    pub fn flag(&self, key: &str) -> Option<bool> {
        match self.get(key)?.to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" => Some(true),
            "no" | "false" | "0" => Some(false),
            _ => None,
        }
    }

    /// Words of a space-separated list such as `arch` or `model`.
    pub fn words(&self, key: &str) -> Vec<&str> {
        self.get(key)
            .map_or_default(|v| v.split_ascii_whitespace().collect())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// The value behind `=`. `None` if it is not clear where the value ends.
fn unquote(raw: &str, key: &str, findings: &mut Vec<Finding>) -> Option<String> {
    let Some(inner) = raw.strip_prefix('"') else {
        let plain = raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+/:".contains(c));
        if !plain {
            return None;
        }
        findings.push(Finding::warning("info-unquoted", &[("key", key)]));
        return Some(raw.to_owned());
    };
    let mut value = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                escaped @ ('"' | '\\' | '$' | '`') => value.push(escaped),
                other => {
                    // "\n" and the like: programs disagree about the meaning.
                    if !findings
                        .iter()
                        .any(|f| f.code == "info-escape" && f.args == [("key", key.to_owned())])
                    {
                        findings.push(Finding::warning("info-escape", &[("key", key)]));
                    }
                    value.push('\\');
                    value.push(other);
                }
            },
            '"' => return chars.as_str().is_empty().then_some(value),
            '`' | '$' => {
                if !findings
                    .iter()
                    .any(|f| f.code == "info-shell-char" && f.args == [("key", key.to_owned())])
                {
                    findings.push(Finding::warning("info-shell-char", &[("key", key)]));
                }
                value.push(c);
            }
            other => value.push(other),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> (Info, Vec<&'static str>) {
        let mut findings = Vec::new();
        let info = Info::parse(text.as_bytes(), &mut findings);
        (info, findings.iter().map(|f| f.code).collect())
    }

    #[test]
    fn reads_quotes_escapes_comments_and_empty_values() {
        let (info, codes) = parse(
            "package=\"demo\"\n# comment\n\ndescription=\"say \\\"hi\\\"\"\nreport_url=\"\"\n",
        );
        assert!(codes.is_empty(), "{codes:?}");
        assert_eq!(info.get("package"), Some("demo"));
        assert_eq!(info.get("description"), Some("say \"hi\""));
        assert_eq!(info.get("report_url"), None);
        assert_eq!(info.localized("description", "ger"), Some("say \"hi\""));
    }

    #[test]
    fn reports_everything_ambiguous() {
        assert_eq!(parse("a=\"1\"\na=\"2\"").1, ["duplicate-key"]);
        assert_eq!(parse("a=\"1\"\na=\"2\"").0.get("a"), Some("1"));
        assert_eq!(parse("a=\"1\"2").1, ["info-quoting"]);
        assert_eq!(parse("a=\"1").1, ["info-quoting"]);
        assert_eq!(parse("a='1'").1, ["info-quoting"]);
        assert_eq!(parse("a =\"1\"").1, ["info-line"]);
        assert_eq!(parse(" a=\"1\"").1, ["info-line"]);
        assert_eq!(parse("export a=\"1\"").1, ["info-line"]);
        assert_eq!(parse("nonsense").1, ["info-line"]);
        assert_eq!(parse("a=\"1\"\r\n").1, ["info-line-ending"]);
        assert_eq!(parse("a=\"1\u{7}\"").1, ["info-control-char"]);
        assert_eq!(parse("\u{feff}a=\"1\"").1, ["info-line"]);
        assert_eq!(parse("a=plain").1, ["info-unquoted"]);
        assert_eq!(parse("a=\"$(id)\"").1, ["info-shell-char"]);
        assert_eq!(parse("a=\"x\\ny\"").1, ["info-escape"]);
    }

    #[test]
    fn invalid_utf8_is_reported() {
        let mut findings = Vec::new();
        Info::parse(b"a=\"\xff\"", &mut findings);
        assert_eq!(findings[0].code, "info-encoding");
    }
}
