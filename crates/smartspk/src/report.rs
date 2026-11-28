//! Output of `lint` and `inspect`.

use std::io::Write;
use std::path::Path;

use serde_json::{Value, json};
use spk_format::{Finding, Severity, printable};

use crate::catalog::{Package, Reason};
use crate::{i18n, t};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    /// Annotations GitHub and Forgejo Actions show next to the run.
    Github,
}

impl Format {
    pub fn parse(name: &str) -> Self {
        match name {
            "json" => Self::Json,
            "github" => Self::Github,
            _ => Self::Text,
        }
    }
}

/// Result of linting one file.
#[derive(Debug)]
pub struct Checked {
    pub file: String,
    pub result: Result<Package, Reason>,
}

impl Checked {
    pub fn new(path: &Path, result: Result<Package, Reason>) -> Self {
        Self {
            file: printable(&path.display().to_string()),
            result,
        }
    }

    /// Severity, code, text and help of everything there is to say.
    pub fn lines(&self, language: &str) -> Vec<(Severity, String, String, String)> {
        match &self.result {
            Ok(package) => package
                .findings
                .iter()
                .map(|f: &Finding| {
                    (
                        f.severity,
                        f.code.to_owned(),
                        i18n::finding(language, f),
                        i18n::finding_help(language, f.code),
                    )
                })
                .collect(),
            Err(Reason::Archive(code)) => vec![(
                Severity::Error,
                (*code).to_owned(),
                i18n::tr_in(language, &format!("archive-{code}"), &[]),
                String::new(),
            )],
            Err(Reason::Unreadable(message)) => vec![(
                Severity::Error,
                "unreadable".to_owned(),
                message.clone(),
                String::new(),
            )],
            Err(Reason::Findings(_) | Reason::Conflict(_)) => Vec::new(),
        }
    }
}

pub fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "info",
    }
}

/// Number of errors and warnings.
pub fn count(checked: &[Checked]) -> (usize, usize) {
    let mut errors = 0usize;
    let mut warnings = 0usize;
    for (severity, ..) in checked.iter().flat_map(|c| c.lines("en")) {
        match severity {
            Severity::Error => errors = errors.saturating_add(1),
            Severity::Warning => warnings = warnings.saturating_add(1),
            Severity::Info => {}
        }
    }
    (errors, warnings)
}

/// Writes the results of `lint`.
pub fn write(out: &mut dyn Write, checked: &[Checked], format: Format) -> std::io::Result<()> {
    let language = i18n::language();
    match format {
        Format::Json => {
            let files: Vec<Value> = checked.iter().map(|c| to_json(c, language)).collect();
            writeln!(out, "{}", json!({ "files": files }))
        }
        Format::Github => {
            for c in checked {
                for (severity, code, text, help) in c.lines(language) {
                    let kind = match severity {
                        Severity::Error => "error",
                        Severity::Warning => "warning",
                        Severity::Info => "notice",
                    };
                    writeln!(
                        out,
                        "::{kind} file={},title={}::{}",
                        property(&c.file),
                        property(&code),
                        data(format!("{text} {help}").trim())
                    )?;
                }
            }
            Ok(())
        }
        Format::Text => {
            for c in checked {
                let lines = c.lines(language);
                if lines.is_empty() {
                    writeln!(out, "{}", t!("lint-sum-ok", file = c.file))?;
                    continue;
                }
                writeln!(out, "{}", c.file)?;
                for (severity, code, text, help) in lines {
                    let kind = t!(&format!("severity-{}", severity_name(severity)));
                    writeln!(out, "  {kind} [{code}] {text}")?;
                    if !help.is_empty() && severity != Severity::Info {
                        writeln!(out, "      {help}")?;
                    }
                }
            }
            let (errors, warnings) = count(checked);
            writeln!(
                out,
                "{}",
                t!(
                    "report-total",
                    errors = errors,
                    warnings = warnings,
                    files = checked.len()
                )
            )
        }
    }
}

/// Escapes for workflow commands, so that a package cannot inject any.
fn data(text: &str) -> String {
    text.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn property(text: &str) -> String {
    data(text).replace(':', "%3A").replace(',', "%2C")
}

/// One file with its findings.
pub fn to_json(checked: &Checked, language: &str) -> Value {
    let findings: Vec<Value> = checked
        .lines(language)
        .into_iter()
        .map(|(severity, code, text, help)| {
            json!({
                "severity": severity_name(severity),
                "code": code,
                "text": text,
                "help": help,
            })
        })
        .collect();
    let mut value = json!({ "file": checked.file, "findings": findings });
    if let (Ok(package), Some(object)) = (&checked.result, value.as_object_mut()) {
        object.insert("package".into(), describe(package));
    }
    value
}

/// Everything worth knowing about a package. All texts are made harmless.
pub fn describe(package: &Package) -> Value {
    let spk = &package.spk;
    let info: serde_json::Map<String, Value> = spk
        .info
        .iter()
        .take(300)
        .map(|(key, value)| (printable(key), Value::String(printable(value))))
        .collect();
    let files: Vec<Value> = spk
        .entries
        .iter()
        .take(200)
        .map(|e| json!({ "path": printable(&e.path), "size": e.size, "mode": format!("{:04o}", e.mode) }))
        .collect();
    let archs: Vec<String> = spk.archs().iter().map(|a| printable(a)).collect();
    json!({
        "name": printable(spk.package()),
        "version": printable(spk.version()),
        "archs": archs,
        "size": spk.size,
        "md5": spk.md5,
        "sha256": spk.sha256,
        "payload_md5": spk.payload_md5,
        "file_count": spk.entries.len(),
        "info": info,
        "files": files,
    })
}

/// Writes the result of `inspect` as text.
pub fn write_inspect(out: &mut dyn Write, package: &Package) -> std::io::Result<()> {
    let spk = &package.spk;
    let show = |key: &str| printable(spk.info.get(key).unwrap_or("-"));
    let dsm = match spk.info.get("os_max_ver") {
        Some(max) => format!("{} … {}", show("os_min_ver"), printable(max)),
        None => format!("≥ {}", show("os_min_ver")),
    };
    for (label, value) in [
        (t!("inspect-package"), printable(spk.package())),
        (t!("inspect-version"), printable(spk.version())),
        (t!("inspect-arch"), printable(&spk.archs().join(" "))),
        (t!("inspect-dsm"), dsm),
        (t!("inspect-size"), spk.size.to_string()),
        ("MD5".to_owned(), spk.md5.clone()),
        ("SHA-256".to_owned(), spk.sha256.clone()),
    ] {
        writeln!(out, "{label}: {value}")?;
    }
    writeln!(out, "\nINFO:")?;
    for (key, value) in spk.info.iter() {
        writeln!(out, "  {}: {}", printable(key), printable(value))?;
    }
    writeln!(out, "\n{}:", t!("inspect-files"))?;
    for entry in &spk.entries {
        writeln!(
            out,
            "  {:04o} {:>12} {}",
            entry.mode,
            entry.size,
            printable(&entry.path)
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_package_cannot_inject_workflow_commands() {
        let checked = Checked {
            file: "a,b:c\n::error::x.spk".into(),
            result: Err(Reason::Unreadable("x\n::set-env name=A::b\r100%".into())),
        };
        let mut out = Vec::new();
        write(&mut out, &[checked], Format::Github).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("100%25"));
        assert!(text.starts_with("::error file=a%2Cb%3Ac%0A%3A%3Aerror%3A%3Ax.spk,title="));
    }
}
