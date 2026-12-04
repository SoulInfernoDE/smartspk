//! The result of examining a package as bytes, for the way between processes
//! and for the database. What comes in is checked again: it may be old, damaged
//! or from a process that a package has taken over.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use spk_format::{ArchiveError, Entry, Finding, Icon, Info, Limits, Severity, Spk};
use std::path::Path;

use nasdepot_db::Stamp;

use crate::catalog::{Outcome, Package, Reason};

/// Nobody reads more than this. The rest would only cost memory.
const MAX_FINDINGS: usize = 200;

/// A record is never longer than this.
pub const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Record {
    Package(Box<PackageRecord>),
    Archive(String),
    Findings(Vec<FindingRecord>),
    Unreadable(String),
    Crashed,
}

/// What is needed to offer a package: not all entries, only those that decide
/// something.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageRecord {
    info: Info,
    entries: Vec<Entry>,
    size: u64,
    md5: String,
    sha256: String,
    payload_md5: Option<String>,
    icon: Option<String>,
    icon_256: Option<String>,
    findings: Vec<FindingRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingRecord {
    code: String,
    severity: Severity,
    args: Vec<(String, String)>,
}

impl FindingRecord {
    fn all(findings: &[Finding]) -> Vec<Self> {
        findings
            .iter()
            .take(MAX_FINDINGS)
            .map(|f| Self {
                code: f.code.to_owned(),
                severity: f.severity,
                args: f
                    .args
                    .iter()
                    .map(|(n, v)| ((*n).to_owned(), v.clone()))
                    .collect(),
            })
            .collect()
    }

    fn restore(records: Vec<Self>) -> Option<Vec<Finding>> {
        if records.len() > MAX_FINDINGS {
            return None;
        }
        records
            .into_iter()
            .map(|record| {
                let args = record.args.iter().map(|(n, v)| (n.as_str(), v.as_str()));
                Finding::restore(&record.code, record.severity, args)
            })
            .collect()
    }
}

/// The outcome as bytes.
pub fn encode(outcome: &Outcome) -> Vec<u8> {
    let record = match outcome {
        Outcome::Offered(package) => Record::Package(Box::new(package_record(package))),
        Outcome::Refused(Reason::Archive(code)) => Record::Archive((*code).to_owned()),
        Outcome::Refused(Reason::Findings(findings)) => {
            Record::Findings(FindingRecord::all(findings))
        }
        Outcome::Refused(Reason::Unreadable(message)) => Record::Unreadable(message.clone()),
        Outcome::Refused(_) => Record::Crashed,
    };
    serde_json::to_vec(&record).unwrap_or_default()
}

fn package_record(package: &Package) -> PackageRecord {
    let spk = &package.spk;
    let icon = |icon: &Option<Icon>| icon.as_ref().map(|i| STANDARD.encode(&i.data));
    PackageRecord {
        info: spk.info.clone(),
        entries: spk
            .entries
            .iter()
            .filter(|e| e.path == "LICENSE" || e.path.starts_with("WIZARD_UIFILES/"))
            .cloned()
            .collect(),
        size: spk.size,
        md5: spk.md5.clone(),
        sha256: spk.sha256.clone(),
        payload_md5: spk.payload_md5.clone(),
        icon: icon(&spk.icon),
        icon_256: icon(&spk.icon_256),
        findings: FindingRecord::all(&package.findings),
    }
}

fn is_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The icon, if there is one, or that there is something else.
fn icon(text: Option<String>) -> Result<Option<Icon>, ()> {
    let Some(text) = text else {
        return Ok(None);
    };
    let data = STANDARD.decode(text).map_err(|_| ())?;
    if data.len() as u64 > Limits::default().max_icon_bytes {
        return Err(());
    }
    Icon::parse(data).map(Some).ok_or(())
}

/// The outcome for the file `path`. `None` if the bytes make no sense for a
/// file with this stamp.
pub fn decode(bytes: &[u8], path: &Path, stamp: Stamp) -> Option<Outcome> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    Some(match serde_json::from_slice(bytes).ok()? {
        Record::Package(record) => Outcome::of(Ok(package(*record, path, stamp)?)),
        Record::Archive(code) => {
            let code = ArchiveError::CODES.iter().find(|known| **known == code)?;
            Outcome::Refused(Reason::Archive(code))
        }
        Record::Findings(findings) => {
            Outcome::Refused(Reason::Findings(FindingRecord::restore(findings)?))
        }
        Record::Unreadable(message) => Outcome::Refused(Reason::Unreadable(message)),
        Record::Crashed => Outcome::Refused(Reason::Crashed),
    })
}

fn package(record: PackageRecord, path: &Path, stamp: Stamp) -> Option<Package> {
    let sound = record.size == stamp.size
        && is_hex(&record.md5, 32)
        && is_hex(&record.sha256, 64)
        && record.payload_md5.as_ref().is_none_or(|m| is_hex(m, 32));
    if !sound {
        return None;
    }
    let spk = Spk {
        info: record.info,
        entries: record.entries,
        size: record.size,
        md5: record.md5,
        sha256: record.sha256,
        payload_md5: record.payload_md5,
        icon: icon(record.icon).ok()?,
        icon_256: icon(record.icon_256).ok()?,
        ..Spk::default()
    };
    if spk.package().is_empty() || spk.version().is_empty() {
        return None;
    }
    let findings = FindingRecord::restore(record.findings)?;
    Some(Package::new(path, stamp, spk, findings))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::read_package;
    use crate::catalog::tests::{info, write};
    use crate::config::LimitsConfig;
    use crate::feed;
    use spk_format::Device;

    fn outcome(text: &str) -> (Outcome, std::path::PathBuf, tempfile::TempDir, Stamp) {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "a.spk", text);
        let stamp = crate::catalog::stamp_of(&std::fs::metadata(&path).unwrap());
        let outcome = Outcome::of(read_package(&path, &LimitsConfig::default()));
        (outcome, path, dir, stamp)
    }

    #[test]
    fn what_devices_are_told_does_not_change_on_the_way() {
        let (before, path, _dir, stamp) = outcome(&info("demo", "1.0-1", "beta=\"yes\"\n"));
        let after = decode(&encode(&before), &path, stamp).unwrap();
        let (Outcome::Offered(a), Outcome::Offered(b)) = (before, after) else {
            unreachable!()
        };
        let device = Device {
            platform: "r1000".into(),
            major: 7,
            minor: 4,
            build: 90080,
            language: "ger".into(),
            unique: None,
            beta: true,
        };
        let answer =
            |p: &Package| feed::render(p, &device, "https://packages.example.com", "", (0, 0));
        assert_eq!(answer(&a), answer(&b));
        assert_eq!(a.spk.icon, b.spk.icon);
        assert!(b.spk.icon.is_some());
        assert_eq!((a.beta, &a.findings), (b.beta, &b.findings));
    }

    #[test]
    fn refusals_survive_the_way() {
        let (before, path, _dir, stamp) = outcome("package=\"demo\"\n");
        let after = decode(&encode(&before), &path, stamp).unwrap();
        let (Outcome::Refused(Reason::Findings(a)), Outcome::Refused(Reason::Findings(b))) =
            (before, after)
        else {
            unreachable!()
        };
        assert_eq!(a, b);
        for reason in [
            Reason::Archive("truncated"),
            Reason::Unreadable("x".into()),
            Reason::Crashed,
        ] {
            let bytes = encode(&Outcome::Refused(reason.clone()));
            let Some(Outcome::Refused(back)) = decode(&bytes, &path, stamp) else {
                unreachable!()
            };
            assert_eq!(format!("{back:?}"), format!("{reason:?}"));
        }
    }

    #[test]
    fn manipulated_records_are_refused() {
        let (good, path, _dir, stamp) = outcome(&info("demo", "1.0-1", ""));
        let text = String::from_utf8(encode(&good)).unwrap();
        let Outcome::Offered(package) = good else {
            unreachable!()
        };
        let size = format!("\"size\":{},\"md5\"", package.spk.size);
        for (what, with) in [
            (size.as_str(), "\"size\":1,\"md5\""),
            (package.spk.sha256.as_str(), "../../../../etc/passwd"),
            (package.spk.md5.as_str(), "X"),
            ("\"package\":\"demo\"", "\"package\":\"\""),
            ("\"info\":", "\"unknown\":1,\"info\":"),
            ("iVBORw0KGgo", "AAAAAAAAAAA"),
        ] {
            assert!(text.contains(what), "{what}");
            let changed = text.replacen(what, with, 1);
            assert!(decode(changed.as_bytes(), &path, stamp).is_none(), "{what}");
        }
        for bad in ["", "{}", "{\"archive\":\"unknown\"}", "[]"] {
            assert!(decode(bad.as_bytes(), &path, stamp).is_none(), "{bad}");
        }
        let other = Stamp {
            size: stamp.size + 1,
            ..stamp
        };
        assert!(decode(text.as_bytes(), &path, other).is_none());
        // A package with an error is refused, whatever the sender thinks of it.
        let error = "\"findings\":[{\"code\":\"duplicate-key\",\"severity\":\"error\",\"args\":[]}";
        let has_error = text
            .replacen("\"findings\":[]", &format!("{error}]"), 1)
            .replacen(
                "\"findings\":[{",
                &format!("{error},{{"),
                usize::from(!text.contains("\"findings\":[]")),
            );
        let outcome = decode(has_error.as_bytes(), &path, stamp);
        assert!(matches!(
            outcome,
            Some(Outcome::Refused(Reason::Findings(_)))
        ));
    }
}
