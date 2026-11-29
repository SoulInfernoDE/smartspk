//! Runs every case in `corpus/`. The files are independent of this program, so
//! other readers can be checked against the same cases (`cargo xtask corpus`
//! writes them as SPK files).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    unreachable_pub
)]

mod case;

use case::{cases, spk};
use spk_format::{Limits, lint, read};

#[test]
fn every_corpus_case_gives_exactly_the_expected_findings() {
    let mut failures = Vec::new();
    let cases = cases();
    assert!(cases.len() > 60);
    for (name, case) in &cases {
        let data = spk(case);
        let (fatal, mut codes) = match read(&data[..], &Limits::default()) {
            Ok(spk) => (None, lint(&spk).iter().map(|f| f.code).collect::<Vec<_>>()),
            Err(error) => (Some(error.code()), Vec::new()),
        };
        let mut expected: Vec<&str> = case.findings.iter().map(String::as_str).collect();
        expected.sort_unstable();
        codes.sort_unstable();
        if fatal != case.fatal.as_deref() || codes != expected {
            failures.push(format!(
                "{name}: expected {:?} {expected:?}, got {fatal:?} {codes:?}",
                case.fatal
            ));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn every_finding_code_has_a_corpus_case() {
    let cases = cases();
    for code in spk_format::CODES {
        // Needs an oversized file or invalid UTF-8; covered by unit tests.
        if [
            "license-too-large",
            "info-encoding",
            "info-escape",
            "info-unquoted",
        ]
        .contains(code)
        {
            continue;
        }
        assert!(
            cases
                .iter()
                .any(|(_, c)| c.findings.iter().any(|f| f == code)),
            "{code}"
        );
    }
}

/// For everything the strict reader accepts without an error, a common tar
/// library must see the same files with the same content.
#[test]
fn accepted_packages_look_the_same_to_a_common_tar_library() {
    use std::io::Read as _;
    let mut compared = 0;
    for (name, case) in cases() {
        let data = spk(&case);
        let Ok(spk) = read(&data[..], &Limits::default()) else {
            continue;
        };
        if lint(&spk)
            .iter()
            .any(|f| f.severity == spk_format::Severity::Error)
        {
            continue;
        }
        let mut archive = tar::Archive::new(&data[..]);
        let mut theirs = Vec::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let path = entry.path().unwrap().to_string_lossy().into_owned();
            let path = path.trim_start_matches("./").to_owned();
            let size = entry.size();
            if path == "INFO" {
                let mut text = String::new();
                entry.read_to_string(&mut text).unwrap();
                assert!(
                    text.contains(&format!("package=\"{}\"", spk.package())),
                    "{name}"
                );
            }
            theirs.push((path, size));
        }
        let ours: Vec<_> = spk
            .entries
            .iter()
            .filter(|e| e.kind == spk_format::EntryKind::File)
            .map(|e| (e.path.clone(), e.size))
            .collect();
        assert_eq!(ours, theirs, "{name}");
        compared += 1;
    }
    assert!(compared > 15, "only {compared} packages compared");
}

/// Findings can be stored and read back without losing anything.
#[test]
fn every_finding_can_be_restored() {
    for (name, case) in &cases() {
        let data = spk(case);
        let spk = match read(&data[..], &Limits::default()) {
            Ok(spk) => spk,
            Err(error) => {
                assert!(spk_format::ArchiveError::CODES.contains(&error.code()));
                continue;
            }
        };
        for finding in lint(&spk) {
            let args = finding.args.iter().map(|(n, v)| (*n, v.as_str()));
            let restored = spk_format::Finding::restore(finding.code, finding.severity, args);
            assert_eq!(restored.as_ref(), Some(&finding), "{name}");
        }
    }
    let severity = spk_format::Severity::Error;
    assert!(spk_format::Finding::restore("unknown", severity, []).is_none());
    let args = [("unknown", "x")];
    assert!(spk_format::Finding::restore("duplicate-key", severity, args).is_none());
}
