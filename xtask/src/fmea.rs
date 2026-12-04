//! Checks `docs/fmea.toml` and writes the pages made from it.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fmea {
    area: Vec<Area>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Area {
    en: String,
    de: String,
    row: Vec<Row>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    id: String,
    since: String,
    severity: u32,
    before: Rating,
    after: Rating,
    tests: Vec<String>,
    en: Text,
    de: Text,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rating {
    occurrence: u32,
    detection: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    failure: String,
    effect: String,
    cause: String,
    measure: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Priority {
    High,
    Medium,
    Low,
}

impl Row {
    fn number(&self, rating: &Rating) -> u32 {
        self.severity
            .saturating_mul(rating.occurrence)
            .saturating_mul(rating.detection)
    }

    /// Severity counts more than the product.
    fn priority(&self, rating: &Rating) -> Priority {
        let serious = self.severity >= 9 && (rating.occurrence >= 3 || rating.detection >= 5);
        match self.number(rating) {
            n if serious || n >= 125 => Priority::High,
            n if n >= 60 => Priority::Medium,
            _ => Priority::Low,
        }
    }
}

pub(crate) fn check(root: &Path, write: bool) -> Result<String, String> {
    let read =
        |path: &str| std::fs::read_to_string(root.join(path)).map_err(|e| format!("{path}: {e}"));
    let fmea: Fmea = toml::from_str(&read("docs/fmea.toml")?).map_err(|e| e.to_string())?;
    let version = current_version(&read("Cargo.toml")?)?;
    let workflows = workflows(root)?;
    let mut problems = Vec::new();
    let mut ids = BTreeSet::new();
    let mut due = 0usize;
    for row in fmea.area.iter().flat_map(|a| &a.row) {
        let id = &row.id;
        if !ids.insert(id.clone()) {
            problems.push(format!("{id}: used twice"));
        }
        let numbers = [
            row.severity,
            row.before.occurrence,
            row.before.detection,
            row.after.occurrence,
            row.after.detection,
        ];
        if numbers.iter().any(|n| !(1..=10).contains(n)) {
            problems.push(format!("{id}: ratings go from 1 to 10"));
        }
        if row.after.occurrence > row.before.occurrence
            || row.after.detection > row.before.detection
        {
            problems.push(format!("{id}: the measure makes it worse"));
        }
        if row.priority(&row.after) == Priority::High {
            problems.push(format!("{id}: priority is still high after the measure"));
        }
        for text in [&row.en, &row.de] {
            if [&text.failure, &text.effect, &text.cause, &text.measure]
                .iter()
                .any(|t| t.is_empty() || t.contains('|'))
            {
                problems.push(format!("{id}: empty text or text with |"));
            }
        }
        let is_due = parse(&row.since)? <= version;
        if is_due {
            due = due.saturating_add(1);
            if row.tests.is_empty() {
                problems.push(format!("{id}: due since {}, but without a test", row.since));
            }
            if row.severity >= 9
                && row.tests.iter().all(|t| t.starts_with("ci:"))
                && !id.starts_with('L')
            {
                problems.push(format!(
                    "{id}: severity 9 or more needs a test in the test suite"
                ));
            }
        }
        for test in &row.tests {
            if let Err(problem) = exists(root, &workflows, test) {
                problems.push(format!("{id}: {problem}"));
            }
        }
    }
    for (file, page) in [
        ("docs/en/fmea.md", page(&fmea, true)),
        ("docs/de/fmea.md", page(&fmea, false)),
    ] {
        if write {
            std::fs::write(root.join(file), page).map_err(|e| format!("{file}: {e}"))?;
        } else if read(file)? != page {
            problems.push(format!(
                "{file} is out of date, run `cargo xtask fmea --write`"
            ));
        }
    }
    if problems.is_empty() {
        Ok(format!(
            "FMEA: {} rows, {due} of them due, no problems.",
            ids.len()
        ))
    } else {
        Err(problems.join("\n"))
    }
}

fn current_version(manifest: &str) -> Result<Vec<u32>, String> {
    manifest
        .lines()
        .find_map(|line| line.strip_prefix("version = \""))
        .and_then(|rest| rest.split('"').next())
        .ok_or_else(|| "no version in Cargo.toml".to_owned())
        .and_then(parse)
}

/// The numbers of a version; a pre-release counts as its release.
fn parse(version: &str) -> Result<Vec<u32>, String> {
    version
        .split('-')
        .next()
        .unwrap_or_default()
        .split('.')
        .map(|part| part.parse().map_err(|_| format!("bad version {version}")))
        .collect()
}

fn workflows(root: &Path) -> Result<String, String> {
    let mut all = String::new();
    let dir = root.join(".github/workflows");
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        all.push_str(&std::fs::read_to_string(path).map_err(|e| e.to_string())?);
    }
    Ok(all)
}

/// A test must be a function with `#[test]` in front that is not ignored.
fn exists(root: &Path, workflows: &str, test: &str) -> Result<(), String> {
    if let Some(text) = test.strip_prefix("ci:") {
        return if workflows.contains(text) {
            Ok(())
        } else {
            Err(format!("no workflow contains \"{text}\""))
        };
    }
    let (file, name) = test
        .split_once("::")
        .ok_or_else(|| format!("\"{test}\" names no test"))?;
    let source = std::fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))?;
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let starts = [format!("fn {name}("), format!("async fn {name}(")];
    let at = lines
        .iter()
        .position(|line| starts.iter().any(|s| line.starts_with(s.as_str())))
        .ok_or_else(|| format!("{file} has no test {name}"))?;
    let attributes: Vec<&str> = lines
        .iter()
        .take(at)
        .rev()
        .take_while(|line| line.starts_with("#["))
        .copied()
        .collect();
    if attributes.iter().any(|a| a.starts_with("#[ignore")) {
        return Err(format!("{name} is ignored"));
    }
    if attributes
        .iter()
        .any(|a| *a == "#[test]" || a.starts_with("#[tokio::test"))
    {
        Ok(())
    } else {
        Err(format!("{name} is not a test"))
    }
}

fn page(fmea: &Fmea, english: bool) -> String {
    let pick = |en: &'static str, de: &'static str| if english { en } else { de };
    let rows = || fmea.area.iter().flat_map(|a| &a.row);
    let count = |priority: Priority, after: bool| {
        rows()
            .filter(|r| r.priority(if after { &r.after } else { &r.before }) == priority)
            .count()
    };
    let name = |priority: Priority| match priority {
        Priority::High => pick("high", "hoch"),
        Priority::Medium => pick("medium", "mittel"),
        Priority::Low => pick("low", "niedrig"),
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "<!-- {} -->\n\n# FMEA\n\n{}\n\n{}\n\n{}\n\n{}\n",
        pick(
            "Generated from docs/fmea.toml by `cargo xtask fmea --write`.",
            "Aus docs/fmea.toml erzeugt mit `cargo xtask fmea --write`."
        ),
        pick("[Deutsch](../de/fmea.md)", "[English](../en/fmea.md)"),
        pick(
            "Failure mode and effects analysis of Smart NAS Depot, following the seven steps of the AIAG/VDA method. It covers **failures**; **attacks** are covered by the [threat model](threat-model.md). S = severity, O = occurrence, D = detection (10 = not noticed before the damage), RPN = S × O × D.",
            "Fehlermöglichkeits- und Einflussanalyse von Smart NAS Depot nach den sieben Schritten der AIAG/VDA-Methode. Sie behandelt **Fehler**; **Angriffe** behandelt das [Bedrohungsmodell](threat-model.md). S = Schwere, A = Auftreten, E = Entdeckung (10 = fällt vor dem Schaden nicht auf), RPZ = S × A × E."
        ),
        pick(
            "Priority is *high* if S ≥ 9 and (O ≥ 3 or D ≥ 5), or if RPN ≥ 125; *medium* from RPN 60; otherwise *low*. This is a rule of its own, not the handbook's table of action priorities. The first rating is for a plain implementation, the second one with the measure. \"Since\" is the version that has to contain measure and tests; `cargo xtask fmea` fails if a due test is missing, skipped, or a priority stays high.",
            "Priorität ist *hoch*, wenn S ≥ 9 und (A ≥ 3 oder E ≥ 5), oder wenn RPZ ≥ 125; *mittel* ab RPZ 60; sonst *niedrig*. Das ist eine eigene Regel, nicht die Tabelle der Aufgabenpriorität aus dem Handbuch. Die erste Bewertung gilt für eine einfache Umsetzung, die zweite mit der Maßnahme. „Ab“ ist die Version, die Maßnahme und Tests enthalten muss; `cargo xtask fmea` schlägt fehl, wenn ein fälliger Test fehlt, übersprungen wird oder eine Priorität hoch bleibt."
        ),
        pick(
            "**All ratings are estimates.** They order the work and prove nothing. They are reviewed before every minor version and after every incident.",
            "**Alle Bewertungen sind Schätzungen.** Sie ordnen die Arbeit und beweisen nichts. Sie werden vor jeder Minor-Version und nach jedem Vorfall überprüft."
        ),
    );
    let _ = writeln!(
        out,
        "{}: {} / {} / {}. {}: {} / {} / {}.",
        pick(
            "Without measures high / medium / low",
            "Ohne Maßnahmen hoch / mittel / niedrig"
        ),
        count(Priority::High, false),
        count(Priority::Medium, false),
        count(Priority::Low, false),
        pick("With measures", "Mit Maßnahmen"),
        count(Priority::High, true),
        count(Priority::Medium, true),
        count(Priority::Low, true),
    );
    for area in &fmea.area {
        let _ = writeln!(
            out,
            "\n## {}\n\n{}\n|---|---|---|---|---|---|---|---|---|---|---|",
            if english { &area.en } else { &area.de },
            pick(
                "| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |",
                "| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |"
            )
        );
        for row in &area.row {
            let text = if english { &row.en } else { &row.de };
            let tests: Vec<String> = row
                .tests
                .iter()
                .map(|t| format!("`{}`", t.rsplit("::").next().unwrap_or(t)))
                .collect();
            let tests = if tests.is_empty() {
                "–".to_owned()
            } else {
                tests.join(", ")
            };
            let _ = writeln!(
                out,
                "| {} | {} → {} | {} | {} | {}·{} | **{}** {} | {} | {} | {} | {}·{} | **{}** {} |",
                row.id,
                text.failure,
                text.effect,
                text.cause,
                row.severity,
                row.before.occurrence,
                row.before.detection,
                row.number(&row.before),
                name(row.priority(&row.before)),
                text.measure,
                tests,
                row.since,
                row.after.occurrence,
                row.after.detection,
                row.number(&row.after),
                name(row.priority(&row.after)),
            );
        }
    }
    out
}
