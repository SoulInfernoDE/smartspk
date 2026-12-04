//! Counts downloads: per day, package, version, platform and version of DSM. No
//! addresses, no names of keys, nothing a device could be recognized by. Numbers
//! are gathered in memory and written rarely, so that drives can sleep.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use nasdepot_db::Download;
use spk_format::Spk;

use crate::storage::now;
use crate::token::DAY;

/// More different things are not told apart between two writes.
const MAX: usize = 10_000;

pub const OTHER: &str = "other";

/// What DSM appends to the address of a download.
#[derive(Debug, Default, serde::Deserialize)]
pub struct Asked {
    unique: Option<String>,
    major: Option<String>,
    minor: Option<String>,
    mode: Option<String>,
}

/// Days since 1970.
pub fn today() -> i64 {
    now().div_euclid(DAY)
}

/// The platform of a device. Only names everybody knows: anything else could be
/// used to recognize somebody, or to fill the memory.
fn platform(asked: &Asked) -> &'static str {
    let unique = asked.unique.as_deref().unwrap_or_default();
    let name = unique.split('_').nth(1).unwrap_or_default();
    let mut known = spk_format::platforms();
    known.find(|known| *known == name).unwrap_or(OTHER)
}

fn dsm(asked: &Asked) -> String {
    let number = |text: &Option<String>, most: u8| {
        let text = text.as_deref().unwrap_or_default();
        text.parse::<u8>().ok().filter(|number| *number <= most)
    };
    match (number(&asked.major, 9), number(&asked.minor, 9)) {
        (Some(major), Some(minor)) => format!("{major}.{minor}"),
        _ => OTHER.to_owned(),
    }
}

fn kind(asked: &Asked) -> &'static str {
    match asked.mode.as_deref() {
        Some("install") => "install",
        Some("upgrade") => "upgrade",
        _ => OTHER,
    }
}

/// Whether numbers can be like this. Nothing else gets into the database.
pub fn sound(one: &Download) -> bool {
    let known = |name: &str| name == OTHER || spk_format::platforms().any(|known| known == name);
    let version = |text: &str| {
        let digits = text.split_once('.').map(|(a, b)| [a, b]);
        let digit = |part: &str| part.len() == 1 && part.bytes().all(|b| b.is_ascii_digit());
        text == OTHER || digits.is_some_and(|parts| parts.into_iter().all(digit))
    };
    let name = |text: &str| !text.is_empty() && text.len() <= 200;
    one.count > 0
        && one.count <= 1_000_000_000
        && (0..=today().saturating_add(1)).contains(&one.day)
        && name(&one.package)
        && name(&one.version)
        && known(&one.platform)
        && version(&one.dsm)
        && ["install", "upgrade", OTHER].contains(&one.kind.as_str())
}

type What = (i64, String, String, &'static str, String, &'static str);

#[derive(Debug, Default)]
pub struct Statistics {
    counts: Mutex<HashMap<What, u64>>,
}

impl Statistics {
    /// Counts a download that was delivered completely.
    pub fn add(&self, spk: &Spk, asked: &Asked) {
        self.add_at(today(), spk.package(), spk.version(), asked);
    }

    fn add_at(&self, day: i64, package: &str, version: &str, asked: &Asked) {
        let what = (
            day,
            package.to_owned(),
            version.to_owned(),
            platform(asked),
            dsm(asked),
            kind(asked),
        );
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if counts.len() < MAX || counts.contains_key(&what) {
            let count = counts.entry(what).or_insert(0);
            *count = count.saturating_add(1);
        }
    }

    /// Takes out everything that was counted.
    pub fn take(&self) -> Vec<Download> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = std::mem::take(&mut *counts).into_iter();
        let taken = taken.map(
            |((day, package, version, platform, dsm, kind), count)| Download {
                day,
                package,
                version,
                platform: platform.to_owned(),
                dsm,
                kind: kind.to_owned(),
                count,
            },
        );
        taken.collect()
    }

    /// Puts back what could not be written.
    pub fn put_back(&self, downloads: Vec<Download>) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        for one in downloads {
            let mut platforms = spk_format::platforms();
            let platform = platforms
                .find(|name| *name == one.platform)
                .unwrap_or(OTHER);
            let kind = match one.kind.as_str() {
                "install" => "install",
                "upgrade" => "upgrade",
                _ => OTHER,
            };
            let what = (one.day, one.package, one.version, platform, one.dsm, kind);
            // The bound holds here as well, or writing that fails again and again
            // would fill the memory.
            if counts.len() < MAX || counts.contains_key(&what) {
                let count = counts.entry(what).or_insert(0);
                *count = count.saturating_add(one.count);
            }
        }
    }
}

/// Downloads per package: all of them, and those of the last 90 days.
pub type Totals = HashMap<String, (u64, u64)>;

pub fn totals(downloads: &[Download]) -> Totals {
    let recent = today().saturating_sub(90);
    let mut totals = Totals::new();
    for one in downloads {
        let (all, new) = totals.entry(one.package.clone()).or_default();
        *all = all.saturating_add(one.count);
        if one.day >= recent {
            *new = new.saturating_add(one.count);
        }
    }
    totals
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(query: &str) -> Asked {
        serde_urlencoded::from_str(query).unwrap()
    }

    #[test]
    fn only_harmless_facts_are_counted() {
        let statistics = Statistics::default();
        let dsm = "unique=synology_kvmx64_virtualdsm&build=90080&major=7&minor=4&mode=install";
        statistics.add_at(20_000, "demo", "1.0-1", &asked(dsm));
        statistics.add_at(20_000, "demo", "1.0-1", &asked(dsm));
        // The model, the build and everything else that could single somebody out
        // is dropped, and invented names are not told apart.
        for strange in [
            "unique=synology_somebody_ds920&major=7&minor=4&mode=upgrade",
            "unique=anna&major=77&minor=4&mode=x&ip=192.0.2.1",
            "unique=_&major=-1&minor=&mode=",
            "",
        ] {
            statistics.add_at(20_000, "demo", "1.0-1", &asked(strange));
        }
        let mut all = statistics.take();
        all.sort_by_key(|one| (one.platform.clone(), one.dsm.clone()));
        let shown: Vec<_> = all
            .iter()
            .map(|one| format!("{} {} {} {}", one.platform, one.dsm, one.kind, one.count))
            .collect();
        let expected = [
            "kvmx64 7.4 install 2",
            "other 7.4 upgrade 1",
            "other other other 3",
        ];
        assert_eq!(shown, expected);
        let text = format!("{all:?}");
        for hidden in ["virtualdsm", "90080", "ds920", "anna", "192.0.2"] {
            assert!(!text.contains(hidden), "{hidden}");
        }
        assert!(all.iter().all(sound));
        assert_eq!(statistics.take(), []);
        // Nothing is lost if writing fails.
        statistics.put_back(all.clone());
        statistics.add_at(20_000, "demo", "1.0-1", &asked(dsm));
        let sum: u64 = statistics.take().iter().map(|one| one.count).sum();
        assert_eq!(sum, 7);
    }

    #[test]
    fn the_memory_for_numbers_is_bounded() {
        let statistics = Statistics::default();
        for number in 0..MAX + 100 {
            statistics.add_at(1, "demo", &format!("{number}"), &Asked::default());
        }
        statistics.add_at(1, "demo", "0", &Asked::default());
        let all = statistics.take();
        assert_eq!(all.len(), MAX);
        assert!(all.iter().any(|one| one.version == "0" && one.count == 2));
        // What could not be written comes back, but not on top of a full memory.
        statistics.add_at(1, "demo", "0", &Asked::default());
        for number in 0..100 {
            statistics.add_at(2, "demo", &format!("{number}"), &Asked::default());
        }
        statistics.put_back(all);
        // What is known already is still added to.
        let known = |count| Download {
            day: 2,
            package: "demo".into(),
            version: "0".into(),
            platform: OTHER.into(),
            dsm: OTHER.into(),
            kind: OTHER.into(),
            count,
        };
        statistics.put_back(vec![known(40)]);
        let all = statistics.take();
        assert_eq!(all.len(), MAX);
        assert!(all.contains(&known(41)));
        let sum: u64 = all.iter().map(|one| one.count).sum();
        assert!(all.iter().any(|one| one.day == 2 && one.count == 1));
        assert!(sum >= MAX as u64);
    }

    #[test]
    fn only_numbers_that_can_be_are_kept() {
        let good = Download {
            day: today(),
            package: "demo".into(),
            version: "1.0-1".into(),
            platform: "geminilake".into(),
            dsm: "7.2".into(),
            kind: "upgrade".into(),
            count: 1,
        };
        assert!(sound(&good));
        let changes: [&dyn Fn(&mut Download); 11] = [
            &|d| d.day = -1,
            &|d| d.day = today() + 2,
            &|d| d.package = String::new(),
            &|d| d.package = "x".repeat(201),
            &|d| d.version = String::new(),
            &|d| d.platform = "anna".into(),
            &|d| d.dsm = "7.2.1".into(),
            &|d| d.dsm = "192.0".into(),
            &|d| d.kind = "x".into(),
            &|d| d.count = 0,
            &|d| d.count = u64::MAX,
        ];
        for (number, change) in changes.iter().enumerate() {
            let mut bad = good.clone();
            change(&mut bad);
            assert!(!sound(&bad), "{number}");
        }
        let old = Download {
            day: today() - 91,
            count: 5,
            ..good.clone()
        };
        assert_eq!(totals(&[good, old])["demo"], (6, 1));
    }
}
