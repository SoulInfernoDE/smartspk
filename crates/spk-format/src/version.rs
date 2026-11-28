//! Package and DSM versions.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

/// Compares two package versions such as `1.0.3-1` or `0.1.14-0001`. Runs of
/// digits are compared as numbers, everything else separates them. Versions
/// with equal numbers fall back to a string comparison so the order is total.
pub fn cmp_versions(a: &str, b: &str) -> Ordering {
    let (mut left, mut right) = (numbers(a), numbers(b));
    loop {
        match (left.next(), right.next()) {
            (Some(x), Some(y)) => match x.len().cmp(&y.len()).then_with(|| x.cmp(y)) {
                Ordering::Equal => {}
                other => return other,
            },
            (None, None) => return a.cmp(b),
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
        }
    }
}

fn numbers(version: &str) -> impl Iterator<Item = &str> {
    version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.trim_start_matches('0'))
}

/// Synology's rule for `version`: numbers from 0 to 2^31-1, separated by `.`,
/// `-` or `_`.
pub fn is_valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.split(['.', '-', '_']).all(|part| {
            !part.is_empty()
                && part.chars().all(|c| c.is_ascii_digit())
                && part.trim_start_matches('0').len() <= 10
                && part.parse::<i32>().is_ok()
        })
}

/// A DSM version as in `os_min_ver="7.2-63134"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Firmware {
    pub major: u32,
    pub minor: u32,
    /// 0 if the version names no build.
    pub build: u32,
}

impl Firmware {
    /// The first DSM 7 build.
    pub const DSM7: Self = Self {
        major: 7,
        minor: 0,
        build: 40000,
    };

    /// Parses `7.2-63134` or `7.2.1-69057`. A missing build yields 0.
    pub fn parse(text: &str) -> Option<Self> {
        let number = |part: &str| {
            (!part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
                .then(|| part.parse::<u32>().ok())
                .flatten()
        };
        let (version, build) = match text.split_once('-') {
            Some((version, build)) => (version, number(build)?),
            None => (text, 0),
        };
        let mut parts = version.split('.');
        let major = number(parts.next()?)?;
        let minor = number(parts.next()?)?;
        if let Some(patch) = parts.next() {
            number(patch)?;
        }
        parts.next().is_none().then_some(Self {
            major,
            minor,
            build,
        })
    }

    /// Compares by build if both name one, else by major and minor version.
    pub fn compare(&self, other: &Self) -> Ordering {
        if self.build != 0 && other.build != 0 {
            self.build.cmp(&other.build)
        } else {
            (self.major, self.minor).cmp(&(other.major, other.minor))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(cmp_versions("1.0.10-1", "1.0.9-1"), Ordering::Greater);
        assert_eq!(cmp_versions("0.1.14-0001", "0.1.14-0002"), Ordering::Less);
        assert_eq!(cmp_versions("2.0", "2.0-1"), Ordering::Less);
        assert_eq!(cmp_versions("1.0.3-1", "1.0.3-1"), Ordering::Equal);
        assert_eq!(cmp_versions("10.0", "9.99"), Ordering::Greater);
        assert_eq!(cmp_versions("1.0-007", "1.0-8"), Ordering::Less);
    }

    #[test]
    fn version_format_follows_the_guide() {
        for good in ["1.2.3-0001", "1", "0.1.14_2", "2147483647"] {
            assert!(is_valid_version(good), "{good}");
        }
        for bad in [
            "",
            "1.",
            "1..2",
            "v1.0",
            "1.0-beta",
            "2147483648",
            "1 0",
            "1.0\n",
        ] {
            assert!(!is_valid_version(bad), "{bad}");
        }
    }

    #[test]
    fn firmware_parses_and_compares() {
        let v = |t| Firmware::parse(t).unwrap();
        assert_eq!(v("7.2-63134").build, 63134);
        assert_eq!(v("7.2.1-69057").build, 69057);
        assert_eq!(v("7.0").build, 0);
        for bad in [
            "",
            "seven",
            "7",
            "7.2-",
            "7.2-x",
            "7.2.1.1-5",
            " 7.2",
            "+7.2",
        ] {
            assert_eq!(Firmware::parse(bad), None, "{bad}");
        }
        assert_eq!(v("7.2-64570").compare(&v("7.2-63134")), Ordering::Greater);
        assert_eq!(v("7.1").compare(&v("7.2-63134")), Ordering::Less);
    }
}
