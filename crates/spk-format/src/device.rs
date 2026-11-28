//! The device behind a Package Center request, and what it may be offered.

use std::cmp::Ordering;

use serde::Deserialize;

use crate::arch;
use crate::spk::Spk;
use crate::version::{Firmware, cmp_versions};

/// Parameters Package Center sends. DSM 7.4.1 was seen to send them with GET.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct DeviceQuery {
    pub arch: Option<String>,
    pub build: Option<String>,
    pub major: Option<String>,
    pub minor: Option<String>,
    pub language: Option<String>,
    pub unique: Option<String>,
    pub package_update_channel: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Device {
    pub platform: String,
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub language: String,
    /// `synology_<platform>_<model>`. Not unique, despite its name.
    pub unique: Option<String>,
    pub beta: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    /// `arch` or `build` is missing, so this is not a Package Center request.
    Missing,
    /// This parameter has an impossible value.
    Invalid(&'static str),
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_+.-".contains(c))
}

fn number(value: &str, name: &'static str) -> Result<u32, DeviceError> {
    if value.len() <= 9 && !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()) {
        value.parse().map_err(|_| DeviceError::Invalid(name))
    } else {
        Err(DeviceError::Invalid(name))
    }
}

impl Device {
    pub fn from_query(query: &DeviceQuery) -> Result<Self, DeviceError> {
        let (Some(platform), Some(build)) = (&query.arch, &query.build) else {
            return Err(DeviceError::Missing);
        };
        if !token(platform) {
            return Err(DeviceError::Invalid("arch"));
        }
        let build = number(build, "build")?;
        let major = match &query.major {
            Some(major) => number(major, "major")?,
            None if build >= Firmware::DSM7.build => 7,
            None => 6,
        };
        let minor = query
            .minor
            .as_deref()
            .map_or(Ok(0), |minor| number(minor, "minor"))?;
        let language = match query.language.as_deref() {
            Some(l) if l.len() == 3 && l.chars().all(|c| c.is_ascii_lowercase()) => l.to_owned(),
            Some(_) => return Err(DeviceError::Invalid("language")),
            None => "enu".to_owned(),
        };
        let unique = match &query.unique {
            Some(u) if token(u) => Some(u.to_ascii_lowercase()),
            Some(_) => return Err(DeviceError::Invalid("unique")),
            None => None,
        };
        Ok(Self {
            platform: platform.to_ascii_lowercase(),
            major,
            minor,
            build,
            language,
            unique,
            beta: query.package_update_channel.as_deref() == Some("beta"),
        })
    }

    pub fn firmware(&self) -> Firmware {
        Firmware {
            major: self.major,
            minor: self.minor,
            build: self.build,
        }
    }
}

/// Why a package does not run on a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// Not built for this architecture, or excluding it.
    Arch,
    /// The DSM version is older than DSM 7 or than the package requires.
    DsmTooOld,
    /// The DSM version is newer than the package allows.
    DsmTooNew,
    /// The package names no usable DSM version, or one before DSM 7.
    PackageTooOld,
    /// Limited to other models, or excluding this one.
    Model,
}

impl Mismatch {
    /// Stable code, in the same style as [`crate::Finding::code`].
    pub fn code(self) -> &'static str {
        match self {
            Self::Arch => "arch",
            Self::DsmTooOld => "dsm-too-old",
            Self::DsmTooNew => "dsm-too-new",
            Self::PackageTooOld => "package-too-old",
            Self::Model => "model",
        }
    }
}

/// Whether a package runs on a device. Beta and channels are not decided here.
pub fn suits(spk: &Spk, device: &Device) -> bool {
    check(spk, device).is_ok()
}

/// Like [`suits`], with the reason.
pub fn check(spk: &Spk, device: &Device) -> Result<(), Mismatch> {
    let excluded = spk
        .info
        .words("exclude_arch")
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&device.platform));
    if excluded || !arch::compatible(&spk.archs(), &device.platform) {
        return Err(Mismatch::Arch);
    }
    // Packages for DSM 7 and newer only; DSM 7 refuses anything older.
    let firmware = device.firmware();
    let min = spk.os_min().ok_or(Mismatch::PackageTooOld)?;
    if min.compare(&Firmware::DSM7) == Ordering::Less {
        return Err(Mismatch::PackageTooOld);
    }
    if device.major < 7 || min.major > device.major || min.compare(&firmware) == Ordering::Greater {
        return Err(Mismatch::DsmTooOld);
    }
    match (spk.info.get("os_max_ver"), spk.os_max()) {
        (Some(_), None) => return Err(Mismatch::DsmTooNew),
        (_, Some(max)) if max.compare(&firmware) == Ordering::Less => {
            return Err(Mismatch::DsmTooNew);
        }
        _ => {}
    }
    let listed = |key: &str| {
        let models = spk.info.words(key);
        let hit = device
            .unique
            .as_deref()
            .is_some_and(|u| models.iter().any(|m| m.eq_ignore_ascii_case(u)));
        (!models.is_empty(), hit)
    };
    let (limited, named) = listed("model");
    let (excluding, hit) = listed("exclude_model");
    // Without a model there is no telling whether it is excluded.
    if limited && !named || hit || excluding && device.unique.is_none() {
        return Err(Mismatch::Model);
    }
    Ok(())
}

/// Orders two packages of the same name for a device: the higher version wins,
/// then the build for exactly this platform, then the one for its family.
pub fn newer(a: &Spk, b: &Spk, device: &Device) -> Ordering {
    let rank = |spk: &Spk| {
        let archs = spk.archs();
        if archs.contains(&device.platform) {
            2
        } else {
            u8::from(!arch::is_noarch(&archs))
        }
    };
    cmp_versions(a.version(), b.version()).then_with(|| rank(a).cmp(&rank(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(pairs: &[(&str, &str)]) -> DeviceQuery {
        let get = |key: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned())
        };
        DeviceQuery {
            arch: get("arch"),
            build: get("build"),
            major: get("major"),
            minor: get("minor"),
            language: get("language"),
            unique: get("unique"),
            package_update_channel: get("package_update_channel"),
        }
    }

    fn device(build: &str, minor: &str) -> Device {
        Device::from_query(&query(&[
            ("arch", "r1000"),
            ("build", build),
            ("major", "7"),
            ("minor", minor),
            ("unique", "synology_r1000_ds1+"),
        ]))
        .unwrap()
    }

    fn spk(info: &str) -> Spk {
        Spk::from_info(&format!(
            "package=\"a\"\nversion=\"1.0-1\"\nos_min_ver=\"7.0-40000\"\narch=\"noarch\"\n{info}"
        ))
    }

    #[test]
    fn reads_what_package_center_sends() {
        let device = Device::from_query(&query(&[
            ("arch", "kvmx64"),
            ("build", "90080"),
            ("major", "7"),
            ("minor", "4"),
            ("language", "ger"),
            ("unique", "synology_kvmx64_virtualdsm"),
            ("package_update_channel", "beta"),
        ]))
        .unwrap();
        assert_eq!((device.major, device.minor, device.build), (7, 4, 90080));
        assert!(device.beta);
        assert_eq!(
            Device::from_query(&query(&[("arch", "kvmx64")])),
            Err(DeviceError::Missing)
        );
        for (key, value) in [
            ("arch", "../etc"),
            ("build", "-1"),
            ("build", "99999999999"),
            ("language", "de"),
            ("unique", "a b"),
            ("major", "+7"),
        ] {
            let mut pairs = vec![("build", "90080"), ("arch", "kvmx64")];
            pairs.retain(|(k, _)| *k != key);
            pairs.push((key, value));
            assert_eq!(
                Device::from_query(&query(&pairs)),
                Err(DeviceError::Invalid(key))
            );
        }
    }

    #[test]
    fn firmware_limits() {
        let dsm72 = device("64570", "2");
        assert!(suits(&spk(""), &dsm72));
        assert!(suits(&spk("os_max_ver=\"7.2-64570\""), &dsm72));
        assert!(!suits(&spk("os_max_ver=\"7.1-42661\""), &dsm72));
        assert!(!suits(&spk("os_max_ver=\"broken\""), &dsm72));
        let only = |min: &str| {
            Spk::from_info(&format!(
                "package=\"a\"\nversion=\"1\"\narch=\"noarch\"\nos_min_ver=\"{min}\""
            ))
        };
        assert!(!suits(&only("7.3-81180"), &dsm72));
        assert!(!suits(&only("6.2-25556"), &dsm72));
        assert!(!suits(&only("8.0-1"), &dsm72));
        assert!(!suits(&only(""), &dsm72));
        let dsm6 = Device::from_query(&query(&[("arch", "r1000"), ("build", "25556")])).unwrap();
        assert!(!suits(&spk(""), &dsm6));
    }

    #[test]
    fn exclusions_and_models() {
        let d = device("64570", "2");
        assert!(!suits(&spk("exclude_arch=\"v1000 r1000\""), &d));
        assert!(suits(&spk("exclude_arch=\"v1000\""), &d));
        assert!(suits(&spk("model=\"synology_r1000_ds1+\""), &d));
        assert!(!suits(&spk("model=\"synology_r1000_ds2+\""), &d));
        assert!(!suits(&spk("exclude_model=\"synology_r1000_ds1+\""), &d));
        let unknown = Device {
            unique: None,
            ..d.clone()
        };
        assert!(!suits(&spk("model=\"synology_r1000_ds1+\""), &unknown));
        assert!(!suits(
            &spk("exclude_model=\"synology_r1000_ds1+\""),
            &unknown
        ));
    }

    #[test]
    fn the_specific_build_wins_for_equal_versions() {
        let d = device("64570", "2");
        let with = |arch: &str, version: &str| {
            Spk::from_info(&format!(
                "package=\"a\"\nversion=\"{version}\"\narch=\"{arch}\""
            ))
        };
        assert!(newer(&with("r1000", "1"), &with("x86_64", "1"), &d).is_gt());
        assert!(newer(&with("x86_64", "1"), &with("noarch", "1"), &d).is_gt());
        assert!(newer(&with("noarch", "2"), &with("r1000", "1"), &d).is_gt());
    }
}
