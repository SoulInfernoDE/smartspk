//! Maps the platform names DSM reports (`arch=r1000`, `arch=rtd1296`, ...) to
//! CPU families, so that packages built for a generic family match every
//! platform in it. The table merges Synology's developer guide ("Appendix A:
//! Platform and Arch Value Mapping Table") and spksrc (`mk/spksrc.common/archs.mk`).

/// CPU family of a Synology platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    X86_64,
    Aarch64,
    Armv7,
    Armv7l,
    Armv5,
    I686,
    Ppc,
}

/// Family, generic names usable in `INFO`, platform names.
type Row = (Family, &'static [&'static str], &'static [&'static str]);

const TABLE: &[Row] = &[
    (
        Family::X86_64,
        &["x86_64", "x64", "amd64"],
        &[
            "apollolake",
            "avoton",
            "braswell",
            "broadwell",
            "broadwellnk",
            "broadwellnkv2",
            "broadwellntb",
            "broadwellntbap",
            "bromolow",
            "cedarview",
            "coffeelake",
            "denverton",
            "dockerx64",
            "epyc7002",
            "epyc7003",
            "epyc7003ntb",
            "geminilake",
            "geminilakenk",
            "grantley",
            "kvmx64",
            "purley",
            "r1000",
            "r1000nk",
            "skylaked",
            "v1000",
            "v1000nk",
            "x86",
        ],
    ),
    (
        Family::Aarch64,
        &["aarch64", "armv8", "arm64"],
        &["armada37xx", "cypress", "rtd1296", "rtd1619", "rtd1619b"],
    ),
    (
        Family::Armv7,
        &["armv7"],
        &[
            "alpine",
            "alpine4k",
            "armada370",
            "armada375",
            "armada38x",
            "armadaxp",
            "comcerto2k",
            "dakota",
            "hawkeye",
            "ipq806x",
            "monaco",
            "northstarplus",
        ],
    ),
    (Family::Armv7l, &[], &["hi3535"]),
    (Family::Armv5, &["armv5"], &["628x", "88f6281", "88f6282"]),
    (Family::I686, &["i686"], &["evansport"]),
    (
        Family::Ppc,
        &[],
        &["powerpc", "ppc824x", "ppc853x", "ppc854x", "qoriq"],
    ),
];

fn row(name: &str) -> Option<&'static Row> {
    TABLE
        .iter()
        .find(|(_, generic, platforms)| generic.contains(&name) || platforms.contains(&name))
}

/// Family of a platform or generic architecture name (lower case).
pub fn family_of(name: &str) -> Option<Family> {
    row(name).map(|(family, _, _)| *family)
}

/// Every platform name in the table.
pub fn platforms() -> impl Iterator<Item = &'static str> {
    TABLE
        .iter()
        .flat_map(|(_, _, platforms)| platforms.iter().copied())
}

/// True for `noarch`, generic names and platform names.
pub fn is_known(name: &str) -> bool {
    name == "noarch" || row(name).is_some()
}

/// True if the only architecture is `noarch`.
pub fn is_noarch<S: AsRef<str>>(archs: &[S]) -> bool {
    !archs.is_empty() && archs.iter().all(|a| a.as_ref() == "noarch")
}

/// Whether a package whose `INFO` lists `archs` runs on `platform`. A package
/// for a specific platform only matches that platform, a package for a generic
/// family matches every platform of the family. An unknown platform gets
/// `noarch` packages and packages that name it.
pub fn compatible<S: AsRef<str>>(archs: &[S], platform: &str) -> bool {
    archs.iter().map(AsRef::as_ref).any(|arch| {
        arch == "noarch"
            || arch == platform
            || row(arch).is_some_and(|(family, generic, platforms)| {
                generic.contains(&arch)
                    && (platforms.contains(&platform) || generic.contains(&platform))
                    && family_of(platform) == Some(*family)
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_platform_matches_exactly_its_family() {
        for (family, generic, platforms) in TABLE {
            for platform in *platforms {
                assert!(compatible(&["noarch"], platform));
                assert!(compatible(&[platform], platform));
                for (other, names, _) in TABLE {
                    for name in *names {
                        assert_eq!(
                            compatible(&[name], platform),
                            family == other,
                            "{name} on {platform}"
                        );
                    }
                }
                for other in self::platforms().filter(|o| o != platform) {
                    assert!(!compatible(&[other], platform), "{other} on {platform}");
                }
            }
            for name in *generic {
                assert!(compatible(&[name], name));
            }
        }
    }

    #[test]
    fn names_are_unique() {
        let mut all: Vec<_> = TABLE
            .iter()
            .flat_map(|(_, g, p)| g.iter().chain(p.iter()))
            .collect();
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count);
    }

    #[test]
    fn unknown_platform_only_gets_noarch_or_exact() {
        assert!(compatible(&["noarch"], "future9000"));
        assert!(compatible(&["future9000"], "future9000"));
        for (_, generic, _) in TABLE {
            for name in *generic {
                assert!(!compatible(&[name], "future9000"));
            }
        }
    }
}
