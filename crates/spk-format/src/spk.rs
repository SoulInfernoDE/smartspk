//! Reads an SPK into memory: metadata, icons and checksums, not the payload.

use std::io::Read;

use md5::{Digest as _, Md5};
use serde::Serialize;
use sha2::Sha256;

use crate::archive::{self, ArchiveError, Entry};
use crate::finding::Finding;
use crate::info::Info;
use crate::png;
use crate::version::Firmware;

/// Upper bounds while reading. Whatever exceeds them is refused or reported.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_spk_bytes: u64,
    pub max_entries: usize,
    /// Limit for `INFO`, `conf/*` and wizard files.
    pub max_text_bytes: u64,
    pub max_icon_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_spk_bytes: 4 * 1024 * 1024 * 1024,
            max_entries: 20_000,
            max_text_bytes: 256 * 1024,
            max_icon_bytes: 512 * 1024,
        }
    }
}

/// An icon that passed the PNG checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icon {
    pub data: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

impl Icon {
    /// Checks the picture. `None` if it is not a PNG that may be shown.
    pub fn parse(data: Vec<u8>) -> Option<Self> {
        let (width, height) = png::dimensions(&data).ok()?;
        Some(Self {
            data,
            width,
            height,
        })
    }
}

/// What is known about an SPK.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Spk {
    pub info: Info,
    pub entries: Vec<Entry>,
    pub size: u64,
    pub md5: String,
    pub sha256: String,
    /// MD5 of `package.tgz`, to be compared with `checksum` in `INFO`.
    pub payload_md5: Option<String>,
    #[serde(skip)]
    pub icon: Option<Icon>,
    #[serde(skip)]
    pub icon_256: Option<Icon>,
    /// Content of `conf/privilege`.
    #[serde(skip)]
    pub privilege: Option<Vec<u8>>,
    /// First bytes of `package.tgz`, to recognize its compression.
    #[serde(skip)]
    pub payload_magic: Vec<u8>,
    /// Plain wizard files that are not valid JSON.
    #[serde(skip)]
    pub broken_wizards: Vec<String>,
    /// Everything found while reading. [`crate::lint`] includes these.
    #[serde(skip)]
    pub findings: Vec<Finding>,
}

impl Spk {
    pub fn package(&self) -> &str {
        self.info.get("package").unwrap_or_default()
    }

    pub fn version(&self) -> &str {
        self.info.get("version").unwrap_or_default()
    }

    /// Architectures in lower case. A missing `arch` means `noarch`.
    pub fn archs(&self) -> Vec<String> {
        let words = self.info.words("arch");
        if words.is_empty() {
            vec!["noarch".to_owned()]
        } else {
            words.iter().map(|w| w.to_ascii_lowercase()).collect()
        }
    }

    pub fn os_min(&self) -> Option<Firmware> {
        self.info.get("os_min_ver").and_then(Firmware::parse)
    }

    pub fn os_max(&self) -> Option<Firmware> {
        self.info.get("os_max_ver").and_then(Firmware::parse)
    }

    pub fn has(&self, path: &str) -> bool {
        self.entries.iter().any(|e| e.path == path)
    }

    /// True if there is a wizard of this kind (`install`, `upgrade`, `uninstall`).
    pub fn has_wizard(&self, kind: &str) -> bool {
        self.entries.iter().any(|e| {
            e.path
                .strip_prefix("WIZARD_UIFILES/")
                .and_then(|name| name.strip_prefix(kind))
                .is_some_and(|rest| rest.starts_with("_uifile"))
        })
    }

    #[cfg(test)]
    pub(crate) fn from_info(text: &str) -> Self {
        let mut spk = Self::default();
        spk.info = Info::parse(text.as_bytes(), &mut spk.findings);
        spk
    }
}

/// Reads a complete SPK. Structural problems that leave the rest readable end
/// up in [`Spk::findings`], everything else is an [`ArchiveError`].
pub fn read<R: Read>(reader: R, limits: &Limits) -> Result<Spk, ArchiveError> {
    let mut spk = Spk::default();
    let mut hashing = Hashing {
        inner: reader,
        md5: Md5::new(),
        sha256: Sha256::new(),
        size: 0,
    };
    let mut findings = Vec::new();
    let mut structure = Vec::new();
    let entries = archive::walk(&mut hashing, limits, &mut structure, |entry, content| {
        let path = entry.path.as_str();
        match path {
            "INFO" => {
                if let Some(bytes) = text(entry, content, limits, &mut findings)? {
                    spk.info = Info::parse(&bytes, &mut findings);
                }
            }
            "package.tgz" => {
                let mut md5 = Md5::new();
                let mut buffer = vec![0u8; 64 * 1024];
                loop {
                    let count = content.read(&mut buffer)?;
                    let Some(part) = buffer.get(..count).filter(|p| !p.is_empty()) else {
                        break;
                    };
                    if spk.payload_magic.is_empty() {
                        spk.payload_magic = part.iter().copied().take(6).collect();
                    }
                    md5.update(part);
                }
                spk.payload_md5 = Some(hex(&md5.finalize()));
            }
            "PACKAGE_ICON.PNG" => spk.icon = icon(entry, content, limits, &mut findings)?,
            "PACKAGE_ICON_256.PNG" => spk.icon_256 = icon(entry, content, limits, &mut findings)?,
            "conf/privilege" => spk.privilege = text(entry, content, limits, &mut findings)?,
            _ => {
                let wizard = path.strip_prefix("WIZARD_UIFILES/").is_some_and(|name| {
                    name.contains("_uifile")
                        && std::path::Path::new(name).extension() != Some("sh".as_ref())
                });
                if wizard
                    && let Some(bytes) = text(entry, content, limits, &mut findings)?
                    && serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_err()
                {
                    spk.broken_wizards.push(path.to_owned());
                }
            }
        }
        Ok(())
    })?;
    spk.entries = entries;
    spk.size = hashing.size;
    spk.md5 = hex(&hashing.md5.finalize());
    spk.sha256 = hex(&hashing.sha256.finalize());
    structure.append(&mut findings);
    spk.findings = structure;
    Ok(spk)
}

/// A small file, or `None` with a finding if it is too large.
fn text(
    entry: &Entry,
    content: &mut dyn Read,
    limits: &Limits,
    findings: &mut Vec<Finding>,
) -> Result<Option<Vec<u8>>, ArchiveError> {
    bounded(entry, content, limits.max_text_bytes, findings)
}

fn bounded(
    entry: &Entry,
    content: &mut dyn Read,
    limit: u64,
    findings: &mut Vec<Finding>,
) -> Result<Option<Vec<u8>>, ArchiveError> {
    if entry.size > limit {
        findings.push(Finding::error(
            "file-too-large",
            &[("path", &entry.path), ("limit", &limit.to_string())],
        ));
        return Ok(None);
    }
    let mut bytes = Vec::new();
    content.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

fn icon(
    entry: &Entry,
    content: &mut dyn Read,
    limits: &Limits,
    findings: &mut Vec<Finding>,
) -> Result<Option<Icon>, ArchiveError> {
    let Some(data) = bounded(entry, content, limits.max_icon_bytes, findings)? else {
        return Ok(None);
    };
    let icon = Icon::parse(data);
    if icon.is_none() {
        findings.push(Finding::error("icon-not-png", &[("path", &entry.path)]));
    }
    Ok(icon)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

struct Hashing<R> {
    inner: R,
    md5: Md5,
    sha256: Sha256,
    size: u64,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        let part = buffer.get(..count).unwrap_or_default();
        self.md5.update(part);
        self.sha256.update(part);
        self.size = self
            .size
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        Ok(count)
    }
}
