//! A small, strict tar reader for the outer archive of an SPK.
//!
//! General purpose tar libraries accept many variants for compatibility. Here
//! the opposite is wanted: everything ambiguous is refused or reported. Only
//! plain files, directories, GNU long names and harmless PAX records exist.

use std::collections::{HashMap, HashSet};
use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::finding::Finding;
use crate::spk::Limits;

const BLOCK: usize = 512;
const MAX_NAME: u64 = 4096;
const MAX_PAX: u64 = 64 * 1024;

/// Why an archive could not be read to its end.
#[derive(Debug)]
pub enum ArchiveError {
    Io(std::io::Error),
    /// Not an uncompressed tar archive.
    NotTar,
    /// A header with a wrong checksum or an unreadable number.
    BadHeader,
    /// The archive ends in the middle of an entry or without an end marker.
    Truncated,
    TooManyEntries,
    TooLarge,
}

impl std::fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for ArchiveError {}

impl From<std::io::Error> for ArchiveError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::UnexpectedEof => Self::Truncated,
            _ => Self::Io(error),
        }
    }
}

impl ArchiveError {
    /// Every code [`ArchiveError::code`] can return.
    pub const CODES: &'static [&'static str] = &[
        "unreadable",
        "not-a-tar",
        "bad-header",
        "truncated",
        "too-many-entries",
        "too-large",
    ];

    /// Stable code, in the same style as [`Finding::code`].
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "unreadable",
            Self::NotTar => "not-a-tar",
            Self::BadHeader => "bad-header",
            Self::Truncated => "truncated",
            Self::TooManyEntries => "too-many-entries",
            Self::TooLarge => "too-large",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    File,
    Directory,
}

/// A file or directory in the outer archive, with a normalized path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mode: u32,
}

/// Walks an archive. `visit` is called for every file with a reader limited to
/// its content; whatever it does not read is skipped.
pub(crate) fn walk<R: Read>(
    reader: R,
    limits: &Limits,
    findings: &mut Vec<Finding>,
    mut visit: impl FnMut(&Entry, &mut dyn Read) -> Result<(), ArchiveError>,
) -> Result<Vec<Entry>, ArchiveError> {
    let mut input = Counted {
        inner: reader,
        read: 0,
        limit: limits.max_spk_bytes,
    };
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen: HashMap<String, EntryKind> = HashMap::new();
    let mut parents: HashSet<String> = HashSet::new();
    let mut long_name: Option<Vec<u8>> = None;
    let mut pax_path: Option<Vec<u8>> = None;
    let mut headers = 0usize;

    loop {
        let mut block = [0u8; BLOCK];
        read_block(&mut input, &mut block, headers == 0)?;
        if block.iter().all(|b| *b == 0) {
            finish(&mut input, findings)?;
            if long_name.is_some() || pax_path.is_some() {
                return Err(ArchiveError::BadHeader);
            }
            return Ok(entries);
        }
        headers = headers.saturating_add(1);
        if headers > limits.max_entries {
            return Err(ArchiveError::TooManyEntries);
        }
        let header = Header::parse(&block, headers == 1)?;
        match header.kind {
            b'L' => {
                if long_name.is_some() || header.size > MAX_NAME {
                    return Err(ArchiveError::BadHeader);
                }
                let mut name = read_content(&mut input, header.size)?;
                while name.last() == Some(&0) {
                    name.pop();
                }
                long_name = Some(name);
                continue;
            }
            b'x' => {
                if header.size > MAX_PAX {
                    return Err(ArchiveError::BadHeader);
                }
                let content = read_content(&mut input, header.size)?;
                if let Some(path) = read_pax(&content, findings)? {
                    pax_path = Some(path);
                }
                continue;
            }
            b'g' => {
                if header.size > MAX_PAX {
                    return Err(ArchiveError::BadHeader);
                }
                let content = read_content(&mut input, header.size)?;
                // A global path would rename every following entry.
                if read_pax(&content, findings)?.is_some() {
                    findings.push(Finding::error("pax-record", &[("key", "path")]));
                }
                continue;
            }
            _ => {}
        }
        // Two names for one entry would be a choice every reader makes differently.
        let raw = match (long_name.take(), pax_path.take()) {
            (Some(_), Some(_)) => return Err(ArchiveError::BadHeader),
            (Some(name), None) | (None, Some(name)) => name,
            (None, None) => header.name,
        };
        let shown = String::from_utf8_lossy(&raw).into_owned();
        let path = normalize(&raw);
        let kind = match header.kind {
            b'0' | 0 if !raw.ends_with(b"/") => Some(EntryKind::File),
            b'5' if header.size == 0 => Some(EntryKind::Directory),
            _ => None,
        };
        let (Some(kind), Ok(path)) = (kind, path) else {
            let code = if kind.is_none() {
                "special-entry"
            } else {
                "unsafe-path"
            };
            findings.push(Finding::error(code, &[("path", &shown)]));
            skip(&mut input, header.size)?;
            skip_padding(&mut input, header.size)?;
            continue;
        };
        if path.is_empty() {
            // "./", the root directory itself.
            if kind == EntryKind::File {
                findings.push(Finding::error("unsafe-path", &[("path", &shown)]));
                skip(&mut input, header.size)?;
                skip_padding(&mut input, header.size)?;
            }
            continue;
        }
        let repeated = match seen.get(&path) {
            Some(EntryKind::Directory) => kind != EntryKind::Directory,
            Some(EntryKind::File) => true,
            None => false,
        };
        let below_file = ancestors(&path).any(|p| seen.get(p) == Some(&EntryKind::File));
        let hides_tree = kind == EntryKind::File && parents.contains(&path);
        if repeated || below_file || hides_tree {
            findings.push(Finding::error("duplicate-entry", &[("path", &path)]));
            skip(&mut input, header.size)?;
            skip_padding(&mut input, header.size)?;
            continue;
        }
        parents.extend(ancestors(&path).map(str::to_owned));
        seen.insert(path.clone(), kind);
        let entry = Entry {
            path,
            kind,
            size: header.size,
            mode: header.mode,
        };
        if kind == EntryKind::File {
            let mut content = (&mut input).take(header.size);
            let visited = visit(&entry, &mut content);
            let rest = content.limit();
            if let Err(error) = visited {
                return Err(match error {
                    ArchiveError::Io(inner) => input.error(inner),
                    other => other,
                });
            }
            skip(&mut input, rest)?;
            skip_padding(&mut input, header.size)?;
        }
        entries.push(entry);
    }
}

fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').filter_map(|(at, _)| path.get(..at))
}

/// Reads one block. The end of the file before the end marker is an error.
fn read_block<R: Read>(
    input: &mut Counted<R>,
    block: &mut [u8; BLOCK],
    first: bool,
) -> Result<(), ArchiveError> {
    match input.read_exact(block) {
        Ok(()) => Ok(()),
        Err(error) if first && error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(ArchiveError::NotTar)
        }
        Err(error) => Err(input.error(error)),
    }
}

/// After the first zero block only zeros may follow. Anything else would be
/// invisible to some readers and visible to others.
fn finish<R: Read>(
    input: &mut Counted<R>,
    findings: &mut Vec<Finding>,
) -> Result<(), ArchiveError> {
    let mut second = [0u8; BLOCK];
    if let Err(error) = input.read_exact(&mut second) {
        return Err(input.error(error));
    }
    let mut dirty = second.iter().any(|b| *b != 0);
    let mut buffer = [0u8; 8192];
    loop {
        let count = match input.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) => return Err(input.error(error)),
        };
        dirty |= buffer.iter().take(count).any(|b| *b != 0);
    }
    if dirty {
        findings.push(Finding::error("trailing-data", &[]));
    }
    Ok(())
}

fn read_content<R: Read>(input: &mut Counted<R>, size: u64) -> Result<Vec<u8>, ArchiveError> {
    let mut data = Vec::new();
    let mut part = (&mut *input).take(size);
    if let Err(error) = part.read_to_end(&mut data) {
        return Err(input.error(error));
    }
    if u64::try_from(data.len()).unwrap_or(u64::MAX) != size {
        return Err(ArchiveError::Truncated);
    }
    skip_padding(input, size)?;
    Ok(data)
}

fn skip<R: Read>(input: &mut Counted<R>, size: u64) -> Result<(), ArchiveError> {
    let mut part = (&mut *input).take(size);
    let copied = match std::io::copy(&mut part, &mut std::io::sink()) {
        Ok(copied) => copied,
        Err(error) => return Err(input.error(error)),
    };
    if copied == size {
        Ok(())
    } else {
        Err(ArchiveError::Truncated)
    }
}

fn skip_padding<R: Read>(input: &mut Counted<R>, size: u64) -> Result<(), ArchiveError> {
    let block = BLOCK as u64;
    let used = size.checked_rem(block).unwrap_or(0);
    let rest = if used == 0 {
        0
    } else {
        block.saturating_sub(used)
    };
    skip(input, rest)
}

/// The records of a PAX header. Only records that cannot change what a package
/// contains are accepted; `path` is returned.
fn read_pax(content: &[u8], findings: &mut Vec<Finding>) -> Result<Option<Vec<u8>>, ArchiveError> {
    let mut rest = content;
    let mut path = None;
    while !rest.is_empty() {
        let space = rest
            .iter()
            .position(|b| *b == b' ')
            .ok_or(ArchiveError::BadHeader)?;
        let (digits, _) = rest.split_at(space);
        if digits.is_empty() || digits.len() > 6 || !digits.iter().all(u8::is_ascii_digit) {
            return Err(ArchiveError::BadHeader);
        }
        let length = digits.iter().fold(0usize, |n, d| {
            n.saturating_mul(10).saturating_add(usize::from(d & 0x0f))
        });
        if length > rest.len() || length <= space.saturating_add(1) {
            return Err(ArchiveError::BadHeader);
        }
        let (record, tail) = rest.split_at(length);
        rest = tail;
        let body = record
            .get(space.saturating_add(1)..)
            .and_then(|b| b.strip_suffix(b"\n"))
            .ok_or(ArchiveError::BadHeader)?;
        let equals = body
            .iter()
            .position(|b| *b == b'=')
            .ok_or(ArchiveError::BadHeader)?;
        let (key, value) = body.split_at(equals);
        let value = value.get(1..).unwrap_or_default();
        match key {
            b"mtime"
            | b"atime"
            | b"ctime"
            | b"uid"
            | b"gid"
            | b"uname"
            | b"gname"
            | b"comment"
            | b"LIBARCHIVE.creationtime" => {}
            b"path" if path.is_none() => path = Some(value.to_vec()),
            other => findings.push(Finding::error(
                "pax-record",
                &[("key", &String::from_utf8_lossy(other))],
            )),
        }
    }
    Ok(path)
}

/// Removes `./` and a trailing slash. Everything that could leave the package
/// directory or be displayed misleadingly is refused.
fn normalize(raw: &[u8]) -> Result<String, ()> {
    let text = std::str::from_utf8(raw).map_err(|_| ())?;
    if text.is_empty() || text.starts_with('/') || text.chars().any(|c| c.is_control() || c == '\\')
    {
        return Err(());
    }
    let text = text.strip_suffix('/').unwrap_or(text);
    let mut parts = Vec::new();
    for (index, part) in text.split('/').enumerate() {
        match part {
            "." if index == 0 => {}
            "" | "." | ".." => return Err(()),
            part => parts.push(part),
        }
    }
    Ok(parts.join("/"))
}

struct Header {
    name: Vec<u8>,
    size: u64,
    mode: u32,
    kind: u8,
}

impl Header {
    fn parse(block: &[u8; BLOCK], first: bool) -> Result<Self, ArchiveError> {
        let bad = || {
            if first {
                ArchiveError::NotTar
            } else {
                ArchiveError::BadHeader
            }
        };
        let field = |from: usize, to: usize| block.get(from..to).unwrap_or_default();
        let stored = octal(field(148, 156)).ok_or_else(bad)?;
        let sum: u64 = block
            .iter()
            .enumerate()
            .map(|(i, b)| u64::from(if (148..156).contains(&i) { b' ' } else { *b }))
            .fold(0, u64::saturating_add);
        if stored != sum {
            return Err(bad());
        }
        let magic = field(257, 265);
        let ustar = magic.starts_with(b"ustar\0");
        if !ustar && magic != b"ustar  \0" && magic.iter().any(|b| *b != 0) {
            return Err(bad());
        }
        let mut name = text(field(0, 100)).ok_or_else(bad)?;
        if ustar {
            let prefix = text(field(345, 500)).ok_or_else(bad)?;
            if !prefix.is_empty() {
                let mut full = prefix;
                full.push(b'/');
                full.append(&mut name);
                name = full;
            }
        }
        let size = octal(field(124, 136)).ok_or_else(bad)?;
        let mode = octal(field(100, 108)).ok_or_else(bad)?;
        Ok(Self {
            name,
            size,
            mode: u32::try_from(mode & 0o7777).unwrap_or(0),
            kind: field(156, 157).first().copied().unwrap_or(0),
        })
    }
}

/// A NUL-terminated field. Bytes behind the NUL are refused, since they are a
/// place to hide a second name.
fn text(field: &[u8]) -> Option<Vec<u8>> {
    let end = field.iter().position(|b| *b == 0).unwrap_or(field.len());
    let (value, rest) = field.split_at(end);
    rest.iter().all(|b| *b == 0).then(|| value.to_vec())
}

/// An octal number, padded with spaces or NULs. Base-256 numbers are refused:
/// eight gigabytes fit into octal and no SPK is larger.
fn octal(field: &[u8]) -> Option<u64> {
    let start = field.iter().position(|b| *b != b' ')?;
    let (_, digits) = field.split_at(start);
    let end = digits
        .iter()
        .position(|b| *b == 0 || *b == b' ')
        .unwrap_or(digits.len());
    let (digits, rest) = digits.split_at(end);
    if digits.is_empty()
        || !digits.iter().all(|b| (b'0'..=b'7').contains(b))
        || !rest.iter().all(|b| *b == 0 || *b == b' ')
    {
        return None;
    }
    digits.iter().try_fold(0u64, |n, d| {
        n.checked_mul(8)?.checked_add(u64::from(d & 0x07))
    })
}

struct Counted<R> {
    inner: R,
    read: u64,
    limit: u64,
}

impl<R> Counted<R> {
    fn error(&self, error: std::io::Error) -> ArchiveError {
        if self.read > self.limit {
            ArchiveError::TooLarge
        } else {
            error.into()
        }
    }
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.read = self
            .read
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        if self.read > self.limit {
            return Err(std::io::Error::other("size limit"));
        }
        Ok(count)
    }
}
