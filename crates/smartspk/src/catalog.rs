//! Reads a folder of SPK files into memory. The catalog is replaced as a whole,
//! so a request always sees one consistent state.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use smartspk_db::{Channel, Download, Feed, Key, Release, Stamp};
use spk_format::{Device, Finding, Limits, Severity, Spk, lint, newer, printable, suits};

use crate::config::{Beta, LimitsConfig, explain};
use crate::statistics::Totals;
use crate::view::{Feeds, View};

const MAX_DEPTH: usize = 4;

/// Identifies the content of a file without reading it.
pub fn stamp_of(meta: &Metadata) -> Stamp {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let nanoseconds =
            |seconds: i64, rest: i64| seconds.saturating_mul(1_000_000_000).saturating_add(rest);
        Stamp {
            size: meta.len(),
            modified: nanoseconds(meta.mtime(), meta.mtime_nsec()),
            changed: nanoseconds(meta.ctime(), meta.ctime_nsec()),
            device: meta.dev(),
            inode: meta.ino(),
        }
    }
    #[cfg(not(unix))]
    {
        let modified = meta
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .and_then(|time| i64::try_from(time.as_nanos()).ok());
        Stamp {
            size: meta.len(),
            modified: modified.unwrap_or_default(),
            changed: 0,
            device: 0,
            inode: 0,
        }
    }
}

/// A package that may be offered.
#[derive(Debug)]
pub struct Package {
    pub path: PathBuf,
    pub file_name: String,
    pub stamp: Stamp,
    pub spk: Spk,
    pub findings: Vec<Finding>,
    pub beta: bool,
    /// Comes from the immutable storage, not from the folder.
    pub stored: bool,
}

/// Why a file in the folder is not offered.
#[derive(Clone, Debug)]
pub enum Reason {
    /// The archive could not be read. Carries a code of `ArchiveError`.
    Archive(&'static str),
    /// Findings with the severity `Error`.
    Findings(Vec<Finding>),
    /// Another file has the same package, version and architecture.
    Conflict(String),
    /// The file could not be opened. Carries a readable message.
    Unreadable(String),
    /// The process that examined the file crashed or took too long.
    Crashed,
    /// The storage has this version already.
    Stored,
    /// This version was withdrawn from the storage.
    Withdrawn,
    /// The storage says one thing and the file another.
    Altered,
}

#[derive(Clone, Debug)]
pub struct Rejected {
    pub path: PathBuf,
    pub reason: Reason,
}

#[derive(Debug, Default)]
pub struct Catalog {
    pub packages: Vec<Arc<Package>>,
    pub rejected: Vec<Rejected>,
    /// True if the folder holds more files than allowed.
    pub incomplete: bool,
    /// The folder and everything below it that was searched.
    pub folders: Vec<PathBuf>,
    pub feeds: Feeds,
    /// Channels of stored packages. They can change while the file stays.
    channels: HashMap<String, Channel>,
    /// When stored packages were released, and how they got here.
    notes: HashMap<String, (i64, String)>,
    /// Whether it is what is known now. See [`Source::begin`].
    pub current: bool,
    /// What is attested about stored packages.
    proofs: HashMap<String, Proof>,
    read: HashMap<PathBuf, (Stamp, Outcome)>,
}

/// Where a package was built, as far as everybody may know. That somebody vouches
/// for it at all is no secret.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Proof {
    pub public: bool,
    pub repository: String,
    pub commit: String,
    pub run: String,
}

/// What a file was found to be.
#[derive(Clone, Debug)]
pub enum Outcome {
    Offered(Arc<Package>),
    Refused(Reason),
}

impl Outcome {
    /// Packages with errors are not offered.
    pub fn of(result: Result<Package, Reason>) -> Self {
        match result {
            Ok(package) => {
                let errors: Vec<_> = package
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Error)
                    .cloned()
                    .collect();
                if errors.is_empty() {
                    Self::Offered(Arc::new(package))
                } else {
                    Self::Refused(Reason::Findings(errors))
                }
            }
            Err(reason) => Self::Refused(reason),
        }
    }
}

/// Where a catalog gets its knowledge from.
pub trait Source: std::fmt::Debug + Send {
    /// Everything is about to be read. Says whether it is what is known now, and not
    /// what was known before, because the database cannot be reached.
    fn begin(&mut self) -> Result<bool, String> {
        Ok(true)
    }
    /// Examines a file of the folder.
    fn read(&mut self, path: &Path) -> Result<Outcome, String>;
    /// What is in the storage.
    fn releases(&mut self) -> Result<Vec<Release>, String>;
    /// What is attested about which package in the storage.
    fn proofs(&mut self) -> Result<HashMap<String, Proof>, String> {
        Ok(HashMap::new())
    }
    /// Private feeds and their keys.
    fn feeds(&mut self) -> Result<(Vec<Feed>, Vec<Key>), String>;
    /// Keeps numbers of downloads.
    fn count(&mut self, downloads: &[Download], oldest: i64) -> Result<(), String>;
    /// How often packages were downloaded.
    fn totals(&mut self) -> Result<Totals, String>;
    /// The details of a release. `stamp` belongs to its file.
    fn release(&mut self, sha256: &str, path: &Path, stamp: Stamp) -> Result<Outcome, String>;
    /// The folder was read completely. `gone` are files that were there before.
    fn finish(&mut self, gone: &[PathBuf]) -> Result<(), String>;
}

/// Reads files in this process, without storage.
#[derive(Debug)]
pub struct Direct(pub LimitsConfig);

impl Source for Direct {
    fn read(&mut self, path: &Path) -> Result<Outcome, String> {
        Ok(Outcome::of(read_package(path, &self.0)))
    }

    fn releases(&mut self) -> Result<Vec<Release>, String> {
        Ok(Vec::new())
    }

    fn feeds(&mut self) -> Result<(Vec<Feed>, Vec<Key>), String> {
        Ok((Vec::new(), Vec::new()))
    }

    fn count(&mut self, _: &[Download], _: i64) -> Result<(), String> {
        Ok(())
    }

    fn totals(&mut self) -> Result<Totals, String> {
        Ok(Totals::new())
    }

    fn release(&mut self, _: &str, _: &Path, _: Stamp) -> Result<Outcome, String> {
        Ok(Outcome::Refused(Reason::Altered))
    }

    fn finish(&mut self, _gone: &[PathBuf]) -> Result<(), String> {
        Ok(())
    }
}

/// What a catalog is made of.
#[derive(Clone, Debug, Default)]
pub struct Places {
    pub folder: Option<PathBuf>,
    /// Folder of the storage that holds the packages.
    pub blobs: Option<PathBuf>,
}

/// Where the storage keeps a package.
pub fn blob_path(blobs: &Path, sha256: &str) -> PathBuf {
    let first = sha256.get(..2).unwrap_or("00");
    blobs.join(first).join(format!("{sha256}.spk"))
}

/// Opens a file for reading without leaving a trace: no new access time, which
/// would be written to the disk. Only the owner may ask for that, others open
/// the file as usual.
fn open_quietly(path: &Path) -> std::io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let quietly = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOATIME | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path);
        if !matches!(&quietly, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied) {
            return quietly;
        }
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    #[cfg(not(target_os = "linux"))]
    File::open(path)
}

/// Opens a regular file. Links, devices and pipes are refused, and the opened
/// file must be the one that was looked at.
pub fn open_regular(path: &Path) -> std::io::Result<(File, Stamp)> {
    let expected = std::fs::symlink_metadata(path)?;
    if !expected.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let file = open_quietly(path)?;
    let actual = file.metadata()?;
    if !actual.is_file() || {
        let (a, b) = (stamp_of(&actual), stamp_of(&expected));
        (a.device, a.inode) != (b.device, b.inode)
    } {
        return Err(std::io::Error::other("file was replaced"));
    }
    Ok((file, stamp_of(&actual)))
}

/// Reads and lints one file.
pub fn read_package(path: &Path, limits: &LimitsConfig) -> Result<Package, Reason> {
    let (file, stamp) =
        open_regular(path).map_err(|error| Reason::Unreadable(explain(path, &error)))?;
    let reader = std::io::BufReader::with_capacity(64 * 1024, file);
    examine(reader, path, stamp, limits)
}

/// Reads and lints the content of a file.
pub fn examine(
    reader: impl std::io::Read,
    path: &Path,
    stamp: Stamp,
    limits: &LimitsConfig,
) -> Result<Package, Reason> {
    let bounds = Limits {
        max_spk_bytes: limits.max_spk_bytes,
        ..Limits::default()
    };
    let spk = spk_format::read(reader, &bounds).map_err(|error| match error {
        spk_format::ArchiveError::Io(inner) => Reason::Unreadable(explain(path, &inner)),
        other => Reason::Archive(other.code()),
    })?;
    let findings = lint(&spk);
    Ok(Package::new(path, stamp, spk, findings))
}

impl Package {
    pub fn new(path: &Path, stamp: Stamp, spk: Spk, findings: Vec<Finding>) -> Self {
        Self {
            path: path.to_owned(),
            file_name: path
                .file_name()
                .map_or_default(|n| n.to_string_lossy().into_owned()),
            stamp,
            beta: spk.info.flag("beta") == Some(true),
            spk,
            findings,
            stored: false,
        }
    }
}

impl Catalog {
    /// Reads a folder in this process.
    pub fn of_folder(
        folder: &Path,
        limits: &LimitsConfig,
        previous: &Self,
    ) -> Result<Self, String> {
        let places = Places {
            folder: Some(folder.to_owned()),
            blobs: None,
        };
        Self::scan(&places, limits, previous, &mut Direct(*limits))
    }

    /// Reads the folder and the storage. Files that did not change are taken
    /// from `previous`.
    pub fn scan(
        places: &Places,
        limits: &LimitsConfig,
        previous: &Self,
        source: &mut dyn Source,
    ) -> Result<Self, String> {
        let mut catalog = Self::default();
        let mut withdrawn = HashSet::new();
        catalog.current = source.begin()?;
        if let Some(blobs) = &places.blobs {
            // First the feeds: what is private must never be listed without it.
            let (feeds, keys) = source.feeds()?;
            catalog.feeds = Feeds::new(feeds, keys);
            catalog.add_stored(blobs, previous, source, &mut withdrawn)?;
        }
        if let Some(folder) = &places.folder {
            catalog.add_folder(folder, limits, previous, source)?;
            let gone: Vec<PathBuf> = previous
                .read
                .keys()
                .filter(|path| !catalog.read.contains_key(*path))
                .cloned()
                .collect();
            source.finish(&gone)?;
        }
        catalog.refuse_withdrawn(&withdrawn);
        catalog.refuse_conflicts();
        Ok(catalog)
    }

    /// The answer of `source` about a file, unless it is known already.
    fn outcome(
        &mut self,
        path: PathBuf,
        stamp: Stamp,
        previous: &Self,
        ask: impl FnOnce(&Path) -> Result<Outcome, String>,
    ) -> Result<(), String> {
        let known = previous.read.get(&path).filter(|(old, outcome)| {
            // Permissions can change without changing the stamp.
            *old == stamp && !matches!(outcome, Outcome::Refused(Reason::Unreadable(_)))
        });
        let outcome = match known {
            Some((_, outcome)) => outcome.clone(),
            None => ask(&path)?,
        };
        match &outcome {
            Outcome::Offered(package) => self.packages.push(Arc::clone(package)),
            Outcome::Refused(reason) => self.rejected.push(Rejected {
                path: path.clone(),
                reason: reason.clone(),
            }),
        }
        self.read.insert(path, (stamp, outcome));
        Ok(())
    }

    fn add_folder(
        &mut self,
        folder: &Path,
        limits: &LimitsConfig,
        previous: &Self,
        source: &mut dyn Source,
    ) -> Result<(), String> {
        let mut files = Vec::new();
        let complete = collect(folder, 0, limits.max_files, &mut files, &mut self.folders)
            .map_err(|error| explain(folder, &error))?;
        self.incomplete = !complete;
        files.sort();
        for path in files {
            // The file may be gone again.
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let stamp = stamp_of(&meta);
            self.outcome(path, stamp, previous, |path| source.read(path))?;
        }
        Ok(())
    }

    fn add_stored(
        &mut self,
        blobs: &Path,
        previous: &Self,
        source: &mut dyn Source,
        withdrawn: &mut HashSet<(String, String, String)>,
    ) -> Result<(), String> {
        self.proofs = source.proofs()?;
        for release in source.releases()? {
            if release.withdrawn {
                for arch in release.archs {
                    withdrawn.insert((release.package.clone(), release.version.clone(), arch));
                }
                continue;
            }
            self.channels
                .insert(release.sha256.clone(), release.channel);
            let note = (release.added, release.origin.clone());
            self.notes.insert(release.sha256.clone(), note);
            let path = blob_path(blobs, &release.sha256);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_file() && meta.len() == release.size => {
                    let stamp = stamp_of(&meta);
                    self.outcome(path, stamp, previous, |path| {
                        source.release(&release.sha256, path, stamp)
                    })?;
                }
                Ok(_) => self.rejected.push(Rejected {
                    path,
                    reason: Reason::Altered,
                }),
                Err(error) => {
                    let reason = Reason::Unreadable(explain(&path, &error));
                    self.rejected.push(Rejected { path, reason });
                }
            }
        }
        Ok(())
    }

    /// What was withdrawn must not come back through the folder.
    fn refuse_withdrawn(&mut self, withdrawn: &HashSet<(String, String, String)>) {
        if withdrawn.is_empty() {
            return;
        }
        let (refused, kept) =
            std::mem::take(&mut self.packages)
                .into_iter()
                .partition(|package: &Arc<Package>| {
                    package.spk.archs().into_iter().any(|arch| {
                        let spk = &package.spk;
                        withdrawn.contains(&(
                            spk.package().to_owned(),
                            spk.version().to_owned(),
                            arch,
                        ))
                    })
                });
        self.packages = kept;
        self.rejected
            .extend(refused.into_iter().map(|package: Arc<Package>| Rejected {
                path: package.path.clone(),
                reason: Reason::Withdrawn,
            }));
    }

    /// Two different files for the same package, version and architecture: one
    /// of them was replaced or is a mistake, so neither is offered. Only the
    /// storage can be relied on, so what it holds stays.
    fn refuse_conflicts(&mut self) {
        let mut groups: BTreeMap<(String, String, String), Vec<usize>> = BTreeMap::new();
        for (index, package) in self.packages.iter().enumerate() {
            for arch in package.spk.archs() {
                groups
                    .entry((
                        package.spk.package().to_owned(),
                        package.spk.version().to_owned(),
                        arch,
                    ))
                    .or_default()
                    .push(index);
            }
        }
        let mut conflicting: BTreeMap<usize, Reason> = BTreeMap::new();
        for members in groups.values().filter(|m| m.len() > 1) {
            let stored = |index: usize| self.packages.get(index).is_some_and(|p| p.stored);
            let has_stored = members.iter().any(|index| stored(*index));
            for (index, other) in members.iter().zip(members.iter().cycle().skip(1)) {
                if stored(*index) {
                    continue;
                }
                let reason = if has_stored {
                    Reason::Stored
                } else {
                    let other = self.packages.get(*other);
                    Reason::Conflict(other.map_or_default(|p| p.file_name.clone()))
                };
                conflicting.insert(*index, reason);
            }
        }
        let mut kept = Vec::new();
        for (index, package) in std::mem::take(&mut self.packages).into_iter().enumerate() {
            match conflicting.remove(&index) {
                Some(reason) => self.rejected.push(Rejected {
                    path: package.path.clone(),
                    reason,
                }),
                None => kept.push(package),
            }
        }
        self.packages = kept;
    }

    /// The best package of every name for a device.
    pub fn select(&self, device: &Device, beta: Beta, view: &View) -> Vec<&Arc<Package>> {
        let mut best: BTreeMap<&str, &Arc<Package>> = BTreeMap::new();
        for package in &self.packages {
            if !self.shows(package, view) || !offered(package, device, beta) {
                continue;
            }
            let name = package.spk.package();
            if best
                .get(name)
                .is_none_or(|current| newer(&package.spk, &current.spk, device).is_gt())
            {
                best.insert(name, package);
            }
        }
        best.into_values().collect()
    }

    /// Whether a package is part of what a request may see.
    pub fn shows(&self, package: &Package, view: &View) -> bool {
        self.channel(package) <= view.channel && self.feeds.shows(view, package.spk.package())
    }

    /// Files in the folder have no channel of their own. If the same content is
    /// in the storage, what was decided there counts.
    pub fn channel(&self, package: &Package) -> Channel {
        let known = self.channels.get(&package.spk.sha256).copied();
        known.unwrap_or_default()
    }

    /// When a package was released here, and how it got here. Unknown for files
    /// in the folder.
    pub fn note(&self, package: &Package) -> Option<(i64, &str)> {
        let note = self.notes.get(&package.spk.sha256)?;
        package.stored.then_some((note.0, note.1.as_str()))
    }

    /// What is attested about a package.
    pub fn proof(&self, package: &Package) -> Option<&Proof> {
        self.proofs.get(&package.spk.sha256)
    }

    pub fn by_sha256(&self, sha256: &str) -> Option<&Arc<Package>> {
        self.packages.iter().find(|p| p.spk.sha256 == sha256)
    }

    /// True if both catalogs offer the same files.
    pub fn same_packages(&self, other: &Self) -> bool {
        self.packages.len() == other.packages.len()
            && self
                .packages
                .iter()
                .zip(&other.packages)
                .all(|(a, b)| a.path == b.path && a.stamp == b.stamp)
    }
}

/// Whether a package may be offered to a device under a beta policy.
pub fn offered(package: &Package, device: &Device, beta: Beta) -> bool {
    let channel = match beta {
        Beta::Always => true,
        Beta::Never => !package.beta,
        Beta::Channel => !package.beta || device.beta,
    };
    channel && suits(&package.spk, device)
}

/// Collects SPK files. Returns false if there are more than `max`.
fn collect(
    folder: &Path,
    depth: usize,
    max: usize,
    files: &mut Vec<PathBuf>,
    folders: &mut Vec<PathBuf>,
) -> std::io::Result<bool> {
    let mut complete = true;
    folders.push(folder.to_owned());
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let path = entry.path();
        if kind.is_dir() && depth < MAX_DEPTH && !is_hidden(&entry.file_name()) {
            // A folder that cannot be read hides only its own files.
            match collect(&path, depth.saturating_add(1), max, files, folders) {
                Ok(all) => complete &= all,
                Err(error) => tracing::warn!("{}", explain(&path, &error)),
            }
        } else if kind.is_file() && is_spk(&path) {
            if files.len() >= max {
                return Ok(false);
            }
            files.push(path);
        }
    }
    Ok(complete)
}

/// Folders DSM and other systems keep for themselves: recycle bins, indexes and
/// thumbnails (`#recycle`, `@eaDir`, `.snapshot`). What was deleted must not be
/// offered.
pub fn is_hidden(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.as_encoded_bytes().first(),
        None | Some(b'.' | b'#' | b'@')
    )
}

/// True for names ending in `.spk`.
pub fn is_spk(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("spk"))
}

impl Rejected {
    /// The reason in the given language.
    pub fn describe(&self, language: &str) -> String {
        match &self.reason {
            Reason::Archive(code) => crate::i18n::tr_in(language, &format!("archive-{code}"), &[]),
            Reason::Findings(findings) => findings
                .iter()
                .map(|f| crate::i18n::finding(language, f))
                .collect::<Vec<_>>()
                .join(" "),
            Reason::Conflict(other) => {
                crate::i18n::tr_in(language, "reject-conflict", &[("file", printable(other))])
            }
            Reason::Unreadable(message) => message.clone(),
            Reason::Stored => crate::i18n::tr_in(language, "reject-stored", &[]),
            Reason::Crashed => crate::i18n::tr_in(language, "reject-crashed", &[]),
            Reason::Withdrawn => crate::i18n::tr_in(language, "reject-withdrawn", &[]),
            Reason::Altered => crate::i18n::tr_in(language, "reject-altered", &[]),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use spk_format::testing;

    pub(crate) fn info(package: &str, version: &str, extra: &str) -> String {
        testing::INFO
            .replace("\"demo\"", &format!("\"{package}\""))
            .replace("1.0.0-1", version)
            + extra
    }

    pub(crate) fn write(folder: &Path, name: &str, info: &str) -> PathBuf {
        let path = folder.join(name);
        std::fs::write(&path, testing::build(&testing::complete(info))).unwrap();
        path
    }

    fn scan(folder: &Path) -> Catalog {
        Catalog::of_folder(folder, &LimitsConfig::default(), &Catalog::default()).unwrap()
    }

    #[test]
    fn offers_good_packages_and_explains_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "good.spk", &info("good", "1.0-1", ""));
        write(
            dir.path(),
            "dup.spk",
            &info("dup", "1.0-1", "arch=\"x86_64\"\n"),
        );
        std::fs::write(dir.path().join("broken.spk"), b"not an archive").unwrap();
        std::fs::write(dir.path().join("readme.txt"), b"ignored").unwrap();
        let catalog = scan(dir.path());
        assert_eq!(catalog.packages.len(), 1);
        assert_eq!(catalog.packages[0].spk.package(), "good");
        assert_eq!(catalog.rejected.len(), 2);
        for rejected in &catalog.rejected {
            for language in ["en", "de"] {
                let text = rejected.describe(language);
                assert!(text.contains(' '), "{text}");
            }
        }
    }

    #[test]
    fn the_same_version_twice_is_not_offered_at_all() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a.spk", &info("demo", "1.0-1", ""));
        write(
            dir.path(),
            "b.spk",
            &info("demo", "1.0-1", "displayname=\"x\"\n"),
        );
        write(dir.path(), "c.spk", &info("demo", "0.9-1", ""));
        let catalog = scan(dir.path());
        assert_eq!(catalog.packages.len(), 1);
        assert_eq!(catalog.packages[0].spk.version(), "0.9-1");
        assert_eq!(catalog.rejected.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn links_and_pipes_are_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = write(outside.path(), "x.spk", &info("demo", "1.0-1", ""));
        std::os::unix::fs::symlink(&target, dir.path().join("link.spk")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("dir")).unwrap();
        let catalog = scan(dir.path());
        assert!(catalog.packages.is_empty() && catalog.rejected.is_empty());
        assert!(open_regular(&dir.path().join("link.spk")).is_err());
        assert!(open_regular(Path::new("/dev/null")).is_err());
    }

    /// Opening a pipe would wait forever for somebody to write into it.
    #[cfg(unix)]
    #[test]
    fn a_pipe_does_not_block_the_server() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("pipe.spk");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(open_regular(&pipe).is_err()));
        let refused = finished.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(refused, Ok(true));
    }

    #[test]
    fn changed_files_are_read_again_and_unchanged_files_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "a.spk", &info("demo", "1.0-1", ""));
        let first = scan(dir.path());
        let second = Catalog::of_folder(dir.path(), &LimitsConfig::default(), &first).unwrap();
        assert!(Arc::ptr_eq(&first.packages[0], &second.packages[0]));
        assert!(first.same_packages(&second));
        write(dir.path(), "a.spk", &info("demo", "1.0-2", ""));
        let third = Catalog::of_folder(dir.path(), &LimitsConfig::default(), &second).unwrap();
        assert_eq!(third.packages[0].spk.version(), "1.0-2");
        assert!(!second.same_packages(&third));
        std::fs::remove_file(path).unwrap();
        let fourth = Catalog::of_folder(dir.path(), &LimitsConfig::default(), &third).unwrap();
        assert!(fourth.packages.is_empty());
    }

    #[test]
    fn a_half_copied_file_is_refused_until_it_is_complete() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "a.spk", &info("demo", "1.0-1", ""));
        let whole = std::fs::read(&path).unwrap();
        let mut offered = 0;
        for cut in (0..whole.len()).step_by(512) {
            std::fs::write(&path, &whole[..cut]).unwrap();
            offered += scan(dir.path()).packages.len();
        }
        assert_eq!(offered, 0);
        std::fs::write(&path, &whole).unwrap();
        assert_eq!(scan(dir.path()).packages.len(), 1);
    }

    #[test]
    fn deleted_files_in_a_recycle_bin_are_not_offered() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["#recycle", "@eaDir", ".snapshot", "visible"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
            write(
                &dir.path().join(name),
                "a.spk",
                &info(&format!("p{}", name.len()), "1.0-1", ""),
            );
        }
        let catalog = scan(dir.path());
        assert_eq!(catalog.packages.len(), 1);
        assert_eq!(catalog.packages[0].spk.package(), "p7");
        assert_eq!(catalog.folders.len(), 2);
    }

    #[test]
    fn the_number_of_files_is_limited() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..5 {
            write(
                dir.path(),
                &format!("{i}.spk"),
                &info(&format!("p{i}"), "1", ""),
            );
        }
        let limits = LimitsConfig {
            max_files: 3,
            ..LimitsConfig::default()
        };
        let catalog = Catalog::of_folder(dir.path(), &limits, &Catalog::default()).unwrap();
        assert_eq!(catalog.packages.len(), 3);
        assert!(catalog.incomplete);
    }

    #[test]
    fn the_newest_suitable_package_wins() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a.spk", &info("demo", "1.0-9", ""));
        write(dir.path(), "b.spk", &info("demo", "1.0-10", ""));
        write(
            dir.path(),
            "c.spk",
            &info("demo", "2.0-1", "").replace("noarch", "aarch64"),
        );
        write(
            dir.path(),
            "d.spk",
            &info("demo", "3.0-1", "beta=\"yes\"\n"),
        );
        let catalog = scan(dir.path());
        let device = |arch: &str, beta: bool| Device {
            platform: arch.into(),
            major: 7,
            minor: 4,
            build: 90080,
            language: "enu".into(),
            unique: None,
            beta,
        };
        let version = |d: &Device, b: Beta| {
            catalog.select(d, b, &View::public(Channel::Stable))[0]
                .spk
                .version()
                .to_owned()
        };
        assert_eq!(version(&device("r1000", false), Beta::Channel), "1.0-10");
        assert_eq!(version(&device("rtd1296", false), Beta::Channel), "2.0-1");
        assert_eq!(version(&device("r1000", true), Beta::Channel), "3.0-1");
        assert_eq!(version(&device("r1000", true), Beta::Never), "1.0-10");
        assert_eq!(version(&device("r1000", false), Beta::Always), "3.0-1");
    }
}
