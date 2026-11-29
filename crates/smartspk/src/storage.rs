//! The data folder: the database and the packages, which are never changed.
//!
//! ```text
//! smartspk.db          database
//! blobs/ab/ab12….spk   packages, named by their SHA-256
//! incoming/            packages that are not complete yet
//! smartspk.revision    replaced after every change, so that servers notice
//! ```

use std::fs::{File, OpenOptions};
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sha2::{Digest as _, Sha256};
use smartspk_db::{Database, DbError, Draft, Event, FILE, Release, Sqlite, Stamp};
use spk_format::printable;

use crate::catalog::{Outcome, Package, Reason, Rejected, blob_path, open_regular, stamp_of};
use crate::config::{LimitsConfig, explain, uid};
use crate::{check, i18n, record, t};

/// Replaced after every change.
pub const REVISION: &str = "smartspk.revision";
const BLOBS: &str = "blobs";
const INCOMING: &str = "incoming";

/// Files in `incoming` that are older were left by an interrupted attempt.
const ABANDONED: Duration = Duration::from_hours(24);

/// Folder of the packages inside a data folder.
pub fn blobs(data: &Path) -> PathBuf {
    data.join(BLOBS)
}

/// Seconds since 1970.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or_default()
}

/// A database error in words.
pub fn explain_db(data: &Path, error: &DbError) -> String {
    let path = spk_format::printable_path(&data.join(FILE));
    match error {
        DbError::OldLibrary(version) => t!("db-old-library", version = version),
        DbError::Foreign => t!("db-foreign", path = path),
        DbError::Newer { found, known } => {
            t!("db-newer", path = path, found = found, known = known)
        }
        DbError::Damaged(error) => t!("db-damaged", path = path, error = printable(error)),
        DbError::Copy(error) => t!("db-copy", path = path, error = printable(error)),
        DbError::Busy => t!("db-busy", path = path),
        DbError::Taken { arch } => t!("db-taken", arch = printable(arch)),
        DbError::Missing => t!("db-missing"),
        DbError::Other(error) => t!("db-other", path = path, error = printable(error)),
    }
}

/// Makes sure that nobody else can read or change the data folder.
pub fn check_folder(data: &Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(data).map_err(|error| explain(data, &error))?;
    let path = spk_format::printable_path(data);
    if !meta.is_dir() {
        return Err(t!("data-not-folder", path = path));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let me = uid().unwrap_or_default();
        if meta.uid() != me {
            return Err(t!("data-owner", path = path, owner = meta.uid(), user = me));
        }
        if meta.mode() & 0o077 != 0 {
            let mode = format!("{:04o}", meta.mode() & 0o7777);
            return Err(t!("data-mode", path = path, mode = mode));
        }
    }
    Ok(())
}

/// New files belong to this user alone, whatever the surroundings prefer.
fn private_files() {
    #[cfg(unix)]
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
}

/// The data folder as an absolute path without links. Creates it.
pub fn prepare(data: &Path) -> Result<PathBuf, String> {
    private_files();
    match std::fs::create_dir(data) {
        Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(explain(data, &error));
        }
        _ => {}
    }
    let data = std::fs::canonicalize(data).map_err(|error| explain(data, &error))?;
    check_folder(&data)?;
    for name in [BLOBS, INCOMING] {
        let folder = data.join(name);
        match std::fs::create_dir(&folder) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(explain(&folder, &error));
            }
            _ => check_folder(&folder)?,
        }
    }
    // A link at the place of the database could lead anywhere.
    let database = data.join(FILE);
    if std::fs::symlink_metadata(&database).is_ok_and(|meta| !meta.is_file()) {
        let path = spk_format::printable_path(&database);
        return Err(t!("data-not-file", path = path));
    }
    Ok(data)
}

/// How an attempt to add a package ended.
#[derive(Debug)]
pub enum Added {
    New(Arc<Package>),
    /// Exactly this file is there already.
    Known(Arc<Package>),
    Refused(String),
}

/// What is wrong in the data folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The file of a release is missing or unreadable.
    Missing(String),
    /// The file of a release has another content.
    Changed(String),
    /// A file without release: harmless, left by an interrupted attempt.
    Orphan(String),
}

impl Problem {
    pub fn serious(&self) -> bool {
        !matches!(self, Self::Orphan(_))
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Missing(name) => t!("verify-missing", file = name),
            Self::Changed(name) => t!("verify-changed", file = name),
            Self::Orphan(name) => t!("verify-orphan", file = name),
        }
    }
}

#[derive(Debug)]
pub struct Storage {
    data: PathBuf,
    /// What examines packages.
    program: PathBuf,
    pub db: Box<dyn Database>,
}

/// Copies and returns size and SHA-256 of what was copied.
pub fn copy(from: &mut dyn Read, to: &mut File, max: u64) -> std::io::Result<(u64, String)> {
    let mut hash = Sha256::new();
    let mut size = 0u64;
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let count = from.read(&mut buffer)?;
        let part = buffer.get(..count).unwrap_or_default();
        if part.is_empty() {
            break;
        }
        size = size.saturating_add(part.len() as u64);
        if size > max {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        hash.update(part);
        to.write_all(part)?;
    }
    Ok((size, hex(&hash.finalize())))
}

/// Size and SHA-256 of a file.
pub fn hash(path: &Path) -> std::io::Result<(u64, String)> {
    let (mut file, _) = open_regular(path)?;
    let mut hash = Sha256::new();
    let size = std::io::copy(&mut file, &mut HashWriter(&mut hash))?;
    Ok((size, hex(&hash.finalize())))
}

struct HashWriter<'a>(&'a mut Sha256);

impl std::io::Write for HashWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Makes a change in a folder (a new name) permanent.
pub fn sync_folder(folder: &Path) -> std::io::Result<()> {
    if cfg!(unix) {
        File::open(folder)?.sync_all()?;
    }
    Ok(())
}

/// Creates a file that did not exist before, for this user alone.
pub fn create_new(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Packages are read-only, so that nobody changes them by accident.
pub fn make_read_only(file: &File) -> std::io::Result<()> {
    let mut rights = file.metadata()?.permissions();
    rights.set_readonly(true);
    file.set_permissions(rights)
}

/// A file that disappears again unless it is kept.
struct Incoming {
    path: PathBuf,
    kept: bool,
}

impl Drop for Incoming {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl Storage {
    /// Opens a prepared data folder.
    pub fn open(data: &Path) -> Result<Self, String> {
        private_files();
        let db = Sqlite::open(data).map_err(|error| explain_db(data, &error))?;
        Ok(Self {
            data: data.to_owned(),
            program: check::this_program(),
            db: Box::new(db),
        })
    }

    pub fn blobs(&self) -> PathBuf {
        blobs(&self.data)
    }

    pub fn explain(&self, error: &DbError) -> String {
        explain_db(&self.data, error)
    }

    pub fn draft(action: &str, subject: String, detail: String) -> Draft {
        let actor = uid().map_or_else(|| "?".to_owned(), |uid| format!("uid {uid}"));
        Draft {
            time: now(),
            actor,
            action: action.to_owned(),
            subject,
            detail,
        }
    }

    /// Takes over a copy of a package. Whatever happens on the way, the package
    /// is offered completely or not at all.
    pub fn add(&mut self, path: &Path, limits: &LimitsConfig) -> Result<Added, String> {
        let (mut source, _) = open_regular(path).map_err(|error| explain(path, &error))?;
        self.add_from(&mut source, limits, "add", now(), false)
    }

    /// Like [`Storage::add`], for content from anywhere.
    pub fn add_from(
        &mut self,
        source: &mut dyn Read,
        limits: &LimitsConfig,
        action: &str,
        added: i64,
        withdrawn: bool,
    ) -> Result<Added, String> {
        self.clean_incoming();
        let incoming = self.data.join(INCOMING);
        let failed = |error: &std::io::Error| explain(&incoming, error);
        let (mut file, mut temporary) = self.new_incoming()?;
        let copied = copy(source, &mut file, limits.max_spk_bytes);
        let (size, sha256) = match copied {
            Ok(result) => result,
            Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => {
                return Ok(Added::Refused(t!("archive-too-large")));
            }
            Err(error) => return Err(failed(&error)),
        };
        make_read_only(&file).map_err(|e| failed(&e))?;
        file.sync_all().map_err(|e| failed(&e))?;
        // From here on only our own copy counts.
        let (file, stamp) = open_regular(&temporary.path).map_err(|e| failed(&e))?;
        let package = match check::check(&self.program, file, &temporary.path, stamp, limits) {
            Outcome::Offered(package) => package,
            Outcome::Refused(reason) => {
                let path = temporary.path.clone();
                let rejected = Rejected { path, reason };
                return Ok(Added::Refused(rejected.describe(i18n::language())));
            }
        };
        // The process that examined it is not believed blindly.
        if package.spk.sha256 != sha256 || package.spk.size != size {
            return Ok(Added::Refused(t!("reject-crashed")));
        }
        let mut archs = package.spk.archs();
        archs.sort();
        archs.dedup();
        let release = Release {
            package: package.spk.package().to_owned(),
            version: package.spk.version().to_owned(),
            archs,
            sha256,
            size,
            withdrawn,
            added,
        };
        let known = self.db.releases().map_err(|e| self.explain(&e))?;
        if known.iter().any(|r| r.sha256 == release.sha256) {
            return Ok(Added::Known(package));
        }
        let taken = known.iter().find_map(|other| {
            let same = other.package == release.package && other.version == release.version;
            let mut both = other.archs.iter().filter(|a| release.archs.contains(a));
            if same { both.next() } else { None }
        });
        if let Some(arch) = taken {
            return Ok(Added::Refused(already_there(&release, arch)));
        }
        // First the file, then the entry: what is listed is there.
        let blob = blob_path(&self.blobs(), &release.sha256);
        self.keep(&mut temporary, &blob)
            .map_err(|error| explain(&blob, &error))?;
        let subject = format!(
            "{} {} ({})",
            release.package,
            release.version,
            release.archs.join(" ")
        );
        let draft = Self::draft(action, subject, format!("sha256 {}", release.sha256));
        let bytes = record::encode(&Outcome::Offered(Arc::clone(&package)));
        match self.db.add(&release, &bytes, &draft) {
            Ok(()) => {}
            // Somebody else was faster. The file stays: it may be theirs, and
            // without an entry it is never offered.
            Err(DbError::Taken { arch }) => {
                return Ok(Added::Refused(already_there(&release, &arch)));
            }
            Err(error) => return Err(self.explain(&error)),
        }
        self.announce()?;
        Ok(Added::New(package))
    }

    fn new_incoming(&self) -> Result<(File, Incoming), String> {
        let folder = self.data.join(INCOMING);
        for attempt in 0..100u32 {
            let path = folder.join(format!("{}-{attempt}.part", std::process::id()));
            match create_new(&path) {
                Ok(file) => return Ok((file, Incoming { path, kept: false })),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(explain(&path, &error)),
            }
        }
        let error = std::io::ErrorKind::AlreadyExists.into();
        Err(explain(&folder, &error))
    }

    fn clean_incoming(&self) {
        let Ok(files) = std::fs::read_dir(self.data.join(INCOMING)) else {
            return;
        };
        for file in files.flatten() {
            let old = file
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|time| time.elapsed().ok())
                .is_some_and(|age| age > ABANDONED);
            if old {
                let _ = std::fs::remove_file(file.path());
            }
        }
    }

    /// Moves a complete file to its place and makes that permanent.
    fn keep(&self, temporary: &mut Incoming, blob: &Path) -> std::io::Result<()> {
        let folder = blob.parent().unwrap_or(&self.data);
        match std::fs::create_dir(folder) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        // Replaces at most a file of the same content, or what is left of one.
        std::fs::rename(&temporary.path, blob)?;
        temporary.kept = true;
        sync_folder(folder)?;
        sync_folder(&self.blobs())
    }

    /// Tells running servers that something changed.
    pub fn announce(&self) -> Result<(), String> {
        let path = self.data.join(REVISION);
        let temporary = self.data.join(format!("{REVISION}.{}", std::process::id()));
        let write = || -> std::io::Result<()> {
            let _ = std::fs::remove_file(&temporary);
            create_new(&temporary)?.write_all(now().to_string().as_bytes())?;
            std::fs::rename(&temporary, &path)
        };
        write().map_err(|error| explain(&path, &error))
    }

    /// Releases of a package in a version, for one architecture or for all.
    pub fn find(
        &mut self,
        package: &str,
        version: &str,
        arch: Option<&str>,
    ) -> Result<Vec<Release>, String> {
        let all = self.db.releases().map_err(|e| self.explain(&e))?;
        Ok(all
            .into_iter()
            .filter(|r| r.package == package && r.version == version)
            .filter(|r| arch.is_none_or(|arch| r.archs.iter().any(|a| a == arch)))
            .collect())
    }

    /// Withdraws a release or takes that back. The file stays either way.
    pub fn set_withdrawn(&mut self, release: &Release, withdrawn: bool) -> Result<(), String> {
        let action = if withdrawn { "yank" } else { "unyank" };
        let subject = format!(
            "{} {} ({})",
            release.package,
            release.version,
            release.archs.join(" ")
        );
        let draft = Self::draft(action, subject, format!("sha256 {}", release.sha256));
        self.db
            .set_withdrawn(&release.sha256, withdrawn, &draft)
            .map_err(|e| self.explain(&e))?;
        self.announce()
    }

    /// The whole audit log.
    pub fn events(&mut self) -> Result<Vec<Event>, String> {
        let mut all: Vec<Event> = Vec::new();
        loop {
            let after = all.last().map_or(0, |event| event.seq);
            let mut next = self
                .db
                .events(after, 10_000)
                .map_err(|e| explain_db(&self.data, &e))?;
            if next.is_empty() {
                return Ok(all);
            }
            all.append(&mut next);
        }
    }

    /// Examines the database and reads every package.
    pub fn verify(&mut self) -> Result<Vec<Problem>, String> {
        self.db.examine().map_err(|e| self.explain(&e))?;
        let blobs = self.blobs();
        let mut problems = Vec::new();
        let mut known = std::collections::HashSet::new();
        for release in self.db.releases().map_err(|e| self.explain(&e))? {
            let path = blob_path(&blobs, &release.sha256);
            let name = printable(&format!(
                "{} {} ({})",
                release.package,
                release.version,
                path.display()
            ));
            match hash(&path) {
                Ok((size, sha256)) if size == release.size && sha256 == release.sha256 => {}
                Ok(_) => problems.push(Problem::Changed(name)),
                Err(_) => problems.push(Problem::Missing(name)),
            }
            known.insert(path);
        }
        for folder in std::fs::read_dir(&blobs)
            .map_err(|error| explain(&blobs, &error))?
            .flatten()
        {
            let files = std::fs::read_dir(folder.path()).into_iter().flatten();
            for path in files.flatten().map(|file| file.path()) {
                if !known.contains(&path) {
                    let name = spk_format::printable_path(&path);
                    problems.push(Problem::Orphan(name));
                }
            }
        }
        Ok(problems)
    }
}

fn already_there(release: &Release, arch: &str) -> String {
    t!(
        "add-taken",
        package = printable(&release.package),
        version = printable(&release.version),
        arch = printable(arch)
    )
}

/// The answer about a stored package, from its record.
pub fn stored(bytes: &[u8], sha256: &str, path: &Path, stamp: Stamp) -> Outcome {
    match record::decode(bytes, path, stamp) {
        Some(Outcome::Offered(package)) if package.spk.sha256 == sha256 => {
            match Arc::try_unwrap(package) {
                Ok(package) => Outcome::Offered(Arc::new(Package {
                    stored: true,
                    ..package
                })),
                Err(_) => Outcome::Refused(Reason::Altered),
            }
        }
        _ => Outcome::Refused(Reason::Altered),
    }
}

/// The stamp of a file that is a regular file.
pub fn stamp(path: &Path) -> std::io::Result<Stamp> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_file() {
        Ok(stamp_of(&meta))
    } else {
        Err(std::io::Error::other("not a regular file"))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::catalog::read_package;
    use crate::catalog::tests::{info, write};
    use crate::check::tests::impostor;

    fn opened(dir: &Path) -> Storage {
        use std::os::unix::fs::DirBuilderExt;
        let data = dir.join("data");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&data)
            .unwrap();
        for name in [BLOBS, INCOMING] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(data.join(name))
                .unwrap();
        }
        Storage::open(&data).unwrap()
    }

    /// A process that a package has taken over could report a harmless package.
    #[test]
    fn a_lying_check_process_stores_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let limits = LimitsConfig::default();
        let path = write(dir.path(), "a.spk", &info("demo", "1.0-1", ""));
        let honest = Outcome::of(read_package(&path, &limits));
        let text = String::from_utf8(record::encode(&honest)).unwrap();
        let Outcome::Offered(package) = honest else {
            unreachable!()
        };
        let mut storage = opened(dir.path());
        let lie = text.replace(&package.spk.sha256, &"a".repeat(64));
        std::fs::write(dir.path().join("answer"), &lie).unwrap();
        let script = format!("cat {}/answer", dir.path().display());
        storage.program = impostor(dir.path(), &script);
        let added = storage.add(&path, &limits).unwrap();
        assert!(matches!(added, Added::Refused(_)), "{added:?}");
        assert_eq!(storage.db.releases().unwrap(), []);
        // The truth from the same process is accepted.
        std::fs::write(dir.path().join("answer"), &text).unwrap();
        let added = storage.add(&path, &limits).unwrap();
        assert!(matches!(added, Added::New(_)), "{added:?}");
        assert_eq!(storage.verify().unwrap(), []);
    }

    #[test]
    fn records_of_other_packages_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(dir.path(), "a.spk", &info("demo", "1.0-1", ""));
        let outcome = Outcome::of(read_package(&path, &LimitsConfig::default()));
        let bytes = record::encode(&outcome);
        let Outcome::Offered(package) = outcome else {
            unreachable!()
        };
        let sha256 = package.spk.sha256.as_str();
        let good = stored(&bytes, sha256, &path, package.stamp);
        assert!(matches!(good, Outcome::Offered(package) if package.stored));
        for (sha256, bytes) in [
            ("b".repeat(64).as_str(), bytes.as_slice()),
            (sha256, b"nonsense"),
        ] {
            let bad = stored(bytes, sha256, &path, package.stamp);
            assert!(matches!(bad, Outcome::Refused(Reason::Altered)));
        }
    }

    /// A database that looks at the packages at the moment of the entry.
    #[derive(Debug)]
    struct Witness {
        inner: Box<dyn Database>,
        blobs: PathBuf,
        fails: bool,
    }

    impl Database for Witness {
        fn seen(&mut self, path: &[u8]) -> Result<Option<smartspk_db::Seen>, DbError> {
            self.inner.seen(path)
        }

        fn remember(
            &mut self,
            seen: &[smartspk_db::Seen],
            gone: &[Vec<u8>],
        ) -> Result<(), DbError> {
            self.inner.remember(seen, gone)
        }

        fn seen_paths(&mut self) -> Result<Vec<Vec<u8>>, DbError> {
            self.inner.seen_paths()
        }

        fn add(&mut self, release: &Release, record: &[u8], draft: &Draft) -> Result<(), DbError> {
            let found = hash(&blob_path(&self.blobs, &release.sha256)).unwrap();
            assert_eq!(found, (release.size, release.sha256.clone()));
            if self.fails {
                return Err(DbError::Busy);
            }
            self.inner.add(release, record, draft)
        }

        fn set_withdrawn(&mut self, sha: &str, on: bool, draft: &Draft) -> Result<(), DbError> {
            self.inner.set_withdrawn(sha, on, draft)
        }

        fn releases(&mut self) -> Result<Vec<Release>, DbError> {
            self.inner.releases()
        }

        fn record(&mut self, sha256: &str) -> Result<Option<Vec<u8>>, DbError> {
            self.inner.record(sha256)
        }

        fn log(&mut self, draft: &Draft) -> Result<(), DbError> {
            self.inner.log(draft)
        }

        fn events(&mut self, after: i64, limit: usize) -> Result<Vec<Event>, DbError> {
            self.inner.events(after, limit)
        }

        fn import_events(&mut self, events: &[Event]) -> Result<(), DbError> {
            self.inner.import_events(events)
        }

        fn examine(&mut self) -> Result<(), DbError> {
            self.inner.examine()
        }
    }

    /// A source that looks for packages while it is being read.
    struct Slow<'a>(&'a [u8], PathBuf);

    impl Read for Slow<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            assert_eq!(std::fs::read_dir(&self.1).unwrap().count(), 0);
            let some = buffer.len().min(1000);
            self.0.read(buffer.get_mut(..some).unwrap())
        }
    }

    /// Killing processes finds a wrong order only by chance, so it is also
    /// observed directly: no name before the content is complete, no entry
    /// before the file is in its place.
    #[test]
    fn first_the_content_then_the_name_then_the_entry() {
        let dir = tempfile::tempdir().unwrap();
        let limits = LimitsConfig::default();
        let path = write(dir.path(), "a.spk", &info("demo", "1.0-1", ""));
        let outcome = Outcome::of(read_package(&path, &limits));
        std::fs::write(dir.path().join("answer"), record::encode(&outcome)).unwrap();
        let script = format!("cat {}/answer", dir.path().display());
        let storage = opened(dir.path());
        let mut storage = Storage {
            program: impostor(dir.path(), &script),
            db: Box::new(Witness {
                blobs: storage.blobs(),
                inner: storage.db,
                fails: true,
            }),
            data: storage.data,
        };
        let content = std::fs::read(&path).unwrap();
        let mut source = Slow(&content, storage.blobs());
        let failed = storage.add_from(&mut source, &limits, "add", 0, false);
        assert!(failed.is_err(), "{failed:?}");
        assert_eq!(storage.db.releases().unwrap(), []);
        // What the failure left is harmless and does not stand in the way.
        let left = storage.verify().unwrap();
        assert!(matches!(left.as_slice(), [Problem::Orphan(_)]), "{left:?}");
        let inner = Sqlite::open(&storage.data).unwrap();
        storage.db = Box::new(Witness {
            blobs: storage.blobs(),
            inner: Box::new(inner),
            fails: false,
        });
        let added = storage.add(&path, &limits).unwrap();
        assert!(matches!(added, Added::New(_)), "{added:?}");
        assert_eq!(storage.verify().unwrap(), []);
    }

    #[test]
    fn verify_examines_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let mut storage = opened(dir.path());
        let draft = Storage::draft("add", String::new(), String::new());
        let gap = Event::following(Some((5, "0")), draft);
        storage.db.import_events(&[gap]).unwrap();
        assert!(storage.verify().is_err());
    }
}
