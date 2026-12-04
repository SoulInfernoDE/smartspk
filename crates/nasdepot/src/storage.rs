//! The data folder: the database and the packages, which are never changed.
//!
//! ```text
//! nasdepot.db          database
//! blobs/ab/ab12….spk   packages, named by their SHA-256
//! incoming/            packages that are not complete yet
//! secrets/             what sources need, readable for this user alone
//! waiting/             uploaded packages that nobody released yet
//! trusted_root.json    other roots of trust for attestations, if wanted
//! nasdepot.revision    replaced after every change, so that servers notice
//! ```

use std::fs::{File, OpenOptions};
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nasdepot_db::{Channel, Database, DbError, Draft, Event, FILE, Release, Stamp, Waiting};
use sha2::{Digest as _, Sha256};
use spk_format::printable;

use crate::catalog::{
    Outcome, Package, Proof, Reason, Rejected, blob_path, open_regular, stamp_of,
};
use crate::config::{LimitsConfig, UploadsConfig, explain, uid};
use crate::database::{self, Hold, Opener};
use crate::{check, i18n, record, t};

/// Replaced after every change.
pub const REVISION: &str = "nasdepot.revision";
const BLOBS: &str = "blobs";
const INCOMING: &str = "incoming";
const WAITING: &str = "waiting";
const SECRETS: &str = "secrets";
/// Roots of trust for attestations, if there are others than those built in.
pub const ROOTS: &str = "trusted_root.json";
/// Secrets and certificates are short.
const MAX_SECRET: u64 = 256 * 1024;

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
        DbError::NameTaken => t!("token-name-taken"),
        DbError::Missing => t!("db-missing"),
        DbError::Unattested => t!("db-unattested"),
        DbError::OldServer(version) => t!("db-old-server", version = printable(version)),
        DbError::Away(error) => t!("db-away", error = printable(error)),
        DbError::Unfit(encoding) => t!("db-unfit", encoding = printable(encoding)),
        DbError::Elsewhere => t!("db-elsewhere"),
        DbError::NotEmpty => t!("db-not-empty"),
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
    database::adopt_old_names(&data)?;
    for name in [BLOBS, INCOMING, WAITING, SECRETS] {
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
    _hold: Option<Arc<Hold>>,
    server: Option<String>,
}

/// Tells servers that something changed in this data folder.
pub fn announce(data: &Path) -> Result<(), String> {
    let path = data.join(REVISION);
    let temporary = data.join(format!("{REVISION}.{}", std::process::id()));
    let write = || -> std::io::Result<()> {
        let _ = std::fs::remove_file(&temporary);
        create_new(&temporary)?.write_all(now().to_string().as_bytes())?;
        std::fs::rename(&temporary, &path)
    };
    write().map_err(|error| explain(&path, &error))
}

/// What is attested about which package, by somebody who is still trusted.
pub(crate) fn proofs_of(
    identities: &[nasdepot_db::Identity],
    attestations: Vec<nasdepot_db::Attestation>,
) -> std::collections::HashMap<String, Proof> {
    let mut proofs = std::collections::HashMap::new();
    for one in attestations {
        let by = identities
            .iter()
            .find(|i| i.name == one.identity && !i.removed);
        let proof = match by {
            None => continue,
            Some(identity) if identity.public => Proof {
                public: true,
                repository: one.repository,
                commit: one.commit,
                run: one.run,
            },
            Some(_) => Proof::default(),
        };
        let place: &mut Proof = proofs.entry(one.sha256).or_default();
        if !place.public {
            *place = proof;
        }
    }
    proofs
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

/// A file in `incoming` that was examined and may become a release.
struct Complete {
    package: Arc<Package>,
    temporary: Incoming,
}

impl Complete {
    fn release(&self) -> Release {
        let spk = &self.package.spk;
        let mut archs = spk.archs();
        archs.sort();
        archs.dedup();
        Release {
            package: spk.package().to_owned(),
            version: spk.version().to_owned(),
            archs,
            sha256: spk.sha256.clone(),
            size: spk.size,
            withdrawn: false,
            reason: String::new(),
            channel: Channel::Stable,
            origin: LOCAL.to_owned(),
            added: now(),
        }
    }
}

/// How a package gets into the storage.
#[derive(Clone, Debug)]
pub struct Terms {
    pub added: i64,
    pub withdrawn: bool,
    pub reason: String,
    pub channel: Channel,
    pub origin: String,
}

impl Terms {
    /// The usual case.
    pub fn new() -> Self {
        Self {
            added: now(),
            withdrawn: false,
            reason: String::new(),
            channel: Channel::Stable,
            origin: LOCAL.to_owned(),
        }
    }
}

impl Default for Terms {
    fn default() -> Self {
        Self::new()
    }
}

/// A package that arrives piece by piece. Dropped, nothing of it is left.
pub struct Upload {
    file: File,
    temporary: Incoming,
    hash: Sha256,
    size: u64,
    expected: u64,
}

impl std::fmt::Debug for Upload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Upload({} of {})", self.size, self.expected)
    }
}

impl Upload {
    /// Never more than what was announced.
    pub fn write(&mut self, part: &[u8]) -> std::io::Result<()> {
        let size = self.size.saturating_add(part.len() as u64);
        if size > self.expected {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.file.write_all(part)?;
        self.hash.update(part);
        self.size = size;
        Ok(())
    }

    /// Checksum of what arrived so far.
    pub fn sha256(&self) -> String {
        hex(&self.hash.clone().finalize())
    }

    /// What is still to come.
    pub fn missing(&self) -> u64 {
        self.expected.saturating_sub(self.size)
    }
}

/// How an upload ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Held {
    New(Waiting),
    /// Exactly this file is waiting already.
    Known(Waiting),
    /// The version exists, with another content or released already.
    Exists(String),
    /// The token does not cover this package.
    Forbidden,
    Refused(String),
}

/// Reasons are for people: one line, and not a whole book.
fn clean_reason(text: &str) -> String {
    let short: String = text.trim().chars().take(500).collect();
    printable(&short)
}

/// How a package got here, as far as everybody may know: not from whom.
const LOCAL: &str = "local";

fn origin_of(token: &str) -> &'static str {
    if token.starts_with(crate::token::SOURCE) {
        "source"
    } else {
        "upload"
    }
}

/// How a token appears in the audit log.
pub fn actor_of(token: &str) -> String {
    format!("token {token}")
}

fn local_actor() -> String {
    uid().map_or_else(|| "?".to_owned(), |uid| format!("uid {uid}"))
}

fn subject(release: &Release) -> String {
    format!(
        "{} {} ({})",
        release.package,
        release.version,
        release.archs.join(" ")
    )
}

/// What a waiting package becomes.
fn release_of(held: &Waiting) -> Release {
    Release {
        package: held.package.clone(),
        version: held.version.clone(),
        archs: held.archs.clone(),
        sha256: held.sha256.clone(),
        size: held.size,
        withdrawn: false,
        reason: String::new(),
        channel: held.channel,
        origin: origin_of(&held.token).to_owned(),
        added: now(),
    }
}

/// The architecture for which the same version exists already.
fn taken(known: &[Release], release: &Release) -> Option<String> {
    known.iter().find_map(|other| {
        let same = other.package == release.package && other.version == release.version;
        let mut both = other.archs.iter().filter(|a| release.archs.contains(a));
        if same { both.next().cloned() } else { None }
    })
}

impl Storage {
    /// Opens a prepared data folder.
    pub fn open(data: &Path) -> Result<Self, String> {
        Self::open_with(data, &Opener::File)
    }

    /// Opens the database that was configured.
    pub fn open_with(data: &Path, opener: &Opener) -> Result<Self, String> {
        private_files();
        let hold = database::hold(data, false)?;
        Ok(Self {
            data: data.to_owned(),
            program: check::this_program(),
            db: opener.open(data)?,
            _hold: Some(Arc::new(hold)),
            server: database::mark(data)?.map(|mark| mark.id),
        })
    }

    pub fn blobs(&self) -> PathBuf {
        blobs(&self.data)
    }

    pub fn explain(&self, error: &DbError) -> String {
        explain_db(&self.data, error)
    }

    pub fn draft(action: &str, subject: String, detail: String) -> Draft {
        Self::draft_by(local_actor(), action, subject, detail)
    }

    pub fn draft_by(actor: String, action: &str, subject: String, detail: String) -> Draft {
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
        self.add_from(&mut source, limits, "add", &Terms::new())
    }

    /// Like [`Storage::add`], with other terms than usual.
    pub fn add_as(
        &mut self,
        path: &Path,
        limits: &LimitsConfig,
        terms: &Terms,
    ) -> Result<Added, String> {
        let (mut source, _) = open_regular(path).map_err(|error| explain(path, &error))?;
        self.add_from(&mut source, limits, "add", terms)
    }

    /// Like [`Storage::add`], for content from anywhere.
    pub fn add_from(
        &mut self,
        source: &mut dyn Read,
        limits: &LimitsConfig,
        action: &str,
        terms: &Terms,
    ) -> Result<Added, String> {
        let (mut file, temporary) = self.new_incoming()?;
        let copied = copy(source, &mut file, limits.max_spk_bytes);
        let (size, sha256) = match copied {
            Ok(result) => result,
            Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => {
                return Ok(Added::Refused(t!("archive-too-large")));
            }
            Err(error) => return Err(explain(&self.data.join(INCOMING), &error)),
        };
        let mut complete = match self.complete(file, temporary, size, &sha256, limits)? {
            Ok(complete) => complete,
            Err(refused) => return Ok(Added::Refused(refused)),
        };
        let release = Release {
            withdrawn: terms.withdrawn,
            reason: terms.reason.clone(),
            channel: terms.channel,
            origin: terms.origin.clone(),
            added: terms.added,
            ..complete.release()
        };
        let package = Arc::clone(&complete.package);
        let known = self.db.releases().map_err(|e| self.explain(&e))?;
        if known.iter().any(|r| r.sha256 == release.sha256) {
            return Ok(Added::Known(package));
        }
        if let Some(arch) = taken(&known, &release) {
            return Ok(Added::Refused(already_there(&release, &arch)));
        }
        if !self.attested(&release.package, &release.sha256)? {
            return Ok(Added::Refused(t!("db-unattested")));
        }
        // First the file, then the entry: what is listed is there.
        let blob = blob_path(&self.blobs(), &release.sha256);
        self.keep(&mut complete.temporary, &blob)
            .map_err(|error| explain(&blob, &error))?;
        let draft = Self::draft(
            action,
            subject(&release),
            format!("sha256 {}", release.sha256),
        );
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

    /// Examines a file without taking it over. The inner error says why it is refused.
    pub fn examine(
        &self,
        path: &Path,
        limits: &LimitsConfig,
    ) -> Result<Result<Arc<Package>, String>, String> {
        let (file, stamp) = open_regular(path).map_err(|error| explain(path, &error))?;
        match check::check(&self.program, file, path, stamp, limits) {
            Outcome::Offered(package) => Ok(Ok(package)),
            Outcome::Refused(reason) => {
                let path = path.to_owned();
                Ok(Err(Rejected { path, reason }.describe(i18n::language())))
            }
        }
    }

    /// Examines a file in `incoming` that was written completely. The inner
    /// error says why the package is refused.
    fn complete(
        &self,
        file: File,
        temporary: Incoming,
        size: u64,
        sha256: &str,
        limits: &LimitsConfig,
    ) -> Result<Result<Complete, String>, String> {
        let incoming = self.data.join(INCOMING);
        let failed = |error: &std::io::Error| explain(&incoming, error);
        make_read_only(&file).map_err(|e| failed(&e))?;
        file.sync_all().map_err(|e| failed(&e))?;
        drop(file);
        // From here on only our own copy counts.
        let (file, stamp) = open_regular(&temporary.path).map_err(|e| failed(&e))?;
        let package = match check::check(&self.program, file, &temporary.path, stamp, limits) {
            Outcome::Offered(package) => package,
            Outcome::Refused(reason) => {
                let path = temporary.path.clone();
                let rejected = Rejected { path, reason };
                return Ok(Err(rejected.describe(i18n::language())));
            }
        };
        // The process that examined it is not believed blindly.
        if package.spk.sha256 != sha256 || package.spk.size != size {
            return Ok(Err(t!("reject-crashed")));
        }
        Ok(Ok(Complete { package, temporary }))
    }

    /// Where a package is that nobody released yet.
    pub fn waiting_path(&self, sha256: &str) -> PathBuf {
        self.data.join(WAITING).join(format!("{sha256}.spk"))
    }

    /// Starts to take a package over piece by piece.
    pub fn begin_upload(&self, size: u64) -> Result<Upload, String> {
        let (file, temporary) = self.new_incoming()?;
        Ok(Upload {
            file,
            temporary,
            hash: Sha256::new(),
            size: 0,
            expected: size,
        })
    }

    /// Examines an upload and puts it into quarantine. `allowed` says whether
    /// this package may be uploaded, and whether its name is known already.
    pub fn finish_upload(
        &mut self,
        upload: Upload,
        limits: &LimitsConfig,
        token: &str,
        channel: Channel,
        allowed: impl FnOnce(&str, bool) -> bool,
    ) -> Result<Held, String> {
        if upload.size != upload.expected {
            return Ok(Held::Refused(t!("archive-truncated")));
        }
        let sha256 = hex(&upload.hash.finalize());
        let done = self.complete(upload.file, upload.temporary, upload.size, &sha256, limits)?;
        let mut complete = match done {
            Ok(complete) => complete,
            Err(refused) => return Ok(Held::Refused(refused)),
        };
        let release = complete.release();
        let known = self.db.releases().map_err(|e| self.explain(&e))?;
        let exists = known.iter().any(|r| r.package == release.package);
        if !allowed(&release.package, exists) {
            return Ok(Held::Forbidden);
        }
        // Names that differ only in case are a mistake or a trap.
        let twin = known.iter().find(|r| {
            r.package != release.package && r.package.eq_ignore_ascii_case(&release.package)
        });
        if let Some(twin) = twin {
            let other = printable(&twin.package);
            return Ok(Held::Refused(t!("upload-twin", package = other)));
        }
        let waiting = self.db.waiting().map_err(|e| self.explain(&e))?;
        if let Some(same) = waiting.iter().find(|w| w.sha256 == release.sha256) {
            return Ok(Held::Known(same.clone()));
        }
        if let Some(arch) = taken(&known, &release) {
            return Ok(Held::Exists(already_there(&release, &arch)));
        }
        let held = Waiting {
            package: release.package.clone(),
            version: release.version.clone(),
            archs: release.archs.clone(),
            sha256: release.sha256.clone(),
            size: release.size,
            uploaded: now(),
            token: token.to_owned(),
            channel,
        };
        let path = self.waiting_path(&held.sha256);
        self.move_to(&mut complete.temporary, &path)
            .map_err(|error| explain(&path, &error))?;
        let bytes = record::encode(&Outcome::Offered(Arc::clone(&complete.package)));
        let detail = format!("sha256 {}", held.sha256);
        let draft = Self::draft_by(actor_of(token), "upload", subject(&release), detail);
        match self.db.hold(&held, &bytes, &draft) {
            Ok(()) => Ok(Held::New(held)),
            Err(DbError::Taken { arch }) => Ok(Held::Exists(already_there(&release, &arch))),
            Err(error) => Err(self.explain(&error)),
        }
    }

    /// What is waiting under this number.
    pub fn held(&mut self, sha256: &str) -> Result<Option<Waiting>, String> {
        let all = self.db.waiting().map_err(|e| self.explain(&e))?;
        Ok(all.into_iter().find(|w| w.sha256 == sha256))
    }

    /// Releases a package that is waiting. What was examined is exactly what is
    /// released: its content is compared once more.
    pub fn approve(
        &mut self,
        held: &Waiting,
        channel: Channel,
        actor: Option<String>,
    ) -> Result<(), String> {
        let release = release_of(held);
        let known = self.db.releases().map_err(|e| self.explain(&e))?;
        if let Some(arch) = taken(&known, &release) {
            return Err(already_there(&release, &arch));
        }
        if !self.attested(&held.package, &held.sha256)? {
            return Err(t!("db-unattested"));
        }
        let expected = (held.size, held.sha256.clone());
        let blob = blob_path(&self.blobs(), &held.sha256);
        let path = self.waiting_path(&held.sha256);
        let sound = |path: &Path| hash(path).is_ok_and(|found| found == expected);
        if sound(&path) {
            let mut file = Incoming {
                path: path.clone(),
                kept: true,
            };
            self.keep(&mut file, &blob)
                .map_err(|error| explain(&blob, &error))?;
        // An interrupted attempt has moved it already.
        } else if !sound(&blob) {
            let file = spk_format::printable_path(&path);
            return Err(t!("verify-changed", file = file));
        }
        let actor = actor.unwrap_or_else(local_actor);
        let detail = format!("sha256 {} channel {}", held.sha256, channel.name());
        let draft = Self::draft_by(actor, "release", subject(&release), detail);
        self.db
            .promote(&held.sha256, channel, &release.origin, now(), &draft)
            .map_err(|e| self.explain(&e))?;
        self.announce()
    }

    /// Whether a package may be released as far as attestations are concerned.
    pub fn attested(&mut self, package: &str, sha256: &str) -> Result<bool, String> {
        let demands = self.db.demands().map_err(|e| self.explain(&e))?;
        let demand = demands
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(package));
        let Some((_, wanted)) = demand else {
            return Ok(true);
        };
        let known = self.db.attestations(Some(sha256));
        let known = known.map_err(|e| self.explain(&e))?;
        let all = self.db.identities().map_err(|e| self.explain(&e))?;
        let active = all.iter().any(|i| i.name == wanted && !i.removed);
        Ok(active && known.iter().any(|one| one.identity == wanted))
    }

    /// What is attested about which package, by somebody who is still trusted. What
    /// nobody may know is not passed on at all.
    pub fn proofs(&mut self) -> Result<std::collections::HashMap<String, Proof>, String> {
        let all = self.db.identities().map_err(|e| self.explain(&e))?;
        let known = self.db.attestations(None);
        Ok(proofs_of(&all, known.map_err(|e| self.explain(&e))?))
    }

    /// The database on a server this folder belongs to.
    pub fn server(&self) -> Option<&str> {
        self.server.as_deref()
    }

    pub fn folder(&self) -> &Path {
        &self.data
    }

    /// Examines statements about a package, and keeps those that fit an identity.
    /// The result are the names of these identities, at least one.
    #[cfg(unix)]
    pub fn vouch(
        &mut self,
        package: &str,
        sha256: &str,
        text: &str,
        actor: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let all = self.db.identities().map_err(|e| self.explain(&e))?;
        let tokens = self.db.tokens().map_err(|e| self.explain(&e))?;
        let mine = |name: &str| {
            let token = crate::identity::token_name(name);
            let covers =
                |t: &nasdepot_db::Token| t.name == token && crate::token::covers(t, package, true);
            tokens.iter().any(covers)
        };
        let path = self.data.join(ROOTS);
        let roots = match std::fs::read_to_string(&path) {
            Ok(roots) => Some(roots),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(explain(&path, &error)),
        };
        let mut last = t!("vouch-none");
        let mut found = Vec::new();
        let started = std::time::Instant::now();
        for bundle in crate::vouch::bundles(text) {
            // Others are waiting meanwhile.
            if started.elapsed() > Duration::from_secs(20) {
                break;
            }
            let claims = crate::vouch::claims(&self.program, sha256, &bundle, roots.as_deref());
            let claims = match claims {
                Ok(claims) => claims,
                Err(error) => {
                    last = error;
                    continue;
                }
            };
            let fitting = all.iter().filter(|identity| {
                identity.kind == crate::identity::GITHUB
                    && mine(&identity.name)
                    && crate::identity::fits(identity, &claims)
            });
            last = t!("vouch-stranger", workflow = printable(&claims.workflow));
            for identity in fitting {
                let attestation = nasdepot_db::Attestation {
                    sha256: sha256.to_owned(),
                    identity: identity.name.clone(),
                    repository: claims.repository.clone(),
                    commit: claims.commit.clone(),
                    reference: claims.reference.clone(),
                    run: claims.run.clone(),
                    bundle: bundle.clone(),
                    time: now(),
                };
                let actor = actor.map_or_else(local_actor, str::to_owned);
                let detail = format!("{} sha256 {sha256}", identity.name);
                let draft = Self::draft_by(actor, "attest", package.to_owned(), detail);
                let done = self.db.attest(&attestation, &draft);
                done.map_err(|e| self.explain(&e))?;
                found.push(identity.name.clone());
            }
        }
        if found.is_empty() {
            return Err(last);
        }
        Ok(found)
    }

    /// Throws away a package that is waiting. It was never offered to anybody,
    /// so its version is free again.
    pub fn discard(
        &mut self,
        held: &Waiting,
        action: &str,
        actor: Option<String>,
    ) -> Result<(), String> {
        let actor = actor.unwrap_or_else(local_actor);
        let detail = format!("sha256 {}", held.sha256);
        let draft = Self::draft_by(actor, action, subject(&release_of(held)), detail);
        self.db
            .discard(&held.sha256, &draft)
            .map_err(|e| self.explain(&e))?;
        // The entry decides. A file without one is harmless.
        let _ = std::fs::remove_file(self.waiting_path(&held.sha256));
        Ok(())
    }

    fn secret_path(&self, source: &str, kind: &str) -> PathBuf {
        self.data.join(SECRETS).join(format!("{source}.{kind}"))
    }

    /// Something a source needs, without the line ends around it.
    pub fn secret(&self, source: &str, kind: &str) -> Result<Option<String>, String> {
        let path = self.secret_path(source, kind);
        let mut text = String::new();
        match open_regular(&path) {
            Ok((file, _)) => {
                let read = file.take(MAX_SECRET).read_to_string(&mut text);
                read.map_err(|error| explain(&path, &error))?;
                Ok(Some(text.trim().to_owned()))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(explain(&path, &error)),
        }
    }

    /// Keeps something a source needs.
    pub fn keep_secret(&self, source: &str, kind: &str, text: &str) -> Result<(), String> {
        let path = self.secret_path(source, kind);
        let write = || -> std::io::Result<()> {
            let mut file = create_new(&path)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            sync_folder(&self.data.join(SECRETS))
        };
        write().map_err(|error| explain(&path, &error))
    }

    pub fn forget_secrets(&self, source: &str) {
        for kind in ["token", "hook", "ca"] {
            let _ = std::fs::remove_file(self.secret_path(source, kind));
        }
    }

    /// Whether there is room for so many bytes more.
    pub fn room(&mut self, coming: u64, uploads: &UploadsConfig) -> Result<bool, String> {
        let releases = self.db.releases().map_err(|e| self.explain(&e))?;
        let waiting = self.db.waiting().map_err(|e| self.explain(&e))?;
        let total = releases
            .iter()
            .map(|release| release.size)
            .chain(waiting.iter().map(|held| held.size))
            .fold(coming, u64::saturating_add);
        let free = self.free_bytes();
        let room = total <= uploads.max_total_bytes
            && free.saturating_sub(coming) >= uploads.min_free_bytes;
        if !room {
            tracing::warn!("{}", t!("upload-full-log"));
        }
        Ok(room)
    }

    /// Bytes that are free on the drive of the data folder.
    pub fn free_bytes(&self) -> u64 {
        #[cfg(unix)]
        {
            rustix::fs::statvfs(&self.data).map_or(0, |fs| fs.f_bavail.saturating_mul(fs.f_frsize))
        }
        #[cfg(not(unix))]
        u64::MAX
    }

    fn new_incoming(&self) -> Result<(File, Incoming), String> {
        self.clean_incoming();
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

    /// Moves a complete file into the storage and makes that permanent.
    fn keep(&self, temporary: &mut Incoming, blob: &Path) -> std::io::Result<()> {
        let folder = blob.parent().unwrap_or(&self.data);
        match std::fs::create_dir(folder) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        self.move_to(temporary, blob)?;
        sync_folder(&self.blobs())
    }

    fn move_to(&self, temporary: &mut Incoming, place: &Path) -> std::io::Result<()> {
        // Replaces at most a file of the same content, or what is left of one.
        std::fs::rename(&temporary.path, place)?;
        temporary.kept = true;
        sync_folder(place.parent().unwrap_or(&self.data))
    }

    /// Tells running servers that something changed.
    pub fn announce(&self) -> Result<(), String> {
        announce(&self.data)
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
    pub fn set_withdrawn(
        &mut self,
        release: &Release,
        withdrawn: bool,
        reason: &str,
        actor: Option<String>,
    ) -> Result<(), String> {
        let action = if withdrawn { "yank" } else { "unyank" };
        let actor = actor.unwrap_or_else(local_actor);
        let reason = clean_reason(reason);
        let mut detail = format!("sha256 {}", release.sha256);
        if !reason.is_empty() {
            detail = format!("{detail} reason {reason}");
        }
        let draft = Self::draft_by(actor, action, subject(release), detail);
        let reason = if withdrawn { reason.as_str() } else { "" };
        self.db
            .set_withdrawn(&release.sha256, withdrawn, reason, &draft)
            .map_err(|e| self.explain(&e))?;
        self.announce()
    }

    /// Moves a release into another channel.
    pub fn set_channel(
        &mut self,
        release: &Release,
        channel: Channel,
        actor: Option<String>,
    ) -> Result<(), String> {
        let actor = actor.unwrap_or_else(local_actor);
        let detail = format!("sha256 {} channel {}", release.sha256, channel.name());
        let draft = Self::draft_by(actor, "move", subject(release), detail);
        self.db
            .set_channel(&release.sha256, channel, &draft)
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
        for held in self.db.waiting().map_err(|e| self.explain(&e))? {
            let path = self.waiting_path(&held.sha256);
            let name = printable(&format!(
                "{} {} ({})",
                held.package,
                held.version,
                path.display()
            ));
            let expected = (held.size, held.sha256.clone());
            match hash(&path) {
                Ok(found) if found == expected => {}
                Ok(_) => problems.push(Problem::Changed(name)),
                Err(_) => {
                    // An interrupted release has moved it already.
                    let blob = blob_path(&blobs, &held.sha256);
                    if hash(&blob).is_ok_and(|found| found == expected) {
                        known.insert(blob);
                    } else {
                        problems.push(Problem::Missing(name));
                    }
                }
            }
            known.insert(path);
        }
        let waiting = std::fs::read_dir(self.data.join(WAITING))
            .into_iter()
            .flatten();
        for path in waiting.flatten().map(|file| file.path()) {
            if !known.contains(&path) {
                problems.push(Problem::Orphan(spk_format::printable_path(&path)));
            }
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
    use nasdepot_db::Sqlite;
    use nasdepot_db::Token;

    fn opened(dir: &Path) -> Storage {
        use std::os::unix::fs::DirBuilderExt;
        let data = dir.join("data");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&data)
            .unwrap();
        for name in [BLOBS, INCOMING, WAITING] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(data.join(name))
                .unwrap();
        }
        Storage::open(&data).unwrap()
    }

    fn trust(
        storage: &mut Storage,
        name: &str,
        package: &str,
        change: impl FnOnce(&mut nasdepot_db::Identity),
    ) {
        let mut one = nasdepot_db::Identity {
            name: name.into(),
            kind: "github".into(),
            issuer: crate::identity::GITHUB_ISSUER.into(),
            repository: "someone/demo".into(),
            repository_id: "12".into(),
            owner_id: "34".into(),
            workflow: ".github/workflows/a.yml".into(),
            reference: "refs/tags/v*".into(),
            ..nasdepot_db::Identity::default()
        };
        change(&mut one);
        let wish = crate::token::Wish {
            name: crate::identity::token_name(name),
            rights: vec!["upload".into()],
            packages: vec![package.into()],
            days: 1,
            ..crate::token::Wish::default()
        };
        let token = wish.grant(&crate::token::Secret::generate().unwrap());
        let draft = Storage::draft("identity-add", name.into(), String::new());
        let added = storage.db.add_identity(&one, &token.unwrap(), &draft);
        added.unwrap();
    }

    /// What a genuine statement says has to fit, and only counts for the packages
    /// of the identity it fits.
    #[test]
    fn statements_count_for_the_identity_they_fit() {
        let dir = tempfile::tempdir().unwrap();
        let claims = crate::vouch::Claims {
            issuer: crate::identity::GITHUB_ISSUER.into(),
            repository: "https://github.com/someone/demo".into(),
            repository_id: "12".into(),
            owner_id: "34".into(),
            workflow: "https://github.com/someone/demo/.github/workflows/a.yml@refs/tags/v1".into(),
            reference: "refs/tags/v1".into(),
            environment: String::new(),
            commit: "abc".into(),
            event: "push".into(),
            runner: "github-hosted".into(),
            run: "https://github.com/someone/demo/actions/runs/1".into(),
        };
        let answer = serde_json::json!({ "Good": claims });
        std::fs::write(dir.path().join("answer"), answer.to_string()).unwrap();
        let script = format!("cat > /dev/null; cat {}/answer", dir.path().display());
        let mut storage = Storage {
            program: impostor(dir.path(), &script),
            ..opened(dir.path())
        };
        let sha = "ab".repeat(32);
        trust(&mut storage, "number", "demo", |i| {
            i.repository_id = "13".into();
        });
        trust(&mut storage, "package", "other", |_| {});
        trust(&mut storage, "forgejo", "demo", |i| {
            i.kind = "forgejo".into();
        });
        let refused = storage.vouch("demo", &sha, "{}", None).unwrap_err();
        assert!(refused.contains("no identity fits"), "{refused}");
        assert_eq!(storage.db.attestations(None).unwrap(), []);
        trust(&mut storage, "before", "demo", |_| {});
        trust(&mut storage, "quiet", "demo", |_| {});
        let draft = || Storage::draft("x", String::new(), String::new());
        storage.db.demand("demo", Some("quiet"), &draft()).unwrap();
        assert!(!storage.attested("demo", &sha).unwrap());
        assert!(storage.attested("other", &sha).unwrap());
        let found = storage.vouch("demo", &sha, "{}\n\n{}\n", Some("token ci"));
        assert_eq!(found.unwrap()[..2], ["before", "quiet"]);
        // Somebody else's does not count.
        let mut one = storage.db.attestations(Some(&sha)).unwrap().remove(0);
        assert_eq!(one.identity, "before");
        one.sha256 = "ef".repeat(32);
        one.bundle = "{}".into();
        storage.db.attest(&one, &draft()).unwrap();
        assert!(!storage.attested("demo", &one.sha256).unwrap());
        assert!(storage.attested("demo", &sha).unwrap());
        assert!(storage.attested("DEMO", &sha).unwrap());
        assert!(!storage.attested("demo", &"cd".repeat(32)).unwrap());
        assert!(!storage.attested("DEMO", &"cd".repeat(32)).unwrap());
        let events = storage.db.events(0, 100).unwrap();
        let by_ci = events.iter().filter(|e| e.draft.actor == "token ci");
        assert_eq!(by_ci.count(), 2);
        // That it is attested may be known, by whom only if that was decided.
        assert_eq!(storage.proofs().unwrap()[&sha], Proof::default());
        trust(&mut storage, "open", "demo", |i| i.public = true);
        storage.vouch("demo", &sha, "{}", None).unwrap();
        // One more that says nothing does not hide the one that does.
        trust(&mut storage, "silent", "demo", |_| {});
        storage.vouch("demo", &sha, "{}", None).unwrap();
        assert_eq!(storage.proofs().unwrap()[&sha].commit, "abc");
        for name in ["open", "quiet", "before", "silent"] {
            let token = crate::identity::token_name(name);
            storage.db.remove_identity(name, &token, &draft()).unwrap();
        }
        assert_eq!(storage.proofs().unwrap().len(), 0);
        assert!(!storage.attested("demo", &sha).unwrap());
        // Lines nobody could have meant are not examined without end.
        assert_eq!(crate::vouch::bundles(&"{\n".repeat(1000)).len(), 10);
        // Other roots of trust that cannot be read stop everything.
        std::fs::create_dir(storage.data.join(ROOTS)).unwrap();
        assert!(storage.vouch("demo", &sha, "{}", None).is_err());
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
        waiting: PathBuf,
        fails: bool,
    }

    impl Database for Witness {
        fn add_identity(
            &mut self,
            identity: &nasdepot_db::Identity,
            token: &nasdepot_db::Token,
            draft: &Draft,
        ) -> Result<(), DbError> {
            self.inner.add_identity(identity, token, draft)
        }

        fn identities(&mut self) -> Result<Vec<nasdepot_db::Identity>, DbError> {
            self.inner.identities()
        }

        fn remove_identity(&mut self, name: &str, token: &str, d: &Draft) -> Result<(), DbError> {
            self.inner.remove_identity(name, token, d)
        }

        fn demands(&mut self) -> Result<Vec<(String, String)>, DbError> {
            self.inner.demands()
        }

        fn demand(&mut self, package: &str, by: Option<&str>, d: &Draft) -> Result<(), DbError> {
            self.inner.demand(package, by, d)
        }

        fn attest(&mut self, one: &nasdepot_db::Attestation, d: &Draft) -> Result<(), DbError> {
            self.inner.attest(one, d)
        }

        fn attestations(
            &mut self,
            sha256: Option<&str>,
        ) -> Result<Vec<nasdepot_db::Attestation>, DbError> {
            self.inner.attestations(sha256)
        }

        fn bundle(&mut self, sha256: &str, identity: &str) -> Result<Option<String>, DbError> {
            self.inner.bundle(sha256, identity)
        }

        fn seen(&mut self, path: &[u8]) -> Result<Option<nasdepot_db::Seen>, DbError> {
            self.inner.seen(path)
        }

        fn id(&mut self) -> Result<String, DbError> {
            self.inner.id()
        }

        fn dump(&mut self) -> Result<nasdepot_db::Snapshot, DbError> {
            self.inner.dump()
        }

        fn load(&mut self, all: &nasdepot_db::Snapshot) -> Result<(), DbError> {
            self.inner.load(all)
        }

        fn remember(
            &mut self,
            seen: &[nasdepot_db::Seen],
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

        fn set_withdrawn(
            &mut self,
            sha: &str,
            on: bool,
            reason: &str,
            draft: &Draft,
        ) -> Result<(), DbError> {
            self.inner.set_withdrawn(sha, on, reason, draft)
        }

        fn set_channel(
            &mut self,
            sha: &str,
            channel: Channel,
            draft: &Draft,
        ) -> Result<(), DbError> {
            self.inner.set_channel(sha, channel, draft)
        }

        fn add_source(
            &mut self,
            source: &nasdepot_db::Source,
            token: &Token,
            draft: &Draft,
        ) -> Result<(), DbError> {
            self.inner.add_source(source, token, draft)
        }

        fn sources(&mut self) -> Result<Vec<nasdepot_db::Source>, DbError> {
            self.inner.sources()
        }

        fn remove_source(&mut self, name: &str, token: &str, draft: &Draft) -> Result<(), DbError> {
            self.inner.remove_source(name, token, draft)
        }

        fn imported(&mut self, source: &str) -> Result<Vec<nasdepot_db::Imported>, DbError> {
            self.inner.imported(source)
        }

        fn remember_import(&mut self, one: &nasdepot_db::Imported) -> Result<(), DbError> {
            self.inner.remember_import(one)
        }

        fn forget_imports(&mut self, source: &str, draft: &Draft) -> Result<(), DbError> {
            self.inner.forget_imports(source, draft)
        }

        fn count_downloads(
            &mut self,
            downloads: &[nasdepot_db::Download],
            oldest: i64,
        ) -> Result<(), DbError> {
            self.inner.count_downloads(downloads, oldest)
        }

        fn downloads(&mut self, since: i64) -> Result<Vec<nasdepot_db::Download>, DbError> {
            self.inner.downloads(since)
        }

        fn add_feed(&mut self, name: &str, draft: &Draft) -> Result<(), DbError> {
            self.inner.add_feed(name, draft)
        }

        fn feeds(&mut self) -> Result<Vec<nasdepot_db::Feed>, DbError> {
            self.inner.feeds()
        }

        fn change_feed(
            &mut self,
            name: &str,
            add: &[String],
            remove: &[String],
            draft: &Draft,
        ) -> Result<(), DbError> {
            self.inner.change_feed(name, add, remove, draft)
        }

        fn add_key(&mut self, key: &nasdepot_db::Key, draft: &Draft) -> Result<(), DbError> {
            self.inner.add_key(key, draft)
        }

        fn keys(&mut self) -> Result<Vec<nasdepot_db::Key>, DbError> {
            self.inner.keys()
        }

        fn revoke_key(&mut self, feed: &str, name: &str, draft: &Draft) -> Result<(), DbError> {
            self.inner.revoke_key(feed, name, draft)
        }

        fn releases(&mut self) -> Result<Vec<Release>, DbError> {
            self.inner.releases()
        }

        fn record(&mut self, sha256: &str) -> Result<Option<Vec<u8>>, DbError> {
            self.inner.record(sha256)
        }

        fn add_token(&mut self, token: &Token, draft: &Draft) -> Result<(), DbError> {
            self.inner.add_token(token, draft)
        }

        fn tokens(&mut self) -> Result<Vec<Token>, DbError> {
            self.inner.tokens()
        }

        fn token(&mut self, hash: &str) -> Result<Option<Token>, DbError> {
            self.inner.token(hash)
        }

        fn revoke_token(&mut self, name: &str, draft: &Draft) -> Result<(), DbError> {
            self.inner.revoke_token(name, draft)
        }

        fn hold(&mut self, held: &Waiting, record: &[u8], draft: &Draft) -> Result<(), DbError> {
            let path = self.waiting.join(format!("{}.spk", held.sha256));
            let found = hash(&path).unwrap();
            assert_eq!(found, (held.size, held.sha256.clone()));
            if self.fails {
                return Err(DbError::Busy);
            }
            self.inner.hold(held, record, draft)
        }

        fn waiting(&mut self) -> Result<Vec<Waiting>, DbError> {
            self.inner.waiting()
        }

        fn promote(
            &mut self,
            sha256: &str,
            channel: Channel,
            origin: &str,
            added: i64,
            draft: &Draft,
        ) -> Result<(), DbError> {
            hash(&blob_path(&self.blobs, sha256)).unwrap();
            if self.fails {
                return Err(DbError::Busy);
            }
            self.inner.promote(sha256, channel, origin, added, draft)
        }

        fn discard(&mut self, sha256: &str, draft: &Draft) -> Result<(), DbError> {
            self.inner.discard(sha256, draft)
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
                waiting: storage.data.join(WAITING),
                inner: storage.db,
                fails: true,
            }),
            data: storage.data,
            _hold: None,
            server: None,
        };
        let content = std::fs::read(&path).unwrap();
        let mut source = Slow(&content, storage.blobs());
        let failed = storage.add_from(&mut source, &limits, "add", &Terms::new());
        assert!(failed.is_err(), "{failed:?}");
        assert_eq!(storage.db.releases().unwrap(), []);
        // What the failure left is harmless and does not stand in the way.
        let left = storage.verify().unwrap();
        assert!(matches!(left.as_slice(), [Problem::Orphan(_)]), "{left:?}");
        let inner = Sqlite::open(&storage.data).unwrap();
        storage.db = Box::new(Witness {
            blobs: storage.blobs(),
            waiting: storage.data.join(WAITING),
            inner: Box::new(inner),
            fails: false,
        });
        let added = storage.add(&path, &limits).unwrap();
        assert!(matches!(added, Added::New(_)), "{added:?}");
        assert_eq!(storage.verify().unwrap(), []);
    }

    /// A sound package that is shorter than what was announced: somebody lost a
    /// part of something else.
    #[test]
    fn an_upload_has_exactly_the_announced_size() {
        let dir = tempfile::tempdir().unwrap();
        let limits = LimitsConfig::default();
        let path = write(dir.path(), "a.spk", &info("demo", "1.0-1", ""));
        let outcome = Outcome::of(read_package(&path, &limits));
        std::fs::write(dir.path().join("answer"), record::encode(&outcome)).unwrap();
        let mut storage = opened(dir.path());
        let script = format!("cat {}/answer", dir.path().display());
        storage.program = impostor(dir.path(), &script);
        let wish = crate::token::Wish {
            name: "ci".into(),
            rights: vec![crate::token::UPLOAD.into()],
            packages: vec!["demo".into()],
            days: 1,
            ..crate::token::Wish::default()
        };
        let secret = crate::token::Secret::generate().unwrap();
        let draft = Storage::draft("token-create", String::new(), String::new());
        let token = wish.grant(&secret).unwrap();
        storage.db.add_token(&token, &draft).unwrap();
        let content = std::fs::read(&path).unwrap();
        let mut try_with = |announced: u64| {
            let mut upload = storage.begin_upload(announced).unwrap();
            upload.write(&content).unwrap();
            assert_eq!(upload.missing(), announced - content.len() as u64);
            let held = storage.finish_upload(upload, &limits, "ci", Channel::Stable, |_, _| true);
            held.unwrap()
        };
        let size = content.len() as u64;
        assert!(matches!(try_with(size + 1), Held::Refused(_)));
        assert!(matches!(try_with(size), Held::New(_)));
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
