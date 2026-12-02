//! A second process that does what the server must not: it writes the database,
//! opens files of the folder and starts the processes that examine them. The
//! server talks to it over a pair of sockets nobody else can reach, and it
//! believes nothing it is told: paths outside the folder are refused.
//!
//! If it is lost, the server goes on with what it knows.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use smartspk_db::{Channel, DbError, Download, Feed, Key, Release, Seen, Stamp};

use crate::catalog::{Outcome, Proof, Reason, Source, is_spk, open_regular};
use crate::config::{DatabaseConfig, ImportsConfig, LimitsConfig, UploadsConfig, explain};
use crate::database::Opener;
use crate::import::{Fetcher, Importer};
use crate::intake::{Desk, Intake};
use crate::keyring::Keyring;
use crate::sandbox::Sandbox;
use crate::saved::{self, Saved};
use crate::statistics::Totals;
use crate::storage::{self, Storage};
use crate::{check, i18n, record, sandbox, t};

const MAX_MESSAGE: usize = 16 * 1024 * 1024;

/// So many results are written at once while a folder is read the first time.
const BATCH: usize = 200;

/// A file that changed just now could change again without getting another
/// time stamp. Such results are not remembered beyond this process.
const FRESH: Duration = Duration::from_secs(2);

#[derive(Debug, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
enum Request {
    Hello {
        folder: Option<String>,
        data: Option<String>,
        limits: LimitsConfig,
        /// Whether the second connection is used, and how.
        uploads: Option<UploadsConfig>,
        imports: ImportsConfig,
        /// For whom statements of a CI have to be made.
        audience: Option<String>,
        database: DatabaseConfig,
        language: String,
    },
    Read {
        path: String,
    },
    Finish {
        gone: Vec<String>,
    },
    Releases,
    Feeds,
    Count {
        downloads: Vec<DownloadRecord>,
        oldest: i64,
    },
    Begin,
    Totals,
    Proofs,
    Release {
        sha256: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
enum Answer {
    Ready {
        files: bool,
        calls: bool,
    },
    Record(String),
    Releases(Vec<ReleaseRecord>),
    /// Whether it is what is known now.
    Begun(bool),
    Totals(Totals),
    Proofs(HashMap<String, Proof>),
    Feeds {
        feeds: Vec<FeedRecord>,
        keys: Vec<KeyRecord>,
    },
    Done,
    Failed(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ReleaseRecord {
    package: String,
    version: String,
    archs: Vec<String>,
    sha256: String,
    size: u64,
    withdrawn: bool,
    added: i64,
    channel: String,
    origin: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DownloadRecord {
    day: i64,
    package: String,
    version: String,
    platform: String,
    dsm: String,
    kind: String,
    count: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct FeedRecord {
    name: String,
    packages: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct KeyRecord {
    feed: String,
    name: String,
    hash: String,
    networks: Vec<String>,
    created: i64,
    expires: Option<i64>,
    revoked: bool,
}

impl DownloadRecord {
    fn of(one: &Download) -> Self {
        Self {
            day: one.day,
            package: one.package.clone(),
            version: one.version.clone(),
            platform: one.platform.clone(),
            dsm: one.dsm.clone(),
            kind: one.kind.clone(),
            count: one.count,
        }
    }

    fn into(self) -> Download {
        Download {
            day: self.day,
            package: self.package,
            version: self.version,
            platform: self.platform,
            dsm: self.dsm,
            kind: self.kind,
            count: self.count,
        }
    }
}

fn to_text(path: &Path) -> String {
    STANDARD.encode(path.as_os_str().as_bytes())
}

fn to_path(text: &str) -> Option<PathBuf> {
    let bytes = STANDARD.decode(text).ok()?;
    Some(OsString::from_vec(bytes).into())
}

pub(crate) fn send(stream: &mut UnixStream, message: &impl Serialize) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(message)?;
    let length = u32::try_from(bytes.len())
        .ok()
        .filter(|_| bytes.len() <= MAX_MESSAGE)
        .ok_or(std::io::ErrorKind::FileTooLarge)?;
    let mut packet = length.to_be_bytes().to_vec();
    packet.extend(bytes);
    stream.write_all(&packet)
}

/// The next message, or `None` if the other side is gone.
pub(crate) fn receive<T: DeserializeOwned>(stream: &mut UnixStream) -> std::io::Result<Option<T>> {
    let mut length = [0u8; 4];
    match stream.read_exact(&mut length) {
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        other => other?,
    }
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
    if length > MAX_MESSAGE {
        return Err(std::io::ErrorKind::FileTooLarge.into());
    }
    let mut bytes = vec![0u8; length];
    stream.read_exact(&mut bytes)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

/// The server's side.
#[derive(Debug)]
pub struct Keeper {
    stream: UnixStream,
}

/// The process, to learn about its end.
#[derive(Debug)]
pub struct Process(Child);

impl Process {
    /// Waits until the keeper ended.
    pub fn wait(mut self) {
        let _ = self.0.wait();
    }
}

impl Keeper {
    /// Starts the process. Has to happen before the sandbox is entered.
    pub fn start(
        folder: Option<&Path>,
        data: Option<&Path>,
        limits: &LimitsConfig,
        uploads: &UploadsConfig,
        imports: &ImportsConfig,
        audience: Option<&str>,
        database: &DatabaseConfig,
    ) -> Result<(Self, Process, Option<Intake>), String> {
        let program = check::this_program();
        let failed = |error: &std::io::Error| explain(&program, error);
        let (ours, theirs) = UnixStream::pair().map_err(|e| failed(&e))?;
        let mut command = Command::new(&program);
        command.arg0("smartspk").arg("keeper").env_clear();
        if let Some(level) = std::env::var_os("SMARTSPK_LOG") {
            command.env("SMARTSPK_LOG", level);
        }
        // Uploads have a connection of their own, so that a slow one does not
        // hold up everything else. It takes the place of standard output, which
        // nobody needs here.
        let uploads = Some(uploads).filter(|uploads| uploads.enabled || imports.enabled);
        let mut intake = None;
        command.stdout(Stdio::null());
        if uploads.is_some() {
            let (ours, theirs) = UnixStream::pair().map_err(|e| failed(&e))?;
            command.stdout(Stdio::from(OwnedFd::from(theirs)));
            intake = Some(Intake::new(ours));
        }
        let child = command
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            // Ctrl+C is for the server, which then ends the keeper in order.
            .process_group(0)
            .spawn()
            .map_err(|e| failed(&e))?;
        let mut this = Self { stream: ours };
        let answer = this.ask(&Request::Hello {
            folder: folder.map(to_text),
            data: data.map(to_text),
            limits: *limits,
            uploads: uploads.cloned(),
            imports: *imports,
            audience: audience.map(str::to_owned),
            database: database.clone(),
            language: i18n::language().to_owned(),
        });
        match answer {
            Ok(Answer::Ready { files, calls }) => {
                if !files && !calls {
                    tracing::warn!("{}", t!("keeper-unconfined"));
                }
                Ok((this, Process(child), intake))
            }
            Ok(_) => Err(t!("keeper-lost")),
            Err(message) => Err(message),
        }
    }

    fn ask(&mut self, request: &Request) -> Result<Answer, String> {
        let exchange = |stream: &mut UnixStream| -> std::io::Result<Option<Answer>> {
            send(stream, request)?;
            receive(stream)
        };
        match exchange(&mut self.stream) {
            Ok(Some(Answer::Failed(message))) => Err(message),
            Ok(Some(answer)) => Ok(answer),
            Ok(None) | Err(_) => Err(t!("keeper-lost")),
        }
    }

    fn ask_record(&mut self, request: &Request) -> Result<Vec<u8>, String> {
        match self.ask(request)? {
            Answer::Record(text) => STANDARD.decode(text).map_err(|_| t!("keeper-lost")),
            _ => Err(t!("keeper-lost")),
        }
    }
}

impl Source for Keeper {
    fn begin(&mut self) -> Result<bool, String> {
        match self.ask(&Request::Begin)? {
            Answer::Begun(current) => Ok(current),
            _ => Err(t!("keeper-lost")),
        }
    }

    fn read(&mut self, path: &Path) -> Result<Outcome, String> {
        // The stamp of now. If the file changes meanwhile, the next look at the
        // folder will find out.
        let stamp = match storage::stamp(path) {
            Ok(stamp) => stamp,
            Err(error) => {
                return Ok(Outcome::Refused(Reason::Unreadable(explain(path, &error))));
            }
        };
        let path_text = to_text(path);
        let bytes = self.ask_record(&Request::Read { path: path_text })?;
        Ok(record::decode(&bytes, path, stamp).unwrap_or(Outcome::Refused(Reason::Crashed)))
    }

    fn releases(&mut self) -> Result<Vec<Release>, String> {
        let Answer::Releases(all) = self.ask(&Request::Releases)? else {
            return Err(t!("keeper-lost"));
        };
        Ok(all
            .into_iter()
            .map(|r| Release {
                package: r.package,
                version: r.version,
                archs: r.archs,
                sha256: r.sha256,
                size: r.size,
                withdrawn: r.withdrawn,
                reason: String::new(),
                origin: r.origin,
                // What is unknown counts as the least mature.
                channel: Channel::from_name(&r.channel).unwrap_or(Channel::Canary),
                added: r.added,
            })
            .collect())
    }

    fn feeds(&mut self) -> Result<(Vec<Feed>, Vec<Key>), String> {
        let Answer::Feeds { feeds, keys } = self.ask(&Request::Feeds)? else {
            return Err(t!("keeper-lost"));
        };
        let feeds = feeds.into_iter().map(|feed| Feed {
            name: feed.name,
            packages: feed.packages,
        });
        let keys = keys.into_iter().map(|key| Key {
            feed: key.feed,
            name: key.name,
            hash: key.hash,
            networks: key.networks,
            created: key.created,
            expires: key.expires,
            revoked: key.revoked,
        });
        Ok((feeds.collect(), keys.collect()))
    }

    fn count(&mut self, downloads: &[Download], oldest: i64) -> Result<(), String> {
        let downloads = downloads.iter().map(DownloadRecord::of).collect();
        match self.ask(&Request::Count { downloads, oldest })? {
            Answer::Done => Ok(()),
            _ => Err(t!("keeper-lost")),
        }
    }

    fn totals(&mut self) -> Result<Totals, String> {
        match self.ask(&Request::Totals)? {
            Answer::Totals(totals) => Ok(totals),
            _ => Err(t!("keeper-lost")),
        }
    }

    fn proofs(&mut self) -> Result<HashMap<String, Proof>, String> {
        match self.ask(&Request::Proofs)? {
            Answer::Proofs(proofs) => Ok(proofs),
            _ => Err(t!("keeper-lost")),
        }
    }

    fn release(&mut self, sha256: &str, path: &Path, stamp: Stamp) -> Result<Outcome, String> {
        let sha = sha256.to_owned();
        let bytes = self.ask_record(&Request::Release { sha256: sha })?;
        Ok(storage::stored(&bytes, sha256, path, stamp))
    }

    fn finish(&mut self, gone: &[PathBuf]) -> Result<(), String> {
        let gone = gone.iter().map(|path| to_text(path)).collect();
        match self.ask(&Request::Finish { gone })? {
            Answer::Done => Ok(()),
            _ => Err(t!("keeper-lost")),
        }
    }
}

/// The process's side.
#[derive(Debug)]
struct Work {
    folder: Option<PathBuf>,
    storage: Option<Storage>,
    limits: LimitsConfig,
    rules: String,
    /// Results that are not in the database yet.
    fresh: Vec<Seen>,
    /// Files the server asked for, until it has read the folder once.
    asked: Option<HashSet<Vec<u8>>>,
    /// With a database on a server: what is offered, in one consistent view.
    view: Option<Saved>,
    /// What was written of it.
    written: Option<String>,
}

/// Runs in the process until the server is gone.
pub fn run() -> ExitCode {
    check::name_process(c"smartspk-keeper");
    let stdin = std::io::stdin().as_fd().try_clone_to_owned();
    let Ok(mut stream) = stdin.map(UnixStream::from) else {
        return ExitCode::FAILURE;
    };
    let Ok(Some(Request::Hello {
        folder,
        data,
        limits,
        uploads,
        imports,
        audience,
        database,
        language,
    })) = receive(&mut stream)
    else {
        return ExitCode::FAILURE;
    };
    i18n::set_language(&language);
    let folder = folder.as_deref().and_then(to_path);
    let data = data.as_deref().and_then(to_path);
    // It needs the network, which this process gives up now.
    let mut fetcher = None;
    let mut keyring = None;
    let identities = uploads.as_ref().is_some_and(|uploads| uploads.identities);
    // One for each: whoever uploads does not wait for a release that is fetched.
    for imported in [true, false] {
        if !(if imported {
            imports.enabled
        } else {
            identities
        }) {
            continue;
        }
        match Fetcher::start() {
            Ok(started) if imported => fetcher = Some(started),
            Ok(started) => {
                keyring = audience.clone().map(|to| Keyring::new(started, to));
            }
            Err(message) => {
                let _ = send(&mut stream, &Answer::Failed(message));
                return ExitCode::FAILURE;
            }
        }
    }
    let opener = match Opener::start(&database) {
        Ok(opener) => opener,
        Err(message) => {
            let _ = send(&mut stream, &Answer::Failed(message));
            return ExitCode::FAILURE;
        }
    };
    let (mut work, sandbox) = match Work::start(folder, data.as_deref(), limits, &opener) {
        Ok(started) => started,
        Err(message) => {
            let _ = send(&mut stream, &Answer::Failed(message));
            return ExitCode::FAILURE;
        }
    };
    let mut desk = None;
    let mut importer = None;
    let (wish, wishes) = std::sync::mpsc::channel();
    if let (Some(fetcher), Some(data), Some(uploads)) = (fetcher, &data, &uploads) {
        match Storage::open_with(data, &opener) {
            Ok(storage) => {
                importer = Some(Importer::new(storage, limits, uploads.clone(), fetcher));
            }
            Err(message) => {
                let _ = send(&mut stream, &Answer::Failed(message));
                return ExitCode::FAILURE;
            }
        }
    }
    if let (Some(uploads), Some(data)) = (uploads, &data) {
        let stdout = std::io::stdout().as_fd().try_clone_to_owned();
        match (stdout, Storage::open_with(data, &opener)) {
            (Ok(stream), Ok(storage)) => {
                let wish = importer.as_ref().map(|_| wish);
                let one = Desk::new(storage, limits, uploads, wish, keyring);
                desk = Some((one, UnixStream::from(stream)));
            }
            (_, Err(message)) => {
                let _ = send(&mut stream, &Answer::Failed(message));
                return ExitCode::FAILURE;
            }
            (Err(_), _) => return ExitCode::FAILURE,
        }
    }
    let ready = Answer::Ready {
        files: sandbox.files != sandbox::Files::None,
        calls: sandbox.calls,
    };
    if send(&mut stream, &ready).is_err() {
        return ExitCode::FAILURE;
    }
    // Threads inherit the sandbox.
    let desk = desk.map(|(desk, stream)| std::thread::spawn(move || desk.run(stream)));
    // It only waits for what comes over the network, and is not waited for.
    if let Some(importer) = importer {
        let every = imports.every();
        std::thread::spawn(move || importer.run(&wishes, every));
    }
    while let Ok(Some(request)) = receive(&mut stream) {
        let answer = work.answer(&request).unwrap_or_else(Answer::Failed);
        if send(&mut stream, &answer).is_err() {
            break;
        }
    }
    let _ = work.write();
    // An upload that is complete is examined to the end.
    if let Some(desk) = desk {
        let _ = desk.join();
    }
    ExitCode::SUCCESS
}

impl Work {
    fn start(
        folder: Option<PathBuf>,
        data: Option<&Path>,
        limits: LimitsConfig,
        opener: &Opener,
    ) -> Result<(Self, Sandbox), String> {
        let sandbox = {
            let data: Vec<PathBuf> = data.iter().map(|data| data.to_path_buf()).collect();
            sandbox::enter_keeper(folder.as_slice(), &data)
        };
        let storage = data
            .map(|data| Storage::open_with(data, opener))
            .transpose()?;
        let work = Self {
            folder,
            storage,
            limits,
            rules: format!("{} {}", env!("CARGO_PKG_VERSION"), limits.max_spk_bytes),
            fresh: Vec::new(),
            asked: Some(HashSet::new()),
            view: None,
            written: None,
        };
        Ok((work, sandbox))
    }

    fn answer(&mut self, request: &Request) -> Result<Answer, String> {
        match request {
            Request::Hello { .. } => Err(t!("keeper-lost")),
            Request::Read { path } => {
                let path = to_path(path).filter(|path| self.inside(path));
                let Some(path) = path else {
                    return Err(t!("keeper-outside"));
                };
                Ok(Answer::Record(STANDARD.encode(self.read(&path)?)))
            }
            Request::Finish { gone } => {
                self.finish(gone)?;
                Ok(Answer::Done)
            }
            Request::Begin => Ok(Answer::Begun(self.begin()?)),
            Request::Releases => {
                if let Some(view) = &self.view {
                    return Ok(Answer::Releases(view.releases.clone()));
                }
                let Some(storage) = &mut self.storage else {
                    return Ok(Answer::Releases(Vec::new()));
                };
                let all = storage.db.releases().map_err(|e| storage.explain(&e))?;
                let all = all.into_iter().map(Into::into);
                Ok(Answer::Releases(all.collect()))
            }
            Request::Count { downloads, oldest } => {
                let Some(storage) = &mut self.storage else {
                    return Err(t!("db-missing"));
                };
                // The server is not believed blindly, also when it only counts.
                let all = downloads.iter().cloned().map(DownloadRecord::into);
                let sound: Vec<Download> = all.filter(crate::statistics::sound).collect();
                let limit = storage::now() / crate::token::DAY;
                let done = storage.db.count_downloads(&sound, (*oldest).min(limit));
                done.map_err(|e| storage.explain(&e))?;
                Ok(Answer::Done)
            }
            // Only the sums: all numbers of a year could be more than a message holds.
            Request::Totals => {
                let Some(storage) = &mut self.storage else {
                    return Ok(Answer::Totals(Totals::new()));
                };
                let all = match storage.db.downloads(0) {
                    // They are only numbers. Packages are offered without them.
                    Err(DbError::Away(_)) => Vec::new(),
                    all => all.map_err(|e| storage.explain(&e))?,
                };
                Ok(Answer::Totals(crate::statistics::totals(&all)))
            }
            Request::Proofs => {
                if let Some(view) = &self.view {
                    return Ok(Answer::Proofs(view.proofs.clone()));
                }
                let Some(storage) = &mut self.storage else {
                    return Ok(Answer::Proofs(HashMap::new()));
                };
                Ok(Answer::Proofs(storage.proofs()?))
            }
            Request::Feeds => {
                if let Some(view) = &self.view {
                    let (feeds, keys) = (view.feeds.clone(), view.keys.clone());
                    return Ok(Answer::Feeds { feeds, keys });
                }
                let (mut feeds, mut keys) = (Vec::new(), Vec::new());
                if let Some(storage) = &mut self.storage {
                    let all = storage.db.feeds().map_err(|e| storage.explain(&e))?;
                    feeds.extend(all.into_iter().map(Into::into));
                    let all = storage.db.keys().map_err(|e| storage.explain(&e))?;
                    keys.extend(all.into_iter().map(Into::into));
                }
                Ok(Answer::Feeds { feeds, keys })
            }
            Request::Release { sha256 } => {
                if let Some(view) = &self.view {
                    let record = view.records.get(sha256).cloned();
                    return record.map(Answer::Record).ok_or_else(|| t!("db-missing"));
                }
                let Some(storage) = &mut self.storage else {
                    return Err(t!("db-missing"));
                };
                match storage.db.record(sha256).map_err(|e| storage.explain(&e))? {
                    Some(bytes) => Ok(Answer::Record(STANDARD.encode(bytes))),
                    None => Err(t!("db-missing")),
                }
            }
        }
    }

    /// With a database on a server, everything is read at once and kept. If it cannot
    /// be reached, what was kept is what counts.
    fn begin(&mut self) -> Result<bool, String> {
        let Some(storage) = &mut self.storage else {
            return Ok(true);
        };
        let Some(id) = storage.server().map(str::to_owned) else {
            return Ok(true);
        };
        match look(storage, &id) {
            Ok(view) => {
                // Without it nothing is missing, as long as the server can be reached.
                if let Err(error) = view.write(storage.folder(), &mut self.written) {
                    let path = storage.folder().join(saved::FILE);
                    tracing::warn!("{}", explain(&path, &error));
                }
                self.view = Some(view);
                Ok(true)
            }
            Err(DbError::Away(error)) => {
                if self.view.is_none() {
                    self.view = Saved::read(storage.folder(), &id);
                }
                if self.view.is_none() {
                    return Err(storage.explain(&DbError::Away(error)));
                }
                tracing::debug!("{error}");
                Ok(false)
            }
            Err(error) => Err(storage.explain(&error)),
        }
    }

    /// Whether a path leads to a package in the folder. Landlock says the same,
    /// but not every kernel has it.
    fn inside(&self, path: &Path) -> bool {
        self.folder.as_ref().is_some_and(|folder| {
            path.starts_with(folder)
                && path
                    .components()
                    .all(|c| matches!(c, Component::Normal(_) | Component::RootDir))
                && is_spk(path)
        })
    }

    fn read(&mut self, path: &Path) -> Result<Vec<u8>, String> {
        let key = path.as_os_str().as_bytes().to_owned();
        if let Some(asked) = &mut self.asked {
            asked.insert(key.clone());
        }
        let refused = |error: &std::io::Error| {
            let reason = Reason::Unreadable(explain(path, error));
            record::encode(&Outcome::Refused(reason))
        };
        let stamp = match storage::stamp(path) {
            Ok(stamp) => stamp,
            Err(error) => return Ok(refused(&error)),
        };
        if let Some(storage) = &mut self.storage {
            let seen = match storage.db.seen(&key) {
                // Then it is examined once more.
                Err(DbError::Away(_)) => None,
                seen => seen.map_err(|e| storage.explain(&e))?,
            };
            if let Some(seen) = seen
                && seen.stamp == stamp
                && seen.rules == self.rules
                && record::decode(&seen.record, path, stamp).is_some()
            {
                return Ok(seen.record);
            }
        }
        let (file, stamp) = match open_regular(path) {
            Ok(opened) => opened,
            Err(error) => return Ok(refused(&error)),
        };
        let outcome = check::check(&check::this_program(), file, path, stamp, &self.limits);
        let bytes = record::encode(&outcome);
        let lasting = !matches!(
            outcome,
            Outcome::Refused(Reason::Unreadable(_) | Reason::Crashed)
        );
        if self.storage.is_some()
            && lasting
            && settled(stamp, SystemTime::now())
            && storage::stamp(path).is_ok_and(|now| now == stamp)
        {
            self.fresh.push(Seen {
                path: key,
                stamp,
                rules: self.rules.clone(),
                record: bytes.clone(),
            });
            if self.fresh.len() >= BATCH {
                self.write()?;
            }
        }
        Ok(bytes)
    }

    /// The folder was read. What is not there any more is forgotten.
    fn finish(&mut self, gone: &[String]) -> Result<(), String> {
        let Some(storage) = &mut self.storage else {
            return Ok(());
        };
        let mut gone: Vec<Vec<u8>> = gone
            .iter()
            .filter_map(|text| STANDARD.decode(text).ok())
            .collect();
        if let Some(asked) = self.asked.take() {
            let known = match storage.db.seen_paths() {
                Err(DbError::Away(_)) => Vec::new(),
                known => known.map_err(|e| storage.explain(&e))?,
            };
            gone.extend(known.into_iter().filter(|path| !asked.contains(path)));
        }
        let fresh = std::mem::take(&mut self.fresh);
        match storage.db.remember(&fresh, &gone) {
            // It can be found out again.
            Err(DbError::Away(_)) => Ok(()),
            done => done.map_err(|e| storage.explain(&e)),
        }
    }

    fn write(&mut self) -> Result<(), String> {
        let Some(storage) = &mut self.storage else {
            return Ok(());
        };
        let fresh = std::mem::take(&mut self.fresh);
        match storage.db.remember(&fresh, &[]) {
            Err(DbError::Away(_)) => Ok(()),
            done => done.map_err(|e| storage.explain(&e)),
        }
    }
}

/// Everything that is offered, from the database.
fn look(storage: &mut Storage, id: &str) -> Result<Saved, DbError> {
    let all = storage.db.dump()?;
    let proofs = storage::proofs_of(&all.identities, all.attestations);
    let mut view = Saved {
        id: id.to_owned(),
        proofs,
        ..Saved::default()
    };
    for (release, record) in all.releases {
        view.records
            .insert(release.sha256.clone(), STANDARD.encode(record));
        view.releases.push(release.into());
    }
    view.feeds.extend(all.feeds.into_iter().map(Into::into));
    view.keys.extend(all.keys.into_iter().map(Into::into));
    Ok(view)
}

impl From<Release> for ReleaseRecord {
    fn from(r: Release) -> Self {
        Self {
            package: r.package,
            version: r.version,
            archs: r.archs,
            sha256: r.sha256,
            size: r.size,
            withdrawn: r.withdrawn,
            added: r.added,
            channel: r.channel.name().to_owned(),
            origin: r.origin,
        }
    }
}

impl From<Feed> for FeedRecord {
    fn from(feed: Feed) -> Self {
        Self {
            name: feed.name,
            packages: feed.packages,
        }
    }
}

impl From<Key> for KeyRecord {
    fn from(key: Key) -> Self {
        Self {
            feed: key.feed,
            name: key.name,
            hash: key.hash,
            networks: key.networks,
            created: key.created,
            expires: key.expires,
            revoked: key.revoked,
        }
    }
}

/// Whether the last change of a file is long enough ago.
fn settled(stamp: Stamp, now: SystemTime) -> bool {
    let now = now
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_nanos()).ok())
        .unwrap_or_default();
    let fresh = i64::try_from(FRESH.as_nanos()).unwrap_or(i64::MAX);
    let last = stamp.modified.max(stamp.changed);
    now.checked_sub(last).is_some_and(|age| age > fresh)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn the_keeper_reads_only_packages_in_the_folder() {
        let work = Work {
            folder: Some("/srv/spk".into()),
            storage: None,
            limits: LimitsConfig::default(),
            rules: String::new(),
            fresh: Vec::new(),
            asked: None,
            view: None,
            written: None,
        };
        assert!(work.inside(Path::new("/srv/spk/a.spk")));
        assert!(work.inside(Path::new("/srv/spk/sub/a.SPK")));
        for outside in [
            "/srv/spk/../secret.spk",
            "/srv/spk/sub/../../secret.spk",
            "/srv/spkx/a.spk",
            "/etc/passwd",
            "/srv/spk/a.txt",
            "a.spk",
            "",
        ] {
            assert!(!work.inside(Path::new(outside)), "{outside}");
        }
        let no_folder = Work {
            folder: None,
            ..work
        };
        assert!(!no_folder.inside(Path::new("/srv/spk/a.spk")));
    }

    #[test]
    fn files_that_just_changed_are_not_remembered() {
        let at = |seconds: i64| seconds * 1_000_000_000;
        let stamp = |modified: i64, changed: i64| Stamp {
            modified: at(modified),
            changed: at(changed),
            ..Stamp::default()
        };
        let now = UNIX_EPOCH + Duration::from_secs(100);
        assert!(settled(stamp(90, 97), now));
        assert!(!settled(stamp(90, 99), now));
        assert!(!settled(stamp(99, 90), now));
        // A clock that was set back must not make a file look settled.
        assert!(!settled(stamp(90, 200), now));
    }

    /// A server that was taken over cannot fill the database with inventions, and
    /// cannot delete the numbers of today.
    #[test]
    fn the_keeper_does_not_believe_every_number() {
        let dir = tempfile::tempdir().unwrap();
        let data = std::fs::canonicalize(dir.path()).unwrap();
        let mut work = Work {
            folder: None,
            storage: Some(Storage::open(&data).unwrap()),
            limits: LimitsConfig::default(),
            rules: String::new(),
            fresh: Vec::new(),
            asked: None,
            view: None,
            written: None,
        };
        let good = DownloadRecord {
            day: crate::statistics::today(),
            package: "demo".into(),
            version: "1.0-1".into(),
            platform: "geminilake".into(),
            dsm: "7.2".into(),
            kind: "install".into(),
            count: 3,
        };
        let person = DownloadRecord {
            platform: "anna".into(),
            ..good.clone()
        };
        let count = |downloads, oldest| Request::Count { downloads, oldest };
        work.answer(&count(vec![person, good.clone()], 0)).unwrap();
        work.answer(&count(vec![good], i64::MAX)).unwrap();
        let Ok(Answer::Totals(totals)) = work.answer(&Request::Totals) else {
            panic!("no totals");
        };
        assert_eq!(totals.len(), 1);
        assert_eq!(totals["demo"], (6, 6));
        let kept = work.storage.unwrap().db.downloads(0).unwrap();
        assert!(kept.iter().all(|one| one.platform == "geminilake"));
    }

    #[test]
    fn messages_have_a_limit_and_an_end() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        send(&mut a, &Request::Releases).unwrap();
        assert!(matches!(receive(&mut b), Ok(Some(Request::Releases))));
        a.write_all(&u32::MAX.to_be_bytes()).unwrap();
        assert!(receive::<Request>(&mut b).is_err());
        let (a, mut b) = UnixStream::pair().unwrap();
        drop(a);
        assert!(matches!(receive::<Request>(&mut b), Ok(None)));
        assert_eq!(to_path(&to_text(Path::new("/x/ä"))), Some("/x/ä".into()));
        let odd = OsStr::from_bytes(b"/x/\xff");
        assert_eq!(to_path(&to_text(Path::new(odd))), Some(odd.into()));
    }
}
