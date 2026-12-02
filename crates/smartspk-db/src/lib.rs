//! Storage layer of smartspk. The program only knows [`Database`]; what is
//! special about a product stays behind it. SQLite is built in.
//!
//! Errors are values without texts, because texts belong to the program.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::indexing_slicing))]

mod event;
#[cfg(feature = "mysql")]
pub mod mysql;
#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(any(feature = "postgres", feature = "mysql"))]
pub mod remote;
mod sqlite;
#[cfg(test)]
mod suite;

use std::fmt;

pub use event::{Draft, Event, first_hash, hash_of};
pub use sqlite::{FILE, MIN_SQLITE, Sqlite, sqlite_version};

/// Why a database could not be used.
#[derive(Debug)]
pub enum DbError {
    /// The bundled library has a known bug that can damage files.
    OldLibrary(String),
    /// The file belongs to another program.
    Foreign,
    /// The file was written by a newer version of smartspk.
    Newer {
        found: i64,
        known: i64,
    },
    /// The content is damaged.
    Damaged(String),
    /// The copy before a change of the schema failed.
    Copy(String),
    /// Another process uses the database.
    Busy,
    /// There is a token of this name already.
    NameTaken,
    /// The same package, version and architecture exists already.
    Taken {
        arch: String,
    },
    /// There is no such release.
    Missing,
    /// The package needs an attestation, and there is none that counts.
    Unattested,
    /// The server gets no corrections any more.
    OldServer(String),
    /// The server cannot be reached.
    Away(String),
    /// The database has an encoding that cannot hold every text.
    Unfit(String),
    /// It is another database than the one that was used before.
    Elsewhere,
    /// Something is in it already.
    NotEmpty,
    Other(String),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DbError {}

/// Identifies the content of a file in the folder without reading it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stamp {
    pub size: u64,
    pub modified: i64,
    pub changed: i64,
    pub device: u64,
    pub inode: u64,
}

/// What a file in the folder was found to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub path: Vec<u8>,
    pub stamp: Stamp,
    /// Rules the result was made with. Other rules, other result.
    pub rules: String,
    pub record: Vec<u8>,
}

/// A package in the immutable storage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub package: String,
    pub version: String,
    /// In lower case and sorted.
    pub archs: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub withdrawn: bool,
    /// Why it was withdrawn.
    pub reason: String,
    pub channel: Channel,
    /// How it got here: `local`, `upload`, `source`, or empty for what was there
    /// before that was noted. Never who or where.
    pub origin: String,
    /// Seconds since 1970.
    pub added: i64,
}

/// How often something was downloaded on a day. Nothing in it says by whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Download {
    /// Days since 1970.
    pub day: i64,
    pub package: String,
    pub version: String,
    /// Platform of the device, for example `geminilake`.
    pub platform: String,
    /// Version of DSM, for example `7.2`.
    pub dsm: String,
    /// `install`, `upgrade` or `other`.
    pub kind: String,
    pub count: u64,
}

/// How mature a release is. Whoever asks for a channel also gets everything
/// that is more mature.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Channel {
    #[default]
    Stable,
    Beta,
    Canary,
}

impl Channel {
    pub const ALL: [Self; 3] = [Self::Stable, Self::Beta, Self::Canary];

    pub fn name(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::Canary => "canary",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|channel| channel.name() == name)
    }
}

/// A package list of its own for those who have a key. Its packages are in no
/// other list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Feed {
    pub name: String,
    /// Names of packages, sorted.
    pub packages: Vec<String>,
}

/// Lets somebody see a private feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub feed: String,
    pub name: String,
    /// SHA-256 of the secret. The secret itself is nowhere.
    pub hash: String,
    /// Networks it may be used from. Empty means everywhere.
    pub networks: Vec<String>,
    /// Seconds since 1970.
    pub created: i64,
    /// Never, if unset.
    pub expires: Option<i64>,
    pub revoked: bool,
}

/// What somebody may do who shows a certain secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub name: String,
    /// SHA-256 of the secret. The secret itself is nowhere.
    pub hash: String,
    pub rights: Vec<String>,
    /// Names of packages, or `*` for all that exist already.
    pub packages: Vec<String>,
    /// Networks it may be used from. Empty means everywhere.
    pub networks: Vec<String>,
    /// Seconds since 1970.
    pub created: i64,
    pub expires: i64,
    pub revoked: bool,
}

/// Another server whose releases are taken over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    /// `github`, `forgejo` or `gitea`.
    pub kind: String,
    /// Address of the API.
    pub base: String,
    pub repository: String,
    /// Which files are packages, `*` stands for anything.
    pub pattern: String,
    /// Channel of what is not finished, or `skip`.
    pub prereleases: String,
    /// So many releases are looked at.
    pub newest: u32,
    /// Networks besides the public one.
    pub networks: Vec<String>,
    pub removed: bool,
}

/// What became of a file of a release, so that it is not fetched again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    pub source: String,
    /// What the other server identifies the file with.
    pub asset: String,
    pub name: String,
    pub outcome: String,
    /// Seconds since 1970.
    pub time: i64,
}

/// A workflow of a CI that may upload without a secret, and whose statements about
/// what it built are believed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identity {
    pub name: String,
    /// `github` or `forgejo`.
    pub kind: String,
    /// Who signs statements about the workflow.
    pub issuer: String,
    /// Only to be shown. What counts are the numbers.
    pub repository: String,
    pub repository_id: String,
    pub owner_id: String,
    /// File of the workflow in the repository.
    pub workflow: String,
    /// What it has to run for, for example `refs/tags/v*`.
    pub reference: String,
    /// Empty: any, or none.
    pub environment: String,
    /// Whether machines of the owner are trusted as well.
    pub self_hosted: bool,
    /// Whether everybody may learn the repository.
    pub public: bool,
    /// Networks of the issuer besides the public one.
    pub networks: Vec<String>,
    pub removed: bool,
}

/// A statement about a package that was found to be genuine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub sha256: String,
    /// Name of the identity it fits.
    pub identity: String,
    pub repository: String,
    pub commit: String,
    pub reference: String,
    pub run: String,
    /// The statement itself, so that it can be examined again.
    pub bundle: String,
    /// Seconds since 1970.
    pub time: i64,
}

/// An uploaded package that nobody released yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    pub package: String,
    pub version: String,
    /// In lower case and sorted.
    pub archs: Vec<String>,
    pub sha256: String,
    pub size: u64,
    /// Seconds since 1970.
    pub uploaded: i64,
    /// Name of the token it was uploaded with.
    pub token: String,
    pub channel: Channel,
}

/// Everything that is in a database, except for what can be found out again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub tokens: Vec<Token>,
    pub identities: Vec<Identity>,
    pub attestations: Vec<Attestation>,
    /// With the details stored with them.
    pub releases: Vec<(Release, Vec<u8>)>,
    pub waiting: Vec<(Waiting, Vec<u8>)>,
    pub feeds: Vec<Feed>,
    pub keys: Vec<Key>,
    pub sources: Vec<Source>,
    pub imported: Vec<Imported>,
    pub demands: Vec<(String, String)>,
    pub downloads: Vec<Download>,
    pub events: Vec<Event>,
}

/// Whether entries follow each other and what was there before.
pub(crate) fn check_chain(
    last: &mut Option<(i64, String)>,
    events: &[Event],
) -> Result<(), DbError> {
    for event in events {
        let previous = last.as_ref().map(|(seq, hash)| (*seq, hash.as_str()));
        if !event.follows(previous) {
            return Err(DbError::Damaged(format!("event {}", event.seq)));
        }
        *last = Some((event.seq, event.hash.clone()));
    }
    Ok(())
}

/// Everything smartspk keeps. Every method is one transaction: it happens
/// completely or not at all.
pub trait Database: fmt::Debug + Send {
    /// What is known about a file in the folder.
    fn seen(&mut self, path: &[u8]) -> Result<Option<Seen>, DbError>;
    /// Remembers files and forgets others.
    fn remember(&mut self, seen: &[Seen], gone: &[Vec<u8>]) -> Result<(), DbError>;
    /// Paths of all remembered files.
    fn seen_paths(&mut self) -> Result<Vec<Vec<u8>>, DbError>;

    /// Adds a release together with its entry in the audit log. Fails with
    /// [`DbError::Taken`] if the version exists, withdrawn or not.
    fn add(&mut self, release: &Release, record: &[u8], draft: &Draft) -> Result<(), DbError>;
    fn set_withdrawn(
        &mut self,
        sha256: &str,
        withdrawn: bool,
        reason: &str,
        draft: &Draft,
    ) -> Result<(), DbError>;
    fn set_channel(&mut self, sha256: &str, channel: Channel, draft: &Draft)
    -> Result<(), DbError>;
    /// All releases, oldest first.
    fn releases(&mut self) -> Result<Vec<Release>, DbError>;
    /// The details of a release as they were stored with it.
    fn record(&mut self, sha256: &str) -> Result<Option<Vec<u8>>, DbError>;

    /// Adds a token. Fails with [`DbError::NameTaken`] if the name was ever used.
    fn add_token(&mut self, token: &Token, draft: &Draft) -> Result<(), DbError>;
    /// All tokens, oldest first.
    fn tokens(&mut self) -> Result<Vec<Token>, DbError>;
    fn token(&mut self, hash: &str) -> Result<Option<Token>, DbError>;
    /// Makes a token worthless for good.
    fn revoke_token(&mut self, name: &str, draft: &Draft) -> Result<(), DbError>;

    /// Puts an uploaded package into quarantine. Fails with [`DbError::Taken`]
    /// if the version exists, released, withdrawn or waiting.
    fn hold(&mut self, waiting: &Waiting, record: &[u8], draft: &Draft) -> Result<(), DbError>;
    /// Everything in quarantine, oldest first.
    fn waiting(&mut self) -> Result<Vec<Waiting>, DbError>;
    /// Turns what is waiting into a release, with the details it was held with.
    fn promote(
        &mut self,
        sha256: &str,
        channel: Channel,
        origin: &str,
        added: i64,
        draft: &Draft,
    ) -> Result<(), DbError>;
    /// Takes a package out of quarantine without releasing it.
    fn discard(&mut self, sha256: &str, draft: &Draft) -> Result<(), DbError>;

    /// Creates a private feed. Fails with [`DbError::NameTaken`] if it exists.
    fn add_feed(&mut self, name: &str, draft: &Draft) -> Result<(), DbError>;
    /// All private feeds, ordered by name.
    fn feeds(&mut self) -> Result<Vec<Feed>, DbError>;
    /// Puts packages into a private feed and takes others out of it.
    fn change_feed(
        &mut self,
        name: &str,
        add: &[String],
        remove: &[String],
        draft: &Draft,
    ) -> Result<(), DbError>;
    /// Fails with [`DbError::NameTaken`] if the feed ever had a key of this name.
    fn add_key(&mut self, key: &Key, draft: &Draft) -> Result<(), DbError>;
    /// All keys, oldest first.
    fn keys(&mut self) -> Result<Vec<Key>, DbError>;
    /// Makes a key worthless for good.
    fn revoke_key(&mut self, feed: &str, name: &str, draft: &Draft) -> Result<(), DbError>;

    /// Adds a source together with the token it uploads with. Fails with
    /// [`DbError::NameTaken`] if there ever was one of this name.
    fn add_source(&mut self, source: &Source, token: &Token, draft: &Draft) -> Result<(), DbError>;
    /// All sources, ordered by name.
    fn sources(&mut self) -> Result<Vec<Source>, DbError>;
    /// Gives up a source for good, and its token with it.
    fn remove_source(&mut self, name: &str, token: &str, draft: &Draft) -> Result<(), DbError>;
    /// What is known about the files of a source, oldest first.
    fn imported(&mut self, source: &str) -> Result<Vec<Imported>, DbError>;
    fn remember_import(&mut self, imported: &Imported) -> Result<(), DbError>;
    /// Forgets what is known, so that everything is looked at again.
    fn forget_imports(&mut self, source: &str, draft: &Draft) -> Result<(), DbError>;

    /// Adds an identity together with the token it uploads with. Fails with
    /// [`DbError::NameTaken`] if there ever was one of this name.
    fn add_identity(
        &mut self,
        identity: &Identity,
        token: &Token,
        draft: &Draft,
    ) -> Result<(), DbError>;
    /// All identities, ordered by name.
    fn identities(&mut self) -> Result<Vec<Identity>, DbError>;
    /// Gives up an identity for good, and its token with it.
    fn remove_identity(&mut self, name: &str, token: &str, draft: &Draft) -> Result<(), DbError>;
    /// Which identity has to attest the releases of which package.
    fn demands(&mut self) -> Result<Vec<(String, String)>, DbError>;
    /// Demands attestations for a package, or does not any more.
    fn demand(
        &mut self,
        package: &str,
        identity: Option<&str>,
        draft: &Draft,
    ) -> Result<(), DbError>;
    /// Keeps a statement that was examined. The same one twice is no error.
    fn attest(&mut self, attestation: &Attestation, draft: &Draft) -> Result<(), DbError>;
    /// Statements about a package, without their text, oldest first.
    fn attestations(&mut self, sha256: Option<&str>) -> Result<Vec<Attestation>, DbError>;
    /// The text of a statement.
    fn bundle(&mut self, sha256: &str, identity: &str) -> Result<Option<String>, DbError>;

    /// Adds to the numbers of downloads, and forgets days before `oldest`.
    fn count_downloads(&mut self, downloads: &[Download], oldest: i64) -> Result<(), DbError>;
    /// Numbers from a day on, ordered.
    fn downloads(&mut self, since: i64) -> Result<Vec<Download>, DbError>;

    /// Appends to the audit log.
    fn log(&mut self, draft: &Draft) -> Result<(), DbError>;
    /// Part of the audit log, oldest first.
    fn events(&mut self, after: i64, limit: usize) -> Result<Vec<Event>, DbError>;
    /// Takes over audit entries from a backup into an empty log.
    fn import_events(&mut self, events: &[Event]) -> Result<(), DbError>;

    /// What distinguishes this database from every other one. Empty if it is a file.
    fn id(&mut self) -> Result<String, DbError>;
    /// Everything, for another database.
    fn dump(&mut self) -> Result<Snapshot, DbError>;
    /// Takes everything over into an empty database.
    fn load(&mut self, all: &Snapshot) -> Result<(), DbError>;

    /// Examines the whole content, not only what is needed at the moment.
    fn examine(&mut self) -> Result<(), DbError>;
}
