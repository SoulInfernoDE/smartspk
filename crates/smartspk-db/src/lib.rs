//! Storage layer of smartspk. The program only knows [`Database`]; what is
//! special about a product stays behind it. SQLite is built in.
//!
//! Errors are values without texts, because texts belong to the program.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::indexing_slicing))]

mod event;
mod sqlite;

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
    /// The same package, version and architecture exists already.
    Taken {
        arch: String,
    },
    /// There is no such release.
    Missing,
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
    /// Seconds since 1970.
    pub added: i64,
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
        draft: &Draft,
    ) -> Result<(), DbError>;
    /// All releases, oldest first.
    fn releases(&mut self) -> Result<Vec<Release>, DbError>;
    /// The details of a release as they were stored with it.
    fn record(&mut self, sha256: &str) -> Result<Option<Vec<u8>>, DbError>;

    /// Appends to the audit log.
    fn log(&mut self, draft: &Draft) -> Result<(), DbError>;
    /// Part of the audit log, oldest first.
    fn events(&mut self, after: i64, limit: usize) -> Result<Vec<Event>, DbError>;
    /// Takes over audit entries from a backup into an empty log.
    fn import_events(&mut self, events: &[Event]) -> Result<(), DbError>;

    /// Examines the whole content, not only what is needed at the moment.
    fn examine(&mut self) -> Result<(), DbError>;
}
