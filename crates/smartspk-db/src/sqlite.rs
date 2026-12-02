//! SQLite, hardened.
//!
//! The journal is a rollback journal and not WAL: smartspk writes rarely, and
//! this way opening, reading and closing leave the disk untouched.

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension as _, TransactionBehavior};

use crate::{
    Attestation, Channel, Database, DbError, Download, Draft, Event, Feed, Identity, Imported, Key,
    Release, Seen, Snapshot, Source, Stamp, Token, Waiting, check_chain,
};

/// Name of the file in the data folder.
pub const FILE: &str = "smartspk.db";

/// Older versions can damage a database (WAL reset bug), and nobody should
/// build with one by accident.
pub const MIN_SQLITE: i32 = 3_051_003;

/// Marks the file as ours.
const APPLICATION: i64 = 0x5350_4b31;

/// Every step leads from one schema version to the next. Steps are never
/// changed once they were published.
const STEPS: &[&str] = &[
    "
    CREATE TABLE seen (
        path BLOB PRIMARY KEY,
        size INTEGER NOT NULL,
        modified INTEGER NOT NULL,
        changed INTEGER NOT NULL,
        device INTEGER NOT NULL,
        inode INTEGER NOT NULL,
        rules TEXT NOT NULL,
        record BLOB NOT NULL
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE release (
        id INTEGER PRIMARY KEY,
        package TEXT NOT NULL CHECK (package <> ''),
        version TEXT NOT NULL CHECK (version <> ''),
        sha256 TEXT NOT NULL UNIQUE CHECK (length(sha256) = 64),
        size INTEGER NOT NULL CHECK (size >= 0),
        withdrawn INTEGER NOT NULL CHECK (withdrawn IN (0, 1)),
        added INTEGER NOT NULL,
        record BLOB NOT NULL,
        UNIQUE (id, package, version)
    ) STRICT;
    CREATE TABLE release_arch (
        release INTEGER NOT NULL,
        package TEXT NOT NULL,
        version TEXT NOT NULL,
        arch TEXT NOT NULL CHECK (arch <> ''),
        PRIMARY KEY (package, version, arch),
        FOREIGN KEY (release, package, version) REFERENCES release (id, package, version)
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX release_arch_release ON release_arch (release);
    CREATE TABLE event (
        seq INTEGER PRIMARY KEY,
        time INTEGER NOT NULL,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        subject TEXT NOT NULL,
        detail TEXT NOT NULL,
        hash TEXT NOT NULL CHECK (length(hash) = 64)
    ) STRICT;
    CREATE TRIGGER release_stays BEFORE DELETE ON release
        BEGIN SELECT RAISE(ABORT, 'releases are never deleted'); END;
    CREATE TRIGGER release_is_fixed
        BEFORE UPDATE OF id, package, version, sha256, size, added, record ON release
        BEGIN SELECT RAISE(ABORT, 'releases are never changed'); END;
    CREATE TRIGGER release_arch_stays BEFORE DELETE ON release_arch
        BEGIN SELECT RAISE(ABORT, 'releases are never deleted'); END;
    CREATE TRIGGER release_arch_is_fixed BEFORE UPDATE ON release_arch
        BEGIN SELECT RAISE(ABORT, 'releases are never changed'); END;
    CREATE TRIGGER event_stays BEFORE DELETE ON event
        BEGIN SELECT RAISE(ABORT, 'the audit log only grows'); END;
    CREATE TRIGGER event_is_fixed BEFORE UPDATE ON event
        BEGIN SELECT RAISE(ABORT, 'the audit log only grows'); END;
",
    "
    CREATE TABLE token (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE CHECK (name <> ''),
        hash TEXT NOT NULL UNIQUE CHECK (length(hash) = 64),
        rights TEXT NOT NULL CHECK (rights <> ''),
        packages TEXT NOT NULL CHECK (packages <> ''),
        networks TEXT NOT NULL,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL CHECK (expires > created),
        revoked INTEGER NOT NULL CHECK (revoked IN (0, 1))
    ) STRICT;
    CREATE TABLE waiting (
        id INTEGER PRIMARY KEY,
        package TEXT NOT NULL CHECK (package <> ''),
        version TEXT NOT NULL CHECK (version <> ''),
        sha256 TEXT NOT NULL UNIQUE CHECK (length(sha256) = 64),
        size INTEGER NOT NULL CHECK (size >= 0),
        uploaded INTEGER NOT NULL,
        token TEXT NOT NULL REFERENCES token (name),
        record BLOB NOT NULL,
        UNIQUE (id, package, version)
    ) STRICT;
    CREATE TABLE waiting_arch (
        waiting INTEGER NOT NULL,
        package TEXT NOT NULL,
        version TEXT NOT NULL,
        arch TEXT NOT NULL CHECK (arch <> ''),
        PRIMARY KEY (package, version, arch),
        FOREIGN KEY (waiting, package, version) REFERENCES waiting (id, package, version)
            ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;
    CREATE INDEX waiting_arch_waiting ON waiting_arch (waiting);
    CREATE TRIGGER token_stays BEFORE DELETE ON token
        BEGIN SELECT RAISE(ABORT, 'tokens are never deleted'); END;
    CREATE TRIGGER token_is_fixed
        BEFORE UPDATE OF id, name, hash, rights, packages, networks, created, expires ON token
        BEGIN SELECT RAISE(ABORT, 'tokens are never changed'); END;
    CREATE TRIGGER token_is_not_revived BEFORE UPDATE OF revoked ON token
        WHEN OLD.revoked = 1 AND NEW.revoked <> 1
        BEGIN SELECT RAISE(ABORT, 'revoked tokens stay revoked'); END;
    CREATE TRIGGER waiting_is_fixed BEFORE UPDATE ON waiting
        BEGIN SELECT RAISE(ABORT, 'what is waiting is never changed'); END;
    CREATE TRIGGER waiting_arch_is_fixed BEFORE UPDATE ON waiting_arch
        BEGIN SELECT RAISE(ABORT, 'what is waiting is never changed'); END;
",
    "
    ALTER TABLE release ADD COLUMN channel TEXT NOT NULL DEFAULT 'stable'
        CHECK (channel IN ('stable', 'beta', 'canary'));
    ALTER TABLE release ADD COLUMN reason TEXT NOT NULL DEFAULT '';
    ALTER TABLE waiting ADD COLUMN channel TEXT NOT NULL DEFAULT 'stable'
        CHECK (channel IN ('stable', 'beta', 'canary'));
    CREATE TABLE feed (
        name TEXT PRIMARY KEY CHECK (name <> '')
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE feed_package (
        feed TEXT NOT NULL REFERENCES feed (name),
        package TEXT NOT NULL CHECK (package <> ''),
        PRIMARY KEY (feed, package)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE feed_key (
        id INTEGER PRIMARY KEY,
        feed TEXT NOT NULL REFERENCES feed (name),
        name TEXT NOT NULL CHECK (name <> ''),
        hash TEXT NOT NULL UNIQUE CHECK (length(hash) = 64),
        networks TEXT NOT NULL,
        created INTEGER NOT NULL,
        expires INTEGER CHECK (expires > created),
        revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
        UNIQUE (feed, name)
    ) STRICT;
    CREATE TRIGGER feed_stays BEFORE DELETE ON feed
        BEGIN SELECT RAISE(ABORT, 'feeds are never deleted'); END;
    CREATE TRIGGER feed_key_stays BEFORE DELETE ON feed_key
        BEGIN SELECT RAISE(ABORT, 'keys are never deleted'); END;
    CREATE TRIGGER feed_key_is_fixed
        BEFORE UPDATE OF id, feed, name, hash, networks, created, expires ON feed_key
        BEGIN SELECT RAISE(ABORT, 'keys are never changed'); END;
    CREATE TRIGGER feed_key_is_not_revived BEFORE UPDATE OF revoked ON feed_key
        WHEN OLD.revoked = 1 AND NEW.revoked <> 1
        BEGIN SELECT RAISE(ABORT, 'revoked keys stay revoked'); END;
",
    "
    CREATE TABLE source (
        name TEXT PRIMARY KEY CHECK (name <> ''),
        kind TEXT NOT NULL CHECK (kind IN ('github', 'forgejo', 'gitea')),
        base TEXT NOT NULL CHECK (base LIKE 'https://%'),
        repository TEXT NOT NULL CHECK (repository <> ''),
        pattern TEXT NOT NULL,
        prereleases TEXT NOT NULL CHECK (prereleases IN ('skip', 'stable', 'beta', 'canary')),
        newest INTEGER NOT NULL CHECK (newest > 0),
        networks TEXT NOT NULL,
        removed INTEGER NOT NULL CHECK (removed IN (0, 1))
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE imported (
        id INTEGER PRIMARY KEY,
        source TEXT NOT NULL REFERENCES source (name),
        asset TEXT NOT NULL CHECK (asset <> ''),
        name TEXT NOT NULL,
        outcome TEXT NOT NULL,
        time INTEGER NOT NULL,
        UNIQUE (source, asset)
    ) STRICT;
    CREATE TRIGGER source_stays BEFORE DELETE ON source
        BEGIN SELECT RAISE(ABORT, 'sources are never deleted'); END;
    CREATE TRIGGER source_is_fixed
        BEFORE UPDATE OF name, kind, base, repository, pattern, prereleases, newest, networks
        ON source
        BEGIN SELECT RAISE(ABORT, 'sources are never changed'); END;
    CREATE TRIGGER source_is_not_revived BEFORE UPDATE OF removed ON source
        WHEN OLD.removed = 1 AND NEW.removed <> 1
        BEGIN SELECT RAISE(ABORT, 'removed sources stay removed'); END;
",
    "
    ALTER TABLE release ADD COLUMN origin TEXT NOT NULL DEFAULT ''
        CHECK (origin IN ('', 'local', 'upload', 'source'));
    CREATE TRIGGER release_origin_is_fixed BEFORE UPDATE OF origin ON release
        BEGIN SELECT RAISE(ABORT, 'releases are never changed'); END;
    CREATE TABLE download (
        day INTEGER NOT NULL,
        package TEXT NOT NULL CHECK (package <> ''),
        version TEXT NOT NULL CHECK (version <> ''),
        platform TEXT NOT NULL CHECK (platform <> ''),
        dsm TEXT NOT NULL CHECK (dsm <> ''),
        kind TEXT NOT NULL CHECK (kind IN ('install', 'upgrade', 'other')),
        count INTEGER NOT NULL CHECK (count > 0),
        PRIMARY KEY (day, package, version, platform, dsm, kind)
    ) STRICT, WITHOUT ROWID;
",
    "
    CREATE TABLE identity (
        name TEXT PRIMARY KEY CHECK (name <> ''),
        kind TEXT NOT NULL CHECK (kind IN ('github', 'forgejo')),
        issuer TEXT NOT NULL CHECK (issuer LIKE 'https://%'),
        repository TEXT NOT NULL CHECK (repository <> ''),
        repository_id TEXT NOT NULL CHECK (repository_id <> ''),
        owner_id TEXT NOT NULL CHECK (owner_id <> ''),
        workflow TEXT NOT NULL CHECK (workflow <> ''),
        reference TEXT NOT NULL CHECK (reference LIKE 'refs/%'),
        environment TEXT NOT NULL,
        self_hosted INTEGER NOT NULL CHECK (self_hosted IN (0, 1)),
        public INTEGER NOT NULL CHECK (public IN (0, 1)),
        networks TEXT NOT NULL,
        removed INTEGER NOT NULL CHECK (removed IN (0, 1))
    ) STRICT, WITHOUT ROWID;
    CREATE TRIGGER identity_stays BEFORE DELETE ON identity
        BEGIN SELECT RAISE(ABORT, 'identities are never deleted'); END;
    CREATE TRIGGER identity_is_fixed
        BEFORE UPDATE OF name, kind, issuer, repository, repository_id, owner_id, workflow,
            reference, environment, self_hosted, public, networks
        ON identity
        BEGIN SELECT RAISE(ABORT, 'identities are never changed'); END;
    CREATE TRIGGER identity_is_not_revived BEFORE UPDATE OF removed ON identity
        WHEN OLD.removed = 1 AND NEW.removed <> 1
        BEGIN SELECT RAISE(ABORT, 'removed identities stay removed'); END;
    CREATE TABLE demand (
        package TEXT PRIMARY KEY COLLATE NOCASE CHECK (package <> ''),
        identity TEXT NOT NULL REFERENCES identity (name)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE attestation (
        id INTEGER PRIMARY KEY,
        sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
        identity TEXT NOT NULL REFERENCES identity (name),
        repository TEXT NOT NULL,
        commit_id TEXT NOT NULL,
        reference TEXT NOT NULL,
        run TEXT NOT NULL,
        bundle TEXT NOT NULL CHECK (bundle <> ''),
        time INTEGER NOT NULL,
        UNIQUE (sha256, identity)
    ) STRICT;
    CREATE TRIGGER attestation_stays BEFORE DELETE ON attestation
        BEGIN SELECT RAISE(ABORT, 'attestations are never deleted'); END;
    CREATE TRIGGER attestation_is_fixed BEFORE UPDATE ON attestation
        BEGIN SELECT RAISE(ABORT, 'attestations are never changed'); END;
    CREATE TRIGGER release_needs_attestation BEFORE INSERT ON release
        WHEN EXISTS (SELECT 1 FROM demand WHERE package = NEW.package COLLATE NOCASE)
            AND NOT EXISTS (
                SELECT 1 FROM demand
                JOIN identity ON identity.name = demand.identity AND identity.removed = 0
                JOIN attestation ON attestation.identity = identity.name
                WHERE demand.package = NEW.package COLLATE NOCASE
                    AND attestation.sha256 = NEW.sha256
            )
        BEGIN SELECT RAISE(ABORT, 'the attestation is missing'); END;
",
    "
    CREATE TRIGGER feed_is_fixed BEFORE UPDATE ON feed
        BEGIN SELECT RAISE(ABORT, 'feeds are never changed'); END;
",
];

/// Version of the SQLite library in this program.
pub fn sqlite_version() -> &'static str {
    rusqlite::version()
}

#[derive(Debug)]
pub struct Sqlite {
    db: Connection,
}

impl From<rusqlite::Error> for DbError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy,
            Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase) => {
                Self::Damaged(error.to_string())
            }
            _ if error.to_string().contains("the attestation is missing") => Self::Unattested,
            _ => Self::Other(error.to_string()),
        }
    }
}

fn check_library(version: i32) -> Result<(), DbError> {
    if version < MIN_SQLITE {
        return Err(DbError::OldLibrary(sqlite_version().to_owned()));
    }
    Ok(())
}

impl Sqlite {
    /// Opens the database in a folder and creates it if necessary. Older
    /// schemas are brought up to date, after a copy was made.
    pub fn open(folder: &Path) -> Result<Self, DbError> {
        Self::open_with(folder, STEPS)
    }

    fn open_with(folder: &Path, steps: &[&str]) -> Result<Self, DbError> {
        check_library(rusqlite::version_number())?;
        let path = folder.join(FILE);
        let db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_EXRESCODE,
        )?;
        for (setting, value) in [
            (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
            (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, true),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, true),
            (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
            (DbConfig::SQLITE_DBCONFIG_DQS_DML, false),
            (DbConfig::SQLITE_DBCONFIG_DQS_DDL, false),
        ] {
            db.set_db_config(setting, value)?;
        }
        db.busy_timeout(Duration::from_secs(10))?;
        for (setting, value) in [
            ("journal_mode", "DELETE"),
            ("synchronous", "EXTRA"),
            ("cell_size_check", "ON"),
            ("mmap_size", "0"),
            ("temp_store", "MEMORY"),
            ("cache_size", "-2048"),
        ] {
            db.pragma_update(None, setting, value)?;
        }
        let mut this = Self { db };
        this.check_owner()?;
        this.check_content("quick_check")?;
        this.migrate(folder, steps)?;
        Ok(this)
    }

    fn pragma(&self, name: &str) -> Result<i64, DbError> {
        Ok(self.db.pragma_query_value(None, name, |row| row.get(0))?)
    }

    /// Refuses files of other programs instead of writing into them.
    fn check_owner(&self) -> Result<(), DbError> {
        let application = self.pragma("application_id")?;
        let empty: bool =
            self.db
                .query_row("SELECT count(*) = 0 FROM sqlite_schema", [], |row| {
                    row.get(0)
                })?;
        if application == APPLICATION || (application == 0 && empty) {
            Ok(())
        } else {
            Err(DbError::Foreign)
        }
    }

    fn check_content(&self, how: &str) -> Result<(), DbError> {
        let mut problems = Vec::new();
        self.db.pragma_query(None, how, |row| {
            let text: String = row.get(0)?;
            if text != "ok" {
                problems.push(text);
            }
            Ok(())
        })?;
        match problems.into_iter().next() {
            Some(problem) => Err(DbError::Damaged(problem)),
            None => Ok(()),
        }
    }

    fn migrate(&mut self, folder: &Path, steps: &[&str]) -> Result<(), DbError> {
        let known = i64::try_from(steps.len()).unwrap_or(i64::MAX);
        let found = self.pragma("user_version")?;
        if found == known {
            return Ok(());
        }
        if found > known || found < 0 {
            return Err(DbError::Newer { found, known });
        }
        if found > 0 {
            self.copy(&folder.join(format!("{FILE}.before-{known}")))?;
        }
        // All steps in one transaction: an interruption leaves the old schema.
        let all = self
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        // Somebody else may have been faster.
        let found: i64 = all.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let done = usize::try_from(found).unwrap_or(usize::MAX);
        for step in steps.iter().skip(done) {
            all.execute_batch(step)?;
        }
        all.pragma_update(None, "application_id", APPLICATION)?;
        all.pragma_update(None, "user_version", known)?;
        all.commit()?;
        self.check_content("integrity_check")
    }

    /// A complete and examined copy, made by SQLite itself.
    fn copy(&self, target: &Path) -> Result<(), DbError> {
        let failed = |error: &dyn std::fmt::Display| DbError::Copy(error.to_string());
        let mut temporary = target.as_os_str().to_owned();
        temporary.push(".part");
        let temporary = PathBuf::from(temporary);
        // Left over from an interrupted attempt.
        match std::fs::remove_file(&temporary) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(failed(&error));
            }
            _ => {}
        }
        let name = temporary
            .to_str()
            .ok_or_else(|| failed(&"not a UTF-8 path"))?;
        self.db
            .execute("VACUUM INTO ?1", [name])
            .map_err(|error| failed(&error))?;
        let copy = Connection::open_with_flags(
            &temporary,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|error| failed(&error))?;
        Self { db: copy }.check_content("integrity_check")?;
        let sync = || -> std::io::Result<()> {
            std::fs::File::open(&temporary)?.sync_all()?;
            std::fs::rename(&temporary, target)?;
            match target.parent() {
                Some(folder) => std::fs::File::open(folder)?.sync_all(),
                None => Ok(()),
            }
        };
        sync().map_err(|error| failed(&error))
    }

    fn write<T>(
        &mut self,
        work: impl FnOnce(&Connection) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        let transaction = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = work(&transaction)?;
        transaction.commit()?;
        Ok(result)
    }
}

fn append(db: &Connection, draft: &Draft) -> Result<(), DbError> {
    let last: Option<(i64, String)> = db
        .query_row(
            "SELECT seq, hash FROM event ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let last = last.as_ref().map(|(seq, hash)| (*seq, hash.as_str()));
    insert(db, &Event::following(last, draft.clone()))
}

fn insert(db: &Connection, event: &Event) -> Result<(), DbError> {
    let draft = &event.draft;
    db.prepare(
        "INSERT INTO event (seq, time, actor, action, subject, detail, hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?
    .execute((
        event.seq,
        draft.time,
        &draft.actor,
        &draft.action,
        &draft.subject,
        &draft.detail,
        &event.hash,
    ))?;
    Ok(())
}

/// The first of these architectures that a version exists for already.
fn taken(
    db: &Connection,
    table: &str,
    (package, version, archs): (&str, &str, &[String]),
) -> Result<(), DbError> {
    let query = format!(
        "SELECT EXISTS (SELECT 1 FROM {table} WHERE package = ?1 AND version = ?2 AND arch = ?3)"
    );
    for arch in archs {
        if db.query_row(&query, (package, version, arch), |row| row.get(0))? {
            return Err(DbError::Taken { arch: arch.clone() });
        }
    }
    Ok(())
}

fn insert_release(db: &Connection, release: &Release, record: &[u8]) -> Result<(), DbError> {
    taken(
        db,
        "release_arch",
        (&release.package, &release.version, &release.archs),
    )?;
    db.execute(
        "INSERT INTO release
         (package, version, sha256, size, withdrawn, added, record, channel, reason, origin)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        (
            &release.package,
            &release.version,
            &release.sha256,
            release.size.cast_signed(),
            release.withdrawn,
            release.added,
            record,
            release.channel.name(),
            &release.reason,
            &release.origin,
        ),
    )?;
    let id = db.last_insert_rowid();
    for arch in &release.archs {
        db.execute(
            "INSERT INTO release_arch (release, package, version, arch)
             VALUES (?1, ?2, ?3, ?4)",
            (id, &release.package, &release.version, arch),
        )?;
    }
    Ok(())
}

fn insert_token(db: &Connection, token: &Token) -> Result<(), DbError> {
    let used: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM token WHERE name = ?1)",
        [&token.name],
        |row| row.get(0),
    )?;
    if used {
        return Err(DbError::NameTaken);
    }
    db.execute(
        "INSERT INTO token
         (name, hash, rights, packages, networks, created, expires, revoked)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        (
            &token.name,
            &token.hash,
            token.rights.join(" "),
            token.packages.join(" "),
            token.networks.join(" "),
            token.created,
            token.expires,
            token.revoked,
        ),
    )?;
    Ok(())
}

fn insert_waiting(db: &Connection, waiting: &Waiting, record: &[u8]) -> Result<(), DbError> {
    let what = (
        waiting.package.as_str(),
        waiting.version.as_str(),
        waiting.archs.as_slice(),
    );
    taken(db, "release_arch", what)?;
    taken(db, "waiting_arch", what)?;
    db.execute(
        "INSERT INTO waiting
         (package, version, sha256, size, uploaded, token, record, channel)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        (
            &waiting.package,
            &waiting.version,
            &waiting.sha256,
            waiting.size.cast_signed(),
            waiting.uploaded,
            &waiting.token,
            record,
            waiting.channel.name(),
        ),
    )?;
    let id = db.last_insert_rowid();
    for arch in &waiting.archs {
        db.execute(
            "INSERT INTO waiting_arch (waiting, package, version, arch)
             VALUES (?1, ?2, ?3, ?4)",
            (id, &waiting.package, &waiting.version, arch),
        )?;
    }
    Ok(())
}

fn insert_key(db: &Connection, key: &Key) -> Result<(), DbError> {
    let used: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM feed_key WHERE feed = ?1 AND name = ?2)",
        (&key.feed, &key.name),
        |row| row.get(0),
    )?;
    if used {
        return Err(DbError::NameTaken);
    }
    db.execute(
        "INSERT INTO feed_key (feed, name, hash, networks, created, expires, revoked)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        (
            &key.feed,
            &key.name,
            &key.hash,
            key.networks.join(" "),
            key.created,
            key.expires,
            key.revoked,
        ),
    )?;
    Ok(())
}

fn insert_source(db: &Connection, source: &Source) -> Result<(), DbError> {
    let used: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM source WHERE name = ?1)",
        [&source.name],
        |row| row.get(0),
    )?;
    if used {
        return Err(DbError::NameTaken);
    }
    db.execute(
        "INSERT INTO source VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        (
            &source.name,
            &source.kind,
            &source.base,
            &source.repository,
            &source.pattern,
            &source.prereleases,
            source.newest,
            source.networks.join(" "),
            source.removed,
        ),
    )?;
    Ok(())
}

fn insert_identity(db: &Connection, identity: &Identity) -> Result<(), DbError> {
    let used: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM identity WHERE name = ?1)",
        [&identity.name],
        |row| row.get(0),
    )?;
    if used {
        return Err(DbError::NameTaken);
    }
    db.execute(
        "INSERT INTO identity VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        (
            &identity.name,
            &identity.kind,
            &identity.issuer,
            &identity.repository,
            &identity.repository_id,
            &identity.owner_id,
            &identity.workflow,
            &identity.reference,
            &identity.environment,
            identity.self_hosted,
            identity.public,
            identity.networks.join(" "),
            identity.removed,
        ),
    )?;
    Ok(())
}

fn insert_attestation(db: &Connection, one: &Attestation) -> Result<usize, DbError> {
    Ok(db.execute(
        "INSERT INTO attestation
             (sha256, identity, repository, commit_id, reference, run, bundle, time)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT (sha256, identity) DO NOTHING",
        (
            &one.sha256,
            &one.identity,
            &one.repository,
            &one.commit,
            &one.reference,
            &one.run,
            &one.bundle,
            one.time,
        ),
    )?)
}

fn insert_import(db: &Connection, one: &Imported) -> Result<usize, DbError> {
    Ok(db.execute(
        "INSERT OR IGNORE INTO imported (source, asset, name, outcome, time)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        (&one.source, &one.asset, &one.name, &one.outcome, one.time),
    )?)
}

fn insert_download(db: &Connection, one: &Download) -> Result<(), DbError> {
    db.execute(
        "INSERT INTO download VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT DO UPDATE SET count = min(count + excluded.count, ?8)",
        (
            one.day,
            &one.package,
            &one.version,
            &one.platform,
            &one.dsm,
            &one.kind,
            i64::try_from(one.count).unwrap_or(i64::MAX).min(MOST),
            MOST,
        ),
    )?;
    Ok(())
}

const MOST: i64 = 1_000_000_000_000;

fn imported_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<Imported> {
    Ok(Imported {
        source: row.get(0)?,
        asset: row.get(1)?,
        name: row.get(2)?,
        outcome: row.get(3)?,
        time: row.get(4)?,
    })
}

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

const TOKEN: &str =
    "SELECT name, hash, rights, packages, networks, created, expires, revoked FROM token";

fn token_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<Token> {
    Ok(Token {
        name: row.get(0)?,
        hash: row.get(1)?,
        rights: words(&row.get::<_, String>(2)?),
        packages: words(&row.get::<_, String>(3)?),
        networks: words(&row.get::<_, String>(4)?),
        created: row.get(5)?,
        expires: row.get(6)?,
        revoked: row.get(7)?,
    })
}

/// What the database does not know is treated as the least mature.
fn channel(name: &str) -> Channel {
    Channel::from_name(name).unwrap_or(Channel::Canary)
}

fn key_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<Key> {
    Ok(Key {
        feed: row.get(0)?,
        name: row.get(1)?,
        hash: row.get(2)?,
        networks: words(&row.get::<_, String>(3)?),
        created: row.get(4)?,
        expires: row.get(5)?,
        revoked: row.get(6)?,
    })
}

const WAITING: &str = "SELECT package, version, sha256, size, uploaded, token,
    (SELECT group_concat(arch, ' ' ORDER BY arch) FROM waiting_arch
     WHERE waiting = waiting.id), channel FROM waiting";

fn waiting_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<Waiting> {
    let archs: Option<String> = row.get(6)?;
    Ok(Waiting {
        package: row.get(0)?,
        version: row.get(1)?,
        sha256: row.get(2)?,
        size: row.get::<_, i64>(3)?.cast_unsigned(),
        uploaded: row.get(4)?,
        token: row.get(5)?,
        archs: words(&archs.unwrap_or_default()),
        channel: channel(&row.get::<_, String>(7)?),
    })
}

impl Database for Sqlite {
    fn seen(&mut self, path: &[u8]) -> Result<Option<Seen>, DbError> {
        let mut query = self.db.prepare(
            "SELECT size, modified, changed, device, inode, rules, record FROM seen WHERE path = ?1",
        )?;
        let found = query
            .query_row([path], |row| {
                Ok(Seen {
                    path: path.to_owned(),
                    stamp: Stamp {
                        size: row.get::<_, i64>(0)?.cast_unsigned(),
                        modified: row.get(1)?,
                        changed: row.get(2)?,
                        device: row.get::<_, i64>(3)?.cast_unsigned(),
                        inode: row.get::<_, i64>(4)?.cast_unsigned(),
                    },
                    rules: row.get(5)?,
                    record: row.get(6)?,
                })
            })
            .optional()?;
        Ok(found)
    }

    fn remember(&mut self, seen: &[Seen], gone: &[Vec<u8>]) -> Result<(), DbError> {
        if seen.is_empty() && gone.is_empty() {
            return Ok(());
        }
        self.write(|db| {
            let mut forget = db.prepare("DELETE FROM seen WHERE path = ?1")?;
            for path in gone {
                forget.execute([path])?;
            }
            let mut insert = db.prepare(
                "INSERT OR REPLACE INTO seen
                 (path, size, modified, changed, device, inode, rules, record)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for one in seen {
                insert.execute((
                    &one.path,
                    one.stamp.size.cast_signed(),
                    one.stamp.modified,
                    one.stamp.changed,
                    one.stamp.device.cast_signed(),
                    one.stamp.inode.cast_signed(),
                    &one.rules,
                    &one.record,
                ))?;
            }
            Ok(())
        })
    }

    fn seen_paths(&mut self) -> Result<Vec<Vec<u8>>, DbError> {
        let mut query = self.db.prepare("SELECT path FROM seen ORDER BY path")?;
        let rows = query.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn add(&mut self, release: &Release, record: &[u8], draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            insert_release(db, release, record)?;
            append(db, draft)
        })
    }

    fn set_withdrawn(
        &mut self,
        sha256: &str,
        withdrawn: bool,
        reason: &str,
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(|db| {
            let changed = db.execute(
                "UPDATE release SET withdrawn = ?2, reason = ?3 WHERE sha256 = ?1",
                (sha256, withdrawn, reason),
            )?;
            if changed != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft)
        })
    }

    fn set_channel(
        &mut self,
        sha256: &str,
        channel: Channel,
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(|db| {
            let changed = db.execute(
                "UPDATE release SET channel = ?2 WHERE sha256 = ?1",
                (sha256, channel.name()),
            )?;
            if changed != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft)
        })
    }

    fn releases(&mut self) -> Result<Vec<Release>, DbError> {
        let mut query = self.db.prepare(
            "SELECT package, version, sha256, size, withdrawn, added,
                    (SELECT group_concat(arch, ' ' ORDER BY arch) FROM release_arch
                     WHERE release = release.id),
                    channel, reason, origin
             FROM release ORDER BY id",
        )?;
        let rows = query.query_map([], |row| {
            let archs: Option<String> = row.get(6)?;
            Ok(Release {
                package: row.get(0)?,
                version: row.get(1)?,
                archs: words(&archs.unwrap_or_default()),
                sha256: row.get(2)?,
                size: row.get::<_, i64>(3)?.cast_unsigned(),
                withdrawn: row.get(4)?,
                added: row.get(5)?,
                channel: channel(&row.get::<_, String>(7)?),
                reason: row.get(8)?,
                origin: row.get(9)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn record(&mut self, sha256: &str) -> Result<Option<Vec<u8>>, DbError> {
        Ok(self
            .db
            .prepare("SELECT record FROM release WHERE sha256 = ?1")?
            .query_row([sha256], |row| row.get(0))
            .optional()?)
    }

    fn add_token(&mut self, token: &Token, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            insert_token(db, token)?;
            append(db, draft)
        })
    }

    fn tokens(&mut self) -> Result<Vec<Token>, DbError> {
        let mut query = self.db.prepare(&format!("{TOKEN} ORDER BY id"))?;
        let rows = query.query_map([], token_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn token(&mut self, hash: &str) -> Result<Option<Token>, DbError> {
        Ok(self
            .db
            .prepare(&format!("{TOKEN} WHERE hash = ?1"))?
            .query_row([hash], token_of)
            .optional()?)
    }

    fn revoke_token(&mut self, name: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let changed = db.execute("UPDATE token SET revoked = 1 WHERE name = ?1", [name])?;
            if changed != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft)
        })
    }

    fn hold(&mut self, waiting: &Waiting, record: &[u8], draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            insert_waiting(db, waiting, record)?;
            append(db, draft)
        })
    }

    fn waiting(&mut self) -> Result<Vec<Waiting>, DbError> {
        let mut query = self.db.prepare(&format!("{WAITING} ORDER BY id"))?;
        let rows = query.query_map([], waiting_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn promote(
        &mut self,
        sha256: &str,
        channel: Channel,
        origin: &str,
        added: i64,
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(|db| {
            let found = db
                .prepare(&format!("{WAITING} WHERE sha256 = ?1"))?
                .query_row([sha256], waiting_of)
                .optional()?
                .ok_or(DbError::Missing)?;
            let record: Vec<u8> = db.query_row(
                "SELECT record FROM waiting WHERE sha256 = ?1",
                [sha256],
                |row| row.get(0),
            )?;
            let release = Release {
                package: found.package,
                version: found.version,
                archs: found.archs,
                sha256: found.sha256,
                size: found.size,
                withdrawn: false,
                reason: String::new(),
                channel,
                origin: origin.to_owned(),
                added,
            };
            insert_release(db, &release, &record)?;
            db.execute("DELETE FROM waiting WHERE sha256 = ?1", [sha256])?;
            append(db, draft)
        })
    }

    fn discard(&mut self, sha256: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let gone = db.execute("DELETE FROM waiting WHERE sha256 = ?1", [sha256])?;
            if gone != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft)
        })
    }

    fn add_feed(&mut self, name: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let known: bool = db.query_row(
                "SELECT EXISTS (SELECT 1 FROM feed WHERE name = ?1)",
                [name],
                |row| row.get(0),
            )?;
            if known {
                return Err(DbError::NameTaken);
            }
            db.execute("INSERT INTO feed VALUES (?1)", [name])?;
            append(db, draft)
        })
    }

    fn feeds(&mut self) -> Result<Vec<Feed>, DbError> {
        let mut query = self.db.prepare("SELECT name FROM feed ORDER BY name")?;
        let names = query.query_map([], |row| row.get(0))?;
        let names: Vec<String> = names.collect::<Result<_, _>>()?;
        let mut query = self
            .db
            .prepare("SELECT package FROM feed_package WHERE feed = ?1 ORDER BY package")?;
        let mut feeds = Vec::new();
        for name in names {
            let packages = query.query_map([&name], |row| row.get(0))?;
            let packages = packages.collect::<Result<_, _>>()?;
            feeds.push(Feed { name, packages });
        }
        Ok(feeds)
    }

    fn change_feed(
        &mut self,
        name: &str,
        add: &[String],
        remove: &[String],
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(|db| {
            let known: bool = db.query_row(
                "SELECT EXISTS (SELECT 1 FROM feed WHERE name = ?1)",
                [name],
                |row| row.get(0),
            )?;
            if !known {
                return Err(DbError::Missing);
            }
            for package in add {
                db.execute(
                    "INSERT OR IGNORE INTO feed_package VALUES (?1, ?2)",
                    (name, package),
                )?;
            }
            for package in remove {
                db.execute(
                    "DELETE FROM feed_package WHERE feed = ?1 AND package = ?2",
                    (name, package),
                )?;
            }
            append(db, draft)
        })
    }

    fn add_key(&mut self, key: &Key, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            insert_key(db, key)?;
            append(db, draft)
        })
    }

    fn keys(&mut self) -> Result<Vec<Key>, DbError> {
        let mut query = self.db.prepare(
            "SELECT feed, name, hash, networks, created, expires, revoked
             FROM feed_key ORDER BY id",
        )?;
        let rows = query.query_map([], key_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn revoke_key(&mut self, feed: &str, name: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let changed = db.execute(
                "UPDATE feed_key SET revoked = 1 WHERE feed = ?1 AND name = ?2",
                (feed, name),
            )?;
            if changed != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft)
        })
    }

    fn add_source(&mut self, source: &Source, token: &Token, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            insert_source(db, source)?;
            insert_token(db, token)?;
            append(db, draft)
        })
    }

    fn sources(&mut self) -> Result<Vec<Source>, DbError> {
        let mut query = self.db.prepare(
            "SELECT name, kind, base, repository, pattern, prereleases, newest, networks, removed
             FROM source ORDER BY name",
        )?;
        let rows = query.query_map([], |row| {
            Ok(Source {
                name: row.get(0)?,
                kind: row.get(1)?,
                base: row.get(2)?,
                repository: row.get(3)?,
                pattern: row.get(4)?,
                prereleases: row.get(5)?,
                newest: row.get(6)?,
                networks: words(&row.get::<_, String>(7)?),
                removed: row.get(8)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn remove_source(&mut self, name: &str, token: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let changed = db.execute(
                "UPDATE source SET removed = 1 WHERE name = ?1 AND removed = 0",
                [name],
            )?;
            if changed != 1 {
                return Err(DbError::Missing);
            }
            db.execute("UPDATE token SET revoked = 1 WHERE name = ?1", [token])?;
            append(db, draft)
        })
    }

    fn add_identity(
        &mut self,
        identity: &Identity,
        token: &Token,
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(|db| {
            insert_identity(db, identity)?;
            insert_token(db, token)?;
            append(db, draft)
        })
    }

    fn identities(&mut self) -> Result<Vec<Identity>, DbError> {
        let mut query = self.db.prepare(
            "SELECT name, kind, issuer, repository, repository_id, owner_id, workflow, reference,
                 environment, self_hosted, public, networks, removed
             FROM identity ORDER BY name",
        )?;
        let rows = query.query_map([], |row| {
            Ok(Identity {
                name: row.get(0)?,
                kind: row.get(1)?,
                issuer: row.get(2)?,
                repository: row.get(3)?,
                repository_id: row.get(4)?,
                owner_id: row.get(5)?,
                workflow: row.get(6)?,
                reference: row.get(7)?,
                environment: row.get(8)?,
                self_hosted: row.get(9)?,
                public: row.get(10)?,
                networks: words(&row.get::<_, String>(11)?),
                removed: row.get(12)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn remove_identity(&mut self, name: &str, token: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let changed = db.execute(
                "UPDATE identity SET removed = 1 WHERE name = ?1 AND removed = 0",
                [name],
            )?;
            if changed != 1 {
                return Err(DbError::Missing);
            }
            db.execute("UPDATE token SET revoked = 1 WHERE name = ?1", [token])?;
            append(db, draft)
        })
    }

    fn demands(&mut self) -> Result<Vec<(String, String)>, DbError> {
        let mut query = self
            .db
            .prepare("SELECT package, identity FROM demand ORDER BY package")?;
        let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn demand(
        &mut self,
        package: &str,
        identity: Option<&str>,
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(|db| {
            let changed = db.execute("DELETE FROM demand WHERE package = ?1", [package])?;
            match identity {
                Some(identity) => {
                    let known: bool = db.query_row(
                        "SELECT EXISTS (SELECT 1 FROM identity WHERE name = ?1 AND removed = 0)",
                        [identity],
                        |row| row.get(0),
                    )?;
                    if !known {
                        return Err(DbError::Missing);
                    }
                    db.execute("INSERT INTO demand VALUES (?1, ?2)", (package, identity))?;
                }
                None if changed != 1 => return Err(DbError::Missing),
                None => {}
            }
            append(db, draft)
        })
    }

    fn attest(&mut self, attestation: &Attestation, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            if insert_attestation(db, attestation)? == 0 {
                return Ok(());
            }
            append(db, draft)
        })
    }

    fn attestations(&mut self, sha256: Option<&str>) -> Result<Vec<Attestation>, DbError> {
        let mut query = self.db.prepare(
            "SELECT sha256, identity, repository, commit_id, reference, run, time
             FROM attestation WHERE ?1 IS NULL OR sha256 = ?1 ORDER BY id",
        )?;
        let rows = query.query_map([sha256], |row| {
            Ok(Attestation {
                sha256: row.get(0)?,
                identity: row.get(1)?,
                repository: row.get(2)?,
                commit: row.get(3)?,
                reference: row.get(4)?,
                run: row.get(5)?,
                bundle: String::new(),
                time: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn bundle(&mut self, sha256: &str, identity: &str) -> Result<Option<String>, DbError> {
        let found = self.db.query_row(
            "SELECT bundle FROM attestation WHERE sha256 = ?1 AND identity = ?2",
            [sha256, identity],
            |row| row.get(0),
        );
        Ok(found.optional()?)
    }

    fn imported(&mut self, source: &str) -> Result<Vec<Imported>, DbError> {
        let mut query = self.db.prepare(
            "SELECT source, asset, name, outcome, time FROM imported WHERE source = ?1 ORDER BY id",
        )?;
        let rows = query.query_map([source], imported_of)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn remember_import(&mut self, one: &Imported) -> Result<(), DbError> {
        self.write(|db| match insert_import(db, one)? {
            1 => Ok(()),
            _ => Err(DbError::NameTaken),
        })
    }

    fn forget_imports(&mut self, source: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            db.execute("DELETE FROM imported WHERE source = ?1", [source])?;
            append(db, draft)
        })
    }

    fn count_downloads(&mut self, downloads: &[Download], oldest: i64) -> Result<(), DbError> {
        if downloads.is_empty() {
            return Ok(());
        }
        self.write(|db| {
            for one in downloads {
                insert_download(db, one)?;
            }
            db.execute("DELETE FROM download WHERE day < ?1", [oldest])?;
            Ok(())
        })
    }

    fn downloads(&mut self, since: i64) -> Result<Vec<Download>, DbError> {
        let mut query = self.db.prepare(
            "SELECT day, package, version, platform, dsm, kind, count FROM download
             WHERE day >= ?1 ORDER BY day, package, version, platform, dsm, kind",
        )?;
        let rows = query.query_map([since], |row| {
            Ok(Download {
                day: row.get(0)?,
                package: row.get(1)?,
                version: row.get(2)?,
                platform: row.get(3)?,
                dsm: row.get(4)?,
                kind: row.get(5)?,
                count: row.get::<_, i64>(6)?.cast_unsigned(),
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn log(&mut self, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| append(db, draft))
    }

    fn events(&mut self, after: i64, limit: usize) -> Result<Vec<Event>, DbError> {
        let mut query = self.db.prepare(
            "SELECT seq, time, actor, action, subject, detail, hash FROM event
             WHERE seq > ?1 ORDER BY seq LIMIT ?2",
        )?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = query.query_map([after, limit], |row| {
            Ok(Event {
                seq: row.get(0)?,
                draft: Draft {
                    time: row.get(1)?,
                    actor: row.get(2)?,
                    action: row.get(3)?,
                    subject: row.get(4)?,
                    detail: row.get(5)?,
                },
                hash: row.get(6)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn import_events(&mut self, events: &[Event]) -> Result<(), DbError> {
        self.write(|db| {
            for event in events {
                insert(db, event)?;
            }
            Ok(())
        })
    }

    fn examine(&mut self) -> Result<(), DbError> {
        self.check_content("integrity_check")?;
        let mut broken = Vec::new();
        self.db.pragma_query(None, "foreign_key_check", |row| {
            broken.push(row.get::<_, String>(0)?);
            Ok(())
        })?;
        if let Some(table) = broken.into_iter().next() {
            return Err(DbError::Damaged(table));
        }
        let (mut last, mut after) = (None, 0);
        loop {
            let events = self.events(after, 1000)?;
            let Some(end) = events.last() else {
                return Ok(());
            };
            after = end.seq;
            check_chain(&mut last, &events)?;
        }
    }

    fn id(&mut self) -> Result<String, DbError> {
        Ok(String::new())
    }

    fn dump(&mut self) -> Result<Snapshot, DbError> {
        // Nobody changes anything while everything is read.
        self.db.execute_batch("BEGIN IMMEDIATE")?;
        let all = self.read_all();
        self.db.execute_batch("ROLLBACK")?;
        all
    }

    fn load(&mut self, all: &Snapshot) -> Result<(), DbError> {
        self.write(|db| {
            for table in [
                "release", "waiting", "token", "feed", "source", "identity", "event", "download",
                "demand",
            ] {
                let query = format!("SELECT EXISTS (SELECT 1 FROM {table})");
                if db.query_row(&query, [], |row| row.get(0))? {
                    return Err(DbError::NotEmpty);
                }
            }
            for token in &all.tokens {
                insert_token(db, token)?;
            }
            for identity in &all.identities {
                insert_identity(db, identity)?;
            }
            for attestation in &all.attestations {
                insert_attestation(db, attestation)?;
            }
            for (release, record) in &all.releases {
                insert_release(db, release, record)?;
            }
            for (waiting, record) in &all.waiting {
                insert_waiting(db, waiting, record)?;
            }
            for feed in &all.feeds {
                db.execute("INSERT INTO feed VALUES (?1)", [&feed.name])?;
                for package in &feed.packages {
                    let sql = "INSERT INTO feed_package VALUES (?1, ?2)";
                    db.execute(sql, (&feed.name, package))?;
                }
            }
            for key in &all.keys {
                insert_key(db, key)?;
            }
            for source in &all.sources {
                insert_source(db, source)?;
            }
            for one in &all.imported {
                insert_import(db, one)?;
            }
            // Only now: otherwise what was released before something was demanded
            // would be refused.
            for (package, identity) in &all.demands {
                db.execute("INSERT INTO demand VALUES (?1, ?2)", (package, identity))?;
            }
            for one in &all.downloads {
                insert_download(db, one)?;
            }
            for event in &all.events {
                insert(db, event)?;
            }
            Ok(())
        })
    }
}

impl Sqlite {
    fn read_all(&mut self) -> Result<Snapshot, DbError> {
        let records = |db: &Connection, table: &str| -> Result<Vec<Vec<u8>>, DbError> {
            let mut query = db.prepare(&format!("SELECT record FROM {table} ORDER BY id"))?;
            let rows = query.query_map([], |row| row.get(0))?;
            Ok(rows.collect::<Result<_, _>>()?)
        };
        let releases = self.releases()?;
        let releases = releases.into_iter().zip(records(&self.db, "release")?);
        let waiting = self.waiting()?;
        let waiting = waiting.into_iter().zip(records(&self.db, "waiting")?);
        let mut attestations = self.attestations(None)?;
        for one in &mut attestations {
            one.bundle = self.bundle(&one.sha256, &one.identity)?.unwrap_or_default();
        }
        let mut query = self
            .db
            .prepare("SELECT source, asset, name, outcome, time FROM imported ORDER BY id")?;
        let imported = query.query_map([], imported_of)?;
        let imported = imported.collect::<Result<_, _>>()?;
        drop(query);
        Ok(Snapshot {
            releases: releases.collect(),
            waiting: waiting.collect(),
            attestations,
            imported,
            tokens: self.tokens()?,
            identities: self.identities()?,
            feeds: self.feeds()?,
            keys: self.keys()?,
            sources: self.sources()?,
            demands: self.demands()?,
            downloads: self.downloads(i64::MIN)?,
            events: self.events(i64::MIN, usize::MAX)?,
        })
    }
}

#[cfg(test)]
mod tests;
