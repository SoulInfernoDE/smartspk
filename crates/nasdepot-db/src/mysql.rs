//! MariaDB and MySQL, with the same rules as SQLite and PostgreSQL.
//!
//! The connection itself is made by somebody else ([`Connector`]): the process that
//! keeps the storage has no network. Whoever makes it takes care of TLS as well, and
//! asks for it with [`tls_request`].
//!
//! Every change is one transaction, and changes happen one after the other, so that
//! they cannot get between each other's checks. Text is kept as bytes and compared
//! byte by byte, whatever the server prefers.

mod schema;
mod wire;

use std::fmt;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use mysql_common::Value;
use sha2::{Digest as _, Sha256};

use wire::{Answer, Wire, WireError};
pub use wire::{Transport, capabilities, tls_request};

use crate::remote::{Connector, Login};
use crate::{
    Attestation, Channel, Database, DbError, Download, Draft, Event, Feed, Identity, Imported, Key,
    Release, Seen, Snapshot, Source, Stamp, Token, Waiting, check_chain,
};

/// Older servers get no corrections any more.
pub const MIN_MARIADB: (u32, u32) = (10, 11);
pub const MIN_MYSQL: (u32, u32) = (8, 4);

/// Marks the tables as ours.
const APPLICATION: &str = "nasdepot";

/// Nothing here takes long. A server that does not answer is as good as gone.
// Tests wait less, but longer than the server waits for a lock.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 25 } else { 45 });

/// Whoever changes something holds it. Seconds.
const LOCK_WAIT: i64 = 10;

/// For every connection. What the server or the account prefers does not count.
const SESSION: &[&str] = &[
    "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,\
     ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION,ANSI_QUOTES,PIPES_AS_CONCAT,\
     NO_BACKSLASH_ESCAPES,ONLY_FULL_GROUP_BY'",
    "SET NAMES utf8mb4",
    "SET SESSION time_zone = '+00:00'",
    "SET SESSION autocommit = 1",
    "SET SESSION foreign_key_checks = 1",
    "SET SESSION unique_checks = 1",
    "SET SESSION innodb_lock_wait_timeout = 10",
    "SET SESSION lock_wait_timeout = 10",
    "SET SESSION group_concat_max_len = 16777216",
];

/// Statements that take too long are ended. The two servers call it differently.
const MARIADB_SESSION: &str = "SET SESSION max_statement_time = 30";
const MYSQL_SESSION: &str = "SET SESSION max_execution_time = 30000";

#[derive(Debug)]
pub struct Mysql {
    connector: Box<dyn Connector>,
    login: Login,
    transport: Transport,
    wire: Option<Wire<UnixStream>>,
    /// What this database has to be, once that is known.
    id: Option<String>,
    /// Whether the schema was examined.
    ready: bool,
    steps: Vec<Vec<String>>,
}

impl From<WireError> for DbError {
    fn from(error: WireError) -> Self {
        match error {
            WireError::Io(text) | WireError::Protocol(text) => Self::Away(text),
            WireError::Server {
                code,
                state,
                message,
            } => {
                if &state == b"SP001" {
                    return Self::Unattested;
                }
                match code {
                    // Waiting for a lock, a deadlock, or a statement that took too long.
                    1205 | 1213 | 3024 | 1969 | 3572 => Self::Busy,
                    // Shut down, too many connections, ended by somebody.
                    1053 | 1040 | 1927 | 4031 | 1317 | 1043 | 1047 | 1081 => Self::Away(message),
                    // Damaged tables or indexes.
                    1034 | 1194 | 1195 | 1817 => Self::Damaged(message),
                    _ => Self::Other(message),
                }
            }
        }
    }
}

/// Values travel apart from statements.
#[derive(Clone, Copy)]
enum P<'a> {
    Text(&'a str),
    Bytes(&'a [u8]),
    Int(i64),
    Flag(bool),
    Null,
}

impl P<'_> {
    fn value(self) -> Value {
        match self {
            Self::Text(text) => Value::Bytes(text.as_bytes().to_vec()),
            Self::Bytes(bytes) => Value::Bytes(bytes.to_vec()),
            Self::Int(number) => Value::Int(number),
            Self::Flag(flag) => Value::Int(i64::from(flag)),
            Self::Null => Value::NULL,
        }
    }
}

fn t(text: &str) -> P<'_> {
    P::Text(text)
}

/// A row as it came, read column by column.
struct Row(Vec<Value>);

fn damaged(what: &str) -> DbError {
    DbError::Damaged(what.to_owned())
}

impl Row {
    fn value(&self, index: usize) -> Result<&Value, DbError> {
        self.0.get(index).ok_or_else(|| damaged("column"))
    }

    fn int(&self, index: usize) -> Result<i64, DbError> {
        match self.value(index)? {
            Value::Int(number) => Ok(*number),
            Value::UInt(number) => i64::try_from(*number).map_err(|_| damaged("number")),
            Value::Bytes(bytes) => std::str::from_utf8(bytes)
                .ok()
                .and_then(|text| text.parse().ok())
                .ok_or_else(|| damaged("number")),
            _ => Err(damaged("number")),
        }
    }

    fn opt_int(&self, index: usize) -> Result<Option<i64>, DbError> {
        match self.value(index)? {
            Value::NULL => Ok(None),
            _ => self.int(index).map(Some),
        }
    }

    fn unsigned(&self, index: usize) -> Result<u64, DbError> {
        Ok(self.int(index)?.cast_unsigned())
    }

    fn flag(&self, index: usize) -> Result<bool, DbError> {
        match self.int(index)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(damaged("flag")),
        }
    }

    fn bytes(&self, index: usize) -> Result<Vec<u8>, DbError> {
        match self.value(index)? {
            Value::Bytes(bytes) => Ok(bytes.clone()),
            _ => Err(damaged("bytes")),
        }
    }

    fn text(&self, index: usize) -> Result<String, DbError> {
        String::from_utf8(self.bytes(index)?).map_err(|_| damaged("text"))
    }

    fn opt_text(&self, index: usize) -> Result<Option<String>, DbError> {
        match self.value(index)? {
            Value::NULL => Ok(None),
            _ => self.text(index).map(Some),
        }
    }

    fn words(&self, index: usize) -> Result<Vec<String>, DbError> {
        Ok(words(&self.opt_text(index)?.unwrap_or_default()))
    }
}

/// One connection that is used for one piece of work.
struct Db<'a> {
    wire: &'a mut Wire<UnixStream>,
}

impl Db<'_> {
    fn rows(&mut self, sql: &str, params: &[P<'_>]) -> Result<Vec<Row>, DbError> {
        let values: Vec<Value> = params.iter().map(|p| p.value()).collect();
        let answer = self.wire.execute(sql, &values)?;
        Ok(answer.rows.into_iter().map(Row).collect())
    }

    fn one(&mut self, sql: &str, params: &[P<'_>]) -> Result<Option<Row>, DbError> {
        Ok(self.rows(sql, params)?.into_iter().next())
    }

    fn run(&mut self, sql: &str, params: &[P<'_>]) -> Result<Answer, DbError> {
        let values: Vec<Value> = params.iter().map(|p| p.value()).collect();
        Ok(self.wire.execute(sql, &values)?)
    }

    fn changed(&mut self, sql: &str, params: &[P<'_>]) -> Result<u64, DbError> {
        Ok(self.run(sql, params)?.affected)
    }

    fn exists(&mut self, sql: &str, params: &[P<'_>]) -> Result<bool, DbError> {
        let row = self.one(&format!("SELECT EXISTS ({sql})"), params)?;
        row.ok_or_else(|| damaged("exists"))?.flag(0)
    }

    fn plain(&mut self, sql: &str) -> Result<(), DbError> {
        self.wire.query(sql)?;
        Ok(())
    }
}

/// Which server answers, and whether it is new enough.
fn product(version: &str) -> Result<bool, DbError> {
    let maria = version.contains("MariaDB");
    // Older MariaDB put this in front, for programs that only knew MySQL.
    let version = version.strip_prefix("5.5.5-").unwrap_or(version);
    let mut parts = version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u32>().unwrap_or(0));
    let found = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    let (name, least) = if maria {
        ("MariaDB", MIN_MARIADB)
    } else {
        ("MySQL", MIN_MYSQL)
    };
    if found < least {
        return Err(DbError::OldServer(format!(
            "{name} {}.{}",
            found.0, found.1
        )));
    }
    Ok(maria)
}

impl Mysql {
    /// Connects, and brings the schema up to date if necessary.
    pub fn open(
        connector: Box<dyn Connector>,
        login: Login,
        transport: Transport,
    ) -> Result<Self, DbError> {
        Self::open_with(connector, login, transport, schema::STEPS)
    }

    /// Connects when it is needed, and then only to the database with this id.
    pub fn later(
        connector: Box<dyn Connector>,
        login: Login,
        transport: Transport,
        id: &str,
    ) -> Result<Self, DbError> {
        let mut this = Self::new(connector, login, transport, schema::STEPS);
        this.id = Some(id.to_owned());
        Ok(this)
    }

    fn open_with(
        connector: Box<dyn Connector>,
        login: Login,
        transport: Transport,
        steps: &[&str],
    ) -> Result<Self, DbError> {
        let mut this = Self::new(connector, login, transport, steps);
        this.prepare()?;
        Ok(this)
    }

    fn new(
        connector: Box<dyn Connector>,
        login: Login,
        transport: Transport,
        steps: &[&str],
    ) -> Self {
        Self {
            connector,
            login,
            transport,
            wire: None,
            id: None,
            ready: false,
            steps: schema::steps(steps),
        }
    }

    /// What distinguishes this database from every other one.
    pub fn id(&self) -> &str {
        self.id.as_deref().unwrap_or_default()
    }

    fn connect(&mut self) -> Result<(), DbError> {
        if self.wire.as_ref().is_some_and(Wire::usable) {
            return Ok(());
        }
        self.wire = None;
        let stream = self.connector.connect().map_err(away)?;
        for time in [
            stream.set_read_timeout(Some(PATIENCE)),
            stream.set_write_timeout(Some(PATIENCE)),
        ] {
            time.map_err(away)?;
        }
        let password = self.login.password.as_deref().unwrap_or_default();
        let mut wire = Wire::open(
            stream,
            &self.login.user,
            password,
            &self.login.database,
            self.transport,
        )?;
        let maria = product(wire.version()).or_else(|error| {
            // Old MariaDB says it is MySQL 5.5.5 in its greeting. It is asked.
            let answer = wire.query("SELECT VERSION()")?;
            let version = answer
                .rows
                .first()
                .map(|row| Row(row.clone()).text(0))
                .transpose()?
                .unwrap_or_default();
            if version.is_empty() {
                return Err(error);
            }
            product(&version)
        })?;
        for statement in SESSION {
            wire.query(statement)?;
        }
        wire.query(if maria {
            MARIADB_SESSION
        } else {
            MYSQL_SESSION
        })?;
        if let Some(id) = self.id.as_ref().filter(|_| self.ready) {
            // Behind the same name there may be another server by now.
            let mut db = Db { wire: &mut wire };
            let row = db.one("SELECT id FROM about", &[])?;
            if row.map(|row| row.text(0)).transpose()?.as_deref() != Some(id.as_str()) {
                return Err(DbError::Elsewhere);
            }
        }
        self.wire = Some(wire);
        Ok(())
    }

    /// Whatever went wrong with the connection: the next attempt gets a new one.
    fn settle<T>(&mut self, result: Result<T, DbError>) -> Result<T, DbError> {
        if matches!(result, Err(DbError::Away(_))) {
            self.wire = None;
        }
        result
    }

    /// Reads in one consistent view. A connection that was lost meanwhile is made
    /// again once.
    fn read<T>(
        &mut self,
        mut work: impl FnMut(&mut Db<'_>) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        self.prepare()?;
        let mut result = Err(away("not connected"));
        for _ in 0..2 {
            result = self.read_once(&mut work);
            if !matches!(result, Err(DbError::Away(_))) {
                break;
            }
        }
        result
    }

    fn read_once<T>(
        &mut self,
        work: &mut impl FnMut(&mut Db<'_>) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        let result = self.connect().and_then(|()| {
            let wire = self.wire.as_mut().ok_or_else(|| away("not connected"))?;
            let mut db = Db { wire };
            db.plain("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")?;
            db.plain("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")?;
            let result = work(&mut db);
            match result {
                Ok(value) => {
                    db.plain("COMMIT")?;
                    Ok(value)
                }
                Err(error) => {
                    if db.wire.usable() {
                        db.plain("ROLLBACK")?;
                    }
                    Err(error)
                }
            }
        });
        self.settle(result)
    }

    /// One change, completely or not at all, and no other at the same time. It is
    /// only tried again as long as nothing can have happened.
    fn write<T>(
        &mut self,
        work: impl FnOnce(&mut Db<'_>) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        self.prepare()?;
        self.change(work)
    }

    /// Brings the schema up to date, and makes sure that it is the right database.
    fn prepare(&mut self) -> Result<(), DbError> {
        if self.ready {
            return Ok(());
        }
        let expected = self.id.clone();
        let id = self.migrate(expected.is_none())?;
        if expected.is_some_and(|expected| expected != id) {
            return Err(DbError::Elsewhere);
        }
        self.id = Some(id);
        self.ready = true;
        Ok(())
    }

    /// Holds the lock of this database while `work` runs. It belongs to the
    /// connection: if that is lost, so is the lock. It is called as it was while the
    /// program was smartspk, so that an older version that still runs and this one
    /// never change something at the same time.
    fn locked<T>(
        &mut self,
        work: impl FnOnce(&mut Db<'_>) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        for attempt in 0..2 {
            let ready = self.connect().and_then(|()| {
                let wire = self.wire.as_mut().ok_or_else(|| away("not connected"))?;
                Ok(wire.ping()?)
            });
            match self.settle(ready) {
                Ok(()) => break,
                Err(error) if attempt == 1 => return Err(error),
                Err(_) => {}
            }
        }
        let wire = self.wire.as_mut().ok_or_else(|| away("not connected"))?;
        let mut db = Db { wire };
        let result = (|| {
            let got = db.one(
                "SELECT GET_LOCK(CONCAT('smartspk.', LEFT(SHA2(DATABASE(), 256), 55)), ?)",
                &[P::Int(LOCK_WAIT)],
            )?;
            if got.map(|row| row.opt_int(0)).transpose()?.flatten() != Some(1) {
                return Err(DbError::Busy);
            }
            let result = work(&mut db);
            if db.wire.usable() {
                db.plain("DO RELEASE_LOCK(CONCAT('smartspk.', LEFT(SHA2(DATABASE(), 256), 55)))")?;
            }
            result
        })();
        self.settle(result)
    }

    fn change<T>(
        &mut self,
        work: impl FnOnce(&mut Db<'_>) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        self.locked(|db| {
            db.plain("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")?;
            db.plain("START TRANSACTION READ WRITE")?;
            match work(db) {
                Ok(value) => {
                    db.plain("COMMIT")?;
                    Ok(value)
                }
                Err(error) => {
                    if db.wire.usable() {
                        db.plain("ROLLBACK")?;
                    }
                    Err(error)
                }
            }
        })
    }

    /// `new` says whether an empty database is one to begin with.
    fn migrate(&mut self, new: bool) -> Result<String, DbError> {
        let steps = self.steps.clone();
        let known = i64::try_from(steps.len()).unwrap_or(i64::MAX);
        self.locked(|db| {
            let tables: Vec<String> = db
                .rows(
                    "SELECT table_name FROM information_schema.tables
                     WHERE table_schema = DATABASE()",
                    &[],
                )?
                .iter()
                .map(|row| row.text(0))
                .collect::<Result<_, _>>()?;
            if !tables.iter().any(|name| name == "about") {
                if !new {
                    return Err(DbError::Elsewhere);
                }
                // A database of its own: somebody else's tables are left alone.
                if !tables.is_empty() {
                    return Err(DbError::Foreign);
                }
                db.plain(
                    "CREATE TABLE IF NOT EXISTS about (
                        slot TINYINT NOT NULL PRIMARY KEY CHECK (slot = 1),
                        application VARBINARY(64) NOT NULL,
                        version BIGINT NOT NULL,
                        id VARBINARY(64) NOT NULL
                    ) ENGINE = InnoDB",
                )?;
            }
            let mut about = db.rows("SELECT application, version, id FROM about", &[])?;
            if about.is_empty() && tables.iter().all(|name| name == "about") {
                // Interrupted right after the table was made.
                db.run(
                    "INSERT INTO about VALUES (1, ?, 0, UUID())",
                    &[t(APPLICATION)],
                )?;
                about = db.rows("SELECT application, version, id FROM about", &[])?;
            }
            let [about] = about.as_slice() else {
                return Err(DbError::Foreign);
            };
            // Made while the program was called smartspk: taken over, once.
            if about.text(0)? == "smartspk" {
                db.run("UPDATE about SET application = ?", &[t(APPLICATION)])?;
            } else if about.text(0)? != APPLICATION {
                return Err(DbError::Foreign);
            }
            let found = about.int(1)?;
            if found > known || found < 0 {
                return Err(DbError::Newer { found, known });
            }
            let done = usize::try_from(found).unwrap_or(usize::MAX);
            for (number, step) in steps.iter().enumerate().skip(done) {
                // Every statement can be repeated: what was done before an
                // interruption is done again.
                for statement in step {
                    db.plain(statement)?;
                }
                let next = i64::try_from(number).unwrap_or(i64::MAX).saturating_add(1);
                db.run("UPDATE about SET version = ?", &[P::Int(next)])?;
            }
            about.text(2)
        })
    }
}

fn away(error: impl fmt::Display) -> DbError {
    DbError::Away(error.to_string())
}

/// Where a path is found. Paths can be longer than any key.
fn path_key(path: &[u8]) -> Vec<u8> {
    Sha256::digest(path).to_vec()
}

fn append(db: &mut Db<'_>, draft: &Draft) -> Result<(), DbError> {
    let last = db.one("SELECT seq, hash FROM event ORDER BY seq DESC LIMIT 1", &[])?;
    let last = last
        .map(|row| Ok::<_, DbError>((row.int(0)?, row.text(1)?)))
        .transpose()?;
    let last = last.as_ref().map(|(seq, hash)| (*seq, hash.as_str()));
    insert(db, &Event::following(last, draft.clone()))
}

fn insert(db: &mut Db<'_>, event: &Event) -> Result<(), DbError> {
    let draft = &event.draft;
    db.run(
        "INSERT INTO event (seq, time, actor, action, subject, detail, hash)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &[
            P::Int(event.seq),
            P::Int(draft.time),
            t(&draft.actor),
            t(&draft.action),
            t(&draft.subject),
            t(&draft.detail),
            t(&event.hash),
        ],
    )?;
    Ok(())
}

fn taken(
    db: &mut Db<'_>,
    table: &str,
    package: &str,
    version: &str,
    archs: &[String],
) -> Result<(), DbError> {
    let query = format!("SELECT 1 FROM {table} WHERE package = ? AND version = ? AND arch = ?");
    for arch in archs {
        if db.exists(&query, &[t(package), t(version), t(arch)])? {
            return Err(DbError::Taken { arch: arch.clone() });
        }
    }
    Ok(())
}

fn insert_release(db: &mut Db<'_>, release: &Release, record: &[u8]) -> Result<(), DbError> {
    let (package, version) = (&release.package, &release.version);
    taken(db, "release_arch", package, version, &release.archs)?;
    let id = db
        .run(
            r#"INSERT INTO "release"
             (package, version, sha256, size, withdrawn, added, record, channel, reason, origin)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            &[
                t(package),
                t(version),
                t(&release.sha256),
                P::Int(release.size.cast_signed()),
                P::Flag(release.withdrawn),
                P::Int(release.added),
                P::Bytes(record),
                t(release.channel.name()),
                t(&release.reason),
                t(&release.origin),
            ],
        )?
        .inserted;
    let id = i64::try_from(id).map_err(|_| damaged("id"))?;
    for arch in &release.archs {
        db.run(
            r#"INSERT INTO release_arch ("release", package, version, arch) VALUES (?, ?, ?, ?)"#,
            &[P::Int(id), t(package), t(version), t(arch)],
        )?;
    }
    Ok(())
}

fn insert_waiting(db: &mut Db<'_>, waiting: &Waiting, record: &[u8]) -> Result<(), DbError> {
    let (package, version) = (&waiting.package, &waiting.version);
    taken(db, "release_arch", package, version, &waiting.archs)?;
    taken(db, "waiting_arch", package, version, &waiting.archs)?;
    let id = db
        .run(
            "INSERT INTO waiting
             (package, version, sha256, size, uploaded, token, record, channel)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                t(package),
                t(version),
                t(&waiting.sha256),
                P::Int(waiting.size.cast_signed()),
                P::Int(waiting.uploaded),
                t(&waiting.token),
                P::Bytes(record),
                t(waiting.channel.name()),
            ],
        )?
        .inserted;
    let id = i64::try_from(id).map_err(|_| damaged("id"))?;
    for arch in &waiting.archs {
        db.run(
            "INSERT INTO waiting_arch (waiting, package, version, arch) VALUES (?, ?, ?, ?)",
            &[P::Int(id), t(package), t(version), t(arch)],
        )?;
    }
    Ok(())
}

fn insert_token(db: &mut Db<'_>, token: &Token) -> Result<(), DbError> {
    if db.exists("SELECT 1 FROM token WHERE name = ?", &[t(&token.name)])? {
        return Err(DbError::NameTaken);
    }
    let (rights, packages, networks) = (
        token.rights.join(" "),
        token.packages.join(" "),
        token.networks.join(" "),
    );
    db.run(
        "INSERT INTO token (name, hash, rights, packages, networks, created, expires, revoked)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(&token.name),
            t(&token.hash),
            t(&rights),
            t(&packages),
            t(&networks),
            P::Int(token.created),
            P::Int(token.expires),
            P::Flag(token.revoked),
        ],
    )?;
    Ok(())
}

fn insert_key(db: &mut Db<'_>, key: &Key) -> Result<(), DbError> {
    let used = "SELECT 1 FROM feed_key WHERE feed = ? AND name = ?";
    if db.exists(used, &[t(&key.feed), t(&key.name)])? {
        return Err(DbError::NameTaken);
    }
    let networks = key.networks.join(" ");
    db.run(
        "INSERT INTO feed_key (feed, name, hash, networks, created, expires, revoked)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &[
            t(&key.feed),
            t(&key.name),
            t(&key.hash),
            t(&networks),
            P::Int(key.created),
            key.expires.map_or(P::Null, P::Int),
            P::Flag(key.revoked),
        ],
    )?;
    Ok(())
}

fn insert_source(db: &mut Db<'_>, source: &Source) -> Result<(), DbError> {
    if db.exists("SELECT 1 FROM source WHERE name = ?", &[t(&source.name)])? {
        return Err(DbError::NameTaken);
    }
    let networks = source.networks.join(" ");
    db.run(
        "INSERT INTO source
         (name, kind, base, repository, pattern, prereleases, newest, networks, removed)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(&source.name),
            t(&source.kind),
            t(&source.base),
            t(&source.repository),
            t(&source.pattern),
            t(&source.prereleases),
            P::Int(i64::from(source.newest)),
            t(&networks),
            P::Flag(source.removed),
        ],
    )?;
    Ok(())
}

fn insert_identity(db: &mut Db<'_>, identity: &Identity) -> Result<(), DbError> {
    if db.exists(
        "SELECT 1 FROM identity WHERE name = ?",
        &[t(&identity.name)],
    )? {
        return Err(DbError::NameTaken);
    }
    let networks = identity.networks.join(" ");
    db.run(
        "INSERT INTO identity
         (name, kind, issuer, repository, repository_id, owner_id, workflow, reference,
          environment, self_hosted, public, networks, removed)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(&identity.name),
            t(&identity.kind),
            t(&identity.issuer),
            t(&identity.repository),
            t(&identity.repository_id),
            t(&identity.owner_id),
            t(&identity.workflow),
            t(&identity.reference),
            t(&identity.environment),
            P::Flag(identity.self_hosted),
            P::Flag(identity.public),
            t(&networks),
            P::Flag(identity.removed),
        ],
    )?;
    Ok(())
}

/// Says whether it was new.
fn insert_attestation(db: &mut Db<'_>, one: &Attestation) -> Result<bool, DbError> {
    let known = "SELECT 1 FROM attestation WHERE sha256 = ? AND identity = ?";
    if db.exists(known, &[t(&one.sha256), t(&one.identity)])? {
        return Ok(false);
    }
    db.run(
        "INSERT INTO attestation
             (sha256, identity, repository, commit_id, reference, run, bundle, time)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            t(&one.sha256),
            t(&one.identity),
            t(&one.repository),
            t(&one.commit),
            t(&one.reference),
            t(&one.run),
            t(&one.bundle),
            P::Int(one.time),
        ],
    )?;
    Ok(true)
}

/// Says whether it was new.
fn insert_import(db: &mut Db<'_>, one: &Imported) -> Result<bool, DbError> {
    let known = "SELECT 1 FROM imported WHERE source = ? AND asset = ?";
    if db.exists(known, &[t(&one.source), t(&one.asset)])? {
        return Ok(false);
    }
    db.run(
        "INSERT INTO imported (source, asset, name, outcome, time) VALUES (?, ?, ?, ?, ?)",
        &[
            t(&one.source),
            t(&one.asset),
            t(&one.name),
            t(&one.outcome),
            P::Int(one.time),
        ],
    )?;
    Ok(true)
}

fn insert_download(db: &mut Db<'_>, one: &Download) -> Result<(), DbError> {
    // Numbers are limited before they are added, because sums that do not fit are an
    // error here and no approximation.
    let count = i64::try_from(one.count).unwrap_or(i64::MAX).min(MOST);
    db.run(
        "INSERT INTO download (day, package, version, platform, dsm, kind, count)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE count = LEAST(count + ?, ?)",
        &[
            P::Int(one.day),
            t(&one.package),
            t(&one.version),
            t(&one.platform),
            t(&one.dsm),
            t(&one.kind),
            P::Int(count),
            P::Int(count),
            P::Int(MOST),
        ],
    )?;
    Ok(())
}

const MOST: i64 = 1_000_000_000_000;

fn words(text: &str) -> Vec<String> {
    text.split_whitespace().map(str::to_owned).collect()
}

/// What the database does not know is treated as the least mature.
fn channel(name: &str) -> Channel {
    Channel::from_name(name).unwrap_or(Channel::Canary)
}

const RELEASES: &str = r#"SELECT package, version, sha256, size, withdrawn, added,
    (SELECT GROUP_CONCAT(part.arch ORDER BY part.arch SEPARATOR ' ') FROM release_arch part
     WHERE part."release" = "release".id),
    channel, reason, origin, record FROM "release" ORDER BY id"#;

fn release_of(row: &Row) -> Result<Release, DbError> {
    Ok(Release {
        package: row.text(0)?,
        version: row.text(1)?,
        sha256: row.text(2)?,
        size: row.unsigned(3)?,
        withdrawn: row.flag(4)?,
        added: row.int(5)?,
        archs: row.words(6)?,
        channel: channel(&row.text(7)?),
        reason: row.text(8)?,
        origin: row.text(9)?,
    })
}

const WAITING: &str = "SELECT package, version, sha256, size, uploaded, token,
    (SELECT GROUP_CONCAT(part.arch ORDER BY part.arch SEPARATOR ' ') FROM waiting_arch part
     WHERE part.waiting = waiting.id), channel, record FROM waiting";

fn waiting_of(row: &Row) -> Result<Waiting, DbError> {
    Ok(Waiting {
        package: row.text(0)?,
        version: row.text(1)?,
        sha256: row.text(2)?,
        size: row.unsigned(3)?,
        uploaded: row.int(4)?,
        token: row.text(5)?,
        archs: row.words(6)?,
        channel: channel(&row.text(7)?),
    })
}

const TOKEN: &str =
    "SELECT name, hash, rights, packages, networks, created, expires, revoked FROM token";

fn token_of(row: &Row) -> Result<Token, DbError> {
    Ok(Token {
        name: row.text(0)?,
        hash: row.text(1)?,
        rights: row.words(2)?,
        packages: row.words(3)?,
        networks: row.words(4)?,
        created: row.int(5)?,
        expires: row.int(6)?,
        revoked: row.flag(7)?,
    })
}

fn key_of(row: &Row) -> Result<Key, DbError> {
    Ok(Key {
        feed: row.text(0)?,
        name: row.text(1)?,
        hash: row.text(2)?,
        networks: row.words(3)?,
        created: row.int(4)?,
        expires: row.opt_int(5)?,
        revoked: row.flag(6)?,
    })
}

fn source_of(row: &Row) -> Result<Source, DbError> {
    Ok(Source {
        name: row.text(0)?,
        kind: row.text(1)?,
        base: row.text(2)?,
        repository: row.text(3)?,
        pattern: row.text(4)?,
        prereleases: row.text(5)?,
        newest: u32::try_from(row.int(6)?).unwrap_or(u32::MAX),
        networks: row.words(7)?,
        removed: row.flag(8)?,
    })
}

fn identity_of(row: &Row) -> Result<Identity, DbError> {
    Ok(Identity {
        name: row.text(0)?,
        kind: row.text(1)?,
        issuer: row.text(2)?,
        repository: row.text(3)?,
        repository_id: row.text(4)?,
        owner_id: row.text(5)?,
        workflow: row.text(6)?,
        reference: row.text(7)?,
        environment: row.text(8)?,
        self_hosted: row.flag(9)?,
        public: row.flag(10)?,
        networks: row.words(11)?,
        removed: row.flag(12)?,
    })
}

fn attestation_of(row: &Row) -> Result<Attestation, DbError> {
    Ok(Attestation {
        sha256: row.text(0)?,
        identity: row.text(1)?,
        repository: row.text(2)?,
        commit: row.text(3)?,
        reference: row.text(4)?,
        run: row.text(5)?,
        time: row.int(6)?,
        bundle: row.text(7)?,
    })
}

fn imported_of(row: &Row) -> Result<Imported, DbError> {
    Ok(Imported {
        source: row.text(0)?,
        asset: row.text(1)?,
        name: row.text(2)?,
        outcome: row.text(3)?,
        time: row.int(4)?,
    })
}

fn download_of(row: &Row) -> Result<Download, DbError> {
    Ok(Download {
        day: row.int(0)?,
        package: row.text(1)?,
        version: row.text(2)?,
        platform: row.text(3)?,
        dsm: row.text(4)?,
        kind: row.text(5)?,
        count: row.unsigned(6)?,
    })
}

fn event_of(row: &Row) -> Result<Event, DbError> {
    Ok(Event {
        seq: row.int(0)?,
        draft: Draft {
            time: row.int(1)?,
            actor: row.text(2)?,
            action: row.text(3)?,
            subject: row.text(4)?,
            detail: row.text(5)?,
        },
        hash: row.text(6)?,
    })
}

fn all<T>(rows: &[Row], of: fn(&Row) -> Result<T, DbError>) -> Result<Vec<T>, DbError> {
    rows.iter().map(of).collect()
}

const KEYS: &str = "SELECT feed, name, hash, networks, created, expires, revoked
    FROM feed_key ORDER BY id";
const SOURCES: &str = "SELECT name, kind, base, repository, pattern, prereleases, newest, networks,
    removed FROM source ORDER BY name";
const IDENTITIES: &str = "SELECT name, kind, issuer, repository, repository_id, owner_id, workflow,
    reference, environment, self_hosted, public, networks, removed FROM identity ORDER BY name";
const DEMANDS: &str = "SELECT package, identity FROM demand ORDER BY package";
const EVENTS: &str = "SELECT seq, time, actor, action, subject, detail, hash FROM event";
const FEEDS: &str = "SELECT feed.name, feed_package.package FROM feed
    LEFT JOIN feed_package ON feed_package.feed = feed.name
    ORDER BY feed.name, feed_package.package";
const DOWNLOADS: &str = "SELECT day, package, version, platform, dsm, kind, count FROM download
    WHERE day >= ? ORDER BY day, package, version, platform, dsm, kind";
const ATTESTATIONS: &str = "SELECT sha256, identity, repository, commit_id, reference, run, time,
    bundle FROM attestation";
const IMPORTED: &str = "SELECT source, asset, name, outcome, time FROM imported";

fn feeds(db: &mut Db<'_>) -> Result<Vec<Feed>, DbError> {
    let mut feeds: Vec<Feed> = Vec::new();
    for row in db.rows(FEEDS, &[])? {
        let name = row.text(0)?;
        if feeds.last().is_none_or(|feed| feed.name != name) {
            feeds.push(Feed {
                name,
                packages: Vec::new(),
            });
        }
        if let (Some(feed), Some(package)) = (feeds.last_mut(), row.opt_text(1)?) {
            feed.packages.push(package);
        }
    }
    Ok(feeds)
}

fn demands(db: &mut Db<'_>) -> Result<Vec<(String, String)>, DbError> {
    db.rows(DEMANDS, &[])?
        .iter()
        .map(|row| Ok((row.text(0)?, row.text(1)?)))
        .collect()
}

impl Database for Mysql {
    fn seen(&mut self, path: &[u8]) -> Result<Option<Seen>, DbError> {
        let key = path_key(path);
        self.read(|db| {
            let row = db.one(
                "SELECT size, modified, changed, device, inode, rules, record, path
                 FROM seen WHERE path_key = ?",
                &[P::Bytes(&key)],
            )?;
            let Some(row) = row else { return Ok(None) };
            if row.bytes(7)? != path {
                return Err(damaged("seen"));
            }
            Ok(Some(Seen {
                path: path.to_owned(),
                stamp: Stamp {
                    size: row.unsigned(0)?,
                    modified: row.int(1)?,
                    changed: row.int(2)?,
                    device: row.unsigned(3)?,
                    inode: row.unsigned(4)?,
                },
                rules: row.text(5)?,
                record: row.bytes(6)?,
            }))
        })
    }

    fn remember(&mut self, seen: &[Seen], gone: &[Vec<u8>]) -> Result<(), DbError> {
        if seen.is_empty() && gone.is_empty() {
            return Ok(());
        }
        self.write(|db| {
            for path in gone {
                let key = path_key(path);
                db.run("DELETE FROM seen WHERE path_key = ?", &[P::Bytes(&key)])?;
            }
            for one in seen {
                let stamp = &one.stamp;
                let values = [
                    P::Int(stamp.size.cast_signed()),
                    P::Int(stamp.modified),
                    P::Int(stamp.changed),
                    P::Int(stamp.device.cast_signed()),
                    P::Int(stamp.inode.cast_signed()),
                    t(&one.rules),
                    P::Bytes(&one.record),
                ];
                let mut params = vec![P::Bytes(&one.path)];
                params.extend(values);
                params.extend(values);
                db.run(
                    "INSERT INTO seen (path, size, modified, changed, device, inode, rules, record)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                     ON DUPLICATE KEY UPDATE size = ?, modified = ?, changed = ?, device = ?,
                        inode = ?, rules = ?, record = ?",
                    &params,
                )?;
            }
            Ok(())
        })
    }

    fn seen_paths(&mut self) -> Result<Vec<Vec<u8>>, DbError> {
        // Sorted here: the server sorts long values only by their beginning.
        let mut all = self.read(|db| {
            db.rows("SELECT path FROM seen", &[])?
                .iter()
                .map(|row| row.bytes(0))
                .collect::<Result<Vec<_>, _>>()
        })?;
        all.sort();
        Ok(all)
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
            let changed = db.changed(
                r#"UPDATE "release" SET withdrawn = ?, reason = ? WHERE sha256 = ?"#,
                &[P::Flag(withdrawn), t(reason), t(sha256)],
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
            let sql = r#"UPDATE "release" SET channel = ? WHERE sha256 = ?"#;
            if db.changed(sql, &[t(channel.name()), t(sha256)])? != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft)
        })
    }

    fn releases(&mut self) -> Result<Vec<Release>, DbError> {
        // The details are large and have a method of their own.
        let sql = RELEASES.replace(
            r#", record FROM "release" ORDER"#,
            r#" FROM "release" ORDER"#,
        );
        self.read(|db| all(&db.rows(&sql, &[])?, release_of))
    }

    fn record(&mut self, sha256: &str) -> Result<Option<Vec<u8>>, DbError> {
        self.read(|db| {
            let sql = r#"SELECT record FROM "release" WHERE sha256 = ?"#;
            db.one(sql, &[t(sha256)])?
                .map(|row| row.bytes(0))
                .transpose()
        })
    }

    fn add_token(&mut self, token: &Token, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            insert_token(db, token)?;
            append(db, draft)
        })
    }

    fn tokens(&mut self) -> Result<Vec<Token>, DbError> {
        self.read(|db| all(&db.rows(&format!("{TOKEN} ORDER BY id"), &[])?, token_of))
    }

    fn token(&mut self, hash: &str) -> Result<Option<Token>, DbError> {
        self.read(|db| {
            let row = db.one(&format!("{TOKEN} WHERE hash = ?"), &[t(hash)])?;
            row.as_ref().map(token_of).transpose()
        })
    }

    fn revoke_token(&mut self, name: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let sql = "UPDATE token SET revoked = 1 WHERE name = ?";
            if db.changed(sql, &[t(name)])? != 1 {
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
        self.read(|db| {
            all(
                &db.rows(&format!("{WAITING} ORDER BY id"), &[])?,
                waiting_of,
            )
        })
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
            let row = db.one(&format!("{WAITING} WHERE sha256 = ?"), &[t(sha256)])?;
            let row = row.ok_or(DbError::Missing)?;
            let found = waiting_of(&row)?;
            let record = row.bytes(8)?;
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
            db.run("DELETE FROM waiting WHERE sha256 = ?", &[t(sha256)])?;
            append(db, draft)
        })
    }

    fn discard(&mut self, sha256: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let sql = "DELETE FROM waiting WHERE sha256 = ?";
            if db.changed(sql, &[t(sha256)])? != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft)
        })
    }

    fn add_feed(&mut self, name: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            if db.exists("SELECT 1 FROM feed WHERE name = ?", &[t(name)])? {
                return Err(DbError::NameTaken);
            }
            db.run("INSERT INTO feed (name) VALUES (?)", &[t(name)])?;
            append(db, draft)
        })
    }

    fn feeds(&mut self) -> Result<Vec<Feed>, DbError> {
        self.read(feeds)
    }

    fn change_feed(
        &mut self,
        name: &str,
        add: &[String],
        remove: &[String],
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(|db| {
            if !db.exists("SELECT 1 FROM feed WHERE name = ?", &[t(name)])? {
                return Err(DbError::Missing);
            }
            for package in add {
                let known = "SELECT 1 FROM feed_package WHERE feed = ? AND package = ?";
                if !db.exists(known, &[t(name), t(package)])? {
                    let sql = "INSERT INTO feed_package (feed, package) VALUES (?, ?)";
                    db.run(sql, &[t(name), t(package)])?;
                }
            }
            for package in remove {
                let sql = "DELETE FROM feed_package WHERE feed = ? AND package = ?";
                db.run(sql, &[t(name), t(package)])?;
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
        self.read(|db| all(&db.rows(KEYS, &[])?, key_of))
    }

    fn revoke_key(&mut self, feed: &str, name: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let sql = "UPDATE feed_key SET revoked = 1 WHERE feed = ? AND name = ?";
            if db.changed(sql, &[t(feed), t(name)])? != 1 {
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
        self.read(|db| all(&db.rows(SOURCES, &[])?, source_of))
    }

    fn remove_source(&mut self, name: &str, token: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let sql = "UPDATE source SET removed = 1 WHERE name = ? AND NOT removed";
            if db.changed(sql, &[t(name)])? != 1 {
                return Err(DbError::Missing);
            }
            db.run("UPDATE token SET revoked = 1 WHERE name = ?", &[t(token)])?;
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
        self.read(|db| all(&db.rows(IDENTITIES, &[])?, identity_of))
    }

    fn remove_identity(&mut self, name: &str, token: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            let sql = "UPDATE identity SET removed = 1 WHERE name = ? AND NOT removed";
            if db.changed(sql, &[t(name)])? != 1 {
                return Err(DbError::Missing);
            }
            db.run("UPDATE token SET revoked = 1 WHERE name = ?", &[t(token)])?;
            append(db, draft)
        })
    }

    fn demands(&mut self) -> Result<Vec<(String, String)>, DbError> {
        self.read(demands)
    }

    fn demand(
        &mut self,
        package: &str,
        identity: Option<&str>,
        draft: &Draft,
    ) -> Result<(), DbError> {
        // Capital letters of ASCII do not count, others do.
        let lower = package.to_ascii_lowercase();
        self.write(|db| {
            let sql = "DELETE FROM demand WHERE package_key = ?";
            let changed = db.changed(sql, &[t(&lower)])?;
            match identity {
                Some(identity) => {
                    let known = "SELECT 1 FROM identity WHERE name = ? AND NOT removed";
                    if !db.exists(known, &[t(identity)])? {
                        return Err(DbError::Missing);
                    }
                    let sql = "INSERT INTO demand (package, identity) VALUES (?, ?)";
                    db.run(sql, &[t(package), t(identity)])?;
                }
                None if changed != 1 => return Err(DbError::Missing),
                None => {}
            }
            append(db, draft)
        })
    }

    fn attest(&mut self, attestation: &Attestation, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            if !insert_attestation(db, attestation)? {
                return Ok(());
            }
            append(db, draft)
        })
    }

    fn attestations(&mut self, sha256: Option<&str>) -> Result<Vec<Attestation>, DbError> {
        let sql = ATTESTATIONS.replace("bundle FROM", "'' FROM");
        self.read(|db| {
            let rows = match sha256 {
                Some(sha256) => {
                    db.rows(&format!("{sql} WHERE sha256 = ? ORDER BY id"), &[t(sha256)])?
                }
                None => db.rows(&format!("{sql} ORDER BY id"), &[])?,
            };
            all(&rows, attestation_of)
        })
    }

    fn bundle(&mut self, sha256: &str, identity: &str) -> Result<Option<String>, DbError> {
        self.read(|db| {
            let sql = "SELECT bundle FROM attestation WHERE sha256 = ? AND identity = ?";
            let row = db.one(sql, &[t(sha256), t(identity)])?;
            row.map(|row| row.text(0)).transpose()
        })
    }

    fn imported(&mut self, source: &str) -> Result<Vec<Imported>, DbError> {
        self.read(|db| {
            let rows = db.rows(
                &format!("{IMPORTED} WHERE source = ? ORDER BY id"),
                &[t(source)],
            )?;
            all(&rows, imported_of)
        })
    }

    fn remember_import(&mut self, one: &Imported) -> Result<(), DbError> {
        self.write(|db| {
            if insert_import(db, one)? {
                Ok(())
            } else {
                Err(DbError::NameTaken)
            }
        })
    }

    fn forget_imports(&mut self, source: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| {
            db.run("DELETE FROM imported WHERE source = ?", &[t(source)])?;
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
            db.run("DELETE FROM download WHERE day < ?", &[P::Int(oldest)])?;
            Ok(())
        })
    }

    fn downloads(&mut self, since: i64) -> Result<Vec<Download>, DbError> {
        self.read(|db| all(&db.rows(DOWNLOADS, &[P::Int(since)])?, download_of))
    }

    fn log(&mut self, draft: &Draft) -> Result<(), DbError> {
        self.write(|db| append(db, draft))
    }

    fn events(&mut self, after: i64, limit: usize) -> Result<Vec<Event>, DbError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.read(|db| {
            let sql = format!("{EVENTS} WHERE seq > ? ORDER BY seq LIMIT ?");
            all(&db.rows(&sql, &[P::Int(after), P::Int(limit)])?, event_of)
        })
    }

    fn import_events(&mut self, events: &[Event]) -> Result<(), DbError> {
        self.write(|db| {
            for event in events {
                insert(db, event)?;
            }
            Ok(())
        })
    }

    /// Reads everything, and looks for what the rules of the database would never
    /// have let in, for example after somebody restored only a part.
    fn examine(&mut self) -> Result<(), DbError> {
        self.read(|db| {
            for (what, sql) in [
                (
                    "release_arch",
                    r#"SELECT 1 FROM release_arch part WHERE NOT EXISTS (SELECT 1 FROM "release"
                     WHERE "release".id = part."release" AND "release".package = part.package
                        AND "release".version = part.version)"#,
                ),
                (
                    "waiting_arch",
                    "SELECT 1 FROM waiting_arch part WHERE NOT EXISTS (SELECT 1 FROM waiting
                     WHERE waiting.id = part.waiting AND waiting.package = part.package
                        AND waiting.version = part.version)",
                ),
                (
                    "waiting",
                    "SELECT 1 FROM waiting WHERE NOT EXISTS
                     (SELECT 1 FROM token WHERE token.name = waiting.token)",
                ),
                (
                    "feed_package",
                    "SELECT 1 FROM feed_package part WHERE NOT EXISTS
                     (SELECT 1 FROM feed WHERE feed.name = part.feed)",
                ),
                (
                    "feed_key",
                    "SELECT 1 FROM feed_key WHERE NOT EXISTS
                     (SELECT 1 FROM feed WHERE feed.name = feed_key.feed)",
                ),
                (
                    "attestation",
                    "SELECT 1 FROM attestation WHERE NOT EXISTS
                     (SELECT 1 FROM identity WHERE identity.name = attestation.identity)",
                ),
                (
                    "demand",
                    "SELECT 1 FROM demand WHERE NOT EXISTS
                     (SELECT 1 FROM identity WHERE identity.name = demand.identity)",
                ),
            ] {
                if db.exists(sql, &[])? {
                    return Err(DbError::Damaged(what.to_owned()));
                }
            }
            let mut last = None;
            let mut after = 0i64;
            loop {
                let sql = format!("{EVENTS} WHERE seq > ? ORDER BY seq LIMIT 1000");
                let part = all(&db.rows(&sql, &[P::Int(after)])?, event_of)?;
                let Some(end) = part.last() else {
                    return Ok(());
                };
                after = end.seq;
                check_chain(&mut last, &part)?;
            }
        })
    }

    fn id(&mut self) -> Result<String, DbError> {
        self.prepare()?;
        Ok(self.id.clone().unwrap_or_default())
    }

    fn dump(&mut self) -> Result<Snapshot, DbError> {
        self.read(|db| {
            let releases = db.rows(RELEASES, &[])?;
            let waiting = db.rows(&format!("{WAITING} ORDER BY id"), &[])?;
            Ok(Snapshot {
                tokens: all(&db.rows(&format!("{TOKEN} ORDER BY id"), &[])?, token_of)?,
                identities: all(&db.rows(IDENTITIES, &[])?, identity_of)?,
                attestations: all(
                    &db.rows(&format!("{ATTESTATIONS} ORDER BY id"), &[])?,
                    attestation_of,
                )?,
                releases: releases
                    .iter()
                    .map(|row| Ok((release_of(row)?, row.bytes(10)?)))
                    .collect::<Result<_, DbError>>()?,
                waiting: waiting
                    .iter()
                    .map(|row| Ok((waiting_of(row)?, row.bytes(8)?)))
                    .collect::<Result<_, DbError>>()?,
                feeds: feeds(db)?,
                keys: all(&db.rows(KEYS, &[])?, key_of)?,
                sources: all(&db.rows(SOURCES, &[])?, source_of)?,
                imported: all(
                    &db.rows(&format!("{IMPORTED} ORDER BY id"), &[])?,
                    imported_of,
                )?,
                demands: demands(db)?,
                downloads: all(&db.rows(DOWNLOADS, &[P::Int(i64::MIN)])?, download_of)?,
                events: all(&db.rows(&format!("{EVENTS} ORDER BY seq"), &[])?, event_of)?,
            })
        })
    }

    fn load(&mut self, all: &Snapshot) -> Result<(), DbError> {
        self.write(|db| {
            for table in [
                r#""release""#,
                "waiting",
                "token",
                "feed",
                "source",
                "identity",
                "event",
                "download",
                "demand",
            ] {
                if db.exists(&format!("SELECT 1 FROM {table}"), &[])? {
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
                db.run("INSERT INTO feed (name) VALUES (?)", &[t(&feed.name)])?;
                for package in &feed.packages {
                    let sql = "INSERT INTO feed_package (feed, package) VALUES (?, ?)";
                    db.run(sql, &[t(&feed.name), t(package)])?;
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
                let sql = "INSERT INTO demand (package, identity) VALUES (?, ?)";
                db.run(sql, &[t(package), t(identity)])?;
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

/// Statements as somebody who may do everything, without TLS: for tests. What the
/// last one gives back, as text.
#[cfg(any(test, feature = "testing"))]
pub fn command(
    address: &str,
    user: &str,
    password: &str,
    database: &str,
    sql: &str,
) -> Result<Vec<Vec<String>>, String> {
    let failed = |error: WireError| format!("{:?}", DbError::from(error));
    let stream = std::net::TcpStream::connect(address).map_err(|error| error.to_string())?;
    let transport = Transport {
        tls: false,
        socket: false,
    };
    let mut wire = Wire::open(stream, user, password, database, transport).map_err(failed)?;
    let mut rows = Vec::new();
    for part in sql.split(";;") {
        rows = wire
            .query(part)
            .map_err(failed)?
            .rows
            .into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|value| match value {
                        Value::Bytes(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                        Value::NULL => String::new(),
                        other => format!("{other:?}"),
                    })
                    .collect()
            })
            .collect();
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
