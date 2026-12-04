//! PostgreSQL, with the same rules as SQLite.
//!
//! The connection itself is made by somebody else ([`Connector`]): the process that
//! keeps the storage has no network. Whoever makes it takes care of TLS as well.
//!
//! Every change is one transaction, and changes happen one after the other, so that
//! they cannot get between each other's checks. Text is compared byte by byte,
//! whatever the server prefers.

use std::fmt;
use std::time::Duration;

use tokio::runtime::Runtime;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Config, GenericClient, NoTls, Row, Transaction};

use crate::{
    Attestation, Channel, Database, DbError, Download, Draft, Event, Feed, Identity, Imported, Key,
    Release, Seen, Snapshot, Source, Stamp, Token, Waiting, check_chain,
};

/// Older servers get no corrections any more.
pub const MIN_SERVER: i64 = 150_000;

/// Marks the schema as ours.
const APPLICATION: &str = "nasdepot";

/// "smartspk" as a number, from when the program had that name. Whoever changes
/// something holds this lock, so it stays the same: an older version that still
/// runs and this one never change something at the same time.
const LOCK: i64 = 0x736d_6172_7473_706b;

/// Nothing here takes long. A server that does not answer is as good as gone.
// Tests wait less, but longer than the server waits for a lock.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 25 } else { 45 });
const CONNECT: Duration = Duration::from_secs(30);

/// For every connection. What the server or the role prefers does not count.
const SESSION: &str = "
    SET search_path = nasdepot, pg_catalog, pg_temp;
    SET synchronous_commit = on;
    SET standard_conforming_strings = on;
    SET statement_timeout = '30s';
    SET lock_timeout = '10s';
    SET idle_in_transaction_session_timeout = '60s';
    SET default_transaction_isolation = 'read committed';
    SET default_transaction_read_only = off;
    SET client_encoding = 'UTF8';
";

/// Every step leads from one version of the schema to the next. Steps are never
/// changed once they were published.
const STEPS: &[&str] = &[
    r#"
    CREATE TABLE seen (
        path BYTEA PRIMARY KEY,
        size BIGINT NOT NULL,
        modified BIGINT NOT NULL,
        changed BIGINT NOT NULL,
        device BIGINT NOT NULL,
        inode BIGINT NOT NULL,
        rules TEXT COLLATE "C" NOT NULL,
        record BYTEA NOT NULL
    );
    CREATE TABLE release (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        package TEXT COLLATE "C" NOT NULL CHECK (package <> ''),
        version TEXT COLLATE "C" NOT NULL CHECK (version <> ''),
        sha256 TEXT COLLATE "C" NOT NULL UNIQUE CHECK (length(sha256) = 64),
        size BIGINT NOT NULL CHECK (size >= 0),
        withdrawn BOOLEAN NOT NULL,
        added BIGINT NOT NULL,
        record BYTEA NOT NULL,
        channel TEXT COLLATE "C" NOT NULL CHECK (channel IN ('stable', 'beta', 'canary')),
        reason TEXT COLLATE "C" NOT NULL,
        origin TEXT COLLATE "C" NOT NULL CHECK (origin IN ('', 'local', 'upload', 'source')),
        UNIQUE (id, package, version)
    );
    CREATE TABLE release_arch (
        release BIGINT NOT NULL,
        package TEXT COLLATE "C" NOT NULL,
        version TEXT COLLATE "C" NOT NULL,
        arch TEXT COLLATE "C" NOT NULL CHECK (arch <> ''),
        PRIMARY KEY (package, version, arch),
        FOREIGN KEY (release, package, version) REFERENCES release (id, package, version)
    );
    CREATE INDEX release_arch_release ON release_arch (release);
    CREATE TABLE event (
        seq BIGINT PRIMARY KEY,
        time BIGINT NOT NULL,
        actor TEXT COLLATE "C" NOT NULL,
        action TEXT COLLATE "C" NOT NULL,
        subject TEXT COLLATE "C" NOT NULL,
        detail TEXT COLLATE "C" NOT NULL,
        hash TEXT COLLATE "C" NOT NULL CHECK (length(hash) = 64)
    );
    CREATE TABLE token (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        name TEXT COLLATE "C" NOT NULL UNIQUE CHECK (name <> ''),
        hash TEXT COLLATE "C" NOT NULL UNIQUE CHECK (length(hash) = 64),
        rights TEXT COLLATE "C" NOT NULL CHECK (rights <> ''),
        packages TEXT COLLATE "C" NOT NULL CHECK (packages <> ''),
        networks TEXT COLLATE "C" NOT NULL,
        created BIGINT NOT NULL,
        expires BIGINT NOT NULL CHECK (expires > created),
        revoked BOOLEAN NOT NULL
    );
    CREATE TABLE waiting (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        package TEXT COLLATE "C" NOT NULL CHECK (package <> ''),
        version TEXT COLLATE "C" NOT NULL CHECK (version <> ''),
        sha256 TEXT COLLATE "C" NOT NULL UNIQUE CHECK (length(sha256) = 64),
        size BIGINT NOT NULL CHECK (size >= 0),
        uploaded BIGINT NOT NULL,
        token TEXT COLLATE "C" NOT NULL REFERENCES token (name),
        record BYTEA NOT NULL,
        channel TEXT COLLATE "C" NOT NULL CHECK (channel IN ('stable', 'beta', 'canary')),
        UNIQUE (id, package, version)
    );
    CREATE TABLE waiting_arch (
        waiting BIGINT NOT NULL,
        package TEXT COLLATE "C" NOT NULL,
        version TEXT COLLATE "C" NOT NULL,
        arch TEXT COLLATE "C" NOT NULL CHECK (arch <> ''),
        PRIMARY KEY (package, version, arch),
        FOREIGN KEY (waiting, package, version) REFERENCES waiting (id, package, version)
            ON DELETE CASCADE
    );
    CREATE INDEX waiting_arch_waiting ON waiting_arch (waiting);
    CREATE TABLE feed (
        name TEXT COLLATE "C" PRIMARY KEY CHECK (name <> '')
    );
    CREATE TABLE feed_package (
        feed TEXT COLLATE "C" NOT NULL REFERENCES feed (name),
        package TEXT COLLATE "C" NOT NULL CHECK (package <> ''),
        PRIMARY KEY (feed, package)
    );
    CREATE TABLE feed_key (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        feed TEXT COLLATE "C" NOT NULL REFERENCES feed (name),
        name TEXT COLLATE "C" NOT NULL CHECK (name <> ''),
        hash TEXT COLLATE "C" NOT NULL UNIQUE CHECK (length(hash) = 64),
        networks TEXT COLLATE "C" NOT NULL,
        created BIGINT NOT NULL,
        expires BIGINT CHECK (expires > created),
        revoked BOOLEAN NOT NULL,
        UNIQUE (feed, name)
    );
    CREATE TABLE source (
        name TEXT COLLATE "C" PRIMARY KEY CHECK (name <> ''),
        kind TEXT COLLATE "C" NOT NULL CHECK (kind IN ('github', 'forgejo', 'gitea')),
        base TEXT COLLATE "C" NOT NULL CHECK (base LIKE 'https://%'),
        repository TEXT COLLATE "C" NOT NULL CHECK (repository <> ''),
        pattern TEXT COLLATE "C" NOT NULL,
        prereleases TEXT COLLATE "C" NOT NULL
            CHECK (prereleases IN ('skip', 'stable', 'beta', 'canary')),
        newest BIGINT NOT NULL CHECK (newest > 0),
        networks TEXT COLLATE "C" NOT NULL,
        removed BOOLEAN NOT NULL
    );
    CREATE TABLE imported (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        source TEXT COLLATE "C" NOT NULL REFERENCES source (name),
        asset TEXT COLLATE "C" NOT NULL CHECK (asset <> ''),
        name TEXT COLLATE "C" NOT NULL,
        outcome TEXT COLLATE "C" NOT NULL,
        time BIGINT NOT NULL,
        UNIQUE (source, asset)
    );
    CREATE TABLE download (
        day BIGINT NOT NULL,
        package TEXT COLLATE "C" NOT NULL CHECK (package <> ''),
        version TEXT COLLATE "C" NOT NULL CHECK (version <> ''),
        platform TEXT COLLATE "C" NOT NULL CHECK (platform <> ''),
        dsm TEXT COLLATE "C" NOT NULL CHECK (dsm <> ''),
        kind TEXT COLLATE "C" NOT NULL CHECK (kind IN ('install', 'upgrade', 'other')),
        count BIGINT NOT NULL CHECK (count > 0),
        PRIMARY KEY (day, package, version, platform, dsm, kind)
    );
    CREATE TABLE identity (
        name TEXT COLLATE "C" PRIMARY KEY CHECK (name <> ''),
        kind TEXT COLLATE "C" NOT NULL CHECK (kind IN ('github', 'forgejo')),
        issuer TEXT COLLATE "C" NOT NULL CHECK (issuer LIKE 'https://%'),
        repository TEXT COLLATE "C" NOT NULL CHECK (repository <> ''),
        repository_id TEXT COLLATE "C" NOT NULL CHECK (repository_id <> ''),
        owner_id TEXT COLLATE "C" NOT NULL CHECK (owner_id <> ''),
        workflow TEXT COLLATE "C" NOT NULL CHECK (workflow <> ''),
        reference TEXT COLLATE "C" NOT NULL CHECK (reference LIKE 'refs/%'),
        environment TEXT COLLATE "C" NOT NULL,
        self_hosted BOOLEAN NOT NULL,
        public BOOLEAN NOT NULL,
        networks TEXT COLLATE "C" NOT NULL,
        removed BOOLEAN NOT NULL
    );
    CREATE TABLE demand (
        package TEXT COLLATE "C" NOT NULL CHECK (package <> ''),
        identity TEXT COLLATE "C" NOT NULL REFERENCES identity (name)
    );
    CREATE UNIQUE INDEX demand_package ON demand (lower(package));
    CREATE TABLE attestation (
        id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        sha256 TEXT COLLATE "C" NOT NULL CHECK (length(sha256) = 64),
        identity TEXT COLLATE "C" NOT NULL REFERENCES identity (name),
        repository TEXT COLLATE "C" NOT NULL,
        commit_id TEXT COLLATE "C" NOT NULL,
        reference TEXT COLLATE "C" NOT NULL,
        run TEXT COLLATE "C" NOT NULL,
        bundle TEXT COLLATE "C" NOT NULL CHECK (bundle <> ''),
        time BIGINT NOT NULL,
        UNIQUE (sha256, identity)
    );

    CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql
        SET search_path = smartspk, pg_catalog, pg_temp AS $$
        BEGIN
            RAISE EXCEPTION '% is never changed like this', TG_TABLE_NAME;
        END $$;
    CREATE FUNCTION stays_revoked() RETURNS trigger LANGUAGE plpgsql
        SET search_path = smartspk, pg_catalog, pg_temp AS $$
        BEGIN
            IF OLD.revoked AND NOT NEW.revoked THEN
                RAISE EXCEPTION 'what was revoked stays revoked';
            END IF;
            RETURN NEW;
        END $$;
    CREATE FUNCTION stays_removed() RETURNS trigger LANGUAGE plpgsql
        SET search_path = smartspk, pg_catalog, pg_temp AS $$
        BEGIN
            IF OLD.removed AND NOT NEW.removed THEN
                RAISE EXCEPTION 'what was removed stays removed';
            END IF;
            RETURN NEW;
        END $$;
    CREATE FUNCTION needs_attestation() RETURNS trigger LANGUAGE plpgsql
        SET search_path = smartspk, pg_catalog, pg_temp AS $$
        BEGIN
            IF EXISTS (SELECT 1 FROM demand WHERE lower(package) = lower(NEW.package))
                AND NOT EXISTS (
                    SELECT 1 FROM demand
                    JOIN identity ON identity.name = demand.identity AND NOT identity.removed
                    JOIN attestation ON attestation.identity = identity.name
                    WHERE lower(demand.package) = lower(NEW.package)
                        AND attestation.sha256 = NEW.sha256
                )
            THEN
                RAISE EXCEPTION 'the attestation is missing' USING ERRCODE = 'SP001';
            END IF;
            RETURN NEW;
        END $$;

    CREATE TRIGGER release_is_fixed
        BEFORE UPDATE OF id, package, version, sha256, size, added, record, origin ON release
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER release_stays BEFORE DELETE ON release
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER release_needs_attestation BEFORE INSERT ON release
        FOR EACH ROW EXECUTE FUNCTION needs_attestation();
    CREATE TRIGGER release_arch_is_fixed BEFORE UPDATE OR DELETE ON release_arch
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER event_is_fixed BEFORE UPDATE OR DELETE ON event
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER token_is_fixed
        BEFORE UPDATE OF id, name, hash, rights, packages, networks, created, expires ON token
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER token_stays BEFORE DELETE ON token
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER token_is_not_revived BEFORE UPDATE ON token
        FOR EACH ROW EXECUTE FUNCTION stays_revoked();
    CREATE TRIGGER waiting_is_fixed BEFORE UPDATE ON waiting
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER waiting_arch_is_fixed BEFORE UPDATE ON waiting_arch
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER feed_is_fixed BEFORE UPDATE OR DELETE ON feed
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER feed_key_is_fixed
        BEFORE UPDATE OF id, feed, name, hash, networks, created, expires ON feed_key
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER feed_key_stays BEFORE DELETE ON feed_key
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER feed_key_is_not_revived BEFORE UPDATE ON feed_key
        FOR EACH ROW EXECUTE FUNCTION stays_revoked();
    CREATE TRIGGER source_is_fixed
        BEFORE UPDATE OF name, kind, base, repository, pattern, prereleases, newest, networks
        ON source FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER source_stays BEFORE DELETE ON source
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER source_is_not_revived BEFORE UPDATE ON source
        FOR EACH ROW EXECUTE FUNCTION stays_removed();
    CREATE TRIGGER identity_is_fixed
        BEFORE UPDATE OF name, kind, issuer, repository, repository_id, owner_id, workflow,
            reference, environment, self_hosted, public, networks ON identity
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER identity_stays BEFORE DELETE ON identity
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER identity_is_not_revived BEFORE UPDATE ON identity
        FOR EACH ROW EXECUTE FUNCTION stays_removed();
    CREATE TRIGGER attestation_is_fixed BEFORE UPDATE OR DELETE ON attestation
        FOR EACH ROW EXECUTE FUNCTION refuse();
    CREATE TRIGGER release_is_not_emptied BEFORE TRUNCATE ON release
        FOR EACH STATEMENT EXECUTE FUNCTION refuse();
    CREATE TRIGGER release_arch_is_not_emptied BEFORE TRUNCATE ON release_arch
        FOR EACH STATEMENT EXECUTE FUNCTION refuse();
    CREATE TRIGGER event_is_not_emptied BEFORE TRUNCATE ON event
        FOR EACH STATEMENT EXECUTE FUNCTION refuse();
    CREATE TRIGGER token_is_not_emptied BEFORE TRUNCATE ON token
        FOR EACH STATEMENT EXECUTE FUNCTION refuse();
    CREATE TRIGGER feed_is_not_emptied BEFORE TRUNCATE ON feed
        FOR EACH STATEMENT EXECUTE FUNCTION refuse();
    CREATE TRIGGER feed_key_is_not_emptied BEFORE TRUNCATE ON feed_key
        FOR EACH STATEMENT EXECUTE FUNCTION refuse();
    CREATE TRIGGER source_is_not_emptied BEFORE TRUNCATE ON source
        FOR EACH STATEMENT EXECUTE FUNCTION refuse();
    CREATE TRIGGER identity_is_not_emptied BEFORE TRUNCATE ON identity
        FOR EACH STATEMENT EXECUTE FUNCTION refuse();
    CREATE TRIGGER attestation_is_not_emptied BEFORE TRUNCATE ON attestation
        FOR EACH STATEMENT EXECUTE FUNCTION refuse();
"#,
    "
    ALTER FUNCTION refuse() SET search_path = nasdepot, pg_catalog, pg_temp;
    ALTER FUNCTION stays_revoked() SET search_path = nasdepot, pg_catalog, pg_temp;
    ALTER FUNCTION stays_removed() SET search_path = nasdepot, pg_catalog, pg_temp;
    ALTER FUNCTION needs_attestation() SET search_path = nasdepot, pg_catalog, pg_temp;
",
];

pub use crate::remote::{Connector, Login};

#[derive(Debug)]
pub struct Postgres {
    connector: Box<dyn Connector>,
    login: Login,
    runtime: Runtime,
    client: Option<Client>,
    /// What this database has to be, once that is known.
    id: Option<String>,
    /// Whether the schema was examined.
    ready: bool,
    steps: Vec<String>,
}

impl From<tokio_postgres::Error> for DbError {
    fn from(error: tokio_postgres::Error) -> Self {
        let Some(db) = error.as_db_error() else {
            // Not an answer of the server, so there is none.
            return Self::Away(error.to_string());
        };
        let text = db.message().to_owned();
        let code = db.code();
        if code.code() == "SP001" {
            return Self::Unattested;
        }
        match *code {
            SqlState::LOCK_NOT_AVAILABLE
            | SqlState::T_R_DEADLOCK_DETECTED
            | SqlState::T_R_SERIALIZATION_FAILURE
            | SqlState::QUERY_CANCELED => Self::Busy,
            SqlState::ADMIN_SHUTDOWN
            | SqlState::CRASH_SHUTDOWN
            | SqlState::CANNOT_CONNECT_NOW
            | SqlState::TOO_MANY_CONNECTIONS
            | SqlState::IDLE_IN_TRANSACTION_SESSION_TIMEOUT => Self::Away(text),
            SqlState::DATA_CORRUPTED | SqlState::INDEX_CORRUPTED => Self::Damaged(text),
            _ => Self::Other(text),
        }
    }
}

fn away(error: impl fmt::Display) -> DbError {
    DbError::Away(error.to_string())
}

async fn in_time<T>(
    time: Duration,
    work: impl Future<Output = Result<T, DbError>>,
) -> Result<T, DbError> {
    match tokio::time::timeout(time, work).await {
        Ok(result) => result,
        Err(_) => Err(away("no answer in time")),
    }
}

type Params<'a> = &'a [&'a (dyn ToSql + Sync)];

/// Statements take what they take as text and numbers, nothing is built into them.
async fn rows(db: &impl GenericClient, sql: &str, params: Params<'_>) -> Result<Vec<Row>, DbError> {
    Ok(db.query(sql, params).await?)
}

async fn one(
    db: &impl GenericClient,
    sql: &str,
    params: Params<'_>,
) -> Result<Option<Row>, DbError> {
    Ok(db.query_opt(sql, params).await?)
}

async fn run(db: &impl GenericClient, sql: &str, params: Params<'_>) -> Result<u64, DbError> {
    Ok(db.execute(sql, params).await?)
}

async fn exists(db: &impl GenericClient, sql: &str, params: Params<'_>) -> Result<bool, DbError> {
    Ok(one(db, &format!("SELECT EXISTS ({sql})"), params)
        .await?
        .is_some_and(|row| row.get(0)))
}

impl Postgres {
    /// Connects, and brings the schema up to date if necessary.
    pub fn open(connector: Box<dyn Connector>, login: Login) -> Result<Self, DbError> {
        Self::open_with(connector, login, STEPS)
    }

    /// Connects when it is needed, and then only to the database with this id.
    pub fn later(connector: Box<dyn Connector>, login: Login, id: &str) -> Result<Self, DbError> {
        let mut this = Self::new(connector, login, STEPS)?;
        this.id = Some(id.to_owned());
        Ok(this)
    }

    fn open_with(
        connector: Box<dyn Connector>,
        login: Login,
        steps: &[&str],
    ) -> Result<Self, DbError> {
        let mut this = Self::new(connector, login, steps)?;
        this.prepare()?;
        Ok(this)
    }

    fn new(connector: Box<dyn Connector>, login: Login, steps: &[&str]) -> Result<Self, DbError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(|error| DbError::Other(error.to_string()))?;
        Ok(Self {
            connector,
            login,
            runtime,
            client: None,
            id: None,
            ready: false,
            steps: steps.iter().map(|step| (*step).to_owned()).collect(),
        })
    }

    /// What distinguishes this database from every other one.
    pub fn id(&self) -> &str {
        self.id.as_deref().unwrap_or_default()
    }

    fn connect(&mut self) -> Result<(), DbError> {
        if self.client.as_ref().is_some_and(|c| !c.is_closed()) {
            return Ok(());
        }
        self.client = None;
        let stream = self.connector.connect().map_err(away)?;
        stream.set_nonblocking(true).map_err(away)?;
        let mut config = Config::new();
        config
            .user(&self.login.user)
            .dbname(&self.login.database)
            .application_name(APPLICATION)
            // Whoever made the connection encrypted it.
            .ssl_mode(tokio_postgres::config::SslMode::Disable);
        if let Some(password) = &self.login.password {
            config.password(password);
        }
        let known = self.id.as_ref().filter(|_| self.ready);
        let work = async {
            let stream = tokio::net::UnixStream::from_std(stream).map_err(away)?;
            let (client, connection) = config.connect_raw(stream, NoTls).await?;
            // Runs whenever somebody waits for an answer.
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client.batch_execute(SESSION).await?;
            if let Some(id) = known {
                // Behind the same name there may be another server by now.
                let row = one(&client, "SELECT id FROM about", &[]).await?;
                if row.is_none_or(|row| row.get::<_, String>(0) != *id) {
                    return Err(DbError::Elsewhere);
                }
            }
            Ok(client)
        };
        self.client = Some(self.runtime.block_on(in_time(CONNECT, work))?);
        Ok(())
    }

    /// Whatever went wrong with the connection: the next attempt gets a new one.
    fn settle<T>(&mut self, result: Result<T, DbError>) -> Result<T, DbError> {
        if matches!(result, Err(DbError::Away(_))) {
            self.client = None;
        }
        result
    }

    /// Reads in one consistent view. A connection that was lost meanwhile is made
    /// again once.
    #[allow(clippy::needless_pass_by_value)]
    fn read<T>(
        &mut self,
        work: impl AsyncFn(&Transaction<'_>) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        self.prepare()?;
        let mut result = Err(away("not connected"));
        for _ in 0..2 {
            result = self.read_once(&work);
            if !matches!(result, Err(DbError::Away(_))) {
                break;
            }
        }
        result
    }

    fn read_once<T>(
        &mut self,
        work: &impl AsyncFn(&Transaction<'_>) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        self.connect()?;
        let client = self.client.as_mut().ok_or_else(|| away("not connected"))?;
        let done = async {
            let view = client
                .build_transaction()
                .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()
                .await?;
            let result = work(&view).await?;
            view.commit().await?;
            Ok(result)
        };
        let result = self.runtime.block_on(in_time(PATIENCE, done));
        self.settle(result)
    }

    /// One change, completely or not at all, and no other at the same time. It is
    /// only tried again as long as nothing can have happened.
    fn write<T>(
        &mut self,
        work: impl AsyncFnOnce(&Transaction<'_>) -> Result<T, DbError>,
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

    fn change<T>(
        &mut self,
        work: impl AsyncFnOnce(&Transaction<'_>) -> Result<T, DbError>,
    ) -> Result<T, DbError> {
        for attempt in 0..2 {
            let ready = self.connect().and_then(|()| {
                let client = self.client.as_ref().ok_or_else(|| away("not connected"))?;
                let ask = async {
                    client.batch_execute("").await?;
                    Ok(())
                };
                self.runtime.block_on(in_time(PATIENCE, ask))
            });
            match self.settle(ready) {
                Ok(()) => break,
                Err(error) if attempt == 1 => return Err(error),
                Err(_) => {}
            }
        }
        let client = self.client.as_mut().ok_or_else(|| away("not connected"))?;
        let done = async {
            let change = client.transaction().await?;
            run(&change, "SELECT pg_advisory_xact_lock($1)", &[&LOCK]).await?;
            let result = work(&change).await?;
            change.commit().await?;
            Ok(result)
        };
        let result = self.runtime.block_on(in_time(PATIENCE, done));
        self.settle(result)
    }

    /// `new` says whether an empty database is one to begin with.
    fn migrate(&mut self, new: bool) -> Result<String, DbError> {
        let steps = self.steps.clone();
        let known = i64::try_from(steps.len()).unwrap_or(i64::MAX);
        self.change(async |db| {
            let row = one(
                db,
                "SELECT current_setting('server_version_num')::bigint,
                    current_setting('server_encoding')",
                &[],
            )
            .await?
            .ok_or_else(|| away("no answer"))?;
            let (version, encoding): (i64, String) = (row.get(0), row.get(1));
            if version < MIN_SERVER {
                return Err(DbError::OldServer(format!(
                    "PostgreSQL {}",
                    version / 10_000
                )));
            }
            if encoding != "UTF8" {
                return Err(DbError::Unfit(encoding));
            }
            // Made while the program was called smartspk: taken over, once.
            let old = "SELECT 1 FROM pg_namespace WHERE nspname = 'smartspk'";
            let named = "SELECT 1 FROM pg_namespace WHERE nspname = 'nasdepot'";
            let theirs = "SELECT 1 FROM pg_tables
                WHERE schemaname = 'smartspk' AND tablename = 'about'";
            if exists(db, old, &[]).await?
                && !exists(db, named, &[]).await?
                && exists(db, theirs, &[]).await?
            {
                let row = one(db, "SELECT application FROM smartspk.about", &[]).await?;
                if row.is_some_and(|row| row.get::<_, String>(0) == "smartspk") {
                    db.batch_execute(
                        "ALTER SCHEMA smartspk RENAME TO nasdepot;
                         UPDATE nasdepot.about SET application = 'nasdepot';",
                    )
                    .await?;
                }
            }
            let there = exists(db, named, &[]);
            if !there.await? {
                if !new {
                    return Err(DbError::Elsewhere);
                }
                db.batch_execute(
                    r#"CREATE SCHEMA nasdepot;
                    REVOKE ALL ON SCHEMA nasdepot FROM PUBLIC;
                    CREATE TABLE nasdepot.about (
                        application TEXT COLLATE "C" NOT NULL,
                        version BIGINT NOT NULL,
                        id TEXT COLLATE "C" NOT NULL
                    );
                    INSERT INTO nasdepot.about
                        VALUES ('nasdepot', 0, gen_random_uuid()::text);"#,
                )
                .await?;
            }
            // Somebody else's schema of this name is left alone.
            let ours = "SELECT 1 FROM pg_tables
                WHERE schemaname = 'nasdepot' AND tablename = 'about'";
            if !exists(db, ours, &[]).await? {
                return Err(DbError::Foreign);
            }
            let about = rows(db, "SELECT application, version, id FROM about", &[]).await?;
            let [about] = about.as_slice() else {
                return Err(DbError::Foreign);
            };
            let (application, found): (String, i64) = (about.get(0), about.get(1));
            if application != APPLICATION {
                return Err(DbError::Foreign);
            }
            if found > known || found < 0 {
                return Err(DbError::Newer { found, known });
            }
            let done = usize::try_from(found).unwrap_or(usize::MAX);
            for step in steps.iter().skip(done) {
                db.batch_execute(step).await?;
            }
            if found != known {
                run(db, "UPDATE about SET version = $1", &[&known]).await?;
            }
            Ok(about.get(2))
        })
    }
}

async fn append(db: &impl GenericClient, draft: &Draft) -> Result<(), DbError> {
    let last = one(
        db,
        "SELECT seq, hash FROM event ORDER BY seq DESC LIMIT 1",
        &[],
    )
    .await?;
    let last: Option<(i64, String)> = last.map(|row| (row.get(0), row.get(1)));
    let last = last.as_ref().map(|(seq, hash)| (*seq, hash.as_str()));
    insert(db, &Event::following(last, draft.clone())).await
}

async fn insert(db: &impl GenericClient, event: &Event) -> Result<(), DbError> {
    let draft = &event.draft;
    run(
        db,
        "INSERT INTO event (seq, time, actor, action, subject, detail, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &[
            &event.seq,
            &draft.time,
            &draft.actor,
            &draft.action,
            &draft.subject,
            &draft.detail,
            &event.hash,
        ],
    )
    .await?;
    Ok(())
}

async fn taken(
    db: &impl GenericClient,
    table: &str,
    package: &str,
    version: &str,
    archs: &[String],
) -> Result<(), DbError> {
    let query = format!("SELECT 1 FROM {table} WHERE package = $1 AND version = $2 AND arch = $3");
    for arch in archs {
        if exists(db, &query, &[&package, &version, arch]).await? {
            return Err(DbError::Taken { arch: arch.clone() });
        }
    }
    Ok(())
}

async fn insert_release(
    db: &impl GenericClient,
    release: &Release,
    record: &[u8],
) -> Result<(), DbError> {
    let (package, version) = (&release.package, &release.version);
    taken(db, "release_arch", package, version, &release.archs).await?;
    let row = one(
        db,
        "INSERT INTO release
         (package, version, sha256, size, withdrawn, added, record, channel, reason, origin)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id",
        &[
            package,
            version,
            &release.sha256,
            &release.size.cast_signed(),
            &release.withdrawn,
            &release.added,
            &record,
            &release.channel.name(),
            &release.reason,
            &release.origin,
        ],
    )
    .await?;
    let id: i64 = row.map_or(0, |row| row.get(0));
    for arch in &release.archs {
        run(
            db,
            "INSERT INTO release_arch (release, package, version, arch) VALUES ($1, $2, $3, $4)",
            &[&id, package, version, arch],
        )
        .await?;
    }
    Ok(())
}

async fn insert_waiting(
    db: &impl GenericClient,
    waiting: &Waiting,
    record: &[u8],
) -> Result<(), DbError> {
    let (package, version) = (&waiting.package, &waiting.version);
    taken(db, "release_arch", package, version, &waiting.archs).await?;
    taken(db, "waiting_arch", package, version, &waiting.archs).await?;
    let row = one(
        db,
        "INSERT INTO waiting
         (package, version, sha256, size, uploaded, token, record, channel)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
        &[
            package,
            version,
            &waiting.sha256,
            &waiting.size.cast_signed(),
            &waiting.uploaded,
            &waiting.token,
            &record,
            &waiting.channel.name(),
        ],
    )
    .await?;
    let id: i64 = row.map_or(0, |row| row.get(0));
    for arch in &waiting.archs {
        run(
            db,
            "INSERT INTO waiting_arch (waiting, package, version, arch) VALUES ($1, $2, $3, $4)",
            &[&id, package, version, arch],
        )
        .await?;
    }
    Ok(())
}

async fn insert_token(db: &impl GenericClient, token: &Token) -> Result<(), DbError> {
    if exists(db, "SELECT 1 FROM token WHERE name = $1", &[&token.name]).await? {
        return Err(DbError::NameTaken);
    }
    run(
        db,
        "INSERT INTO token (name, hash, rights, packages, networks, created, expires, revoked)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        &[
            &token.name,
            &token.hash,
            &token.rights.join(" "),
            &token.packages.join(" "),
            &token.networks.join(" "),
            &token.created,
            &token.expires,
            &token.revoked,
        ],
    )
    .await?;
    Ok(())
}

async fn insert_key(db: &impl GenericClient, key: &Key) -> Result<(), DbError> {
    let used = "SELECT 1 FROM feed_key WHERE feed = $1 AND name = $2";
    if exists(db, used, &[&key.feed, &key.name]).await? {
        return Err(DbError::NameTaken);
    }
    run(
        db,
        "INSERT INTO feed_key (feed, name, hash, networks, created, expires, revoked)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &[
            &key.feed,
            &key.name,
            &key.hash,
            &key.networks.join(" "),
            &key.created,
            &key.expires,
            &key.revoked,
        ],
    )
    .await?;
    Ok(())
}

async fn insert_source(db: &impl GenericClient, source: &Source) -> Result<(), DbError> {
    if exists(db, "SELECT 1 FROM source WHERE name = $1", &[&source.name]).await? {
        return Err(DbError::NameTaken);
    }
    run(
        db,
        "INSERT INTO source
         (name, kind, base, repository, pattern, prereleases, newest, networks, removed)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        &[
            &source.name,
            &source.kind,
            &source.base,
            &source.repository,
            &source.pattern,
            &source.prereleases,
            &i64::from(source.newest),
            &source.networks.join(" "),
            &source.removed,
        ],
    )
    .await?;
    Ok(())
}

async fn insert_identity(db: &impl GenericClient, identity: &Identity) -> Result<(), DbError> {
    let used = "SELECT 1 FROM identity WHERE name = $1";
    if exists(db, used, &[&identity.name]).await? {
        return Err(DbError::NameTaken);
    }
    run(
        db,
        "INSERT INTO identity
         (name, kind, issuer, repository, repository_id, owner_id, workflow, reference,
          environment, self_hosted, public, networks, removed)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        &[
            &identity.name,
            &identity.kind,
            &identity.issuer,
            &identity.repository,
            &identity.repository_id,
            &identity.owner_id,
            &identity.workflow,
            &identity.reference,
            &identity.environment,
            &identity.self_hosted,
            &identity.public,
            &identity.networks.join(" "),
            &identity.removed,
        ],
    )
    .await?;
    Ok(())
}

async fn insert_attestation(db: &impl GenericClient, one: &Attestation) -> Result<u64, DbError> {
    run(
        db,
        "INSERT INTO attestation
             (sha256, identity, repository, commit_id, reference, run, bundle, time)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (sha256, identity) DO NOTHING",
        &[
            &one.sha256,
            &one.identity,
            &one.repository,
            &one.commit,
            &one.reference,
            &one.run,
            &one.bundle,
            &one.time,
        ],
    )
    .await
}

async fn insert_import(db: &impl GenericClient, one: &Imported) -> Result<u64, DbError> {
    run(
        db,
        "INSERT INTO imported (source, asset, name, outcome, time)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (source, asset) DO NOTHING",
        &[&one.source, &one.asset, &one.name, &one.outcome, &one.time],
    )
    .await
}

async fn insert_download(db: &impl GenericClient, one: &Download) -> Result<(), DbError> {
    // Numbers are limited before they are added, because sums that do not fit are an
    // error here and no approximation.
    let count = i64::try_from(one.count).unwrap_or(i64::MAX).min(MOST);
    run(
        db,
        "INSERT INTO download (day, package, version, platform, dsm, kind, count)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (day, package, version, platform, dsm, kind)
         DO UPDATE SET count = least(download.count + excluded.count, $8)",
        &[
            &one.day,
            &one.package,
            &one.version,
            &one.platform,
            &one.dsm,
            &one.kind,
            &count,
            &MOST,
        ],
    )
    .await?;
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

const RELEASES: &str = "SELECT package, version, sha256, size, withdrawn, added,
    (SELECT string_agg(part.arch, ' ' ORDER BY part.arch) FROM release_arch part
     WHERE part.release = release.id),
    channel, reason, origin, record FROM release ORDER BY id";

fn release_of(row: &Row) -> Release {
    let archs: Option<String> = row.get(6);
    Release {
        package: row.get(0),
        version: row.get(1),
        sha256: row.get(2),
        size: row.get::<_, i64>(3).cast_unsigned(),
        withdrawn: row.get(4),
        added: row.get(5),
        archs: words(&archs.unwrap_or_default()),
        channel: channel(row.get(7)),
        reason: row.get(8),
        origin: row.get(9),
    }
}

const WAITING: &str = "SELECT package, version, sha256, size, uploaded, token,
    (SELECT string_agg(part.arch, ' ' ORDER BY part.arch) FROM waiting_arch part
     WHERE part.waiting = waiting.id), channel, record FROM waiting";

fn waiting_of(row: &Row) -> Waiting {
    let archs: Option<String> = row.get(6);
    Waiting {
        package: row.get(0),
        version: row.get(1),
        sha256: row.get(2),
        size: row.get::<_, i64>(3).cast_unsigned(),
        uploaded: row.get(4),
        token: row.get(5),
        archs: words(&archs.unwrap_or_default()),
        channel: channel(row.get(7)),
    }
}

const TOKEN: &str =
    "SELECT name, hash, rights, packages, networks, created, expires, revoked FROM token";

fn token_of(row: &Row) -> Token {
    Token {
        name: row.get(0),
        hash: row.get(1),
        rights: words(row.get(2)),
        packages: words(row.get(3)),
        networks: words(row.get(4)),
        created: row.get(5),
        expires: row.get(6),
        revoked: row.get(7),
    }
}

fn key_of(row: &Row) -> Key {
    Key {
        feed: row.get(0),
        name: row.get(1),
        hash: row.get(2),
        networks: words(row.get(3)),
        created: row.get(4),
        expires: row.get(5),
        revoked: row.get(6),
    }
}

fn source_of(row: &Row) -> Source {
    Source {
        name: row.get(0),
        kind: row.get(1),
        base: row.get(2),
        repository: row.get(3),
        pattern: row.get(4),
        prereleases: row.get(5),
        newest: u32::try_from(row.get::<_, i64>(6)).unwrap_or(u32::MAX),
        networks: words(row.get(7)),
        removed: row.get(8),
    }
}

fn identity_of(row: &Row) -> Identity {
    Identity {
        name: row.get(0),
        kind: row.get(1),
        issuer: row.get(2),
        repository: row.get(3),
        repository_id: row.get(4),
        owner_id: row.get(5),
        workflow: row.get(6),
        reference: row.get(7),
        environment: row.get(8),
        self_hosted: row.get(9),
        public: row.get(10),
        networks: words(row.get(11)),
        removed: row.get(12),
    }
}

fn attestation_of(row: &Row) -> Attestation {
    Attestation {
        sha256: row.get(0),
        identity: row.get(1),
        repository: row.get(2),
        commit: row.get(3),
        reference: row.get(4),
        run: row.get(5),
        time: row.get(6),
        bundle: row.get(7),
    }
}

fn imported_of(row: &Row) -> Imported {
    Imported {
        source: row.get(0),
        asset: row.get(1),
        name: row.get(2),
        outcome: row.get(3),
        time: row.get(4),
    }
}

fn download_of(row: &Row) -> Download {
    Download {
        day: row.get(0),
        package: row.get(1),
        version: row.get(2),
        platform: row.get(3),
        dsm: row.get(4),
        kind: row.get(5),
        count: row.get::<_, i64>(6).cast_unsigned(),
    }
}

fn event_of(row: &Row) -> Event {
    Event {
        seq: row.get(0),
        draft: Draft {
            time: row.get(1),
            actor: row.get(2),
            action: row.get(3),
            subject: row.get(4),
            detail: row.get(5),
        },
        hash: row.get(6),
    }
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
    WHERE day >= $1 ORDER BY day, package, version, platform, dsm, kind";

async fn feeds(db: &impl GenericClient) -> Result<Vec<Feed>, DbError> {
    let mut feeds: Vec<Feed> = Vec::new();
    for row in rows(db, FEEDS, &[]).await? {
        let name: String = row.get(0);
        if feeds.last().is_none_or(|feed| feed.name != name) {
            feeds.push(Feed {
                name,
                packages: Vec::new(),
            });
        }
        if let (Some(feed), Some(package)) = (feeds.last_mut(), row.get::<_, Option<String>>(1)) {
            feed.packages.push(package);
        }
    }
    Ok(feeds)
}

impl Database for Postgres {
    fn seen(&mut self, path: &[u8]) -> Result<Option<Seen>, DbError> {
        self.read(async |db| {
            let row = one(
                db,
                "SELECT size, modified, changed, device, inode, rules, record
                 FROM seen WHERE path = $1",
                &[&path],
            )
            .await?;
            Ok(row.map(|row| Seen {
                path: path.to_owned(),
                stamp: Stamp {
                    size: row.get::<_, i64>(0).cast_unsigned(),
                    modified: row.get(1),
                    changed: row.get(2),
                    device: row.get::<_, i64>(3).cast_unsigned(),
                    inode: row.get::<_, i64>(4).cast_unsigned(),
                },
                rules: row.get(5),
                record: row.get(6),
            }))
        })
    }

    fn remember(&mut self, seen: &[Seen], gone: &[Vec<u8>]) -> Result<(), DbError> {
        if seen.is_empty() && gone.is_empty() {
            return Ok(());
        }
        self.write(async |db| {
            for path in gone {
                run(db, "DELETE FROM seen WHERE path = $1", &[path]).await?;
            }
            for one in seen {
                run(
                    db,
                    "INSERT INTO seen (path, size, modified, changed, device, inode, rules, record)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                     ON CONFLICT (path) DO UPDATE SET size = excluded.size,
                        modified = excluded.modified, changed = excluded.changed,
                        device = excluded.device, inode = excluded.inode,
                        rules = excluded.rules, record = excluded.record",
                    &[
                        &one.path,
                        &one.stamp.size.cast_signed(),
                        &one.stamp.modified,
                        &one.stamp.changed,
                        &one.stamp.device.cast_signed(),
                        &one.stamp.inode.cast_signed(),
                        &one.rules,
                        &one.record,
                    ],
                )
                .await?;
            }
            Ok(())
        })
    }

    fn seen_paths(&mut self) -> Result<Vec<Vec<u8>>, DbError> {
        self.read(async |db| {
            let all = rows(db, "SELECT path FROM seen ORDER BY path", &[]).await?;
            Ok(all.iter().map(|row| row.get(0)).collect())
        })
    }

    fn add(&mut self, release: &Release, record: &[u8], draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            insert_release(db, release, record).await?;
            append(db, draft).await
        })
    }

    fn set_withdrawn(
        &mut self,
        sha256: &str,
        withdrawn: bool,
        reason: &str,
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(async |db| {
            let changed = run(
                db,
                "UPDATE release SET withdrawn = $2, reason = $3 WHERE sha256 = $1",
                &[&sha256, &withdrawn, &reason],
            )
            .await?;
            if changed != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft).await
        })
    }

    fn set_channel(
        &mut self,
        sha256: &str,
        channel: Channel,
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(async |db| {
            let sql = "UPDATE release SET channel = $2 WHERE sha256 = $1";
            if run(db, sql, &[&sha256, &channel.name()]).await? != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft).await
        })
    }

    fn releases(&mut self) -> Result<Vec<Release>, DbError> {
        // The details are large and have a method of their own.
        let sql = RELEASES.replace(", record FROM release ORDER", " FROM release ORDER");
        self.read(async |db| {
            let all = rows(db, &sql, &[]).await?;
            Ok(all.iter().map(release_of).collect())
        })
    }

    fn record(&mut self, sha256: &str) -> Result<Option<Vec<u8>>, DbError> {
        self.read(async |db| {
            let sql = "SELECT record FROM release WHERE sha256 = $1";
            Ok(one(db, sql, &[&sha256]).await?.map(|row| row.get(0)))
        })
    }

    fn add_token(&mut self, token: &Token, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            insert_token(db, token).await?;
            append(db, draft).await
        })
    }

    fn tokens(&mut self) -> Result<Vec<Token>, DbError> {
        self.read(async |db| {
            let all = rows(db, &format!("{TOKEN} ORDER BY id"), &[]).await?;
            Ok(all.iter().map(token_of).collect())
        })
    }

    fn token(&mut self, hash: &str) -> Result<Option<Token>, DbError> {
        self.read(async |db| {
            let row = one(db, &format!("{TOKEN} WHERE hash = $1"), &[&hash]).await?;
            Ok(row.as_ref().map(token_of))
        })
    }

    fn revoke_token(&mut self, name: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            let sql = "UPDATE token SET revoked = true WHERE name = $1";
            if run(db, sql, &[&name]).await? != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft).await
        })
    }

    fn hold(&mut self, waiting: &Waiting, record: &[u8], draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            insert_waiting(db, waiting, record).await?;
            append(db, draft).await
        })
    }

    fn waiting(&mut self) -> Result<Vec<Waiting>, DbError> {
        self.read(async |db| {
            let all = rows(db, &format!("{WAITING} ORDER BY id"), &[]).await?;
            Ok(all.iter().map(waiting_of).collect())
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
        self.write(async |db| {
            let row = one(db, &format!("{WAITING} WHERE sha256 = $1"), &[&sha256]).await?;
            let row = row.ok_or(DbError::Missing)?;
            let found = waiting_of(&row);
            let record: Vec<u8> = row.get(8);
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
            insert_release(db, &release, &record).await?;
            run(db, "DELETE FROM waiting WHERE sha256 = $1", &[&sha256]).await?;
            append(db, draft).await
        })
    }

    fn discard(&mut self, sha256: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            let sql = "DELETE FROM waiting WHERE sha256 = $1";
            if run(db, sql, &[&sha256]).await? != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft).await
        })
    }

    fn add_feed(&mut self, name: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            if exists(db, "SELECT 1 FROM feed WHERE name = $1", &[&name]).await? {
                return Err(DbError::NameTaken);
            }
            run(db, "INSERT INTO feed (name) VALUES ($1)", &[&name]).await?;
            append(db, draft).await
        })
    }

    fn feeds(&mut self) -> Result<Vec<Feed>, DbError> {
        self.read(async |db| feeds(db).await)
    }

    fn change_feed(
        &mut self,
        name: &str,
        add: &[String],
        remove: &[String],
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(async |db| {
            if !exists(db, "SELECT 1 FROM feed WHERE name = $1", &[&name]).await? {
                return Err(DbError::Missing);
            }
            for package in add {
                let sql = "INSERT INTO feed_package (feed, package) VALUES ($1, $2)
                    ON CONFLICT (feed, package) DO NOTHING";
                run(db, sql, &[&name, package]).await?;
            }
            for package in remove {
                let sql = "DELETE FROM feed_package WHERE feed = $1 AND package = $2";
                run(db, sql, &[&name, package]).await?;
            }
            append(db, draft).await
        })
    }

    fn add_key(&mut self, key: &Key, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            insert_key(db, key).await?;
            append(db, draft).await
        })
    }

    fn keys(&mut self) -> Result<Vec<Key>, DbError> {
        self.read(async |db| Ok(rows(db, KEYS, &[]).await?.iter().map(key_of).collect()))
    }

    fn revoke_key(&mut self, feed: &str, name: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            let sql = "UPDATE feed_key SET revoked = true WHERE feed = $1 AND name = $2";
            if run(db, sql, &[&feed, &name]).await? != 1 {
                return Err(DbError::Missing);
            }
            append(db, draft).await
        })
    }

    fn add_source(&mut self, source: &Source, token: &Token, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            insert_source(db, source).await?;
            insert_token(db, token).await?;
            append(db, draft).await
        })
    }

    fn sources(&mut self) -> Result<Vec<Source>, DbError> {
        self.read(async |db| {
            let all = rows(db, SOURCES, &[]).await?;
            Ok(all.iter().map(source_of).collect())
        })
    }

    fn remove_source(&mut self, name: &str, token: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            let sql = "UPDATE source SET removed = true WHERE name = $1 AND NOT removed";
            if run(db, sql, &[&name]).await? != 1 {
                return Err(DbError::Missing);
            }
            let sql = "UPDATE token SET revoked = true WHERE name = $1";
            run(db, sql, &[&token]).await?;
            append(db, draft).await
        })
    }

    fn add_identity(
        &mut self,
        identity: &Identity,
        token: &Token,
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(async |db| {
            insert_identity(db, identity).await?;
            insert_token(db, token).await?;
            append(db, draft).await
        })
    }

    fn identities(&mut self) -> Result<Vec<Identity>, DbError> {
        self.read(async |db| {
            let all = rows(db, IDENTITIES, &[]).await?;
            Ok(all.iter().map(identity_of).collect())
        })
    }

    fn remove_identity(&mut self, name: &str, token: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            let sql = "UPDATE identity SET removed = true WHERE name = $1 AND NOT removed";
            if run(db, sql, &[&name]).await? != 1 {
                return Err(DbError::Missing);
            }
            let sql = "UPDATE token SET revoked = true WHERE name = $1";
            run(db, sql, &[&token]).await?;
            append(db, draft).await
        })
    }

    fn demands(&mut self) -> Result<Vec<(String, String)>, DbError> {
        self.read(async |db| {
            let all = rows(db, DEMANDS, &[]).await?;
            Ok(all.iter().map(|row| (row.get(0), row.get(1))).collect())
        })
    }

    fn demand(
        &mut self,
        package: &str,
        identity: Option<&str>,
        draft: &Draft,
    ) -> Result<(), DbError> {
        self.write(async |db| {
            let sql = "DELETE FROM demand WHERE lower(package) = lower($1)";
            let changed = run(db, sql, &[&package]).await?;
            match identity {
                Some(identity) => {
                    let known = "SELECT 1 FROM identity WHERE name = $1 AND NOT removed";
                    if !exists(db, known, &[&identity]).await? {
                        return Err(DbError::Missing);
                    }
                    let sql = "INSERT INTO demand (package, identity) VALUES ($1, $2)";
                    run(db, sql, &[&package, &identity]).await?;
                }
                None if changed != 1 => return Err(DbError::Missing),
                None => {}
            }
            append(db, draft).await
        })
    }

    fn attest(&mut self, attestation: &Attestation, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            if insert_attestation(db, attestation).await? == 0 {
                return Ok(());
            }
            append(db, draft).await
        })
    }

    fn attestations(&mut self, sha256: Option<&str>) -> Result<Vec<Attestation>, DbError> {
        self.read(async |db| {
            let all = rows(
                db,
                "SELECT sha256, identity, repository, commit_id, reference, run, time, ''
                 FROM attestation WHERE $1::text IS NULL OR sha256 = $1 ORDER BY id",
                &[&sha256],
            )
            .await?;
            Ok(all.iter().map(attestation_of).collect())
        })
    }

    fn bundle(&mut self, sha256: &str, identity: &str) -> Result<Option<String>, DbError> {
        self.read(async |db| {
            let sql = "SELECT bundle FROM attestation WHERE sha256 = $1 AND identity = $2";
            let row = one(db, sql, &[&sha256, &identity]).await?;
            Ok(row.map(|row| row.get(0)))
        })
    }

    fn imported(&mut self, source: &str) -> Result<Vec<Imported>, DbError> {
        self.read(async |db| {
            let all = rows(
                db,
                "SELECT source, asset, name, outcome, time FROM imported
                 WHERE source = $1 ORDER BY id",
                &[&source],
            )
            .await?;
            Ok(all.iter().map(imported_of).collect())
        })
    }

    fn remember_import(&mut self, one: &Imported) -> Result<(), DbError> {
        self.write(async |db| match insert_import(db, one).await? {
            1 => Ok(()),
            _ => Err(DbError::NameTaken),
        })
    }

    fn forget_imports(&mut self, source: &str, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| {
            run(db, "DELETE FROM imported WHERE source = $1", &[&source]).await?;
            append(db, draft).await
        })
    }

    fn count_downloads(&mut self, downloads: &[Download], oldest: i64) -> Result<(), DbError> {
        if downloads.is_empty() {
            return Ok(());
        }
        self.write(async |db| {
            for one in downloads {
                insert_download(db, one).await?;
            }
            run(db, "DELETE FROM download WHERE day < $1", &[&oldest]).await?;
            Ok(())
        })
    }

    fn downloads(&mut self, since: i64) -> Result<Vec<Download>, DbError> {
        self.read(async |db| {
            let all = rows(db, DOWNLOADS, &[&since]).await?;
            Ok(all.iter().map(download_of).collect())
        })
    }

    fn log(&mut self, draft: &Draft) -> Result<(), DbError> {
        self.write(async |db| append(db, draft).await)
    }

    fn events(&mut self, after: i64, limit: usize) -> Result<Vec<Event>, DbError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.read(async |db| {
            let sql = format!("{EVENTS} WHERE seq > $1 ORDER BY seq LIMIT $2");
            let all = rows(db, &sql, &[&after, &limit]).await?;
            Ok(all.iter().map(event_of).collect())
        })
    }

    fn import_events(&mut self, events: &[Event]) -> Result<(), DbError> {
        self.write(async |db| {
            for event in events {
                insert(db, event).await?;
            }
            Ok(())
        })
    }

    /// Reads everything, and looks for what the rules of the database would never
    /// have let in, for example after somebody restored only a part.
    fn examine(&mut self) -> Result<(), DbError> {
        self.read(async |db| {
            for (what, sql) in [
                (
                    "release_arch",
                    "SELECT 1 FROM release_arch part WHERE NOT EXISTS (SELECT 1 FROM release
                     WHERE release.id = part.release AND release.package = part.package
                        AND release.version = part.version)",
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
                    "record",
                    "SELECT 1 FROM release WHERE octet_length(record) < 0",
                ),
            ] {
                if exists(db, sql, &[]).await? {
                    return Err(DbError::Damaged(what.to_owned()));
                }
            }
            let mut last = None;
            let mut after = 0i64;
            loop {
                let sql = format!("{EVENTS} WHERE seq > $1 ORDER BY seq LIMIT 1000");
                let part = rows(db, &sql, &[&after]).await?;
                let part: Vec<Event> = part.iter().map(event_of).collect();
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
        self.read(async |db| {
            let releases = rows(db, RELEASES, &[]).await?;
            let waiting = rows(db, &format!("{WAITING} ORDER BY id"), &[]).await?;
            let attestations = rows(
                db,
                "SELECT sha256, identity, repository, commit_id, reference, run, time, bundle
                 FROM attestation ORDER BY id",
                &[],
            )
            .await?;
            let imported = rows(
                db,
                "SELECT source, asset, name, outcome, time FROM imported ORDER BY id",
                &[],
            )
            .await?;
            Ok(Snapshot {
                tokens: rows(db, &format!("{TOKEN} ORDER BY id"), &[])
                    .await?
                    .iter()
                    .map(token_of)
                    .collect(),
                identities: rows(db, IDENTITIES, &[])
                    .await?
                    .iter()
                    .map(identity_of)
                    .collect(),
                attestations: attestations.iter().map(attestation_of).collect(),
                releases: releases
                    .iter()
                    .map(|row| (release_of(row), row.get(10)))
                    .collect(),
                waiting: waiting
                    .iter()
                    .map(|row| (waiting_of(row), row.get(8)))
                    .collect(),
                feeds: feeds(db).await?,
                keys: rows(db, KEYS, &[]).await?.iter().map(key_of).collect(),
                sources: rows(db, SOURCES, &[])
                    .await?
                    .iter()
                    .map(source_of)
                    .collect(),
                imported: imported.iter().map(imported_of).collect(),
                demands: rows(db, DEMANDS, &[])
                    .await?
                    .iter()
                    .map(|row| (row.get(0), row.get(1)))
                    .collect(),
                downloads: rows(db, DOWNLOADS, &[&i64::MIN])
                    .await?
                    .iter()
                    .map(download_of)
                    .collect(),
                events: rows(db, &format!("{EVENTS} ORDER BY seq"), &[])
                    .await?
                    .iter()
                    .map(event_of)
                    .collect(),
            })
        })
    }

    fn load(&mut self, all: &Snapshot) -> Result<(), DbError> {
        self.write(async |db| {
            for table in [
                "release", "waiting", "token", "feed", "source", "identity", "event", "download",
                "demand",
            ] {
                if exists(db, &format!("SELECT 1 FROM {table}"), &[]).await? {
                    return Err(DbError::NotEmpty);
                }
            }
            for token in &all.tokens {
                insert_token(db, token).await?;
            }
            for identity in &all.identities {
                insert_identity(db, identity).await?;
            }
            for attestation in &all.attestations {
                insert_attestation(db, attestation).await?;
            }
            for (release, record) in &all.releases {
                insert_release(db, release, record).await?;
            }
            for (waiting, record) in &all.waiting {
                insert_waiting(db, waiting, record).await?;
            }
            for feed in &all.feeds {
                run(db, "INSERT INTO feed (name) VALUES ($1)", &[&feed.name]).await?;
                for package in &feed.packages {
                    let sql = "INSERT INTO feed_package (feed, package) VALUES ($1, $2)";
                    run(db, sql, &[&feed.name, package]).await?;
                }
            }
            for key in &all.keys {
                insert_key(db, key).await?;
            }
            for source in &all.sources {
                insert_source(db, source).await?;
            }
            for one in &all.imported {
                insert_import(db, one).await?;
            }
            // Only now: otherwise what was released before something was demanded
            // would be refused.
            for (package, identity) in &all.demands {
                let sql = "INSERT INTO demand (package, identity) VALUES ($1, $2)";
                run(db, sql, &[package, identity]).await?;
            }
            for one in &all.downloads {
                insert_download(db, one).await?;
            }
            for event in &all.events {
                insert(db, event).await?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
