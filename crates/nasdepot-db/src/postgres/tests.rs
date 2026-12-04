#![allow(clippy::items_after_statements, clippy::arithmetic_side_effects)]

use super::*;
use crate::Sqlite;
use crate::suite::*;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Where a server for tests is: `host:port`, user `postgres`. Its password is "test".
/// Without one these tests do nothing, unless they are required.
fn server() -> Option<String> {
    let place = std::env::var("NASDEPOT_TEST_POSTGRES").ok();
    let required = std::env::var("NASDEPOT_REQUIRE").unwrap_or_default();
    assert!(
        place.is_some() || !required.split(',').any(|what| what == "postgres"),
        "there is no server for tests"
    );
    place
}

/// Connects like the process that does so for the keeper, without TLS.
#[derive(Debug)]
struct Direct {
    place: String,
    made: Arc<AtomicUsize>,
    /// Connections made before this many say nothing any more.
    stuck: Arc<AtomicUsize>,
    open: Arc<Mutex<Vec<TcpStream>>>,
}

impl Direct {
    fn new(place: &str) -> Self {
        Self {
            place: place.to_owned(),
            made: Arc::default(),
            stuck: Arc::default(),
            open: Arc::default(),
        }
    }
}

impl Connector for Direct {
    fn connect(&mut self) -> io::Result<UnixStream> {
        let there = TcpStream::connect(&self.place)?;
        there.set_nodelay(true)?;
        let number = self.made.fetch_add(1, Ordering::SeqCst);
        let stuck = Arc::clone(&self.stuck);
        self.open.lock().unwrap().push(there.try_clone()?);
        let (ours, theirs) = UnixStream::pair()?;
        let (mut a, mut b) = (there.try_clone()?, theirs.try_clone()?);
        let (mut c, mut d) = (there, theirs);
        std::thread::spawn(move || {
            let _ = io::copy(&mut a, &mut b);
            let _ = b.shutdown(std::net::Shutdown::Both);
        });
        std::thread::spawn(move || {
            let mut buffer = [0u8; 8192];
            while let Ok(count @ 1..) = d.read(&mut buffer) {
                if number < stuck.load(Ordering::SeqCst) {
                    continue;
                }
                if c.write_all(&buffer[..count]).is_err() {
                    break;
                }
            }
            let _ = c.shutdown(std::net::Shutdown::Both);
        });
        Ok(ours)
    }
}

fn login(database: &str) -> Login {
    Login {
        user: "postgres".into(),
        password: Some("test".into()),
        database: database.into(),
    }
}

/// A statement as the owner of the server, in a database of choice.
fn command(place: &str, database: &str, sql: &str) -> Result<(), DbError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let stream = Direct::new(place).connect().unwrap();
        stream.set_nonblocking(true).unwrap();
        let stream = tokio::net::UnixStream::from_std(stream).unwrap();
        let mut config = Config::new();
        config.user("postgres").password("test").dbname(database);
        config.ssl_mode(tokio_postgres::config::SslMode::Disable);
        let (client, connection) = config.connect_raw(stream, NoTls).await?;
        tokio::spawn(connection);
        for part in sql.split(";;") {
            client.batch_execute(part).await?;
        }
        Ok(())
    })
}

/// A database of its own, which is gone afterwards.
struct Place {
    server: String,
    name: String,
}

static NUMBER: AtomicUsize = AtomicUsize::new(0);

impl Place {
    fn new(how: &str) -> Option<Self> {
        Some(Self::on(server()?, how))
    }

    fn on(server: String, how: &str) -> Self {
        let number = NUMBER.fetch_add(1, Ordering::SeqCst);
        let name = format!("nasdepot_{}_{number}", std::process::id());
        command(
            &server,
            "postgres",
            &format!("CREATE DATABASE {name} {how}"),
        )
        .unwrap();
        Self { server, name }
    }

    fn open(&self) -> Postgres {
        Postgres::open(Box::new(Direct::new(&self.server)), login(&self.name)).unwrap()
    }

    fn open_with(&self, steps: &[&str]) -> Result<Postgres, DbError> {
        Postgres::open_with(
            Box::new(Direct::new(&self.server)),
            login(&self.name),
            steps,
        )
    }

    fn sql(&self, sql: &str) -> Result<(), DbError> {
        command(&self.server, &self.name, sql)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let sql = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name);
        let _ = command(&self.server, "postgres", &sql);
    }
}

impl Raw for Postgres {
    fn raw(&mut self, sql: &str) -> Result<(), DbError> {
        self.write(async |db| Ok(db.batch_execute(sql).await?))
    }

    fn words(&self) -> [&'static str; 2] {
        ["false", "true"]
    }
}

/// Languages that sort and compare in other ways than bytes do.
const ODD: &str = "TEMPLATE template0 ENCODING 'UTF8' LOCALE_PROVIDER icu ICU_LOCALE 'de-u-ks-level1' LOCALE 'C.UTF-8'";

fn fresh(check: fn(&mut dyn Raw)) {
    if let Some(place) = Place::new("") {
        check(&mut place.open());
    }
}

#[test]
fn postgres_passes_the_suite() {
    let Some(place) = Place::new("") else { return };
    suite(&mut place.open());
    // Everything is still there after opening it again.
    let mut db = place.open();
    assert_eq!(db.releases().unwrap().len(), 3);
    db.examine().unwrap();
}

#[test]
fn identities_stay() {
    fresh(identities_stay_what_they_are);
}

#[test]
fn demands_cannot_be_avoided() {
    fresh(what_is_demanded_cannot_be_avoided);
}

#[test]
fn promoting_respects_releases() {
    fresh(promoting_respects_what_was_released_meanwhile);
}

#[test]
fn nothing_changes_directly() {
    fresh(nothing_is_changed_directly);
}

#[test]
fn failures_leave_nothing() {
    fresh(|db| a_failed_change_leaves_nothing(db));
}

#[test]
fn paths_are_sorted() {
    fresh(|db| paths_come_in_order(db));
}

/// Revoking, withdrawing or moving again is no error.
#[test]
fn again_is_no_error() {
    fresh(|db| what_is_done_already_is_found(db));
}

#[test]
fn nothing_is_lost_at_the_end() {
    fresh(nothing_is_cut_off);
}

#[test]
fn bytes_are_what_counts() {
    fresh(text_is_compared_byte_by_byte);
    if let Some(place) = Place::new(ODD) {
        text_is_compared_byte_by_byte(&mut place.open());
    }
}

#[test]
fn everything_can_be_taken_along() {
    let dir = || tempfile::tempdir().unwrap();
    let Some(place) = Place::new("") else { return };
    let (one, two) = (dir(), dir());
    let mut sqlite = Sqlite::open(one.path()).unwrap();
    what_is_loaded_is_the_same(&mut sqlite, &mut place.open());
    let mut back = Sqlite::open(two.path()).unwrap();
    let all = place.open().dump().unwrap();
    back.load(&all).unwrap();
    assert_eq!(back.dump().unwrap(), all);
    let (from, to) = (Place::new("").unwrap(), Place::new("").unwrap());
    what_is_loaded_is_the_same(&mut from.open(), &mut to.open());
    let (from, to) = (dir(), Place::new("").unwrap());
    let mut sqlite = Sqlite::open(from.path()).unwrap();
    a_failed_load_changes_nothing(&mut sqlite, &mut to.open());
}

/// Emptying a table is something else than deleting everything in it.
#[test]
fn tables_cannot_be_emptied() {
    let Some(place) = Place::new("") else { return };
    let mut db = place.open();
    fill(&mut db);
    for table in [
        "release",
        "release_arch",
        "event",
        "token",
        "feed",
        "feed_key",
        "source",
        "identity",
        "attestation",
    ] {
        let sql = format!("TRUNCATE nasdepot.{table} CASCADE");
        assert!(place.sql(&sql).is_err(), "{table}");
    }
    db.examine().unwrap();
}

/// Foreign tables in front of ours, settings of the role and the database: nothing
/// of it changes what is read and written.
#[test]
fn surroundings_do_not_count() {
    let Some(place) = Place::new("") else { return };
    drop(place.open());
    let name = &place.name;
    place
        .sql(&format!(
            "CREATE TABLE public.release (x int);;
             CREATE FUNCTION public.lower(text) RETURNS text LANGUAGE sql AS 'SELECT ''x''::text';;
             ALTER DATABASE {name} SET search_path = public, nasdepot;;
             ALTER DATABASE {name} SET default_transaction_read_only = on;;
             ALTER DATABASE {name} SET synchronous_commit = off;;
             ALTER DATABASE {name} SET client_encoding = 'LATIN1';;
             ALTER DATABASE {name} SET default_transaction_isolation = 'serializable'"
        ))
        .unwrap();
    // Gone since PostgreSQL 19.
    let odd = format!("ALTER DATABASE {name} SET standard_conforming_strings = off");
    let _ = place.sql(&odd);
    let mut db = place.open();
    fill(&mut db);
    let mut other = place.open();
    assert_eq!(db.dump().unwrap(), other.dump().unwrap());
    let setting = db
        .write(async |db| {
            let row = one(db, "SELECT current_setting('synchronous_commit')", &[]).await?;
            Ok(row.unwrap().get::<_, String>(0))
        })
        .unwrap();
    assert_eq!(setting, "on");
}

#[test]
fn foreign_old_and_newer_databases_are_left_alone() {
    let Some(place) = Place::new("") else { return };
    place
        .sql("CREATE SCHEMA nasdepot;; CREATE TABLE nasdepot.theirs (x int)")
        .unwrap();
    assert!(matches!(place.open_with(STEPS), Err(DbError::Foreign)));
    let place = Place::new("").unwrap();
    place
        .sql("CREATE SCHEMA nasdepot;; CREATE TABLE nasdepot.about (application text, version bigint, id text);; INSERT INTO nasdepot.about VALUES ('other', 0, 'x')")
        .unwrap();
    assert!(matches!(place.open_with(STEPS), Err(DbError::Foreign)));
    let place = Place::new("").unwrap();
    drop(place.open());
    place.sql("UPDATE nasdepot.about SET version = 99").unwrap();
    let refused = place.open_with(STEPS);
    assert!(matches!(refused, Err(DbError::Newer { found: 99, .. })));
    // An encoding that cannot hold every text.
    let place = Place::new("TEMPLATE template0 ENCODING 'SQL_ASCII' LOCALE 'C'").unwrap();
    assert!(matches!(place.open_with(STEPS), Err(DbError::Unfit(_))));
}

/// Run against a server that is too old, this is all that has to work.
#[test]
fn old_servers_are_refused() {
    let Ok(server) = std::env::var("NASDEPOT_TEST_OLD_POSTGRES") else {
        return;
    };
    let place = Place::on(server, "");
    let refused = place.open_with(STEPS);
    assert!(matches!(refused, Err(DbError::OldServer(_))), "{refused:?}");
    assert!(place.sql("SELECT 1 FROM nasdepot.about").is_err());
}

#[test]
fn a_failed_step_changes_nothing() {
    let Some(place) = Place::new("") else { return };
    let current = STEPS.concat();
    let mut db = place.open_with(&[&current]).unwrap();
    fill(&mut db);
    let before = db.dump().unwrap();
    drop(db);
    let later = "CREATE TABLE later (x BIGINT NOT NULL)";
    assert!(
        place
            .open_with(&[&current, later, "this is not SQL"])
            .is_err()
    );
    let mut db = place.open_with(&[&current]).unwrap();
    assert_eq!(db.dump().unwrap(), before);
    assert!(db.raw("SELECT * FROM later").is_err());
    drop(db);
    let mut db = place.open_with(&[&current, later]).unwrap();
    assert_eq!(db.dump().unwrap(), before);
    db.raw("SELECT * FROM later").unwrap();
    drop(db);
    assert!(matches!(
        place.open_with(&[&current]),
        Err(DbError::Newer { found: 2, known: 1 })
    ));
}

#[test]
fn every_database_is_another_one() {
    let (Some(a), Some(b)) = (Place::new(""), Place::new("")) else {
        return;
    };
    let id = a.open().id().to_owned();
    assert_eq!(id.len(), 36);
    assert_eq!(a.open().id(), id);
    assert_ne!(b.open().id(), id);
}

/// Whoever comes first wins, and the others learn about it. Nothing is there twice,
/// and no entry of the log is missing.
#[test]
fn changes_at_the_same_time_do_not_get_in_between() {
    let Some(place) = Place::new("") else { return };
    drop(place.open());
    let workers: Vec<_> = (0..6u8)
        .map(|worker| {
            let mut db = place.open();
            std::thread::spawn(move || {
                let mut won = 0;
                for round in 0..15 {
                    let version = format!("{round}.0-1");
                    let mut one = release(&version, &["noarch"], 0);
                    one.sha256 = format!("{:064x}", round * 100 + usize::from(worker));
                    match db.add(&one, b"", &draft("add")) {
                        Ok(()) => won += 1,
                        Err(DbError::Taken { .. }) => {}
                        Err(error) => panic!("{error:?}"),
                    }
                }
                won
            })
        })
        .collect();
    let won: usize = workers.into_iter().map(|w| w.join().unwrap()).sum();
    let mut db = place.open();
    assert_eq!(won, 15);
    assert_eq!(db.releases().unwrap().len(), 15);
    assert_eq!(db.events(0, 1000).unwrap().len(), 15);
    db.examine().unwrap();
}

/// Connections that end: also in the middle, also while nobody looks.
#[test]
fn lost_connections_are_made_again_and_nothing_happens_twice() {
    let Some(place) = Place::new("") else { return };
    let connector = Direct::new(&place.server);
    let (made, open) = (Arc::clone(&connector.made), Arc::clone(&connector.open));
    let mut db = Postgres::open(Box::new(connector), login(&place.name)).unwrap();
    db.add(&release("1.0-1", &["noarch"], 1), b"", &draft("add"))
        .unwrap();
    assert_eq!(made.load(Ordering::SeqCst), 1);
    let cut = || {
        for stream in open.lock().unwrap().drain(..) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    };
    cut();
    assert_eq!(db.releases().unwrap().len(), 1);
    cut();
    db.log(&draft("later")).unwrap();
    assert_eq!(made.load(Ordering::SeqCst), 3);
    // Ended by the server, as with a restart.
    place
        .sql(&format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{}' AND pid <> pg_backend_pid()",
            place.name
        ))
        .unwrap();
    db.add(&release("2.0-1", &["noarch"], 2), b"", &draft("add"))
        .unwrap();
    assert_eq!(db.releases().unwrap().len(), 2);
    assert_eq!(db.events(0, 10).unwrap().len(), 3);
    // In the middle of a change nobody knows what became of it. It is not repeated.
    let result = db.write(async |db| {
        append(db, &draft("cut")).await?;
        cut();
        append(db, &draft("cut")).await
    });
    assert!(matches!(result, Err(DbError::Away(_))), "{result:?}");
    assert_eq!(db.events(0, 10).unwrap().len(), 3);
    db.examine().unwrap();
}

/// A connection that falls silent is not waited for twice.
#[test]
fn silent_connections_are_left_behind() {
    let Some(place) = Place::new("") else { return };
    let connector = Direct::new(&place.server);
    let (made, stuck) = (Arc::clone(&connector.made), Arc::clone(&connector.stuck));
    let mut db = Postgres::open(Box::new(connector), login(&place.name)).unwrap();
    stuck.store(made.load(Ordering::SeqCst), Ordering::SeqCst);
    assert_eq!(db.releases().unwrap().len(), 0);
    assert_eq!(made.load(Ordering::SeqCst), 2);
}

/// Everything that is read belongs to one moment.
#[test]
fn reading_sees_one_moment() {
    let Some(place) = Place::new("") else { return };
    let mut db = place.open();
    let level = db.read(async |db| {
        let row = one(db, "SHOW transaction_isolation", &[]).await?;
        Ok(row.map(|row| row.get::<_, String>(0)))
    });
    assert_eq!(level.unwrap().as_deref(), Some("repeatable read"));
}

/// A server that accepts connections and then says nothing.
#[test]
fn who_cannot_be_reached_is_away() {
    let Some(place) = Place::new("") else { return };
    #[derive(Debug)]
    struct Nobody;
    impl Connector for Nobody {
        fn connect(&mut self) -> io::Result<UnixStream> {
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }
    #[derive(Debug)]
    struct Closed;
    impl Connector for Closed {
        fn connect(&mut self) -> io::Result<UnixStream> {
            Ok(UnixStream::pair()?.0)
        }
    }
    for connector in [Box::new(Nobody) as Box<dyn Connector>, Box::new(Closed)] {
        let refused = Postgres::open(connector, login(&place.name));
        assert!(matches!(refused, Err(DbError::Away(_))), "{refused:?}");
    }
    // Wrong credentials are something else.
    let mut wrong = login(&place.name);
    wrong.password = Some("wrong".into());
    let refused = Postgres::open(Box::new(Direct::new(&place.server)), wrong);
    assert!(matches!(refused, Err(DbError::Other(_))), "{refused:?}");
    let refused = Postgres::open(Box::new(Direct::new(&place.server)), login("missing"));
    assert!(matches!(refused, Err(DbError::Other(_))), "{refused:?}");
    let text = format!("{:?}", login("x"));
    assert!(!text.contains("test"));
}

#[test]
fn whoever_takes_too_long_gets_no_lock() {
    let Some(place) = Place::new("") else { return };
    let (mut one, mut two) = (place.open(), place.open());
    let started = std::time::Instant::now();
    let result = one.write(async |db| {
        // Another connection, while this one holds the lock.
        let other = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    two.raw("SET LOCAL lock_timeout = '1s'").err();
                    two.log(&draft("second"))
                })
                .join()
                .unwrap()
        });
        assert!(matches!(other, Err(DbError::Busy)), "{other:?}");
        append(db, &draft("first")).await
    });
    result.unwrap();
    assert!(started.elapsed() < Duration::from_secs(40));
    let events = one.events(0, 10).unwrap();
    assert_eq!(events.len(), 1);
    one.log(&draft("third")).unwrap();
}

#[test]
fn a_manipulated_database_is_noticed() {
    for change in [
        "UPDATE nasdepot.event SET subject = 'other' WHERE seq = 2",
        "DELETE FROM nasdepot.event WHERE seq = 2",
        "UPDATE nasdepot.event SET seq = 99 WHERE seq = 3",
        "DELETE FROM nasdepot.release",
        "DELETE FROM nasdepot.waiting",
        "DELETE FROM nasdepot.token",
        "DELETE FROM nasdepot.feed",
        "DELETE FROM nasdepot.identity",
    ] {
        let Some(place) = Place::new("") else { return };
        let mut db = place.open();
        fill(&mut db);
        db.examine().unwrap();
        // Without any rules, like somebody who owns the server.
        place
            .sql(&format!(
                "SET session_replication_role = replica;; {change}"
            ))
            .unwrap();
        assert!(matches!(db.examine(), Err(DbError::Damaged(_))), "{change}");
    }
}

/// The same name, another server, for example after moving or restoring something.
#[test]
fn another_database_under_the_same_name_is_not_taken() {
    let (Some(mine), Some(other)) = (Place::new(""), Place::new("")) else {
        return;
    };
    let mut db = mine.open();
    fill(&mut db);
    let id = db.id().to_owned();
    drop(other.open());
    let connector = || Box::new(Direct::new(&mine.server));
    let mut good = Postgres::later(connector(), login(&mine.name), &id).unwrap();
    assert_eq!(good.dump().unwrap(), db.dump().unwrap());
    let mut wrong = Postgres::later(connector(), login(&other.name), &id).unwrap();
    for _ in 0..2 {
        assert!(matches!(wrong.releases(), Err(DbError::Elsewhere)));
        assert!(matches!(wrong.log(&draft("x")), Err(DbError::Elsewhere)));
    }
    assert_eq!(other.open().dump().unwrap(), Snapshot::default());
    // One that is empty is not begun with either.
    let empty = Place::new("").unwrap();
    let mut wrong = Postgres::later(connector(), login(&empty.name), &id).unwrap();
    assert!(matches!(wrong.releases(), Err(DbError::Elsewhere)));
    assert!(empty.sql("SELECT * FROM nasdepot.about").is_err());
    // Replaced while it is in use.
    mine.sql("UPDATE nasdepot.about SET id = 'other'").unwrap();
    mine.sql(&format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{}' AND pid <> pg_backend_pid()",
        mine.name
    ))
    .unwrap();
    assert!(matches!(good.log(&draft("x")), Err(DbError::Elsewhere)));
    assert!(matches!(good.releases(), Err(DbError::Elsewhere)));
}

#[test]
fn published_steps_are_never_changed() {
    use sha2::{Digest as _, Sha256};
    let published = [
        // 0.8.0
        "e3169df059a942ff0e5ace5c770d4d5408b2071270d648f4eecec15b847b1a0a",
        // 0.10.0
        "91a53bf00caa1a93bb2d1bb07f465a402908b667c1501a5d0bfa2868c10a6980",
    ];
    assert_eq!(STEPS.len(), published.len());
    for (step, expected) in STEPS.iter().zip(published) {
        let digest = Sha256::digest(step.as_bytes());
        let sum: Vec<_> = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(sum.concat(), expected);
    }
}

/// A database as smartspk left it, the program's name before: taken over when it is
/// opened, with its id, and every rule still holds.
#[test]
fn a_database_of_smartspk_is_taken_over() {
    let Some(place) = Place::new("") else { return };
    let mut db = place.open();
    fill(&mut db);
    let (id, before) = (db.id().to_owned(), db.dump().unwrap());
    drop(db);
    // Exactly as 0.9 left it: its schema, its name, one step, its functions.
    let path = "smartspk, pg_catalog, pg_temp";
    place
        .sql(&format!(
            "ALTER SCHEMA nasdepot RENAME TO smartspk;;
             UPDATE smartspk.about SET application = 'smartspk', version = 1;;
             ALTER FUNCTION smartspk.refuse() SET search_path = {path};;
             ALTER FUNCTION smartspk.stays_revoked() SET search_path = {path};;
             ALTER FUNCTION smartspk.stays_removed() SET search_path = {path};;
             ALTER FUNCTION smartspk.needs_attestation() SET search_path = {path}"
        ))
        .unwrap();
    let mut db = place.open();
    assert_eq!(db.id(), id);
    assert_eq!(db.dump().unwrap(), before);
    assert!(place.sql("SELECT 1 FROM smartspk.about").is_err());
    drop(db);
    let mut db = place.open();
    for attempt in [
        "DELETE FROM release",
        "UPDATE event SET detail = 'x'",
        "DELETE FROM token",
    ] {
        assert!(db.raw(attempt).is_err(), "{attempt}");
    }
    assert_eq!(db.dump().unwrap(), before);
    // The functions look in the new schema: what is demanded is still demanded.
    let mut one = release("9.0-1", &["noarch"], 99);
    one.package = "demo".into();
    assert!(matches!(
        db.add(&one, b"", &draft("add")),
        Err(DbError::Unattested)
    ));
    // Somebody else's schema of the old name is left alone.
    let other = Place::new("").unwrap();
    other
        .sql("CREATE SCHEMA smartspk;; CREATE TABLE smartspk.about (application text, version bigint, id text);; INSERT INTO smartspk.about VALUES ('other', 0, 'x')")
        .unwrap();
    drop(other.open());
    other.sql("SELECT 1 FROM smartspk.about").unwrap();
}
