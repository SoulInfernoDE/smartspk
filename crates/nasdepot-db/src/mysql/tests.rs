#![allow(clippy::items_after_statements, clippy::arithmetic_side_effects)]

use super::*;
use crate::Sqlite;
use crate::suite::*;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Where servers for tests are: `host:port`, user `root`, password "test". Without
/// any these tests do nothing, unless they are required.
fn servers() -> Vec<String> {
    let required = std::env::var("NASDEPOT_REQUIRE").unwrap_or_default();
    let mut found = Vec::new();
    for (variable, name) in [
        ("NASDEPOT_TEST_MARIADB", "mariadb"),
        ("NASDEPOT_TEST_MYSQL", "mysql"),
    ] {
        match std::env::var(variable) {
            Ok(place) => found.push(place),
            Err(_) => assert!(
                !required.split(',').any(|what| what == name),
                "there is no {name} server for tests"
            ),
        }
    }
    found
}

const PLAIN: Transport = Transport {
    tls: false,
    socket: false,
};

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
        user: "root".into(),
        password: Some("test".into()),
        database: database.into(),
    }
}

fn command_as(
    place: &str,
    user: &str,
    database: &str,
    sql: &str,
) -> Result<Vec<Vec<String>>, DbError> {
    super::command(place, user, "test", database, sql).map_err(DbError::Other)
}

fn command(place: &str, database: &str, sql: &str) -> Result<Vec<Vec<String>>, DbError> {
    command_as(place, "root", database, sql)
}

/// As the documentation says: with the binary log, accounts without every right
/// may only make triggers if the server allows it.
fn allow_triggers(server: &str) {
    command(
        server,
        "mysql",
        "SET GLOBAL log_bin_trust_function_creators = 1",
    )
    .unwrap();
}

/// A database of its own, which is gone afterwards.
struct Place {
    server: String,
    name: String,
}

static NUMBER: AtomicUsize = AtomicUsize::new(0);

impl Place {
    fn on(server: &str, how: &str) -> Self {
        let number = NUMBER.fetch_add(1, Ordering::SeqCst);
        let name = format!("nasdepot_{}_{number}", std::process::id());
        command(server, "mysql", &format!("CREATE DATABASE {name} {how}")).unwrap();
        Self {
            server: server.to_owned(),
            name,
        }
    }

    fn open(&self) -> Mysql {
        Mysql::open(
            Box::new(Direct::new(&self.server)),
            login(&self.name),
            PLAIN,
        )
        .unwrap()
    }

    fn open_with(&self, steps: &[&str]) -> Result<Mysql, DbError> {
        Mysql::open_with(
            Box::new(Direct::new(&self.server)),
            login(&self.name),
            PLAIN,
            steps,
        )
    }

    fn sql(&self, sql: &str) -> Result<Vec<Vec<String>>, DbError> {
        command(&self.server, &self.name, sql)
    }

    /// Ends every connection to the database, as a restart would.
    fn end_connections(&self) {
        let ids = command(
            &self.server,
            "mysql",
            &format!(
                "SELECT id FROM information_schema.processlist
                 WHERE db = '{}' AND id <> CONNECTION_ID()",
                self.name
            ),
        )
        .unwrap();
        for id in ids {
            let _ = command(&self.server, "mysql", &format!("KILL {}", id[0]));
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let sql = format!("DROP DATABASE IF EXISTS {}", self.name);
        let _ = command(&self.server, "mysql", &sql);
    }
}

/// `release` means something to these servers. In the statements of the suite it
/// is a table, wherever it stands outside of a text.
fn quoted(sql: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        if word == "release" {
            out.push_str("\"release\"");
        } else {
            out.push_str(word);
        }
        word.clear();
    };
    for c in sql.chars() {
        if !inside && (c.is_ascii_alphanumeric() || c == '_') {
            word.push(c);
            continue;
        }
        flush(&mut word, &mut out);
        if c == '\'' {
            inside = !inside;
        }
        out.push(c);
    }
    flush(&mut word, &mut out);
    out
}

impl Raw for Mysql {
    fn raw(&mut self, sql: &str) -> Result<(), DbError> {
        let sql = quoted(sql);
        self.write(|db| db.plain(&sql))
    }

    fn words(&self) -> [&'static str; 2] {
        ["0", "1"]
    }
}

fn fresh(check: fn(&mut dyn Raw)) {
    for server in servers() {
        check(&mut Place::on(&server, "").open());
    }
}

#[test]
fn release_is_a_table_outside_of_texts() {
    assert_eq!(
        quoted("DELETE FROM release WHERE x = 'release' AND release_arch.release = 1"),
        "DELETE FROM \"release\" WHERE x = 'release' AND release_arch.\"release\" = 1"
    );
}

#[test]
fn mysql_passes_the_suite() {
    for server in servers() {
        let place = Place::on(&server, "");
        suite(&mut place.open());
        // Everything is still there after opening it again.
        let mut db = place.open();
        assert_eq!(db.releases().unwrap().len(), 3);
        db.examine().unwrap();
    }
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

/// Neither the character set nor the order of the database count.
#[test]
fn bytes_are_what_counts() {
    fresh(text_is_compared_byte_by_byte);
    for server in servers() {
        let place = Place::on(&server, "CHARACTER SET latin1 COLLATE latin1_german1_ci");
        text_is_compared_byte_by_byte(&mut place.open());
    }
}

#[test]
fn everything_can_be_taken_along() {
    let dir = || tempfile::tempdir().unwrap();
    for server in servers() {
        let place = Place::on(&server, "");
        let (one, two) = (dir(), dir());
        let mut sqlite = Sqlite::open(one.path()).unwrap();
        what_is_loaded_is_the_same(&mut sqlite, &mut place.open());
        let mut back = Sqlite::open(two.path()).unwrap();
        let all = place.open().dump().unwrap();
        back.load(&all).unwrap();
        assert_eq!(back.dump().unwrap(), all);
        let (from, to) = (Place::on(&server, ""), Place::on(&server, ""));
        what_is_loaded_is_the_same(&mut from.open(), &mut to.open());
        let (from, to) = (dir(), Place::on(&server, ""));
        let mut sqlite = Sqlite::open(from.path()).unwrap();
        a_failed_load_changes_nothing(&mut sqlite, &mut to.open());
    }
}

/// Triggers do not see a table that is emptied at once. Whoever may not remove
/// tables may not empty them either, and nasdepot needs neither.
#[test]
fn tables_cannot_be_emptied_without_the_right_to_remove_them() {
    for server in servers() {
        let place = Place::on(&server, "");
        allow_triggers(&server);
        let user = format!("u{}", place.name);
        let name = &place.name;
        command(
            &server,
            "mysql",
            &format!(
                "CREATE USER '{user}'@'%' IDENTIFIED BY 'test';;
                 GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER, REFERENCES,
                    TRIGGER ON {name}.* TO '{user}'@'%'"
            ),
        )
        .unwrap();
        let mut own = login(name);
        own.user.clone_from(&user);
        let opened = Mysql::open(Box::new(Direct::new(&server)), own, PLAIN);
        let mut db = opened.unwrap();
        fill(&mut db);
        for table in [
            "\"release\"",
            "release_arch",
            "event",
            "token",
            "feed",
            "feed_key",
            "source",
            "identity",
            "attestation",
        ] {
            let sql = format!("SET SESSION sql_mode = 'ANSI_QUOTES';; TRUNCATE TABLE {table}");
            assert!(command_as(&server, &user, name, &sql).is_err(), "{table}");
        }
        db.examine().unwrap();
        let _ = command(&server, "mysql", &format!("DROP USER '{user}'@'%'"));
    }
}

#[test]
fn foreign_old_and_newer_databases_are_left_alone() {
    for server in servers() {
        let place = Place::on(&server, "");
        place
            .sql("CREATE TABLE theirs (x INT PRIMARY KEY)")
            .unwrap();
        assert!(matches!(
            place.open_with(schema::STEPS),
            Err(DbError::Foreign)
        ));
        assert_eq!(place.sql("SHOW TABLES").unwrap(), [["theirs"]]);
        let place = Place::on(&server, "");
        place
            .sql(
                "CREATE TABLE about (slot TINYINT PRIMARY KEY, application TEXT, version BIGINT, id TEXT);;
                 INSERT INTO about VALUES (1, 'other', 0, 'x')",
            )
            .unwrap();
        assert!(matches!(
            place.open_with(schema::STEPS),
            Err(DbError::Foreign)
        ));
        let place = Place::on(&server, "");
        drop(place.open());
        place.sql("UPDATE about SET version = 99").unwrap();
        let refused = place.open_with(schema::STEPS);
        assert!(matches!(refused, Err(DbError::Newer { found: 99, .. })));
    }
}

/// Run against servers that are too old, this is all that has to work.
#[test]
fn old_servers_are_refused() {
    for variable in ["NASDEPOT_TEST_OLD_MARIADB", "NASDEPOT_TEST_OLD_MYSQL"] {
        let Ok(server) = std::env::var(variable) else {
            continue;
        };
        let place = Place::on(&server, "");
        let refused = place.open_with(schema::STEPS);
        assert!(matches!(refused, Err(DbError::OldServer(_))), "{refused:?}");
        assert_eq!(place.sql("SHOW TABLES").unwrap(), Vec::<Vec<String>>::new());
    }
}

#[test]
fn old_servers_are_recognised() {
    assert!(
        matches!(product("10.6.18-MariaDB"), Err(DbError::OldServer(v)) if v == "MariaDB 10.6")
    );
    assert!(matches!(
        product("5.5.5-10.6.18-MariaDB-ubu2004"),
        Err(DbError::OldServer(_))
    ));
    assert!(matches!(product("5.5.5-10.11.9-MariaDB"), Ok(true)));
    assert!(matches!(product("11.4.2-MariaDB"), Ok(true)));
    assert!(matches!(product("8.0.40"), Err(DbError::OldServer(v)) if v == "MySQL 8.0"));
    assert!(matches!(product("8.4.3"), Ok(false)));
    assert!(matches!(product("9.7.0"), Ok(false)));
    assert!(matches!(product("26.10.0"), Ok(false)));
    assert!(matches!(product(""), Err(DbError::OldServer(_))));
}

/// Tables cannot be changed in a transaction here. A step that was interrupted is
/// finished the next time, and until then nothing counts as done.
#[test]
fn an_interrupted_step_is_finished_later() {
    for server in servers() {
        let place = Place::on(&server, "");
        let current = schema::STEPS.concat();
        let mut db = place.open_with(&[&current]).unwrap();
        fill(&mut db);
        let before = db.dump().unwrap();
        drop(db);
        let made = "CREATE TABLE IF NOT EXISTS later (x BIGINT NOT NULL PRIMARY KEY)";
        let broken = format!("{made}\n;;\nthis is not SQL");
        assert!(place.open_with(&[&current, &broken]).is_err());
        let mut db = place.open_with(&[&current]).unwrap();
        assert_eq!(db.dump().unwrap(), before);
        drop(db);
        let next = "CREATE TABLE IF NOT EXISTS next (x BIGINT NOT NULL PRIMARY KEY)";
        let mended = format!("{made}\n;;\n{next}");
        let mut db = place.open_with(&[&current, &mended]).unwrap();
        assert_eq!(db.dump().unwrap(), before);
        db.raw("SELECT * FROM later").unwrap();
        db.raw("SELECT * FROM next").unwrap();
        drop(db);
        assert!(matches!(
            place.open_with(&[&current]),
            Err(DbError::Newer { found: 2, known: 1 })
        ));
    }
}

#[test]
fn every_database_is_another_one() {
    for server in servers() {
        let (a, b) = (Place::on(&server, ""), Place::on(&server, ""));
        let id = a.open().id().to_owned();
        assert_eq!(id.len(), 36);
        assert_eq!(a.open().id(), id);
        assert_ne!(b.open().id(), id);
    }
}

/// Whoever comes first wins, and the others learn about it. Nothing is there twice,
/// and no entry of the log is missing.
#[test]
fn changes_at_the_same_time_do_not_get_in_between() {
    for server in servers() {
        let place = Place::on(&server, "");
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
}

/// Connections that end: also in the middle, also while nobody looks.
#[test]
fn lost_connections_are_made_again_and_nothing_happens_twice() {
    for server in servers() {
        let place = Place::on(&server, "");
        let connector = Direct::new(&place.server);
        let (made, open) = (Arc::clone(&connector.made), Arc::clone(&connector.open));
        let mut db = Mysql::open(Box::new(connector), login(&place.name), PLAIN).unwrap();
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
        place.end_connections();
        db.add(&release("2.0-1", &["noarch"], 2), b"", &draft("add"))
            .unwrap();
        assert_eq!(db.releases().unwrap().len(), 2);
        assert_eq!(db.events(0, 10).unwrap().len(), 3);
        // In the middle of a change nobody knows what became of it. It is not repeated.
        let result = db.write(|db| {
            append(db, &draft("cut"))?;
            cut();
            append(db, &draft("cut"))
        });
        assert!(matches!(result, Err(DbError::Away(_))), "{result:?}");
        assert_eq!(db.events(0, 10).unwrap().len(), 3);
        db.examine().unwrap();
    }
}

/// A connection that falls silent is not waited for twice.
#[test]
fn silent_connections_are_left_behind() {
    for server in servers() {
        let place = Place::on(&server, "");
        let connector = Direct::new(&place.server);
        let (made, stuck) = (Arc::clone(&connector.made), Arc::clone(&connector.stuck));
        let mut db = Mysql::open(Box::new(connector), login(&place.name), PLAIN).unwrap();
        stuck.store(made.load(Ordering::SeqCst), Ordering::SeqCst);
        assert_eq!(db.releases().unwrap().len(), 0);
        assert_eq!(made.load(Ordering::SeqCst), 2);
    }
}

/// Everything that is read belongs to one moment, also if something changes meanwhile.
#[test]
fn reading_sees_one_moment() {
    for server in servers() {
        let place = Place::on(&server, "");
        let (mut db, mut other) = (place.open(), place.open());
        let count = |db: &mut Db<'_>| -> Result<i64, DbError> {
            db.one("SELECT COUNT(*) FROM event", &[])?.unwrap().int(0)
        };
        let seen = db
            .read(|db| {
                // Already before the first look.
                other.log(&draft("meanwhile")).unwrap();
                let before = count(db)?;
                other.log(&draft("meanwhile")).unwrap();
                Ok((before, count(db)?))
            })
            .unwrap();
        assert_eq!(seen, (0, 0));
        assert_eq!(db.events(0, 10).unwrap().len(), 2);
        // Reading cannot write.
        let written = db.read(|db| db.plain("INSERT INTO feed (name) VALUES ('x')"));
        assert!(written.is_err());
        assert_eq!(db.feeds().unwrap().len(), 0);
    }
}

/// A server that cannot be reached is away. One that refuses is something else.
#[test]
fn who_cannot_be_reached_is_away() {
    for server in servers() {
        let place = Place::on(&server, "");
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
            let refused = Mysql::open(connector, login(&place.name), PLAIN);
            assert!(matches!(refused, Err(DbError::Away(_))), "{refused:?}");
        }
        let mut wrong = login(&place.name);
        wrong.password = Some("wrong".into());
        let refused = Mysql::open(Box::new(Direct::new(&server)), wrong, PLAIN);
        assert!(matches!(refused, Err(DbError::Other(_))), "{refused:?}");
        let refused = Mysql::open(Box::new(Direct::new(&server)), login("missing"), PLAIN);
        assert!(matches!(refused, Err(DbError::Other(_))), "{refused:?}");
    }
}

/// Whoever waits too long for the lock gets an answer, and nothing happens.
#[test]
fn whoever_takes_too_long_gets_no_lock() {
    for server in servers() {
        let place = Place::on(&server, "");
        let (mut one, mut two) = (place.open(), place.open());
        let started = std::time::Instant::now();
        let result = one.write(|db| {
            let other = std::thread::scope(|scope| {
                scope.spawn(|| two.log(&draft("second"))).join().unwrap()
            });
            assert!(matches!(other, Err(DbError::Busy)), "{other:?}");
            append(db, &draft("first"))
        });
        result.unwrap();
        assert!(started.elapsed() < Duration::from_secs(40));
        assert_eq!(one.events(0, 10).unwrap().len(), 1);
        one.log(&draft("third")).unwrap();
    }
}

#[test]
fn a_manipulated_database_is_noticed() {
    for server in servers() {
        for change in [
            "UPDATE event SET subject = 'other' WHERE seq = 2",
            "DELETE FROM event WHERE seq = 2",
            "UPDATE event SET seq = 99 WHERE seq = 3",
            "SET foreign_key_checks = 0;; DELETE FROM `release`",
            "SET foreign_key_checks = 0;; DELETE FROM waiting",
            "SET foreign_key_checks = 0;; DELETE FROM token",
            "SET foreign_key_checks = 0;; DELETE FROM feed",
            "SET foreign_key_checks = 0;; DELETE FROM identity",
            // Only a requirement still names it.
            "SET foreign_key_checks = 0;; DELETE FROM attestation;; DELETE FROM identity",
        ] {
            let place = Place::on(&server, "");
            let mut db = place.open();
            fill(&mut db);
            db.examine().unwrap();
            // Without any rules, like somebody who owns the server.
            let triggers = place
                .sql("SELECT trigger_name FROM information_schema.triggers WHERE trigger_schema = DATABASE()")
                .unwrap();
            for trigger in triggers {
                place.sql(&format!("DROP TRIGGER {}", trigger[0])).unwrap();
            }
            place.sql(change).unwrap();
            assert!(matches!(db.examine(), Err(DbError::Damaged(_))), "{change}");
            // Whatever failed, the next look works.
            db.releases().unwrap();
        }
    }
}

/// The same name, another server, for example after moving or restoring something.
#[test]
fn another_database_under_the_same_name_is_not_taken() {
    for server in servers() {
        let (mine, other) = (Place::on(&server, ""), Place::on(&server, ""));
        let mut db = mine.open();
        fill(&mut db);
        let id = db.id().to_owned();
        drop(other.open());
        let connector = || Box::new(Direct::new(&mine.server));
        let mut good = Mysql::later(connector(), login(&mine.name), PLAIN, &id).unwrap();
        assert_eq!(good.dump().unwrap(), db.dump().unwrap());
        let mut wrong = Mysql::later(connector(), login(&other.name), PLAIN, &id).unwrap();
        for _ in 0..2 {
            assert!(matches!(wrong.releases(), Err(DbError::Elsewhere)));
            assert!(matches!(wrong.log(&draft("x")), Err(DbError::Elsewhere)));
        }
        assert_eq!(other.open().dump().unwrap(), Snapshot::default());
        // One that is empty is not begun with either.
        let empty = Place::on(&server, "");
        let mut wrong = Mysql::later(connector(), login(&empty.name), PLAIN, &id).unwrap();
        assert!(matches!(wrong.releases(), Err(DbError::Elsewhere)));
        assert_eq!(empty.sql("SHOW TABLES").unwrap(), Vec::<Vec<String>>::new());
        // Replaced while it is in use.
        mine.sql("UPDATE about SET id = 'other'").unwrap();
        mine.end_connections();
        assert!(matches!(good.log(&draft("x")), Err(DbError::Elsewhere)));
        assert!(matches!(good.releases(), Err(DbError::Elsewhere)));
    }
}

/// Ways of logging in that the servers offer by default, also the first time.
#[test]
fn passwords_are_accepted_as_the_server_wants_them() {
    for server in servers() {
        let place = Place::on(&server, "");
        let name = &place.name;
        let plugins = command(
            &server,
            "mysql",
            "SELECT plugin_name FROM information_schema.plugins
             WHERE plugin_type = 'AUTHENTICATION' AND plugin_status = 'ACTIVE'",
        )
        .unwrap();
        let active: Vec<&str> = plugins.iter().map(|row| row[0].as_str()).collect();
        let version = command(&server, "mysql", "SELECT VERSION()").unwrap();
        let maria = version[0][0].contains("MariaDB");
        allow_triggers(&server);
        let mut tried = 0;
        for plugin in ["mysql_native_password", "caching_sha2_password"] {
            if !active.contains(&plugin) {
                continue;
            }
            let user = format!("{}{tried}", place.name);
            let user = user.get(user.len().saturating_sub(30)..).unwrap();
            command(
                &server,
                "mysql",
                &if maria {
                    format!(
                        "CREATE USER '{user}'@'%' IDENTIFIED VIA {plugin} USING PASSWORD('test');;
                         GRANT ALL ON {name}.* TO '{user}'@'%'"
                    )
                } else {
                    format!(
                        "CREATE USER '{user}'@'%' IDENTIFIED WITH {plugin} BY 'test';;
                         GRANT ALL ON {name}.* TO '{user}'@'%'"
                    )
                },
            )
            .unwrap();
            let mut own = login(name);
            own.user = user.to_owned();
            // The first time the server does not know the password yet.
            for _ in 0..2 {
                let opened = Mysql::open(Box::new(Direct::new(&server)), own.clone(), PLAIN);
                assert!(opened.is_ok(), "{plugin}: {opened:?}");
            }
            let mut wrong = own.clone();
            wrong.password = Some("nope".into());
            let refused = Mysql::open(Box::new(Direct::new(&server)), wrong, PLAIN);
            assert!(matches!(refused, Err(DbError::Other(_))), "{plugin}");
            let _ = command(&server, "mysql", &format!("DROP USER '{user}'@'%'"));
            tried += 1;
        }
        assert!(tried > 0, "{active:?}");
    }
}

#[test]
fn published_steps_are_never_changed() {
    use sha2::{Digest as _, Sha256};
    let published = [
        // 0.9.0
        "1851c83e42821015d618bcdd570c43f87ac69d323b8b8d592cc9793a1da2412b",
    ];
    assert_eq!(schema::STEPS.len(), published.len());
    for (step, expected) in schema::STEPS.iter().zip(published) {
        let digest = Sha256::digest(step.as_bytes());
        let sum: Vec<_> = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(sum.concat(), expected);
    }
}

/// Values that do not fit the statement are not sent, and the connection stays good.
#[test]
fn parameters_have_to_fit() {
    for server in servers() {
        let stream = TcpStream::connect(&server).unwrap();
        let mut wire = Wire::open(stream, "root", "test", "mysql", PLAIN).unwrap();
        for given in [vec![], vec![Value::Int(1)], vec![Value::Int(1); 3]] {
            let refused = wire.execute("SELECT CONCAT(?, ?)", &given);
            assert!(matches!(refused, Err(WireError::Protocol(_))), "{given:?}");
            assert!(wire.usable());
        }
        let both = [Value::Bytes(b"a".to_vec()), Value::Bytes(b"b".to_vec())];
        let answer = wire.execute("SELECT CONCAT(?, ?)", &both).unwrap();
        assert_eq!(answer.rows, [[Value::Bytes(b"ab".to_vec())]]);
        // Every statement is given back, or the server runs out of them some day.
        for _ in 0..20 {
            wire.execute("SELECT ?", &[Value::Int(1)]).unwrap();
        }
        let closed = wire
            .query("SHOW SESSION STATUS LIKE 'Com_stmt_close'")
            .unwrap();
        let closed = Row(closed.rows[0].clone()).int(1).unwrap();
        assert!(closed >= 21, "{closed}");
    }
}

/// What the server sets for every account that logs in counts for nothing: neither
/// rules that are switched off nor other ways of writing.
#[test]
fn surroundings_do_not_count() {
    for server in servers() {
        let place = Place::on(&server, "");
        allow_triggers(&server);
        let user = format!("s{}", place.name);
        let name = &place.name;
        command(
            &server,
            "mysql",
            &format!(
                "CREATE USER '{user}'@'%' IDENTIFIED BY 'test';;
                 GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER, REFERENCES,
                    TRIGGER ON {name}.* TO '{user}'@'%';;
                 SET GLOBAL init_connect = \"SET SESSION foreign_key_checks = 0, unique_checks = 0,
                    autocommit = 0, sql_mode = '', group_concat_max_len = 4,
                    innodb_lock_wait_timeout = 1\""
            ),
        )
        .unwrap();
        let mut own = login(name);
        own.user.clone_from(&user);
        let open = || Mysql::open(Box::new(Direct::new(&server)), own.clone(), PLAIN).unwrap();
        let mut db = open();
        nothing_is_changed_directly(&mut db);
        let mut other = open();
        assert_eq!(db.dump().unwrap(), other.dump().unwrap());
        // The same as for somebody the server sets nothing for.
        assert_eq!(db.dump().unwrap(), place.open().dump().unwrap());
        // Somebody else holds a row for a moment. It is waited for, not given up.
        let stream = TcpStream::connect(&server).unwrap();
        let mut holder = Wire::open(stream, "root", "test", name, PLAIN).unwrap();
        holder.query("START TRANSACTION").unwrap();
        holder
            .query("SELECT * FROM token WHERE name = 'open' FOR UPDATE")
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(3));
            holder.query("COMMIT").unwrap();
        });
        db.revoke_token("open", &draft("token-revoke")).unwrap();
        release.join().unwrap();
        // Held for longer than nasdepot waits: busy, and nothing happened.
        let stream = TcpStream::connect(&server).unwrap();
        let mut holder = Wire::open(stream, "root", "test", name, PLAIN).unwrap();
        holder.query("START TRANSACTION").unwrap();
        holder
            .query("SELECT * FROM token WHERE name = 'gone' FOR UPDATE")
            .unwrap();
        let events = db.events(0, 1000).unwrap().len();
        let waited = db.revoke_token("gone", &draft("token-revoke"));
        assert!(matches!(waited, Err(DbError::Busy)), "{waited:?}");
        holder.query("ROLLBACK").unwrap();
        assert_eq!(db.events(0, 1000).unwrap().len(), events);
        drop((db, other));
        // Everything that was written stays, also the version of the tables.
        let version = place.sql("SELECT version FROM about").unwrap();
        assert_eq!(version, [["1"]]);
        let _ = command(
            &server,
            "mysql",
            &format!("SET GLOBAL init_connect = '';; DROP USER '{user}'@'%'"),
        );
    }
}

/// A database as smartspk left it, the program's name before: taken over when it is
/// opened, with its id.
#[test]
fn a_database_of_smartspk_is_taken_over() {
    for server in servers() {
        let place = Place::on(&server, "");
        let mut db = place.open();
        fill(&mut db);
        let (id, before) = (db.id().to_owned(), db.dump().unwrap());
        drop(db);
        place
            .sql("UPDATE about SET application = 'smartspk'")
            .unwrap();
        let mut db = place.open();
        assert_eq!(db.id(), id);
        assert_eq!(db.dump().unwrap(), before);
        assert_eq!(
            place.sql("SELECT application FROM about").unwrap(),
            [["nasdepot"]]
        );
        place.sql("UPDATE about SET application = 'other'").unwrap();
        assert!(matches!(
            place.open_with(schema::STEPS),
            Err(DbError::Foreign)
        ));
    }
}
