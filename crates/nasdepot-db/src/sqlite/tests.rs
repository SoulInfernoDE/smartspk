use super::*;
use crate::suite::*;

#[test]
fn sources_cannot_be_changed_even_directly() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    let add = draft("source-add");
    db.add_source(&source("demo"), &token("source-demo", 1), &add)
        .unwrap();
    db.remove_source("demo", "source-demo", &draft("source-remove"))
        .unwrap();
    for attempt in [
        "DELETE FROM source",
        "UPDATE source SET removed = 0",
        "UPDATE source SET base = 'https://evil.example.com'",
        "UPDATE source SET repository = 'evil/demo'",
        "UPDATE source SET networks = '0.0.0.0/0'",
        "INSERT INTO source VALUES ('x', 'svn', 'https://x', 'a/b', '', 'skip', 1, '', 0)",
        "INSERT INTO source VALUES ('x', 'gitea', 'http://x', 'a/b', '', 'skip', 1, '', 0)",
        "INSERT INTO source VALUES ('x', 'gitea', 'https://x', 'a/b', '', 'x', 1, '', 0)",
        "INSERT INTO imported VALUES (1, 'unknown', 'a', 'a', 'a', 0)",
    ] {
        assert!(db.db.execute_batch(attempt).is_err(), "{attempt}");
    }
    db.examine().unwrap();
}

#[test]
fn feeds_and_keys_cannot_be_changed_even_directly() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    db.add_feed("team", &draft("feed-create")).unwrap();
    db.add_key(&key("team", "nas", 1), &draft("key-create"))
        .unwrap();
    db.revoke_key("team", "nas", &draft("key-revoke")).unwrap();
    db.add(&release("1.0-1", &["noarch"], 1), b"", &draft("add"))
        .unwrap();
    for attempt in [
        "DELETE FROM feed",
        "DELETE FROM feed_key",
        "UPDATE feed_key SET revoked = 0",
        "UPDATE feed_key SET networks = ''",
        "UPDATE feed_key SET hash = replace(hash, '0', '2')",
        "UPDATE feed_key SET expires = 1",
        "INSERT INTO feed_package VALUES ('unknown', 'demo')",
        "INSERT INTO feed_key VALUES (9, 'unknown', 'x', printf('%064d', 9), '', 1, 2, 0)",
        "UPDATE release SET channel = 'nightly'",
        "UPDATE release SET origin = 'upload'",
        "INSERT INTO download VALUES (1, 'a', '1', 'x', '7.2', 'stolen', 1)",
        "INSERT INTO download VALUES (1, 'a', '1', 'x', '7.2', 'install', 0)",
    ] {
        assert!(db.db.execute_batch(attempt).is_err(), "{attempt}");
    }
    db.examine().unwrap();
}

#[test]
fn tokens_and_the_quarantine_cannot_be_changed_even_directly() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    db.add_token(&token("open", 2), &draft("token-create"))
        .unwrap();
    db.revoke_token("open", &draft("token-revoke")).unwrap();
    let held = waiting("1.0-1", &["noarch"], 1);
    db.hold(&held, b"", &draft("upload")).unwrap();
    for attempt in [
        "UPDATE token SET revoked = 0",
        "UPDATE token SET rights = 'release'",
        "UPDATE token SET packages = '*'",
        "UPDATE token SET networks = ''",
        "UPDATE token SET hash = replace(hash, '0', '1')",
        "UPDATE token SET expires = expires + 1",
        "DELETE FROM token",
        "INSERT INTO token VALUES (9, 'x', 'short', 'upload', 'a', '', 1, 2, 0)",
        "UPDATE waiting SET package = 'other'",
        "UPDATE waiting SET sha256 = replace(sha256, '0', '2')",
        "UPDATE waiting SET record = x'00'",
        "UPDATE waiting SET token = 'other'",
        "UPDATE waiting SET channel = 'stable'",
        "UPDATE waiting_arch SET arch = 'x86_64'",
        "INSERT INTO waiting_arch VALUES (99, 'demo', '3', 'noarch')",
    ] {
        assert!(db.db.execute_batch(attempt).is_err(), "{attempt}");
    }
    db.examine().unwrap();
}

#[test]
fn sqlite_passes_the_suite() {
    let dir = tempfile::tempdir().unwrap();
    suite(&mut Sqlite::open(dir.path()).unwrap());
    // Everything is still there after opening it again.
    let mut db = Sqlite::open(dir.path()).unwrap();
    assert_eq!(db.releases().unwrap().len(), 3);
    db.examine().unwrap();
}

#[test]
fn releases_and_the_log_cannot_be_changed_even_directly() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    db.add(&release("1.0-1", &["noarch"], 1), b"", &draft("add"))
        .unwrap();
    // The same version under another number, and one without architectures.
    let same =
        "INSERT INTO release VALUES (2, 'demo', '1.0-1', ?1, 0, 0, 0, x'', 'stable', '', '')";
    db.db.execute(same, ["b".repeat(64)]).unwrap();
    for attempt in [
        "UPDATE release SET sha256 = replace(sha256, '0', '1')",
        "UPDATE release SET version = '2.0-1'",
        "UPDATE release SET record = x'00'",
        "DELETE FROM release_arch",
        "DELETE FROM release",
        "DELETE FROM release WHERE id = 2",
        "INSERT INTO release_arch VALUES (2, 'demo', '1.0-1', 'noarch')",
        "UPDATE release_arch SET arch = 'x86_64'",
        "INSERT INTO release_arch VALUES (99, 'demo', '3', 'noarch')",
        "INSERT INTO release_arch VALUES (1, 'other', '1.0-1', 'noarch')",
        "UPDATE event SET detail = 'x'",
        "DELETE FROM event",
        "INSERT INTO release_arch VALUES (1, 'demo', '1.0-1', 'noarch')",
        "UPDATE release SET withdrawn = 2",
        "UPDATE release SET withdrawn = 'x'",
        "PRAGMA writable_schema = ON; UPDATE sqlite_schema SET sql = ''",
    ] {
        assert!(db.db.execute_batch(attempt).is_err(), "{attempt}");
    }
    db.examine().unwrap();
}

#[test]
fn the_connection_is_hardened() {
    let dir = tempfile::tempdir().unwrap();
    let db = Sqlite::open(dir.path()).unwrap();
    let on = |what| db.db.db_config(what).unwrap();
    assert!(on(DbConfig::SQLITE_DBCONFIG_DEFENSIVE));
    assert!(on(DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY));
    assert!(!on(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA));
    // EXTRA: also the disappearance of the journal is written through.
    assert_eq!(db.pragma("synchronous").unwrap(), 3);
    let mode: String = db
        .db
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    assert!(rusqlite::version_number() >= MIN_SQLITE);
    let no_code = db
        .db
        .query_row("SELECT load_extension('x')", [], |_| Ok(()));
    assert!(no_code.is_err());
}

#[test]
fn old_libraries_are_refused() {
    assert!(matches!(
        check_library(3_051_002),
        Err(DbError::OldLibrary(_))
    ));
    assert!(check_library(MIN_SQLITE).is_ok());
}

#[test]
fn files_of_other_programs_and_newer_versions_are_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE theirs (x)")
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(Sqlite::open(dir.path()), Err(DbError::Foreign)));
    assert_eq!(std::fs::read(&path).unwrap(), before);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    drop(Sqlite::open(dir.path()).unwrap());
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 99)
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(matches!(
        Sqlite::open(dir.path()),
        Err(DbError::Newer { found: 99, .. })
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(FILE), "this is text, not a database").unwrap();
    assert!(matches!(Sqlite::open(dir.path()), Err(DbError::Damaged(_))));
}

#[test]
fn damage_is_noticed_at_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    let mut db = Sqlite::open(dir.path()).unwrap();
    let many: Vec<_> = (0..200).map(|i| seen(&format!("file {i}"), i)).collect();
    db.remember(&many, &[]).unwrap();
    drop(db);
    let whole = std::fs::read(&path).unwrap();
    let mut noticed = 0;
    let pages = whole.len() / 4096;
    for page in 1..pages {
        let mut broken = whole.clone();
        // The header of a page: its kind and the number of its cells.
        for byte in &mut broken[page * 4096..page * 4096 + 8] {
            *byte = 0xff;
        }
        std::fs::write(&path, &broken).unwrap();
        noticed += usize::from(matches!(Sqlite::open(dir.path()), Err(DbError::Damaged(_))));
    }
    assert_eq!(noticed, pages - 1);
    std::fs::write(&path, &whole[..whole.len() / 2]).unwrap();
    assert!(matches!(Sqlite::open(dir.path()), Err(DbError::Damaged(_))));
}

#[test]
fn a_manipulated_log_is_noticed() {
    for change in [
        "UPDATE event SET subject = 'other' WHERE seq = 2",
        "UPDATE event SET time = time + 1 WHERE seq = 2",
        "DELETE FROM event WHERE seq = 2",
        "DELETE FROM event WHERE seq = 1",
        "UPDATE event SET seq = 9 WHERE seq = 3",
        "UPDATE event SET subject = subject || detail, detail = '' WHERE seq = 2",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Sqlite::open(dir.path()).unwrap();
        for action in ["add", "yank", "unyank"] {
            let mut draft = draft(action);
            draft.detail = "x".into();
            db.log(&draft).unwrap();
        }
        db.examine().unwrap();
        db.db
            .execute_batch("DROP TRIGGER event_stays; DROP TRIGGER event_is_fixed")
            .unwrap();
        db.db.execute_batch(change).unwrap();
        assert!(matches!(db.examine(), Err(DbError::Damaged(_))), "{change}");
    }
}

#[test]
fn reading_leaves_the_disk_alone() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    db.remember(&[seen("a", 1)], &[]).unwrap();
    drop(db);
    let state = || {
        let files: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|f| f.unwrap())
            .map(|f| (f.file_name(), f.metadata().unwrap().modified().unwrap()))
            .collect();
        (
            files,
            std::fs::metadata(dir.path()).unwrap().modified().unwrap(),
        )
    };
    let before = state();
    let mut db = Sqlite::open(dir.path()).unwrap();
    db.seen(b"a").unwrap();
    db.releases().unwrap();
    db.remember(&[], &[]).unwrap();
    db.events(0, 10).unwrap();
    assert_eq!(state(), before);
    drop(db);
    assert_eq!(state(), before);
}

const SECOND: &str = "CREATE TABLE later (x INTEGER NOT NULL) STRICT; INSERT INTO later VALUES (1)";
const THIRD: &str = "ALTER TABLE later ADD COLUMN y INTEGER NOT NULL DEFAULT 2";

#[test]
fn every_earlier_schema_is_brought_up_to_date() {
    let current = STEPS.concat();
    let all = [current.as_str(), SECOND, THIRD];
    for start in 1..=all.len() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Sqlite::open_with(dir.path(), &all[..start]).unwrap();
        db.add(&release("1.0-1", &["noarch"], 1), b"", &draft("add"))
            .unwrap();
        drop(db);
        let mut db = Sqlite::open_with(dir.path(), &all).unwrap();
        assert_eq!(db.releases().unwrap().len(), 1);
        let y: i64 = db
            .db
            .query_row("SELECT y FROM later", [], |r| r.get(0))
            .unwrap();
        assert_eq!(y, 2);
        // The copy made before is complete and has the old schema.
        let copy = dir.path().join(format!("{FILE}.before-3"));
        assert_eq!(copy.exists(), start < 3);
        if start < 3 {
            let copy = Connection::open(copy).unwrap();
            let version: i64 = copy
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .unwrap();
            assert_eq!(usize::try_from(version).unwrap(), start);
            let count: i64 = copy
                .query_row("SELECT count(*) FROM release", [], |r| r.get(0))
                .unwrap();
            assert_eq!(count, 1);
        }
    }
}

#[test]
fn a_failed_migration_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let current = STEPS.concat();
    let first = || Sqlite::open_with(dir.path(), &[&current]);
    let mut db = first().unwrap();
    db.add(&release("1.0-1", &["noarch"], 1), b"", &draft("add"))
        .unwrap();
    drop(db);
    let broken = [current.as_str(), SECOND, "this is not SQL"];
    assert!(Sqlite::open_with(dir.path(), &broken).is_err());
    let mut db = first().unwrap();
    assert_eq!(db.releases().unwrap().len(), 1);
    assert_eq!(db.pragma("user_version").unwrap(), 1);
    let left: i64 = db
        .db
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name = 'later'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
    drop(db);
    // Without a copy there is no migration. A folder in the way prevents it.
    std::fs::remove_file(dir.path().join(format!("{FILE}.before-3"))).unwrap();
    std::fs::create_dir(dir.path().join(format!("{FILE}.before-2.part"))).unwrap();
    let refused = Sqlite::open_with(dir.path(), &[&current, SECOND]);
    assert!(matches!(refused, Err(DbError::Copy(_))));
    assert!(first().is_ok());
}

/// Somebody changes an entry and calculates its hash again. The next entry
/// gives them away.
#[test]
fn a_recalculated_entry_is_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    for action in ["add", "yank", "unyank"] {
        db.log(&draft(action)).unwrap();
    }
    let events = db.events(0, 10).unwrap();
    let mut forged = draft("yank");
    forged.subject = "other 9-9".into();
    let hash = crate::hash_of(&events[0].hash, 2, &forged);
    db.db.execute_batch("DROP TRIGGER event_is_fixed").unwrap();
    db.db
        .execute(
            "UPDATE event SET subject = ?1, hash = ?2 WHERE seq = 2",
            (&forged.subject, &hash),
        )
        .unwrap();
    assert!(matches!(db.examine(), Err(DbError::Damaged(_))));
}

/// Kills a process that writes all the time, again and again.
#[test]
fn a_killed_process_leaves_a_sound_database() {
    let exe = std::env::current_exe().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut grown = 0;
    for round in 0..12u64 {
        let mut child = std::process::Command::new(&exe)
            .args([
                "--exact",
                "sqlite::tests::writes_until_killed",
                "--ignored",
                "--nocapture",
            ])
            .env("NASDEPOT_DB_TEST", dir.path())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(60 + round * 17));
        child.kill().unwrap();
        child.wait().unwrap();
        let mut db = Sqlite::open(dir.path()).unwrap();
        db.examine().unwrap();
        // Releases and their log entries exist together or not at all.
        let releases = db.releases().unwrap().len();
        assert_eq!(db.events(0, usize::MAX).unwrap().len(), releases);
        grown = releases;
    }
    assert!(grown > 0);
}

#[test]
#[ignore = "started by a_killed_process_leaves_a_sound_database"]
fn writes_until_killed() {
    let Some(folder) = std::env::var_os("NASDEPOT_DB_TEST") else {
        return;
    };
    let mut db = Sqlite::open(Path::new(&folder)).unwrap();
    let start = db.releases().unwrap().len();
    for number in start..=usize::MAX {
        let mut one = release(&format!("1.0-{number}"), &["noarch", "x86_64"], 0);
        one.sha256 = format!("{number:064x}");
        db.add(&one, &[7; 5000], &draft("add")).unwrap();
    }
}

/// What version 0.2 wrote becomes what this version expects.
#[test]
fn every_published_schema_leads_to_the_current_one() {
    let schema = |dir: &Path| -> Vec<String> {
        let db = Connection::open(dir.join(FILE)).unwrap();
        let mut query = db
            .prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")
            .unwrap();
        let rows = query.query_map([], |row| row.get(0)).unwrap();
        rows.map(Result::unwrap).collect()
    };
    let new = tempfile::tempdir().unwrap();
    drop(Sqlite::open(new.path()).unwrap());
    for start in 1..=STEPS.len() {
        let old = tempfile::tempdir().unwrap();
        let mut db = Sqlite::open_with(old.path(), &STEPS[..start]).unwrap();
        db.db
            .execute_batch(
                "INSERT INTO release (id, package, version, sha256, size, withdrawn, added, record)
                 VALUES (1, 'demo', '1.0-1', printf('%064d', 1), 1, 0, 0, x'00');
                 INSERT INTO release_arch VALUES (1, 'demo', '1.0-1', 'noarch')",
            )
            .unwrap();
        db.log(&draft("add")).unwrap();
        drop(db);
        let mut db = Sqlite::open(old.path()).unwrap();
        assert_eq!(db.releases().unwrap().len(), 1);
        db.examine().unwrap();
        drop(db);
        assert_eq!(schema(old.path()), schema(new.path()), "{start}");
    }
}

/// A step that was published once is never changed: databases out there were
/// made with it. A new step gets its line here when it is published.
#[test]
fn published_steps_are_never_changed() {
    use sha2::{Digest as _, Sha256};
    let published = [
        // 0.2.0
        "8bf0e0d16b9381e19b941390279a64761444673ef0d670d4353711214ecc20ca",
        // 0.3.0
        "f32b34a6c56b583f1b04033fabca48870b9d7ed2bd702156070a9ec25c276a88",
        // 0.4.0
        "965e1d1d0b5e3464d51229a10f06ad528f7c2e35089fc95f5fa44c8fb0d493f2",
        // 0.5.0
        "1927b94ef95a6f6ac740ce14491df16359f6e87c5312115f8ce1b3f346a73692",
        // 0.6.0
        "e7bba61021db1064694d7fca963d8f7d09b45a1338cf17a2638629e1dab196de",
        // 0.7.0
        "3cab4743e4d7e1e2fcfb25a018c83fd6b359d6f565a39bc00689f01537df52b2",
        // 0.8.0
        "2eb32fa183e36a0823185269154c6a50c225cfe3b3423ccab1715b7699ed31f7",
    ];
    assert_eq!(STEPS.len(), published.len());
    for (step, expected) in STEPS.iter().zip(published) {
        let digest = Sha256::digest(step.as_bytes());
        let sum: Vec<_> = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let sum = sum.concat();
        assert_eq!(sum, expected);
    }
}

impl Raw for Sqlite {
    fn raw(&mut self, sql: &str) -> Result<(), DbError> {
        Ok(self.db.execute_batch(sql)?)
    }

    fn words(&self) -> [&'static str; 2] {
        ["0", "1"]
    }
}

/// Every check of the suite gets a database of its own.
fn fresh(check: fn(&mut dyn Raw)) {
    let dir = tempfile::tempdir().unwrap();
    check(&mut Sqlite::open(dir.path()).unwrap());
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
fn bytes_are_what_counts() {
    fresh(text_is_compared_byte_by_byte);
}

#[test]
fn failures_leave_nothing() {
    let dir = tempfile::tempdir().unwrap();
    a_failed_change_leaves_nothing(&mut Sqlite::open(dir.path()).unwrap());
}

#[test]
fn paths_are_sorted() {
    let dir = tempfile::tempdir().unwrap();
    paths_come_in_order(&mut Sqlite::open(dir.path()).unwrap());
}

/// Revoking, withdrawing or moving again is no error.
#[test]
fn again_is_no_error() {
    let dir = tempfile::tempdir().unwrap();
    what_is_done_already_is_found(&mut Sqlite::open(dir.path()).unwrap());
}

#[test]
fn nothing_is_lost_at_the_end() {
    fresh(nothing_is_cut_off);
}

#[test]
fn everything_can_be_taken_along() {
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut from = Sqlite::open(a.path()).unwrap();
    let mut to = Sqlite::open(b.path()).unwrap();
    what_is_loaded_is_the_same(&mut from, &mut to);
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut from = Sqlite::open(a.path()).unwrap();
    let mut to = Sqlite::open(b.path()).unwrap();
    a_failed_load_changes_nothing(&mut from, &mut to);
}
