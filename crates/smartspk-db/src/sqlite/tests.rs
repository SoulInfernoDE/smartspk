use super::*;

fn draft(action: &str) -> Draft {
    Draft {
        time: 1_800_000_000,
        actor: "uid 1000".into(),
        action: action.into(),
        subject: "demo 1.0-1".into(),
        detail: String::new(),
    }
}

fn release(version: &str, archs: &[&str], number: u8) -> Release {
    Release {
        package: "demo".into(),
        version: version.into(),
        archs: archs.iter().map(|a| (*a).to_owned()).collect(),
        sha256: format!("{number:02x}").repeat(32),
        size: 10,
        withdrawn: false,
        added: 1_800_000_000,
    }
}

fn seen(path: &str, size: u64) -> Seen {
    Seen {
        path: path.into(),
        stamp: Stamp {
            size,
            modified: -1,
            changed: i64::MAX,
            device: u64::MAX,
            inode: 7,
        },
        rules: "1".into(),
        record: vec![0, 255],
    }
}

/// What every database has to do. Other products will run the same suite.
fn suite(db: &mut dyn Database) {
    db.remember(&[seen("a", u64::MAX), seen("b", 2)], &[])
        .unwrap();
    assert_eq!(db.seen(b"a").unwrap(), Some(seen("a", u64::MAX)));
    db.remember(&[seen("b", 3)], &[b"a".to_vec()]).unwrap();
    assert_eq!(db.seen(b"a").unwrap(), None);
    assert_eq!(db.seen_paths().unwrap(), [b"b".to_vec()]);
    assert_eq!(db.seen(b"b").unwrap().unwrap().stamp.size, 3);

    let first = release("1.0-1", &["aarch64", "x86_64"], 1);
    db.add(&first, b"one", &draft("add")).unwrap();
    assert_eq!(db.releases().unwrap(), std::slice::from_ref(&first));
    assert_eq!(db.record(&first.sha256).unwrap().unwrap(), b"one");
    assert_eq!(db.record("unknown").unwrap(), None);
    // The same version again, even if only one architecture is the same.
    let again = release("1.0-1", &["i686", "x86_64"], 2);
    let refused = db.add(&again, b"two", &draft("add"));
    assert!(matches!(refused, Err(DbError::Taken { arch }) if arch == "x86_64"));
    // Nothing of the refused attempt is left, also not in the log.
    assert_eq!(db.releases().unwrap().len(), 1);
    assert_eq!(db.events(0, 10).unwrap().len(), 1);
    db.add(&release("1.0-1", &["i686"], 2), b"", &draft("add"))
        .unwrap();
    db.set_withdrawn(&first.sha256, true, &draft("yank"))
        .unwrap();
    assert!(db.releases().unwrap()[0].withdrawn);
    // Withdrawing does not make the version available again.
    let refused = db.add(&release("1.0-1", &["x86_64"], 3), b"", &draft("add"));
    assert!(matches!(refused, Err(DbError::Taken { .. })));
    let missing = db.set_withdrawn("unknown", true, &draft("yank"));
    assert!(matches!(missing, Err(DbError::Missing)));

    db.log(&draft("backup")).unwrap();
    let events = db.events(0, 100).unwrap();
    let actions: Vec<_> = events.iter().map(|e| e.draft.action.as_str()).collect();
    assert_eq!(actions, ["add", "add", "yank", "backup"]);
    assert_eq!(db.events(2, 1).unwrap()[0].seq, 3);
    db.examine().unwrap();
}

#[test]
fn sqlite_passes_the_suite() {
    let dir = tempfile::tempdir().unwrap();
    suite(&mut Sqlite::open(dir.path()).unwrap());
    // Everything is still there after opening it again.
    let mut db = Sqlite::open(dir.path()).unwrap();
    assert_eq!(db.releases().unwrap().len(), 2);
    db.examine().unwrap();
}

#[test]
fn releases_and_the_log_cannot_be_changed_even_directly() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    db.add(&release("1.0-1", &["noarch"], 1), b"", &draft("add"))
        .unwrap();
    // The same version under another number, and one without architectures.
    let same = "INSERT INTO release VALUES (2, 'demo', '1.0-1', ?1, 0, 0, 0, x'')";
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
    let all = [STEPS[0], SECOND, THIRD];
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
    let mut db = Sqlite::open(dir.path()).unwrap();
    db.add(&release("1.0-1", &["noarch"], 1), b"", &draft("add"))
        .unwrap();
    drop(db);
    let broken = [STEPS[0], SECOND, "this is not SQL"];
    assert!(Sqlite::open_with(dir.path(), &broken).is_err());
    let mut db = Sqlite::open(dir.path()).unwrap();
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
    let refused = Sqlite::open_with(dir.path(), &[STEPS[0], SECOND]);
    assert!(matches!(refused, Err(DbError::Copy(_))));
    assert!(Sqlite::open(dir.path()).is_ok());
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
            .env("SMARTSPK_DB_TEST", dir.path())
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
    let Some(folder) = std::env::var_os("SMARTSPK_DB_TEST") else {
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
