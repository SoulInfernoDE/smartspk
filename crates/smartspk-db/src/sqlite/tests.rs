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
        reason: String::new(),
        channel: Channel::Stable,
        origin: "local".into(),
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
    db.set_withdrawn(&first.sha256, true, "broken", &draft("yank"))
        .unwrap();
    assert!(db.releases().unwrap()[0].withdrawn);
    assert_eq!(db.releases().unwrap()[0].reason, "broken");
    // Withdrawing does not make the version available again.
    let refused = db.add(&release("1.0-1", &["x86_64"], 3), b"", &draft("add"));
    assert!(matches!(refused, Err(DbError::Taken { .. })));
    let missing = db.set_withdrawn("unknown", true, "", &draft("yank"));
    assert!(matches!(missing, Err(DbError::Missing)));

    suite_of_tokens(db);
    suite_of_waiting(db);
    suite_of_feeds(db);
    suite_of_sources(db);
    suite_of_downloads(db);
    db.log(&draft("backup")).unwrap();
    let events = db.events(0, 100).unwrap();
    let actions: Vec<_> = events.iter().map(|e| e.draft.action.as_str()).collect();
    let expected = "add add yank token-create token-create token-revoke \
                    upload upload release reject upload \
                    move feed-create feed-create feed-change feed-change key-create key-create \
                    key-create key-revoke source-add source-remove source-forget backup";
    assert_eq!(actions.join(" "), expected);
    assert_eq!(db.events(2, 1).unwrap()[0].seq, 3);
    db.examine().unwrap();
}

fn token(name: &str, number: u8) -> Token {
    Token {
        name: name.into(),
        hash: format!("{number:02x}").repeat(32),
        rights: vec!["upload".into(), "yank".into()],
        packages: vec!["demo".into(), "other".into()],
        networks: vec!["192.0.2.0/24".into()],
        created: 1_800_000_000,
        expires: 1_800_000_001,
        revoked: false,
    }
}

fn suite_of_tokens(db: &mut dyn Database) {
    let ci = token("ci", 1);
    db.add_token(&ci, &draft("token-create")).unwrap();
    let open = Token {
        networks: Vec::new(),
        ..token("open", 2)
    };
    db.add_token(&open, &draft("token-create")).unwrap();
    assert_eq!(db.tokens().unwrap(), [ci.clone(), open.clone()]);
    assert_eq!(db.token(&ci.hash).unwrap(), Some(ci.clone()));
    assert_eq!(db.token("unknown").unwrap(), None);
    let again = db.add_token(&token("ci", 3), &draft("token-create"));
    assert!(matches!(again, Err(DbError::NameTaken)));
    db.revoke_token("ci", &draft("token-revoke")).unwrap();
    assert!(db.token(&ci.hash).unwrap().unwrap().revoked);
    assert!(!db.token(&open.hash).unwrap().unwrap().revoked);
    // A name is never free again, so the log stays unambiguous.
    let again = db.add_token(&token("ci", 3), &draft("token-create"));
    assert!(matches!(again, Err(DbError::NameTaken)));
    let missing = db.revoke_token("unknown", &draft("token-revoke"));
    assert!(matches!(missing, Err(DbError::Missing)));
}

fn waiting(version: &str, archs: &[&str], number: u8) -> Waiting {
    let release = release(version, archs, number);
    Waiting {
        package: release.package,
        version: release.version,
        archs: release.archs,
        sha256: release.sha256,
        size: release.size,
        uploaded: 1_800_000_000,
        token: "open".into(),
        channel: Channel::Beta,
    }
}

fn suite_of_waiting(db: &mut dyn Database) {
    let held = waiting("2.0-1", &["aarch64", "x86_64"], 20);
    db.hold(&held, b"held", &draft("upload")).unwrap();
    assert_eq!(db.waiting().unwrap(), std::slice::from_ref(&held));
    // Neither beside another waiting one nor beside a release.
    for (version, number) in [("2.0-1", 21), ("1.0-1", 22)] {
        let other = waiting(version, &["i686", "x86_64"], number);
        let refused = db.hold(&other, b"", &draft("upload"));
        assert!(matches!(refused, Err(DbError::Taken { arch }) if !arch.is_empty()));
    }
    let unwanted = waiting("2.0-1", &["i686"], 23);
    db.hold(&unwanted, b"", &draft("upload")).unwrap();
    // Waiting is not offered.
    assert_eq!(db.releases().unwrap().len(), 2);
    assert_eq!(db.record(&held.sha256).unwrap(), None);
    db.promote(
        &held.sha256,
        Channel::Canary,
        "source",
        1_900_000_000,
        &draft("release"),
    )
    .unwrap();
    let last = db.releases().unwrap().pop().unwrap();
    assert_eq!(last.sha256, held.sha256);
    assert_eq!((last.archs, last.withdrawn), (held.archs, false));
    assert_eq!(last.added, 1_900_000_000);
    assert_eq!(last.channel, Channel::Canary);
    assert_eq!(last.origin, "source");
    assert_eq!(db.record(&held.sha256).unwrap().unwrap(), b"held");
    db.discard(&unwanted.sha256, &draft("reject")).unwrap();
    assert_eq!(db.waiting().unwrap(), []);
    for missing in [&unwanted.sha256, &last.sha256] {
        let promoted = db.promote(missing, Channel::Stable, "upload", 0, &draft("release"));
        assert!(matches!(promoted, Err(DbError::Missing)));
        let discarded = db.discard(missing, &draft("reject"));
        assert!(matches!(discarded, Err(DbError::Missing)));
    }
    // What was thrown away was never offered, so its version is free.
    db.hold(&waiting("2.0-1", &["i686"], 24), b"", &draft("upload"))
        .unwrap();
}

fn key(feed: &str, name: &str, number: u8) -> Key {
    Key {
        feed: feed.into(),
        name: name.into(),
        hash: format!("{number:02x}").repeat(32),
        networks: vec!["192.0.2.0/24".into()],
        created: 1_800_000_000,
        expires: None,
        revoked: false,
    }
}

fn suite_of_feeds(db: &mut dyn Database) {
    let first = db.releases().unwrap()[0].sha256.clone();
    db.set_channel(&first, Channel::Beta, &draft("move"))
        .unwrap();
    assert_eq!(db.releases().unwrap()[0].channel, Channel::Beta);
    let missing = db.set_channel("unknown", Channel::Beta, &draft("move"));
    assert!(matches!(missing, Err(DbError::Missing)));

    db.add_feed("team", &draft("feed-create")).unwrap();
    db.add_feed("family", &draft("feed-create")).unwrap();
    let again = db.add_feed("team", &draft("feed-create"));
    assert!(matches!(again, Err(DbError::NameTaken)));
    let names = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    let change = draft("feed-change");
    db.change_feed("team", &names(&["demo", "b", "demo"]), &[], &change)
        .unwrap();
    db.change_feed("team", &names(&["a"]), &names(&["b", "unknown"]), &change)
        .unwrap();
    let missing = db.change_feed("unknown", &names(&["a"]), &[], &change);
    assert!(matches!(missing, Err(DbError::Missing)));
    let feeds = db.feeds().unwrap();
    assert_eq!(feeds.len(), 2);
    assert_eq!(
        (feeds[0].name.as_str(), feeds[0].packages.len()),
        ("family", 0)
    );
    assert_eq!(feeds[1].packages, names(&["a", "demo"]));

    let nas = key("team", "nas", 40);
    let until = Key {
        expires: Some(1_800_000_001),
        networks: Vec::new(),
        ..key("team", "until", 41)
    };
    db.add_key(&nas, &draft("key-create")).unwrap();
    db.add_key(&until, &draft("key-create")).unwrap();
    // The same name in another feed is another key.
    let other = key("family", "nas", 42);
    db.add_key(&other, &draft("key-create")).unwrap();
    assert_eq!(db.keys().unwrap(), [nas.clone(), until, other]);
    let again = db.add_key(&key("team", "nas", 43), &draft("key-create"));
    assert!(matches!(again, Err(DbError::NameTaken)));
    assert!(
        db.add_key(&key("unknown", "nas", 44), &draft("key-create"))
            .is_err()
    );
    db.revoke_key("team", "nas", &draft("key-revoke")).unwrap();
    let revoked: Vec<_> = db.keys().unwrap().iter().map(|k| k.revoked).collect();
    assert_eq!(revoked, [true, false, false]);
    let missing = db.revoke_key("family", "until", &draft("key-revoke"));
    assert!(matches!(missing, Err(DbError::Missing)));
}

fn suite_of_downloads(db: &mut dyn Database) {
    let one = |day: i64, package: &str, count: u64| Download {
        day,
        package: package.into(),
        version: "1.0-1".into(),
        platform: "geminilake".into(),
        dsm: "7.2".into(),
        kind: "install".into(),
        count,
    };
    db.count_downloads(&[one(10, "a", 1), one(11, "b", 2)], 0)
        .unwrap();
    db.count_downloads(&[one(11, "b", 3), one(11, "a", 1)], 0)
        .unwrap();
    let all = db.downloads(0).unwrap();
    assert_eq!(all, [one(10, "a", 1), one(11, "a", 1), one(11, "b", 5)]);
    assert_eq!(db.downloads(11).unwrap().len(), 2);
    // Old numbers disappear, and only then something is written.
    db.count_downloads(&[], 100).unwrap();
    assert_eq!(db.downloads(0).unwrap().len(), 3);
    db.count_downloads(&[one(12, "a", u64::MAX)], 11).unwrap();
    let all = db.downloads(0).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].day, 11);
    db.count_downloads(&[one(12, "a", u64::MAX)], 11).unwrap();
    assert!(db.downloads(12).unwrap()[0].count >= 1_000_000_000_000);
}

fn source(name: &str) -> Source {
    Source {
        name: name.into(),
        kind: "forgejo".into(),
        base: "https://git.example.com/api/v1".into(),
        repository: "team/demo".into(),
        pattern: "*.spk".into(),
        prereleases: "beta".into(),
        newest: 3,
        networks: vec!["192.0.2.0/24".into()],
        removed: false,
    }
}

fn suite_of_sources(db: &mut dyn Database) {
    let add = draft("source-add");
    let demo = source("demo");
    db.add_source(&demo, &token("source-demo", 50), &add)
        .unwrap();
    assert_eq!(db.sources().unwrap(), std::slice::from_ref(&demo));
    // Neither its name nor that of its token may have been there before, and
    // then nothing is left of the attempt.
    let again = db.add_source(&demo, &token("source-x", 51), &add);
    assert!(matches!(again, Err(DbError::NameTaken)));
    let again = db.add_source(&source("other"), &token("source-demo", 52), &add);
    assert!(matches!(again, Err(DbError::NameTaken)));
    assert_eq!(db.sources().unwrap().len(), 1);
    assert_eq!(db.token(&"33".repeat(32)).unwrap(), None);
    let one = |asset: &str| Imported {
        source: "demo".into(),
        asset: asset.into(),
        name: "a.spk".into(),
        outcome: "waits".into(),
        time: 7,
    };
    db.remember_import(&one("1 5")).unwrap();
    db.remember_import(&one("2 5")).unwrap();
    let again = db.remember_import(&one("1 5"));
    assert!(matches!(again, Err(DbError::NameTaken)));
    assert_eq!(db.imported("demo").unwrap(), [one("1 5"), one("2 5")]);
    assert_eq!(db.imported("unknown").unwrap(), []);
    db.remove_source("demo", "source-demo", &draft("source-remove"))
        .unwrap();
    assert!(db.sources().unwrap()[0].removed);
    assert!(db.token(&"32".repeat(32)).unwrap().unwrap().revoked);
    for missing in ["demo", "unknown"] {
        let gone = db.remove_source(missing, "source-demo", &draft("source-remove"));
        assert!(matches!(gone, Err(DbError::Missing)));
    }
    db.forget_imports("demo", &draft("source-forget")).unwrap();
    assert_eq!(db.imported("demo").unwrap(), []);
}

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

/// A release that came between must not be replaced, and then nothing happens.
#[test]
fn promoting_respects_what_was_released_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    db.add_token(&token("open", 2), &draft("token-create"))
        .unwrap();
    let held = waiting("1.0-1", &["noarch"], 1);
    db.hold(&held, b"", &draft("upload")).unwrap();
    db.add(&release("1.0-1", &["noarch"], 2), b"", &draft("add"))
        .unwrap();
    let refused = db.promote(
        &held.sha256,
        Channel::Stable,
        "upload",
        0,
        &draft("release"),
    );
    assert!(matches!(refused, Err(DbError::Taken { .. })));
    assert_eq!(db.waiting().unwrap(), [held]);
    assert_eq!(db.releases().unwrap().len(), 1);
    assert_eq!(db.events(0, 10).unwrap().len(), 3);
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
    ];
    assert_eq!(STEPS.len(), published.len());
    for (step, expected) in STEPS.iter().zip(published) {
        let digest = Sha256::digest(step.as_bytes());
        let sum: Vec<_> = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let sum = sum.concat();
        assert_eq!(sum, expected);
    }
}

fn identity(name: &str) -> Identity {
    Identity {
        name: name.into(),
        kind: "github".into(),
        issuer: "https://token.actions.githubusercontent.com".into(),
        repository: "someone/demo".into(),
        repository_id: "12".into(),
        owner_id: "34".into(),
        workflow: ".github/workflows/release.yml".into(),
        reference: "refs/tags/v*".into(),
        environment: "release".into(),
        self_hosted: true,
        public: true,
        networks: vec!["192.0.2.0/24".into()],
        removed: false,
    }
}

fn token_of(name: &str, number: u8) -> Token {
    Token {
        name: format!("identity-{name}"),
        hash: format!("{number:02x}").repeat(32),
        rights: vec!["upload".into()],
        packages: vec!["demo".into()],
        networks: Vec::new(),
        created: 1,
        expires: i64::MAX,
        revoked: false,
    }
}

fn attestation(sha256: &str, identity: &str) -> Attestation {
    Attestation {
        sha256: sha256.into(),
        identity: identity.into(),
        repository: "https://github.com/someone/demo".into(),
        commit: "abc".into(),
        reference: "refs/tags/v1".into(),
        run: "https://github.com/someone/demo/actions/runs/1".into(),
        bundle: "{}".into(),
        time: 1_800_000_000,
    }
}

#[test]
fn identities_stay_what_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    let one = identity("ci");
    db.add_identity(&one, &token_of("ci", 1), &draft("identity-add"))
        .unwrap();
    assert_eq!(db.identities().unwrap(), std::slice::from_ref(&one));
    let plain = Identity {
        name: "other".into(),
        self_hosted: false,
        public: false,
        environment: String::new(),
        networks: Vec::new(),
        ..one.clone()
    };
    db.add_identity(&plain, &token_of("other", 2), &draft("identity-add"))
        .unwrap();
    assert_eq!(db.identities().unwrap()[1], plain);
    let again = db.add_identity(&one, &token_of("x", 3), &draft("identity-add"));
    assert!(matches!(again, Err(DbError::NameTaken)));
    assert_eq!(db.tokens().unwrap().len(), 2);
    db.remove_identity("ci", "identity-ci", &draft("identity-remove"))
        .unwrap();
    assert!(db.identities().unwrap()[0].removed);
    assert!(db.tokens().unwrap()[0].revoked && !db.tokens().unwrap()[1].revoked);
    let twice = db.remove_identity("ci", "identity-ci", &draft("identity-remove"));
    assert!(matches!(twice, Err(DbError::Missing)));
    for change in [
        "UPDATE identity SET removed = 0",
        "UPDATE identity SET repository_id = '99'",
        "UPDATE identity SET owner_id = '99'",
        "UPDATE identity SET workflow = 'x'",
        "UPDATE identity SET reference = 'refs/heads/x'",
        "UPDATE identity SET issuer = 'https://x'",
        "UPDATE identity SET environment = ''",
        "UPDATE identity SET self_hosted = 1",
        "DELETE FROM identity",
    ] {
        assert!(db.db.execute(change, []).is_err(), "{change}");
    }
}

/// Whichever way a release comes into being, and whatever code asks for it.
#[test]
fn what_is_demanded_cannot_be_avoided() {
    let dir = tempfile::tempdir().unwrap();
    let mut db = Sqlite::open(dir.path()).unwrap();
    for (name, number) in [("ci", 1), ("other", 2)] {
        db.add_identity(&identity(name), &token_of(name, number), &draft("a"))
            .unwrap();
    }
    let missing = db.demand("demo", Some("none"), &draft("demand"));
    assert!(matches!(missing, Err(DbError::Missing)));
    db.demand("DEMO", Some("ci"), &draft("demand")).unwrap();
    assert_eq!(db.demands().unwrap(), [("DEMO".into(), "ci".into())]);
    let good = release("1.0-1", &["noarch"], 1);
    let refused = db.add(&good, b"x", &draft("add"));
    assert!(matches!(refused, Err(DbError::Unattested)), "{refused:?}");
    // For another file, or by somebody else.
    let (mine, others) = (good.sha256.clone(), "ff".repeat(32));
    for (sha, name) in [(&others, "ci"), (&mine, "other")] {
        db.attest(&attestation(sha, name), &draft("attest"))
            .unwrap();
        let refused = db.add(&good, b"x", &draft("add"));
        assert!(matches!(refused, Err(DbError::Unattested)));
    }
    let waiting = Waiting {
        package: "demo".into(),
        version: "2.0-1".into(),
        archs: vec!["noarch".into()],
        sha256: "ee".repeat(32),
        size: 1,
        uploaded: 1,
        token: "identity-ci".into(),
        channel: Channel::Stable,
    };
    db.hold(&waiting, b"x", &draft("upload")).unwrap();
    let promote = |db: &mut Sqlite| {
        db.promote(
            &waiting.sha256,
            Channel::Stable,
            "upload",
            1,
            &draft("approve"),
        )
    };
    assert!(matches!(promote(&mut db), Err(DbError::Unattested)));
    assert_eq!(db.waiting().unwrap().len(), 1);
    // Now they are there.
    let events = db.events(0, 100).unwrap().len();
    for sha in [&mine, &waiting.sha256] {
        db.attest(&attestation(sha, "ci"), &draft("attest"))
            .unwrap();
        db.attest(&attestation(sha, "ci"), &draft("attest"))
            .unwrap();
    }
    assert_eq!(db.events(0, 100).unwrap().len(), events + 2);
    let known = db.attestations(Some(&mine)).unwrap();
    assert_eq!(known.len(), 2);
    assert_eq!(
        known[1],
        Attestation {
            bundle: String::new(),
            ..attestation(&mine, "ci")
        }
    );
    assert_eq!(db.attestations(None).unwrap().len(), 4);
    assert_eq!(db.bundle(&mine, "ci").unwrap().as_deref(), Some("{}"));
    assert_eq!(db.bundle(&mine, "none").unwrap(), None);
    db.add(&good, b"x", &draft("add")).unwrap();
    promote(&mut db).unwrap();
    // An identity that was given up vouches for nothing any more.
    let late = release("3.0-1", &["noarch"], 3);
    db.attest(&attestation(&late.sha256, "ci"), &draft("attest"))
        .unwrap();
    db.remove_identity("ci", "identity-ci", &draft("identity-remove"))
        .unwrap();
    let refused = db.add(&late, b"x", &draft("add"));
    assert!(matches!(refused, Err(DbError::Unattested)));
    let gone = db.demand("demo", Some("ci"), &draft("demand"));
    assert!(matches!(gone, Err(DbError::Missing)));
    assert_eq!(db.demands().unwrap().len(), 1);
    db.demand("demo", None, &draft("demand")).unwrap();
    let nothing = db.demand("demo", None, &draft("demand"));
    assert!(matches!(nothing, Err(DbError::Missing)));
    db.add(&late, b"x", &draft("add")).unwrap();
    for change in [
        "UPDATE attestation SET sha256 = 'x'",
        "UPDATE attestation SET identity = 'other'",
        "DELETE FROM attestation",
    ] {
        assert!(db.db.execute(change, []).is_err(), "{change}");
    }
}
