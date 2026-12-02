//! What every database has to do, also against somebody who talks to it directly.
#![allow(clippy::panic, clippy::arithmetic_side_effects)]

use crate::*;

/// A database somebody can talk to directly, which nobody should.
pub(crate) trait Raw: Database {
    fn raw(&mut self, sql: &str) -> Result<(), DbError>;
    /// How the product writes "no" and "yes".
    fn words(&self) -> [&'static str; 2];
}

pub(crate) fn draft(action: &str) -> Draft {
    Draft {
        time: 1_800_000_000,
        actor: "uid 1000".into(),
        action: action.into(),
        subject: "demo 1.0-1".into(),
        detail: String::new(),
    }
}

pub(crate) fn release(version: &str, archs: &[&str], number: u8) -> Release {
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

pub(crate) fn seen(path: &str, size: u64) -> Seen {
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
pub(crate) fn suite(db: &mut dyn Database) {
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

pub(crate) fn token(name: &str, number: u8) -> Token {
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

pub(crate) fn suite_of_tokens(db: &mut dyn Database) {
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

pub(crate) fn waiting(version: &str, archs: &[&str], number: u8) -> Waiting {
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

pub(crate) fn suite_of_waiting(db: &mut dyn Database) {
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

pub(crate) fn key(feed: &str, name: &str, number: u8) -> Key {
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

pub(crate) fn suite_of_feeds(db: &mut dyn Database) {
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

pub(crate) fn suite_of_downloads(db: &mut dyn Database) {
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

pub(crate) fn source(name: &str) -> Source {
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

pub(crate) fn suite_of_sources(db: &mut dyn Database) {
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

pub(crate) fn identity(name: &str) -> Identity {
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

pub(crate) fn token_of(name: &str, number: u8) -> Token {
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

pub(crate) fn attestation(sha256: &str, identity: &str) -> Attestation {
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

pub(crate) fn identities_stay_what_they_are(db: &mut dyn Raw) {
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
        assert!(db.raw(change).is_err(), "{change}");
    }
}

/// Whichever way a release comes into being, and whatever code asks for it.
pub(crate) fn what_is_demanded_cannot_be_avoided(db: &mut dyn Raw) {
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
    let promote = |db: &mut dyn Raw| {
        db.promote(
            &waiting.sha256,
            Channel::Stable,
            "upload",
            1,
            &draft("approve"),
        )
    };
    assert!(matches!(promote(db), Err(DbError::Unattested)));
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
    promote(db).unwrap();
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
        assert!(db.raw(change).is_err(), "{change}");
    }
}

/// A release that came between must not be replaced, and then nothing happens.
pub(crate) fn promoting_respects_what_was_released_meanwhile(db: &mut dyn Raw) {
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

/// One of everything.
pub(crate) fn fill(db: &mut dyn Database) {
    db.add_token(&token("open", 2), &draft("token-create"))
        .unwrap();
    db.add_token(&token("gone", 3), &draft("token-create"))
        .unwrap();
    db.revoke_token("gone", &draft("token-revoke")).unwrap();
    db.add(
        &release("1.0-1", &["aarch64", "x86_64"], 1),
        &[0, 255, 39, 92],
        &draft("add"),
    )
    .unwrap();
    db.set_withdrawn(
        &release("1.0-1", &[], 1).sha256,
        true,
        "because",
        &draft("yank"),
    )
    .unwrap();
    let mut odd = release("2.0-1", &["noarch"], 4);
    odd.package = "Größe'; DROP TABLE release; --\\".into();
    odd.reason = "ß\u{1F600}\t\"".into();
    odd.channel = Channel::Canary;
    odd.size = u64::MAX >> 1;
    db.add(&odd, b"", &draft("add")).unwrap();
    db.hold(&waiting("3.0-1", &["noarch"], 5), b"held", &draft("upload"))
        .unwrap();
    db.add_feed("team", &draft("feed-create")).unwrap();
    db.add_feed("empty", &draft("feed-create")).unwrap();
    let packages = ["b".to_owned(), "a".to_owned()];
    db.change_feed("team", &packages, &[], &draft("feed-change"))
        .unwrap();
    db.add_key(&key("team", "nas", 6), &draft("key-create"))
        .unwrap();
    let until = Key {
        expires: Some(1_800_000_001),
        ..key("team", "until", 7)
    };
    db.add_key(&until, &draft("key-create")).unwrap();
    db.revoke_key("team", "nas", &draft("key-revoke")).unwrap();
    db.add_source(
        &source("demo"),
        &token("source-demo", 8),
        &draft("source-add"),
    )
    .unwrap();
    db.remember_import(&Imported {
        source: "demo".into(),
        asset: "1 5".into(),
        name: "a.spk".into(),
        outcome: "waits".into(),
        time: 7,
    })
    .unwrap();
    db.remove_source("demo", "source-demo", &draft("source-remove"))
        .unwrap();
    for (name, number) in [("ci", 9), ("old", 10)] {
        db.add_identity(&identity(name), &token_of(name, number), &draft("i"))
            .unwrap();
    }
    db.remove_identity("old", "identity-old", &draft("i"))
        .unwrap();
    db.attest(&attestation(&"dd".repeat(32), "ci"), &draft("attest"))
        .unwrap();
    // After a release of this package that has none.
    db.demand("DEMO", Some("ci"), &draft("demand")).unwrap();
    db.count_downloads(
        &[Download {
            day: 11,
            package: "demo".into(),
            version: "1.0-1".into(),
            platform: "geminilake".into(),
            dsm: "7.2".into(),
            kind: "install".into(),
            count: 3,
        }],
        0,
    )
    .unwrap();
}

/// Whoever talks to the database directly cannot change what has happened either.
pub(crate) fn nothing_is_changed_directly(db: &mut dyn Raw) {
    fill(db);
    let [no, yes] = db.words();
    // Rows that nothing else refers to, so that only the rules protect them.
    db.add_source(
        &source("alone"),
        &token("source-alone", 30),
        &draft("source-add"),
    )
    .unwrap();
    db.raw(&format!(
        "INSERT INTO release (package, version, sha256, size, withdrawn, added, record, channel, reason, origin)
         VALUES ('alone', '1', '{}', 1, {no}, 1, {nothing}, 'stable', '', 'local')",
        "e".repeat(64),
        // Bytes, written as each of them understands them.
        nothing = if no == "0" { "X''" } else { "''::bytea" },
    ))
    .unwrap();
    let before = db.dump().unwrap();
    let attempts = [
        // Releases and the log.
        "UPDATE release SET sha256 = replace(sha256, '0', '1')",
        "UPDATE release SET version = '9.0-1'",
        "UPDATE release SET package = 'other'",
        "UPDATE release SET size = 1",
        "UPDATE release SET added = 1",
        "UPDATE release SET origin = 'upload'",
        "UPDATE release SET channel = 'nightly'",
        "UPDATE release SET withdrawn = 7",
        "DELETE FROM release",
        "DELETE FROM release WHERE version = '2.0-1'",
        "DELETE FROM release_arch",
        "DELETE FROM release WHERE id NOT IN (SELECT release FROM release_arch)",
        "UPDATE release_arch SET arch = arch || '-x'",
        "UPDATE release_arch SET arch = 'i686'",
        "INSERT INTO release_arch VALUES (99, 'demo', '3', 'noarch')",
        "INSERT INTO release_arch VALUES (1, 'other', '1.0-1', 'noarch')",
        "INSERT INTO release_arch VALUES (2, 'demo', '1.0-1', 'x86_64')",
        "INSERT INTO release_arch SELECT release, package, version, 'x86_64' FROM release_arch",
        "UPDATE event SET detail = 'x'",
        "UPDATE event SET seq = seq + 100",
        "DELETE FROM event",
        "INSERT INTO event VALUES (1, 1, 'a', 'b', 'c', 'd', 'short')",
        // Tokens and the quarantine.
        "UPDATE token SET revoked = {no}",
        "UPDATE token SET rights = 'release'",
        "UPDATE token SET packages = '*'",
        "UPDATE token SET networks = ''",
        "UPDATE token SET name = 'other' WHERE name = 'open'",
        "UPDATE token SET hash = replace(hash, '0', '1')",
        "UPDATE token SET expires = expires + 1",
        "DELETE FROM token",
        "DELETE FROM token WHERE name NOT IN (SELECT token FROM waiting)",
        "INSERT INTO token (name, hash, rights, packages, networks, created, expires, revoked)
         VALUES ('x', 'short', 'upload', 'a', '', 1, 2, {no})",
        "INSERT INTO token (name, hash, rights, packages, networks, created, expires, revoked)
         VALUES ('x', '{sha}', 'upload', 'a', '', 5, 1, {no})",
        "INSERT INTO feed_key (feed, name, hash, networks, created, expires, revoked)
         VALUES ('team', 'x', '{sha}', '', 5, 1, {no})",
        "UPDATE waiting SET package = 'other'",
        "UPDATE waiting SET sha256 = replace(sha256, '0', '2')",
        "UPDATE waiting SET token = 'gone'",
        "UPDATE waiting SET channel = 'stable'",
        "UPDATE waiting_arch SET arch = 'x86_64'",
        "INSERT INTO waiting_arch VALUES (99, 'demo', '3', 'noarch')",
        // Feeds and keys.
        "DELETE FROM feed",
        "UPDATE feed SET name = 'other' WHERE name = 'empty'",
        "DELETE FROM feed_key",
        "UPDATE feed_key SET revoked = {no}",
        "UPDATE feed_key SET networks = ''",
        "UPDATE feed_key SET hash = replace(hash, '0', '2')",
        "UPDATE feed_key SET expires = 1900000000",
        "UPDATE feed_key SET feed = 'empty'",
        "INSERT INTO feed_package VALUES ('unknown', 'demo')",
        "INSERT INTO feed_key (feed, name, hash, networks, created, expires, revoked)
         VALUES ('unknown', 'x', '{sha}', '', 1, 2, {no})",
        "INSERT INTO feed_key (feed, name, hash, networks, created, expires, revoked)
         VALUES ('team', 'x', 'short', '', 1, 2, {no})",
        // Sources.
        "DELETE FROM source",
        "DELETE FROM source WHERE name NOT IN (SELECT source FROM imported)",
        "UPDATE source SET removed = {no}",
        "UPDATE source SET base = 'https://evil.example.com'",
        "UPDATE source SET repository = 'evil/demo'",
        "UPDATE source SET networks = '0.0.0.0/0'",
        "INSERT INTO source VALUES ('x', 'svn', 'https://x', 'a/b', '', 'skip', 1, '', {no})",
        "INSERT INTO source VALUES ('x', 'gitea', 'http://x', 'a/b', '', 'skip', 1, '', {no})",
        "INSERT INTO source VALUES ('x', 'gitea', 'https://x', 'a/b', '', 'x', 1, '', {no})",
        "INSERT INTO source VALUES ('x', 'gitea', 'https://x', 'a/b', '', 'skip', 0, '', {no})",
        "INSERT INTO imported (source, asset, name, outcome, time)
         VALUES ('unknown', 'a', 'a', 'a', 0)",
        // Identities and attestations.
        "DELETE FROM identity",
        "UPDATE identity SET removed = {no}",
        "UPDATE identity SET repository_id = '99'",
        "UPDATE identity SET owner_id = '99'",
        "UPDATE identity SET workflow = 'x'",
        "UPDATE identity SET reference = 'refs/heads/x'",
        "UPDATE identity SET issuer = 'https://x'",
        "UPDATE identity SET environment = ''",
        "UPDATE identity SET self_hosted = {no}",
        "UPDATE identity SET public = {no}",
        "INSERT INTO demand VALUES ('demo', 'ci')",
        "INSERT INTO demand VALUES ('x', 'unknown')",
        "UPDATE attestation SET sha256 = replace(sha256, 'd', 'e')",
        "UPDATE attestation SET identity = 'old'",
        "UPDATE attestation SET bundle = 'x'",
        "DELETE FROM attestation",
        "INSERT INTO attestation (sha256, identity, repository, commit_id, reference, run, bundle, time)
         VALUES ('{sha}', 'unknown', '', '', '', '', 'x', 1)",
        "INSERT INTO release (package, version, sha256, size, withdrawn, added, record, channel, reason, origin)
         VALUES ('dEmO', '9', '{sha}', 1, {no}, 1, '', 'stable', '', 'local')",
        "INSERT INTO release (package, version, sha256, size, withdrawn, added, record, channel, reason, origin)
         VALUES ('free', '9', '{sha}', 1, {no}, 1, '', 'stable', '', 'elsewhere')",
        "INSERT INTO release (package, version, sha256, size, withdrawn, added, record, channel, reason, origin)
         VALUES ('free', '9', 'short', 1, {no}, 1, '', 'stable', '', 'local')",
        "INSERT INTO release (package, version, sha256, size, withdrawn, added, record, channel, reason, origin)
         VALUES ('free', '9', '{sha}', -1, {no}, 1, '', 'stable', '', 'local')",
        // Numbers.
        "INSERT INTO download VALUES (1, 'a', '1', 'x', '7.2', 'stolen', 1)",
        "INSERT INTO download VALUES (1, 'a', '1', 'x', '7.2', 'install', 0)",
    ];
    let sha = "f".repeat(64);
    for attempt in attempts {
        let sql = attempt
            .replace("{no}", no)
            .replace("{yes}", yes)
            .replace("{sha}", &sha);
        assert!(db.raw(&sql).is_err(), "{sql}");
        assert_eq!(db.dump().unwrap(), before, "{sql}");
    }
    db.examine().unwrap();
}

/// Everything arrives, in the same order, and nothing else.
pub(crate) fn what_is_loaded_is_the_same(from: &mut dyn Database, to: &mut dyn Database) {
    fill(from);
    let all = from.dump().unwrap();
    for part in [
        all.tokens.len(),
        all.identities.len(),
        all.attestations.len(),
        all.releases.len(),
        all.waiting.len(),
        all.feeds.len(),
        all.keys.len(),
        all.sources.len(),
        all.imported.len(),
        all.demands.len(),
        all.downloads.len(),
        all.events.len(),
    ] {
        assert!(part > 0);
    }
    assert_eq!(all.releases[0].1, [0, 255, 39, 92]);
    assert_eq!(all.attestations[0].bundle, "{}");
    to.load(&all).unwrap();
    assert_eq!(to.dump().unwrap(), all);
    to.examine().unwrap();
    // Only into something empty, and then nothing happens.
    assert!(matches!(to.load(&all), Err(DbError::NotEmpty)));
    assert_eq!(to.dump().unwrap(), all);
    // What happens afterwards fits what was there before.
    to.log(&draft("moved")).unwrap();
    to.examine().unwrap();
    assert_eq!(to.events(0, 1000).unwrap().len(), all.events.len() + 1);
    // What has to be attested still has to be.
    let refused = to.add(&release("5.0-1", &["noarch"], 77), b"", &draft("add"));
    assert!(matches!(refused, Err(DbError::Unattested)));
}

/// A load that fails in the middle leaves nothing behind.
pub(crate) fn a_failed_load_changes_nothing(from: &mut dyn Database, to: &mut dyn Database) {
    fill(from);
    let mut all = from.dump().unwrap();
    all.events.push(all.events[0].clone());
    assert!(to.load(&all).is_err());
    assert_eq!(to.dump().unwrap(), Snapshot::default());
}

/// Names are compared byte by byte, and sorted like that, whatever language the
/// server speaks.
pub(crate) fn text_is_compared_byte_by_byte(db: &mut dyn Raw) {
    let names = ["B", "a", "ä", "b", "A", "a b", "ss", "ß", "a\u{308}", "Z"];
    for name in names {
        db.add_feed(name, &draft("feed-create")).unwrap();
    }
    let mut expected: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    expected.sort();
    let found: Vec<String> = db.feeds().unwrap().into_iter().map(|f| f.name).collect();
    assert_eq!(found, expected);
    let packages: Vec<String> = expected.clone();
    db.change_feed("a", &packages, &[], &draft("feed-change"))
        .unwrap();
    let feeds = db.feeds().unwrap();
    let a = feeds.iter().find(|feed| feed.name == "a").unwrap();
    assert_eq!(a.packages, expected);
    // Versions differ by every byte, also by those nobody sees.
    for (number, version) in ["1.0-1", "1.0-1 ", "1.0-1\u{200b}", "1.0-1\n"]
        .iter()
        .enumerate()
    {
        let number = u8::try_from(number).unwrap();
        db.add(
            &release(version, &["noarch"], 100 + number),
            b"",
            &draft("add"),
        )
        .unwrap();
    }
    assert_eq!(db.releases().unwrap().len(), 4);
    // Requirements do not depend on capital letters, but only on those of ASCII.
    db.add_identity(&identity("ci"), &token_of("ci", 1), &draft("i"))
        .unwrap();
    db.demand("Größe", Some("ci"), &draft("demand")).unwrap();
    for (package, refused) in [("gRößE", true), ("GRÖSSE", false), ("GRößE", true)] {
        let mut one = release("1", &["noarch"], 120);
        one.package = package.into();
        one.sha256 = format!("{:064x}", package.len() + usize::from(refused) * 100);
        let done = db.add(&one, b"", &draft("add"));
        assert_eq!(done.is_err(), refused, "{package}: {done:?}");
    }
    db.demand("GRößE", None, &draft("demand")).unwrap();
    assert_eq!(db.demands().unwrap(), []);
}

/// Text with a zero in it is refused or kept, but never cut off.
pub(crate) fn nothing_is_cut_off(db: &mut dyn Raw) {
    let mut one = release("1.0-1", &["noarch"], 1);
    one.package = "demo\0evil".into();
    if db.add(&one, b"a\0b", &draft("add")).is_ok() {
        assert_eq!(db.releases().unwrap()[0].package, one.package);
    } else {
        assert_eq!(db.releases().unwrap(), []);
        assert_eq!(db.events(0, 10).unwrap(), []);
    }
    one.package = "demo".into();
    one.sha256 = "ab".repeat(32);
    db.add(&one, b"a\0b", &draft("add")).unwrap();
    assert_eq!(db.record(&one.sha256).unwrap().unwrap(), b"a\0b");
    // Larger than what some libraries take by default.
    let long = "x".repeat(6_000_000);
    let sha = one.sha256.clone();
    db.set_withdrawn(&sha, true, &long, &draft("yank")).unwrap();
    let all = db.releases().unwrap();
    assert_eq!(all.last().unwrap().reason, long);
    db.examine().unwrap();
}

/// Doing something a second time finds what it is about, even if nothing changes.
pub(crate) fn what_is_done_already_is_found(db: &mut dyn Database) {
    fill(db);
    let first = db.releases().unwrap()[0].clone();
    for _ in 0..2 {
        db.set_withdrawn(&first.sha256, true, "broken", &draft("yank"))
            .unwrap();
        db.set_channel(&first.sha256, Channel::Beta, &draft("move"))
            .unwrap();
        db.revoke_token("open", &draft("token-revoke")).unwrap();
        db.revoke_key("team", "nas", &draft("key-revoke")).unwrap();
    }
    db.examine().unwrap();
}

/// Paths come back in the order of their bytes, also long ones that only differ at
/// the end.
pub(crate) fn paths_come_in_order(db: &mut dyn Database) {
    let long = "/srv/spk/".to_owned() + &"a".repeat(3000);
    let mut paths = [
        format!("{long}/b.spk"),
        format!("{long}/a.spk"),
        "/srv/spk/Z.spk".to_owned(),
        "/srv/spk/a.spk".to_owned(),
    ];
    let all: Vec<Seen> = paths.iter().map(|path| seen(path, 1)).collect();
    db.remember(&all, &[]).unwrap();
    paths.sort();
    let found: Vec<Vec<u8>> = paths.iter().map(|path| path.as_bytes().to_vec()).collect();
    assert_eq!(db.seen_paths().unwrap(), found);
    assert_eq!(
        db.seen(found[3].as_slice()).unwrap().unwrap().path,
        found[3]
    );
}

/// A change that fails in the middle leaves nothing behind, also not once the next
/// change is made.
pub(crate) fn a_failed_change_leaves_nothing(db: &mut dyn Database) {
    db.add_token(&token("taken", 1), &draft("token-create"))
        .unwrap();
    let before = db.dump().unwrap();
    // The source is written first, then its token is refused.
    let refused = db.add_source(&source("half"), &token("taken", 2), &draft("source-add"));
    assert!(matches!(refused, Err(DbError::NameTaken)), "{refused:?}");
    db.log(&draft("next")).unwrap();
    let after = db.dump().unwrap();
    assert_eq!(after.sources, before.sources);
    assert_eq!(after.tokens, before.tokens);
    assert_eq!(after.events.len(), before.events.len() + 1);
}
