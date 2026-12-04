//! The data folder through the finished program: what is stored stays, what is
//! interrupted never appears, what is backed up comes back.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use nasdepot_db::Database as _;
use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
use serde_json::Value;

struct Place {
    dir: tempfile::TempDir,
}

impl Place {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("in")).unwrap();
        std::fs::create_dir(dir.path().join("folder")).unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn spk(&self, package: &str, version: &str, extra: &str) -> PathBuf {
        let name = format!("{package}-{version}-{}.spk", extra.len());
        spk(&self.path("in"), &name, package, version, extra)
    }

    fn data(&self, data: &str, args: &[&str]) -> Output {
        let mut command = program(args);
        command.env("NASDEPOT_DATA", self.path(data));
        command.output().unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        self.data("data", args)
    }

    fn add(&self, file: &Path) -> Output {
        self.run(&["add", file.to_str().unwrap()])
    }

    fn lines(&self, data: &str, what: &str) -> Vec<Value> {
        let output = self.data(data, &[what, "--format", "json"]);
        assert!(output.status.success(), "{output:?}");
        out(&output)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn list(&self) -> Vec<Value> {
        self.lines("data", "list")
    }

    fn blob(&self, sha256: &str) -> PathBuf {
        self.path("data/blobs")
            .join(&sha256[..2])
            .join(format!("{sha256}.spk"))
    }

    fn serve(&self) -> Server {
        let data = self.path("data");
        let config = format!("data = \"{}\"\n", data.display());
        Server::start(&self.path("folder"), &config)
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn kill(signal: &str, pid: u32) {
    let status = Command::new("kill")
        .args([signal, &pid.to_string()])
        .status();
    assert!(status.unwrap().success());
}

#[test]
fn a_version_is_never_replaced() {
    let place = Place::new();
    let first = place.spk("demo", "1.0-1", "");
    let other = place.spk("demo", "1.0-1", "displayname=\"Other\"\n");
    assert!(place.add(&first).status.success());
    let before = place.list();
    assert_eq!(before.len(), 1);
    let sha256 = before[0]["sha256"].as_str().unwrap();
    assert_eq!(
        std::fs::read(place.blob(sha256)).unwrap(),
        std::fs::read(&first).unwrap()
    );
    // Not even the owner can change the file by accident.
    assert_eq!(place.blob(sha256).metadata().unwrap().mode() & 0o777, 0o400);
    let refused = place.add(&other);
    assert_eq!(refused.status.code(), Some(1));
    assert!(out(&refused).contains("exists already"), "{refused:?}");
    assert_eq!(place.list(), before);
    // Only one of several architectures is the same.
    let mixed = place.path("in/mixed.spk");
    let info = spk_format::testing::INFO
        .replace("1.0.0-1", "1.0-1")
        .replace("\"noarch\"", "\"noarch x86_64\"");
    let bytes = spk_format::testing::build(&spk_format::testing::complete(&info));
    std::fs::write(&mixed, bytes).unwrap();
    assert_eq!(place.add(&mixed).status.code(), Some(1));
    // What was refused left nothing behind.
    let verified = place.run(&["verify"]);
    assert!(!out(&verified).contains('!'), "{verified:?}");
    // Adding the same file again is fine and changes nothing.
    assert!(place.add(&first).status.success());
    assert_eq!(place.list(), before);
    // Withdrawing does not free the version.
    assert!(place.run(&["yank", "demo", "1.0-1"]).status.success());
    assert_eq!(place.add(&other).status.code(), Some(1));
    assert_eq!(place.list()[0]["withdrawn"], true);
    assert_eq!(place.run(&["yank", "demo", "9"]).status.code(), Some(2));
    assert!(place.run(&["unyank", "demo", "1.0-1"]).status.success());
    assert_eq!(place.list(), before);
    let actions: Vec<_> = place
        .lines("data", "audit")
        .iter()
        .map(|event| event["action"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(actions, ["add", "yank", "unyank"]);
    assert!(place.run(&["verify"]).status.success());
}

#[test]
fn packages_with_errors_are_not_stored() {
    let place = Place::new();
    let bad = place.spk("bad", "1.0-beta", "");
    let text = place.path("in/text.spk");
    std::fs::write(&text, "not a package").unwrap();
    for file in [&bad, &text] {
        let refused = place.add(file);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    }
    assert_eq!(place.list(), Vec::<Value>::new());
    let left = std::fs::read_dir(place.path("data/incoming"))
        .unwrap()
        .count();
    let blobs = std::fs::read_dir(place.path("data/blobs")).unwrap().count();
    assert_eq!((left, blobs), (0, 0));
}

/// Whatever moment the program is killed at: a package is there completely or
/// not at all.
#[test]
fn an_interrupted_add_is_never_offered() {
    const ROUNDS: u32 = 16;
    const PATIENCE: u32 = 100;
    let place = Place::new();
    let content = vec![7u8; 6 * 1024 * 1024];
    let [mut interrupted, mut complete] = [0, 0];
    let mut delay = Duration::ZERO;
    let mut round = 0;
    // How long it takes differs between machines and from moment to moment. So
    // the test feels its way to the point where the package appears and stays
    // around there.
    while round < ROUNDS || interrupted < 4 || complete < 4 {
        assert!(
            round < PATIENCE,
            "{interrupted} interrupted, {complete} complete"
        );
        let version = format!("1.0-{round}");
        let file = place.path(&format!("in/{round}.spk"));
        let info = spk_format::testing::INFO.replace("1.0.0-1", &version);
        let mut entries = spk_format::testing::complete(&info);
        let large = spk_format::testing::Item::file("bin/large", content.as_slice());
        entries.push(large);
        std::fs::write(&file, spk_format::testing::build(&entries)).unwrap();
        let mut command = program(&["add", file.to_str().unwrap()]);
        let started = Instant::now();
        let mut child = command
            .env("NASDEPOT_DATA", place.path("data"))
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        // The first one is not disturbed, to see how long it takes.
        if round == 0 {
            assert!(child.wait().unwrap().success());
            delay = started.elapsed();
        } else {
            std::thread::sleep(delay);
            let _ = child.kill();
            child.wait().unwrap();
        }
        let verified = place.run(&["verify"]);
        assert!(verified.status.success(), "{verified:?}");
        let listed = place
            .list()
            .iter()
            .any(|r| r["version"] == version.as_str());
        if listed {
            complete += 1;
            delay = delay.mul_f64(0.8);
        } else {
            interrupted += 1;
            delay = delay.mul_f64(1.15) + Duration::from_millis(1);
        }
        std::fs::remove_file(&file).unwrap();
        round += 1;
    }
    // Whatever is left over does not stand in the way.
    let again = place.spk("demo", "2.0-1", "");
    assert!(place.add(&again).status.success());
}

#[test]
fn a_running_server_notices_what_is_stored_and_withdrawn() {
    let place = Place::new();
    assert!(place.add(&place.spk("demo", "1.0-1", "")).status.success());
    let server = place.serve();
    assert_eq!(server.packages(DEVICE)[0]["version"], "1.0-1");
    let newer = place.spk("demo", "1.0-2", "");
    assert!(place.add(&newer).status.success());
    wait_for("new version", || {
        server.packages(DEVICE)[0]["version"] == "1.0-2"
    });
    let link = server.path_of(&server.packages(DEVICE)[0]["link"]);
    let (head, body) = server.get(&link);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, std::fs::read(&newer).unwrap());
    assert!(place.run(&["yank", "demo", "1.0-2"]).status.success());
    wait_for("withdrawal", || {
        server.packages(DEVICE)[0]["version"] == "1.0-1"
    });
    assert!(!server.get(&link).0.starts_with("HTTP/1.1 200"));
    // What was withdrawn does not come back through the folder, and what is
    // stored is not pushed aside by a file in it.
    std::fs::copy(&newer, place.path("folder/again.spk")).unwrap();
    spk(
        &place.path("folder"),
        "fake.spk",
        "demo",
        "1.0-1",
        "displayname=\"Fake\"\n",
    );
    spk(&place.path("folder"), "new.spk", "fresh", "1.0-1", "");
    wait_for("file in the folder", || server.packages(DEVICE).len() == 2);
    let demo = &server.packages(DEVICE)[0];
    assert_eq!(demo["version"], "1.0-1");
    assert_eq!(demo["dname"], "demo");
    assert!(place.run(&["unyank", "demo", "1.0-2"]).status.success());
    wait_for("return", || {
        server.packages(DEVICE)[0]["version"] == "1.0-2"
    });
}

/// After a restart only what changed is read. The kernel reports every file
/// that is opened.
#[test]
fn a_restart_opens_no_unchanged_package() {
    let place = Place::new();
    let folder = place.path("folder");
    for number in 0..5 {
        let name = format!("p{number}");
        spk(
            &folder,
            &format!("{name}.spk"),
            &name,
            "1.0-1",
            "beta=\"yes\"\n",
        );
    }
    std::fs::write(folder.join("broken.spk"), "x").unwrap();
    // Files that changed just now are not remembered yet.
    std::thread::sleep(Duration::from_millis(2500));
    let beta = DEVICE.replace("channel=stable", "channel=beta");
    let listed = |server: &Server| {
        let text = format!("{:?}", server.packages(&beta));
        text.replace(&server.address.to_string(), "")
    };
    let first = {
        let server = place.serve();
        listed(&server)
    };
    let observer = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).unwrap();
    inotify::add_watch(&observer, &folder, WatchFlags::OPEN | WatchFlags::ACCESS).unwrap();
    let opened = || {
        let mut buffer = [MaybeUninit::uninit(); 4096];
        let mut reader = inotify::Reader::new(&observer, &mut buffer);
        let mut names = Vec::new();
        while let Ok(event) = reader.next() {
            // Without a name it is the folder itself.
            if let Some(name) = event.file_name() {
                names.push(name.to_string_lossy().into_owned());
            }
        }
        names.sort();
        names.dedup();
        names
    };
    let written = || {
        std::fs::metadata(place.path("data/nasdepot.db"))
            .unwrap()
            .mtime_nsec()
    };
    let before = written();
    {
        let server = place.serve();
        assert_eq!(listed(&server), first);
        let nothing: [&str; 0] = [];
        assert_eq!(opened(), nothing);
        // The icons come from the database.
        let icon = server.path_of(&server.packages(&beta)[0]["thumbnail"][0]);
        assert_eq!(server.get(&icon).1, spk_format::testing::png(64, 64));
    }
    // And nothing was written, because nothing changed.
    assert_eq!(written(), before);
    spk(&folder, "p3.spk", "p3", "1.0-2", "beta=\"yes\"\n");
    std::fs::remove_file(folder.join("p4.spk")).unwrap();
    opened();
    let server = place.serve();
    assert_eq!(opened(), ["p3.spk"]);
    assert_eq!(server.packages(&beta).len(), 4);
    drop(server);
    // The same size and the same time do not deceive it.
    let file = folder.join("p1.spk");
    let times = std::fs::metadata(&file).unwrap();
    let mut bytes = std::fs::read(&file).unwrap();
    let middle = bytes.len() - 2000;
    bytes[middle] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    let handle = std::fs::File::options().write(true).open(&file).unwrap();
    handle.set_modified(times.modified().unwrap()).unwrap();
    drop(handle);
    opened();
    let server = place.serve();
    assert!(opened().contains(&"p1.spk".to_owned()));
    drop(server);
    // What is gone was forgotten, and what changed just now was not remembered.
    let canonical = std::fs::canonicalize(&folder).unwrap();
    let key = |name: &str| canonical.join(name).into_os_string().into_vec();
    let mut db = nasdepot_db::Sqlite::open(&place.path("data")).unwrap();
    let known = db.seen_paths().unwrap();
    assert!(known.contains(&key("p0.spk")), "{known:?}");
    assert!(!known.contains(&key("p4.spk")), "{known:?}");
    let fresh = db.seen(&key("p1.spk")).unwrap();
    let stamp = std::fs::metadata(&file).unwrap().ctime_nsec();
    assert!(fresh.is_none_or(|seen| seen.stamp.changed % 1_000_000_000 != stamp));
    // Results of other rules, for example of an older version, do not count.
    let mut old = db.seen(&key("p0.spk")).unwrap().unwrap();
    old.rules = "0.1.0".into();
    db.remember(&[old], &[]).unwrap();
    drop(db);
    opened();
    let _server = place.serve();
    assert!(opened().contains(&"p0.spk".to_owned()));
}

/// With a database as well: as long as there is nothing to do, nothing is read
/// and nothing is written, by neither process.
#[test]
fn an_idle_server_with_a_database_leaves_the_disk_alone() {
    let place = Place::new();
    assert!(place.add(&place.spk("demo", "1.0-1", "")).status.success());
    spk(&place.path("folder"), "a.spk", "other", "1.0-1", "");
    let server = place.serve();
    assert_eq!(server.packages(DEVICE).len(), 2);
    std::thread::sleep(Duration::from_secs(3));
    let observer = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).unwrap();
    let sha256 = place.list()[0]["sha256"].as_str().unwrap().to_owned();
    let blob = place.blob(&sha256);
    for path in ["folder", "data", "data/blobs", "data/incoming"] {
        inotify::add_watch(&observer, place.path(path), WatchFlags::ALL_EVENTS).unwrap();
    }
    inotify::add_watch(&observer, blob.parent().unwrap(), WatchFlags::ALL_EVENTS).unwrap();
    let accesses = || {
        let mut buffer = [MaybeUninit::uninit(); 4096];
        let mut reader = inotify::Reader::new(&observer, &mut buffer);
        let mut count = 0;
        while reader.next().is_ok() {
            count += 1;
        }
        count
    };
    let processes = [server.child.id(), keeper(server.child.id())];
    let written = || -> Vec<String> {
        processes
            .iter()
            .map(|pid| std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap())
            .map(|io| {
                let of = |name: &str| io.lines().find(|l| l.starts_with(name)).unwrap().to_owned();
                of("read_bytes") + &of("write_bytes")
            })
            .collect()
    };
    let before = written();
    for _ in 0..20 {
        assert_eq!(server.packages(DEVICE).len(), 2);
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(accesses(), 0);
    assert_eq!(written(), before);
    // The observer would have noticed: this command opens the database.
    place.list();
    assert!(accesses() > 0);
}

#[test]
fn both_processes_are_confined() {
    let place = Place::new();
    assert!(place.add(&place.spk("demo", "1.0-1", "")).status.success());
    let server = place.serve();
    assert_confined(&server.child);
    let keeper = keeper(server.child.id());
    assert_process_confined(keeper, 1);
    assert_eq!(sockets(keeper), 1);
}

#[test]
fn the_server_goes_on_without_its_keeper() {
    let place = Place::new();
    assert!(place.add(&place.spk("demo", "1.0-1", "")).status.success());
    let server = place.serve();
    kill("-KILL", keeper(server.child.id()));
    wait_for("the health check says so", || {
        server.get("/healthz").0.starts_with("HTTP/1.1 503")
    });
    let packages = server.packages(DEVICE);
    assert_eq!(packages.len(), 1);
    let (head, _) = server.get(&server.path_of(&packages[0]["link"]));
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    // Asked to look again, it keeps what it knows.
    kill("-HUP", server.child.id());
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(server.packages(DEVICE).len(), 1);
}

#[test]
fn the_server_waits_for_its_keeper_when_it_stops() {
    let place = Place::new();
    let mut server = place.serve();
    let pid = keeper(server.child.id());
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
    assert_eq!(name.trim(), "nasdepot-keeper");
    kill("-TERM", server.child.id());
    let status = server.child.wait().unwrap();
    assert!(status.success(), "{status:?}");
    // Not even a process that has not been collected yet.
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[test]
fn the_keeper_ends_with_its_server() {
    let place = Place::new();
    let server = place.serve();
    let pid = keeper(server.child.id());
    drop(server);
    wait_for("the keeper ends", || {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .map_or(true, |stat| stat.contains(") Z "))
    });
}

#[test]
fn the_data_folder_has_to_be_private() {
    let place = Place::new();
    let file = place.spk("demo", "1.0-1", "");
    assert!(place.add(&file).status.success());
    for path in ["data", "data/blobs", "data/nasdepot.db"] {
        let mode = place.path(path).metadata().unwrap().mode() & 0o077;
        assert_eq!(mode, 0, "{path}");
    }
    let chmod = |mode| {
        let rights = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(place.path("data"), rights).unwrap();
    };
    for mode in [0o750, 0o705, 0o770, 0o701] {
        chmod(mode);
        let refused = place.add(&file);
        assert_eq!(refused.status.code(), Some(2));
        let message = String::from_utf8_lossy(&refused.stderr).into_owned();
        assert!(message.contains("chmod 700"), "{message}");
        let folder = place.path("folder");
        let doctor = place.run(&["doctor", folder.to_str().unwrap()]);
        assert_eq!(doctor.status.code(), Some(1));
        assert!(out(&doctor).contains("chmod 700"), "{doctor:?}");
    }
    chmod(0o700);
    assert!(place.add(&file).status.success());
    // Neither inside the folder with packages nor around it.
    let inside = place.path("folder/data");
    for data in [inside.as_path(), place.dir.path()] {
        let folder = place.path("folder");
        let refused = run(&[
            "serve",
            folder.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--data",
            data.to_str().unwrap(),
        ]);
        assert_eq!(refused.status.code(), Some(2), "{refused:?}");
        let message = String::from_utf8_lossy(&refused.stderr).into_owned();
        assert!(message.contains("inside each other"), "{message}");
    }
    // Commands that only look do not create anything.
    let missing = place.data("missing", &["list"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(!place.path("missing").exists());
    let unset = run(&["list"]);
    assert!(String::from_utf8_lossy(&unset.stderr).contains("--data"));
}

/// What was set for smartspk still counts, unless the new name says otherwise.
#[test]
fn the_settings_of_smartspk_still_count() {
    let place = Place::new();
    assert!(place.add(&place.spk("demo", "1.0-1", "")).status.success());
    let old = |name: &str, value: &Path, args: &[&str]| {
        let mut command = program(args);
        command.env_remove("NASDEPOT_LANGUAGE");
        command.env(format!("SMARTSPK_{name}"), value);
        command.env("SMARTSPK_LANGUAGE", "de");
        command.output().unwrap()
    };
    let listed = old("DATA", &place.path("data"), &["list"]);
    assert!(listed.status.success(), "{listed:?}");
    assert!(out(&listed).contains("demo"));
    let config = place.path("old.toml");
    std::fs::write(
        &config,
        format!("data = \"{}\"\n", place.path("data").display()),
    )
    .unwrap();
    let listed = old("CONFIG", &config, &["list"]);
    assert!(out(&listed).contains("demo"), "{listed:?}");
    // In the language that was set for smartspk.
    let mut command = program(&["list"]);
    command
        .env_remove("NASDEPOT_LANGUAGE")
        .env("SMARTSPK_LANGUAGE", "de");
    let refused = command.output().unwrap();
    let text = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(text.contains("Datenordner"), "{text}");
    // A container started as before mounts its configuration under the old name.
    std::fs::create_dir_all(place.path("etc/smartspk")).unwrap();
    std::fs::copy(&config, place.path("etc/smartspk/smartspk.toml")).unwrap();
    let mut command = program(&["list"]);
    command.env("NASDEPOT_CONFIG", place.path("etc/nasdepot/nasdepot.toml"));
    assert!(out(&command.output().unwrap()).contains("demo"));
    // The new name wins.
    let mut command = program(&["list"]);
    command.env("SMARTSPK_DATA", place.path("nowhere"));
    command.env("NASDEPOT_DATA", place.path("data"));
    assert!(out(&command.output().unwrap()).contains("demo"));
}

/// A data folder of smartspk, as the program was called before: it is taken over
/// on first use, once, and only while no older version uses it.
#[test]
fn a_folder_of_smartspk_is_taken_over() {
    let place = Place::new();
    assert!(place.add(&place.spk("demo", "1.0-1", "")).status.success());
    let before = place.list();
    let rename = |from: &str, to: &str| {
        std::fs::rename(
            place.path(&format!("data/{from}")),
            place.path(&format!("data/{to}")),
        )
        .unwrap();
    };
    rename("nasdepot.db", "smartspk.db");
    rename("nasdepot.revision", "smartspk.revision");
    rename("nasdepot.lock", "smartspk.lock");
    // An older version that still runs keeps it.
    let older = std::fs::File::open(place.path("data/smartspk.lock")).unwrap();
    rustix::fs::flock(&older, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let refused = place.run(&["list"]);
    assert!(!refused.status.success());
    let text = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(text.contains("older version"), "{text}");
    assert!(place.path("data/smartspk.db").exists());
    drop(older);
    // Then it is taken over, and everything is there.
    assert_eq!(place.list(), before);
    for name in ["smartspk.db", "smartspk.revision", "smartspk.lock"] {
        assert!(!place.path(&format!("data/{name}")).exists(), "{name}");
    }
    assert!(place.path("data/nasdepot.db").exists());
    assert!(place.run(&["verify"]).status.success());
    // Both at the same time: nothing is decided for anybody.
    std::fs::copy(
        place.path("data/nasdepot.db"),
        place.path("data/smartspk.db"),
    )
    .unwrap();
    let refused = place.run(&["list"]);
    let text = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        text.contains("smartspk.db") && text.contains("nasdepot.db"),
        "{text}"
    );
    assert!(place.path("data/smartspk.db").exists());
    std::fs::remove_file(place.path("data/smartspk.db")).unwrap();
    assert_eq!(place.list(), before);
}

#[test]
fn a_damaged_database_is_not_used() {
    let place = Place::new();
    assert!(place.add(&place.spk("demo", "1.0-1", "")).status.success());
    let path = place.path("data/nasdepot.db");
    let mut bytes = std::fs::read(&path).unwrap();
    for byte in &mut bytes[4096..4104] {
        *byte = 0xff;
    }
    std::fs::write(&path, &bytes).unwrap();
    let folder = place.path("folder");
    for args in [
        vec!["list"],
        vec!["verify"],
        vec!["serve", folder.to_str().unwrap(), "--listen", "127.0.0.1:0"],
    ] {
        let refused = place.run(&args);
        assert_eq!(refused.status.code(), Some(2), "{args:?}");
        let message = String::from_utf8_lossy(&refused.stderr).into_owned();
        assert!(message.contains("restore"), "{message}");
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

#[test]
fn verify_finds_every_changed_file() {
    let place = Place::new();
    for version in ["1.0-1", "1.0-2", "1.0-3"] {
        assert!(place.add(&place.spk("demo", version, "")).status.success());
    }
    let blobs: Vec<_> = place
        .list()
        .iter()
        .map(|r| place.blob(r["sha256"].as_str().unwrap()))
        .collect();
    let change = |path: &Path, bytes: &[u8]| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(path, bytes).unwrap();
    };
    let mut bytes = std::fs::read(&blobs[0]).unwrap();
    bytes[600] ^= 1;
    change(&blobs[0], &bytes);
    std::fs::remove_file(&blobs[1]).unwrap();
    std::fs::write(blobs[2].with_file_name("left-over.spk"), "x").unwrap();
    let found = place.run(&["verify"]);
    assert_eq!(found.status.code(), Some(1));
    let text = out(&found);
    assert_eq!(text.matches('✗').count(), 2, "{text}");
    assert_eq!(text.matches('!').count(), 1, "{text}");
    assert!(text.contains("1.0-1") && text.contains("1.0-2"), "{text}");
    // The server does not offer what is missing, and whoever gets the changed
    // file is told the checksum of the right one.
    let server = place.serve();
    assert_eq!(server.packages(DEVICE)[0]["version"], "1.0-3");
    assert!(place.run(&["yank", "demo", "1.0-3"]).status.success());
    wait_for("withdrawal", || {
        server.packages(DEVICE)[0]["version"] == "1.0-1"
    });
    let original = std::fs::read(place.path("in/demo-1.0-1-0.spk")).unwrap();
    assert_ne!(original, bytes);
    let expected = server.packages(DEVICE)[0]["md5"].clone();
    let inspected = run(&[
        "inspect",
        "--format",
        "json",
        place.path("in/demo-1.0-1-0.spk").to_str().unwrap(),
    ]);
    let inspected: Value = serde_json::from_str(&out(&inspected)).unwrap();
    assert_eq!(inspected["md5"], expected);
}

/// The exercise from the documentation: back up, lose everything, restore.
#[test]
fn a_backup_brings_everything_back() {
    let place = Place::new();
    for version in ["1.0-1", "1.0-2", "1.0-3"] {
        assert!(place.add(&place.spk("demo", version, "")).status.success());
    }
    assert!(place.run(&["yank", "demo", "1.0-2"]).status.success());
    let target = place.path("backup");
    let backup = |args: &[&str]| {
        let mut all = vec!["backup", target.to_str().unwrap()];
        all.extend(args);
        place.run(&all)
    };
    let first = backup(&[]);
    assert!(first.status.success(), "{first:?}");
    assert!(out(&first).contains("packages 3, new in this folder 3"));
    let mode = target.join("blobs").metadata().unwrap().mode() & 0o077;
    assert_eq!(mode, 0);
    // A second one only contains what is new.
    assert!(place.add(&place.spk("other", "1.0-1", "")).status.success());
    std::thread::sleep(Duration::from_millis(1100));
    let second = backup(&["--full"]);
    assert!(
        out(&second).contains("packages 4, new in this folder 1"),
        "{second:?}"
    );
    let before = place.list();
    let log = place.lines("data", "audit");
    std::fs::remove_dir_all(place.path("data")).unwrap();

    let restore = |data: &str, from: &str| place.data(data, &["restore", from]);
    let restored = restore("data", target.to_str().unwrap());
    assert!(restored.status.success(), "{restored:?}");
    assert_eq!(place.list(), before);
    // The log goes on where it was when the backup was made.
    let after = place.lines("data", "audit");
    assert_eq!(after[..log.len() - 1], log[..log.len() - 1]);
    assert_eq!(after.last().unwrap()["action"], "restored");
    assert!(place.run(&["verify"]).status.success());
    let server = place.serve();
    assert_eq!(server.packages(DEVICE).len(), 2);
    drop(server);
    // Never over something that is in use.
    let refused = restore("data", target.to_str().unwrap());
    assert_eq!(refused.status.code(), Some(2));
    let message = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(message.contains("not empty"), "{message}");
    // An older state can be restored as well.
    let mut files: Vec<_> = std::fs::read_dir(&target)
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 2);
    assert!(
        restore("older", files[0].to_str().unwrap())
            .status
            .success()
    );
    assert_eq!(place.lines("older", "list"), before[..3]);
}

#[test]
fn damaged_backups_are_noticed() {
    let place = Place::new();
    for version in ["1.0-1", "1.0-2"] {
        assert!(place.add(&place.spk("demo", version, "")).status.success());
    }
    let target = place.path("backup");
    let target = target.to_str().unwrap();
    assert!(place.run(&["backup", target]).status.success());
    let list = place.list();
    let sha256 = list[0]["sha256"].as_str().unwrap();
    let copy = place
        .path("backup/blobs")
        .join(&sha256[..2])
        .join(format!("{sha256}.spk"));
    let good = std::fs::read(&copy).unwrap();
    let change = |path: &Path, bytes: &[u8]| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(path, bytes).unwrap();
    };
    let mut bad = good.clone();
    bad[600] ^= 1;
    change(&copy, &bad);
    // Only reading everything notices that; restoring always does.
    let full = place.run(&["backup", "--full", target]);
    assert_eq!(full.status.code(), Some(2), "{full:?}");
    let restored = place.data("new", &["restore", target]);
    assert_eq!(restored.status.code(), Some(1), "{restored:?}");
    assert!(out(&restored).contains("demo 1.0-1"));
    assert_eq!(place.lines("new", "list").len(), 1);
    // Another package under the same name is not let in either.
    let fake = std::fs::read(place.spk("demo", "1.0-1", "displayname=\"F\"\n")).unwrap();
    change(&copy, &fake);
    let restored = place.data("fake", &["restore", target]);
    assert_eq!(restored.status.code(), Some(1), "{restored:?}");
    let list = place.lines("fake", "list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["version"], "1.0-2");
    // A backup of something damaged is no backup.
    change(&place.blob(sha256), &bad);
    let refused = place.run(&["backup", place.path("other").to_str().unwrap()]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    let files = std::fs::read_dir(place.path("other")).unwrap().flatten();
    assert!(
        !files
            .into_iter()
            .any(|f| f.file_name().to_string_lossy().contains("jsonl"))
    );
}

/// The process that examines a package waits for its input here, so that the
/// kernel can be asked what it is still allowed to do.
#[test]
fn the_check_process_has_no_rights_and_little_of_everything() {
    let mut child = program(&["check", "--max-bytes", "1000"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let proc =
        |what: &str| std::fs::read_to_string(format!("/proc/{}/{what}", child.id())).unwrap();
    let of = |text: &str, name: &str| -> String {
        let line = text.lines().find(|l| l.starts_with(name)).unwrap();
        let rest = line[name.len()..].split_whitespace().next();
        rest.unwrap().to_owned()
    };
    let filters = |text: String| of(&text, "Seccomp_filters:").parse::<u32>().unwrap();
    let ours = filters(std::fs::read_to_string("/proc/self/status").unwrap());
    wait_for("the filter", || filters(proc("status")) > ours);
    let limits = proc("limits");
    for (name, limit) in [
        ("Max address space", "536870912"),
        ("Max cpu time", "60"),
        ("Max core file size", "0"),
        ("Max file size", "0"),
        ("Max open files", "16"),
    ] {
        assert_eq!(of(&limits, name), limit, "{name}");
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(out(&output).contains("archive"), "{output:?}");
}
