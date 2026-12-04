//! Uploads through the finished program: who may do what, what waits, what is
//! offered, and what happens if somebody tries something else.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::Value;

struct Place {
    dir: tempfile::TempDir,
}

impl Place {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["in", "folder"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut command = program(args);
        command.env("NASDEPOT_DATA", self.path("data"));
        command.output().unwrap()
    }

    fn good(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        out(&output)
    }

    fn token(&self, name: &str, args: &[&str]) -> String {
        let mut all = vec!["token", "create", name];
        all.extend(args);
        self.good(&all).trim().to_owned()
    }

    fn uploader(&self) -> String {
        self.token("ci", &["--right", "upload", "--package", "demo"])
    }

    fn spk(&self, package: &str, version: &str, extra: &str) -> Vec<u8> {
        std::fs::read(spk(&self.path("in"), "x.spk", package, version, extra)).unwrap()
    }

    fn lines(&self, args: &[&str]) -> Vec<Value> {
        let mut all = args.to_vec();
        all.extend(["--format", "json"]);
        let text = self.good(&all);
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn actions(&self) -> Vec<(String, String)> {
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        self.lines(&["audit"])
            .iter()
            .map(|event| (text(&event["actor"]), text(&event["action"])))
            .collect()
    }

    fn serve(&self, uploads: &str) -> Server {
        let data = self.path("data");
        let config = format!(
            "data = \"{}\"\n[limits]\nrequests_per_minute = 5000\n[uploads]\nenabled = true\n{uploads}\n",
            data.display()
        );
        Server::start(&self.path("folder"), &config)
    }
}

/// Status and body of the answer.
fn send(address: SocketAddr, method: &str, path: &str, login: &str, body: &[u8]) -> (u16, Value) {
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !login.is_empty() {
        request += "Authorization: ";
        request += login;
        request += "\r\n";
    }
    request.push_str("\r\n");
    let mut bytes = request.into_bytes();
    bytes.extend(body);
    exchange(address, &bytes)
}

fn exchange(address: SocketAddr, bytes: &[u8]) -> (u16, Value) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    // The server may answer and close before it has read everything.
    let _ = stream.write_all(bytes);
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    let text = String::from_utf8_lossy(&answer).into_owned();
    let status = text.split(' ').nth(1).and_then(|s| s.parse().ok());
    let body = text.split("\r\n\r\n").nth(1).unwrap_or_default();
    (
        status.unwrap_or_default(),
        serde_json::from_str(body).unwrap_or_default(),
    )
}

fn upload(server: &Server, token: &str, body: &[u8]) -> (u16, Value) {
    let login = format!("Bearer {token}");
    send(server.address, "POST", "/api/packages", &login, body)
}

fn decide(server: &Server, token: &str, sha256: &str, what: &str) -> u16 {
    let path = format!("/api/packages/{sha256}/{what}");
    let login = format!("Bearer {token}");
    send(server.address, "POST", &path, &login, b"").0
}

fn offered(server: &Server) -> Vec<String> {
    server
        .packages(DEVICE)
        .iter()
        .map(|p| format!("{} {}", p["package"], p["version"]).replace('"', ""))
        .collect()
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn sha(answer: &Value) -> String {
    answer["sha256"].as_str().unwrap().to_owned()
}

fn files(folder: &Path) -> usize {
    std::fs::read_dir(folder).unwrap().count()
}

#[test]
fn an_upload_waits_until_somebody_else_releases_it() {
    let place = Place::new();
    let ci = place.uploader();
    let boss = place.token("boss", &["--right", "release", "--package", "demo"]);
    let server = place.serve("");
    let content = place.spk("demo", "1.0-1", "");
    let (status, answer) = upload(&server, &ci, &content);
    assert_eq!(status, 201, "{answer}");
    assert_eq!(answer["package"], "demo");
    assert_eq!(answer["version"], "1.0-1");
    assert_eq!(answer["architectures"], serde_json::json!(["noarch"]));
    assert_eq!(answer["state"], "waiting");
    let sha256 = sha(&answer);
    // Not offered and not to be had, also for those who know its name.
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(offered(&server), [""; 0]);
    let link = format!("/dl/{sha256}/demo.spk");
    assert!(server.get(&link).0.starts_with("HTTP/1.1 404"));
    assert_eq!(files(&place.path("data/blobs")), 0);
    let waiting = place.lines(&["waiting"]);
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0]["token"], "ci");
    let file = waiting[0]["file"].as_str().unwrap();
    assert_eq!(std::fs::read(file).unwrap(), content);
    let mode = std::fs::metadata(file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o400);
    // The same again changes nothing.
    assert_eq!(upload(&server, &ci, &content).0, 200);
    assert_eq!(place.lines(&["waiting"]).len(), 1);
    // Whoever uploaded it cannot release it.
    for what in ["release", "reject", "yank", "unyank"] {
        assert_eq!(decide(&server, &ci, &sha256, what), 403, "{what}");
    }
    let list = |token: &str| {
        let login = format!("Bearer {token}");
        send(server.address, "GET", "/api/waiting", &login, b"").1
    };
    assert_eq!(list(&boss)["packages"][0]["sha256"], sha256.as_str());
    assert_eq!(decide(&server, &boss, &sha256, "release"), 200);
    wait_for("released", || offered(&server) == ["demo 1.0-1"]);
    let (_, delivered) = server.get(&link);
    assert_eq!(delivered, content);
    assert_eq!(list(&boss)["packages"], serde_json::json!([]));
    assert_eq!(files(&place.path("data/waiting")), 0);
    assert_eq!(decide(&server, &boss, &sha256, "release"), 404);
    assert!(place.good(&["verify"]).contains('✓'));
    let actor = |name: &str| format!("token {name}");
    let log = place.actions();
    assert!(log.contains(&(actor("ci"), "upload".into())), "{log:?}");
    assert!(log.contains(&(actor("boss"), "release".into())), "{log:?}");
    // The version exists now, and nobody gets another one under its number.
    let other = place.spk("demo", "1.0-1", "displayname=\"Other\"\n");
    assert_eq!(upload(&server, &ci, &other).0, 409);
    assert_eq!(upload(&server, &ci, &content).0, 409);
}

#[test]
fn a_token_is_only_good_for_what_it_says() {
    let place = Place::new();
    let ci = place.uploader();
    let server = place.serve("");
    let demo = place.spk("demo", "1.0-1", "");
    // Other packages, also ones that exist.
    place.good(&[
        "add",
        spk(&place.path("in"), "o.spk", "other", "1.0-1", "")
            .to_str()
            .unwrap(),
    ]);
    assert_eq!(
        upload(&server, &ci, &place.spk("other", "2.0-1", "")).0,
        403
    );
    assert_eq!(upload(&server, &ci, &place.spk("new", "1.0-1", "")).0, 403);
    // `*` is for packages that exist, so nobody invents names with it.
    let every = place.token("every", &["--right", "upload", "--package", "*"]);
    assert_eq!(
        upload(&server, &every, &place.spk("new", "1.0-1", "")).0,
        403
    );
    assert_eq!(
        upload(&server, &every, &place.spk("other", "2.0-1", "")).0,
        201
    );
    // Not from there, not with another right, not any more.
    let away = [
        "--right",
        "upload",
        "--package",
        "demo",
        "--from",
        "192.0.2.0/24",
    ];
    let away = place.token("away", &away);
    assert_eq!(upload(&server, &away, &demo).0, 401);
    let here = [
        "--right",
        "upload",
        "--package",
        "demo",
        "--from",
        "127.0.0.0/8",
    ];
    let here = place.token("here", &here);
    let boss = place.token("boss", &["--right", "release", "--package", "other"]);
    assert_eq!(upload(&server, &boss, &demo).0, 403);
    let (status, answer) = upload(&server, &here, &demo);
    assert_eq!(status, 201);
    // What a token does not cover does not exist for it.
    assert_eq!(decide(&server, &boss, &sha(&answer), "release"), 404);
    assert_eq!(decide(&server, &boss, &"0".repeat(64), "release"), 404);
    assert_eq!(decide(&server, &boss, "../x", "release"), 404);
    let login = format!("Bearer {boss}");
    let (_, list) = send(server.address, "GET", "/api/waiting", &login, b"");
    assert_eq!(list["packages"].as_array().unwrap().len(), 1);
    assert_eq!(list["packages"][0]["package"], "other");
    place.good(&["token", "revoke", "here"]);
    assert_eq!(upload(&server, &here, &demo).0, 401);
    // Names that differ only in case.
    let trap = place.token("trap", &["--right", "upload", "--package", "OTHER"]);
    assert_eq!(
        upload(&server, &trap, &place.spk("OTHER", "3.0-1", "")).0,
        422
    );
    assert_eq!(place.lines(&["waiting"]).len(), 2);
    let old = "other 1.0-1".to_owned();
    wait_for("listed", || offered(&server).contains(&old));
    assert!(!offered(&server).contains(&"other 2.0-1".to_owned()));
}

#[test]
fn an_expired_token_is_worthless() {
    let place = Place::new();
    let ci = place.uploader();
    // Nobody can change a token, so time is changed by writing an old one.
    let secret = nasdepot::token::Secret::parse(&ci).unwrap();
    let mut db = nasdepot_db::Sqlite::open(&place.path("data")).unwrap();
    let known = nasdepot_db::Database::token(&mut db, &secret.hash()).unwrap();
    let mut old = known.unwrap();
    let secret = nasdepot::token::Secret::generate().unwrap();
    old.name = "old".into();
    old.hash = secret.hash();
    old.created = 1_000;
    old.expires = nasdepot::storage::now() - 1;
    let draft = nasdepot::storage::Storage::draft("token-create", String::new(), String::new());
    nasdepot_db::Database::add_token(&mut db, &old, &draft).unwrap();
    drop(db);
    let server = place.serve("");
    let demo = place.spk("demo", "1.0-1", "");
    assert_eq!(upload(&server, secret.reveal(), &demo).0, 401);
    assert!(place.good(&["token", "list"]).contains("expired"));
    assert_eq!(upload(&server, &ci, &demo).0, 201);
}

#[test]
fn a_token_is_shown_once_and_stored_nowhere() {
    let place = Place::new();
    let ci = place.uploader();
    let boss = place.token("boss", &["--right", "release", "--package", "demo"]);
    let log = place.path("log");
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let config = place.path("config.toml");
    std::fs::write(
        &config,
        format!("listen = \"{address}\"\n[uploads]\nenabled = true\n"),
    )
    .unwrap();
    let mut child = program(&["serve", "--config", config.to_str().unwrap()])
        .env("NASDEPOT_DATA", place.path("data"))
        .env("NASDEPOT_LOG", "trace")
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    wait_for("started", || TcpStream::connect(address).is_ok());
    let body = place.spk("demo", "1.0-1", "");
    let login = format!("Bearer {ci}");
    let (status, answer) = send(address, "POST", "/api/packages", &login, &body);
    assert_eq!(status, 201);
    let path = format!("/api/packages/{}/release", sha(&answer));
    let login = format!("Bearer {boss}");
    assert_eq!(send(address, "POST", &path, &login, b"").0, 200);
    child.kill().unwrap();
    child.wait().unwrap();
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("waits for its release"), "{text}");
    let secrets = [ci.as_bytes(), boss.as_bytes()];
    let mut all = vec![text.into_bytes()];
    for file in ["nasdepot.db", "nasdepot.revision"] {
        all.push(std::fs::read(place.path("data").join(file)).unwrap());
    }
    place.good(&["backup", place.path("backup").to_str().unwrap()]);
    for file in std::fs::read_dir(place.path("backup")).unwrap().flatten() {
        if file.file_type().unwrap().is_file() {
            all.push(std::fs::read(file.path()).unwrap());
        }
    }
    for args in [vec!["token", "list"], vec!["audit"], vec!["waiting"]] {
        all.push(place.good(&args).into_bytes());
        let mut json = args;
        json.extend(["--format", "json"]);
        all.push(place.good(&json).into_bytes());
    }
    assert!(all.len() >= 9);
    for secret in secrets {
        // Not even most of it.
        let part = &secret[..40];
        for content in &all {
            assert!(!content.windows(part.len()).any(|w| w == part));
        }
    }
    // The process list of everybody shows no token either: it is never an
    // argument. Both outputs are separate, so it can be piped into a file.
    let made = place.run(&[
        "token",
        "create",
        "x",
        "--right",
        "yank",
        "--package",
        "demo",
    ]);
    assert_eq!(out(&made).lines().count(), 1);
    assert!(out(&made).starts_with("nasdepot_"));
    assert!(!String::from_utf8_lossy(&made.stderr).contains(out(&made).trim()));
}

#[test]
fn guessing_is_stopped_early() {
    let place = Place::new();
    let ci = place.uploader();
    let server = place.serve("");
    let demo = place.spk("demo", "1.0-1", "");
    let mut answers = Vec::new();
    for attempt in 0..14 {
        let guess = if attempt % 2 == 0 {
            nasdepot::token::Secret::generate()
                .unwrap()
                .reveal()
                .to_owned()
        } else {
            "nasdepot_guess".to_owned()
        };
        answers.push(upload(&server, &guess, &demo).0);
    }
    assert_eq!(answers[..10], [401; 10]);
    assert_eq!(answers[11..], [429; 3]);
    // From this address nobody gets in for a while, not even with a good one.
    assert_eq!(upload(&server, &ci, &demo).0, 429);
    // The feed is not affected.
    assert_eq!(offered(&server), [""; 0]);
    assert_eq!(place.lines(&["waiting"]).len(), 0);
}

#[test]
fn packages_with_errors_are_refused_with_a_reason() {
    let place = Place::new();
    let ci = place.uploader();
    let server = place.serve("");
    let good = place.spk("demo", "1.0-1", "");
    let bad = place.spk("demo", "not a version", "");
    let (status, answer) = upload(&server, &ci, &bad);
    assert_eq!(status, 422);
    assert!(answer["error"].as_str().unwrap().len() > 10, "{answer}");
    assert_eq!(upload(&server, &ci, b"nonsense").0, 422);
    assert_eq!(upload(&server, &ci, &good[..good.len() / 2]).0, 422);
    assert_eq!(upload(&server, &ci, b"").0, 411);
    let login = format!("Authorization: Bearer {ci}\r\n");
    let start = format!("POST /api/packages HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{login}");
    let chunked = format!("{start}Transfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n");
    assert_eq!(exchange(server.address, chunked.as_bytes()).0, 411);
    let huge = format!("{start}Content-Length: 99999999999999\r\n\r\n");
    assert_eq!(exchange(server.address, huge.as_bytes()).0, 413);
    assert_eq!(place.lines(&["waiting"]).len(), 0);
    assert_eq!(files(&place.path("data/incoming")), 0);
    assert_eq!(upload(&server, &ci, &good).0, 201);
}

/// Content that is stored has exactly the bytes that were sent, whatever the
/// pieces were that arrived.
#[test]
fn large_packages_arrive_in_pieces_and_complete() {
    let place = Place::new();
    let ci = place.uploader();
    let boss = place.token("boss", &["--right", "release", "--package", "demo"]);
    let server = place.serve("");
    let mut big = place.spk("demo", "1.0-1", "");
    assert_eq!(upload(&server, &ci, &big).0, 201);
    let info = spk_format::testing::INFO.replace("1.0.0-1", "2.0-1");
    let mut entries = spk_format::testing::complete(&info);
    let filler: Vec<u8> = (0..1_500_007u32).map(|n| (n % 251) as u8).collect();
    entries.push(spk_format::testing::Item::file("conf/filler", filler));
    big = spk_format::testing::build(&entries);
    assert!(big.len() > 1_500_000);
    for parts in [1usize, 7, 4096, 262_144, 300_001] {
        let mut stream = TcpStream::connect(server.address).unwrap();
        let head = format!(
            "PUT /api/packages HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {ci}\r\nContent-Length: {}\r\n\r\n",
            big.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        let (slow, fast) = big.split_at(if parts < 100 { 5000 } else { 0 });
        for part in slow.chunks(parts).chain(fast.chunks(parts.max(1000))) {
            stream.write_all(part).unwrap();
        }
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        let expected = if parts == 1 { " 201 " } else { " 200 " };
        assert!(answer.contains(expected), "{parts}: {answer}");
    }
    let held = place.lines(&["waiting"]);
    let held = held.iter().find(|w| w["version"] == "2.0-1").unwrap();
    assert_eq!(std::fs::read(held["file"].as_str().unwrap()).unwrap(), big);
    assert_eq!(decide(&server, &boss, &sha(held), "release"), 200);
    wait_for("released", || offered(&server) == ["demo 2.0-1"]);
}

#[test]
fn an_interrupted_upload_leaves_nothing() {
    let place = Place::new();
    let ci = place.uploader();
    let server = place.serve("concurrent = 1");
    let content = place.spk("demo", "1.0-1", "");
    for at in [0, 1, content.len() / 2, content.len() - 1] {
        let mut stream = TcpStream::connect(server.address).unwrap();
        let head = format!(
            "POST /api/packages HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ci}\r\nContent-Length: {}\r\n\r\n",
            content.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&content[..at]).unwrap();
        wait_for("begun", || files(&place.path("data/incoming")) == 1);
        // Only one at a time here, so the next one has to wait.
        assert_eq!(upload(&server, &ci, &content).0, 429);
        drop(stream);
        wait_for("given up", || files(&place.path("data/incoming")) == 0);
    }
    assert_eq!(place.lines(&["waiting"]).len(), 0);
    // Also if the server is killed in the middle of one.
    let mut stream = TcpStream::connect(server.address).unwrap();
    let head = format!(
        "POST /api/packages HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ci}\r\nContent-Length: {}\r\n\r\n",
        content.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    wait_for("begun", || files(&place.path("data/incoming")) == 1);
    drop(server);
    wait_for("given up", || files(&place.path("data/incoming")) == 0);
    let server = place.serve("");
    assert_eq!(upload(&server, &ci, &content).0, 201);
}

#[test]
fn a_full_drive_stops_uploads_and_nothing_else() {
    let place = Place::new();
    let ci = place.uploader();
    let file = spk(&place.path("in"), "a.spk", "demo", "1.0-1", "");
    place.good(&["add", file.to_str().unwrap()]);
    let next = place.spk("demo", "2.0-1", "");
    for limits in [
        format!("min_free_bytes = {}", i64::MAX),
        format!("max_total_bytes = {}", next.len() + 10),
    ] {
        let server = place.serve(&limits);
        assert_eq!(upload(&server, &ci, &next).0, 507, "{limits}");
        assert_eq!(files(&place.path("data/incoming")), 0);
        // Devices notice nothing.
        assert_eq!(offered(&server), ["demo 1.0-1"]);
        assert!(server.get("/healthz").0.contains(" 200 "));
    }
    let server = place.serve("");
    assert_eq!(upload(&server, &ci, &next).0, 201);
}

#[test]
fn uploads_are_limited_per_token() {
    let place = Place::new();
    let ci = place.uploader();
    let other = place.token("other", &["--right", "upload", "--package", "demo"]);
    let package = |n: u32| place.spk("demo", &format!("{n}.0-1"), "");
    {
        let server = place.serve("max_waiting = 2");
        assert_eq!(upload(&server, &ci, &package(1)).0, 201);
        assert_eq!(upload(&server, &ci, &package(2)).0, 201);
        assert_eq!(upload(&server, &ci, &package(3)).0, 429);
        // Each token alone.
        assert_eq!(upload(&server, &other, &package(3)).0, 201);
        place.good(&["reject", "demo", "1.0-1"]);
        assert_eq!(upload(&server, &ci, &package(4)).0, 201);
    }
    let server = place.serve("per_hour = 3");
    assert_eq!(upload(&server, &ci, b"nonsense").0, 422);
    assert_eq!(upload(&server, &ci, &package(5)).0, 201);
    assert_eq!(upload(&server, &ci, &package(6)).0, 201);
    assert_eq!(upload(&server, &ci, &package(7)).0, 429);
    assert_eq!(upload(&server, &other, &package(7)).0, 201);
}

#[test]
fn what_nobody_wants_is_thrown_away_after_some_time() {
    let place = Place::new();
    let ci = place.uploader();
    let mut db = nasdepot_db::Sqlite::open(&place.path("data")).unwrap();
    let days = 24 * 60 * 60;
    let draft = nasdepot::storage::Storage::draft("upload", String::new(), String::new());
    for (number, age) in [(1u8, 31), (2, 29)] {
        let held = nasdepot_db::Waiting {
            package: "demo".into(),
            version: format!("{number}.0-1"),
            archs: vec!["noarch".into()],
            sha256: format!("{number:02x}").repeat(32),
            size: 1,
            uploaded: nasdepot::storage::now() - age * days,
            token: "ci".into(),
            channel: nasdepot_db::Channel::Stable,
        };
        let file = place
            .path("data/waiting")
            .join(format!("{}.spk", held.sha256));
        std::fs::write(file, "x").unwrap();
        nasdepot_db::Database::hold(&mut db, &held, b"", &draft).unwrap();
    }
    drop(db);
    let server = place.serve("");
    assert_eq!(upload(&server, &ci, &place.spk("demo", "3.0-1", "")).0, 201);
    let left: Vec<_> = place
        .lines(&["waiting"])
        .iter()
        .map(|w| w["version"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(left, ["2.0-1", "3.0-1"]);
    assert_eq!(files(&place.path("data/waiting")), 2);
    let log = place.actions();
    assert!(
        log.contains(&("nasdepot".into(), "expired".into())),
        "{log:?}"
    );
}

/// Somebody changes the file after it was examined.
#[test]
fn only_what_was_examined_is_released() {
    let place = Place::new();
    let ci = place.uploader();
    let boss = place.token("boss", &["--right", "release", "--package", "demo"]);
    let server = place.serve("");
    let (_, answer) = upload(&server, &ci, &place.spk("demo", "1.0-1", ""));
    let waiting = place.lines(&["waiting"]);
    let file = PathBuf::from(waiting[0]["file"].as_str().unwrap());
    let good = std::fs::read(&file).unwrap();
    let mut evil = good.clone();
    let middle = evil.len() / 2;
    evil[middle] ^= 1;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&file, &evil).unwrap();
    assert_eq!(decide(&server, &boss, &sha(&answer), "release"), 409);
    let refused = place.run(&["approve", "demo", "1.0-1"]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert_eq!(place.run(&["verify"]).status.code(), Some(1));
    assert_eq!(place.lines(&["list"]).len(), 0);
    assert_eq!(files(&place.path("data/blobs")), 0);
    std::fs::write(&file, &good).unwrap();
    let wrong = ["approve", "demo", "1.0-1", "--sha256", &"0".repeat(64)];
    assert_eq!(place.run(&wrong).status.code(), Some(2));
    place.good(&["approve", "demo", "1.0-1", "--sha256", &sha(&answer)]);
    assert_eq!(place.lines(&["list"]).len(), 1);
}

/// A release that was interrupted after the file was moved is simply repeated.
#[test]
fn an_interrupted_release_can_be_repeated() {
    let place = Place::new();
    let ci = place.uploader();
    {
        let server = place.serve("");
        assert_eq!(upload(&server, &ci, &place.spk("demo", "1.0-1", "")).0, 201);
    }
    let waiting = place.lines(&["waiting"]);
    let sha256 = sha(&waiting[0]);
    let blob = place.path("data/blobs").join(&sha256[..2]);
    std::fs::create_dir(&blob).unwrap();
    std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = waiting[0]["file"].as_str().unwrap();
    std::fs::rename(file, blob.join(format!("{sha256}.spk"))).unwrap();
    let verified = place.good(&["verify"]);
    assert!(!verified.contains('!'), "{verified}");
    place.good(&["approve", "demo", "1.0-1"]);
    assert_eq!(place.lines(&["list"])[0]["sha256"], sha256.as_str());
    assert_eq!(place.lines(&["waiting"]).len(), 0);
}

#[test]
fn versions_can_be_withdrawn_with_a_token() {
    let place = Place::new();
    let yank = place.token("yank", &["--right", "yank", "--package", "demo"]);
    for (package, version) in [("demo", "1.0-1"), ("other", "1.0-1")] {
        let file = spk(&place.path("in"), "a.spk", package, version, "");
        place.good(&["add", file.to_str().unwrap()]);
    }
    let server = place.serve("");
    let list = place.lines(&["list"]);
    let (demo, other) = (sha(&list[0]), sha(&list[1]));
    assert_eq!(decide(&server, &yank, &other, "yank"), 404);
    assert_eq!(decide(&server, &yank, &demo, "yank"), 200);
    assert_eq!(decide(&server, &yank, &demo, "yank"), 200);
    wait_for("withdrawn", || offered(&server) == ["other 1.0-1"]);
    assert_eq!(decide(&server, &yank, &demo, "unyank"), 200);
    wait_for("back", || offered(&server).len() == 2);
    assert_eq!(decide(&server, &yank, &demo, "release"), 403);
    let yanks = place.actions();
    let yanks = yanks.iter().filter(|(actor, _)| actor == "token yank");
    assert_eq!(yanks.count(), 2);
}

#[test]
fn channels_are_proposed_by_the_upload_and_decided_by_the_release() {
    let place = Place::new();
    let ci = place.uploader();
    let boss = place.token("boss", &["--right", "release", "--package", "demo"]);
    let yank = place.token("yank", &["--right", "yank", "--package", "demo"]);
    let server = place.serve("");
    let post = |token: &str, path: &str, body: &[u8]| {
        let login = format!("Bearer {token}");
        send(server.address, "POST", path, &login, body)
    };
    let up = |version: &str, channel: &str| {
        let path = format!("/api/packages{channel}");
        let (status, answer) = post(&ci, &path, &place.spk("demo", version, ""));
        assert_eq!(status, 201, "{answer}");
        answer
    };
    let body = place.spk("demo", "9.0-1", "");
    assert_eq!(post(&ci, "/api/packages?channel=x", &body).0, 422);
    assert_eq!(up("1.0-1", "")["channel"], "stable");
    let beta = up("2.0-1", "?channel=beta");
    assert_eq!(beta["channel"], "beta");
    let canary = up("3.0-1", "?channel=canary");
    for (held, more) in [(&beta, ""), (&canary, "?channel=beta")] {
        let path = format!("/api/packages/{}/release{more}", sha(held));
        assert_eq!(post(&boss, &path, b"").0, 200);
    }
    place.good(&["approve", "demo", "1.0-1"]);
    let channels: Vec<_> = place
        .lines(&["list"])
        .iter()
        .map(|r| format!("{} {}", r["version"], r["channel"]).replace('"', ""))
        .collect();
    assert_eq!(channels, ["2.0-1 beta", "3.0-1 beta", "1.0-1 stable"]);
    wait_for("listed", || offered(&server) == ["demo 1.0-1"]);
    let path = |what: &str| format!("/api/packages/{}/{what}", sha(&canary));
    // Moving decides what devices get, so it takes the right to release.
    for token in [&ci, &yank] {
        assert_eq!(post(token, &path("move?channel=stable"), b"").0, 403);
    }
    assert_eq!(post(&boss, &path("move?channel=x"), b"").0, 422);
    assert_eq!(offered(&server), ["demo 1.0-1"]);
    assert_eq!(post(&boss, &path("move?channel=stable"), b"").0, 200);
    wait_for("moved", || offered(&server) == ["demo 3.0-1"]);
    assert_eq!(post(&yank, &path("yank?reason=loses%20data"), b"").0, 200);
    wait_for("withdrawn", || offered(&server) == ["demo 1.0-1"]);
    let list = place.lines(&["list"]);
    assert_eq!(list[1]["reason"], "loses data");
    assert_eq!(post(&yank, &path("unyank?reason=x"), b"").0, 200);
    assert_eq!(place.lines(&["list"])[1]["reason"], "");
}

/// What spksrc does: HTTPie with `--auth KEY:` and the file as the body.
#[test]
fn make_publish_works_as_with_spkrepo() {
    let place = Place::new();
    let ci = place.uploader();
    let server = place.serve("");
    let body = place.spk("demo", "1.0-1", "");
    let login = base64::engine::general_purpose::STANDARD.encode(format!("{ci}:"));
    let mut request = format!(
        "POST /api/packages HTTP/1.1\r\nHost: {}\r\nUser-Agent: HTTPie/3.2.4\r\nAccept-Encoding: gzip, deflate\r\nAccept: application/json, */*;q=0.5\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Basic {login}\r\n\r\n",
        server.address,
        body.len()
    )
    .into_bytes();
    request.extend(&body);
    let mut stream = TcpStream::connect(server.address).unwrap();
    stream.write_all(&request).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 201 "), "{answer}");
}

#[test]
fn uploads_are_off_unless_switched_on() {
    let place = Place::new();
    let ci = place.uploader();
    let demo = place.spk("demo", "1.0-1", "");
    let data = place.path("data");
    let config = format!("data = \"{}\"\n", data.display());
    let server = Server::start(&place.path("folder"), &config);
    assert_eq!(upload(&server, &ci, &demo).0, 404);
    assert_eq!(sockets(keeper(server.child.id())), 1);
    drop(server);
    // On an address of its own the feed knows nothing about it, and the other
    // way round.
    let own = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let server = place.serve(&format!("listen = \"{own}\""));
    assert_eq!(upload(&server, &ci, &demo).0, 404);
    let login = format!("Bearer {ci}");
    assert_eq!(
        send(own, "GET", "/?arch=kvmx64&build=90080", "", b"").0,
        404
    );
    assert_eq!(send(own, "POST", "/api/packages", &login, &demo).0, 201);
    drop(server);
    // There, its own networks decide.
    for (network, expected) in [("192.0.2.0/24", 404), ("127.0.0.0/8", 200)] {
        let own = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let limits = format!("listen = \"{own}\"\nallow_from = [\"{network}\"]");
        let _server = place.serve(&limits);
        let (status, _) = send(own, "POST", "/api/packages", &login, &demo);
        assert_eq!(status, expected, "{network}");
    }
    // Only from certain networks. The answer does not say that there is more.
    let server = place.serve("allow_from = [\"192.0.2.0/24\"]");
    let (status, answer) = upload(&server, &ci, &demo);
    assert_eq!(
        (status, &answer["error"]),
        (404, &Value::from("Not found."))
    );
    assert_eq!(offered(&server), [""; 0]);
}

/// The server has no way to the quarantine: neither to the files nor to the
/// decision, and it keeps its sandbox.
#[test]
fn the_server_cannot_reach_what_is_waiting() {
    let place = Place::new();
    let ci = place.uploader();
    let server = place.serve("");
    assert_eq!(upload(&server, &ci, &place.spk("demo", "1.0-1", "")).0, 201);
    assert_confined(&server.child);
    let keeper = keeper(server.child.id());
    assert_process_confined(keeper, 2);
    assert_eq!(sockets(keeper), 2);
    let data = std::fs::canonicalize(place.path("data")).unwrap();
    for process in std::fs::read_dir(format!("/proc/{}/fd", server.child.id())).unwrap() {
        let target = std::fs::read_link(process.unwrap().path()).unwrap();
        assert!(!target.starts_with(data.join("waiting")), "{target:?}");
        assert!(!target.starts_with(data.join("incoming")), "{target:?}");
    }
}

/// Many at once, and one that does nothing, do not disturb each other.
#[test]
fn several_uploads_at_once_do_not_mix() {
    let place = Place::new();
    let ci = place.uploader();
    let server = place.serve("");
    let mut idle = TcpStream::connect(server.address).unwrap();
    let head = format!(
        "POST /api/packages HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ci}\r\nContent-Length: 1000\r\n\r\nabc"
    );
    idle.write_all(head.as_bytes()).unwrap();
    wait_for("begun", || files(&place.path("data/incoming")) == 1);
    let bodies: Vec<_> = (1..=3)
        .map(|n| place.spk("demo", &format!("{n}.0-1"), ""))
        .collect();
    std::thread::scope(|scope| {
        for body in &bodies {
            scope.spawn(|| assert_eq!(upload(&server, &ci, body).0, 201));
        }
    });
    let waiting = place.lines(&["waiting"]);
    assert_eq!(waiting.len(), 3);
    for held in waiting {
        let content = std::fs::read(held["file"].as_str().unwrap()).unwrap();
        assert!(bodies.contains(&content));
    }
    // Somebody who changes the admin's database at the same time is no problem.
    place.good(&["approve", "demo", "2.0-1"]);
    wait_for("released", || offered(&server) == ["demo 2.0-1"]);
}

#[test]
fn tokens_do_not_come_back_with_a_backup() {
    let place = Place::new();
    let ci = place.uploader();
    let file = spk(&place.path("in"), "a.spk", "demo", "1.0-1", "");
    place.good(&["add", file.to_str().unwrap()]);
    {
        let server = place.serve("");
        assert_eq!(upload(&server, &ci, &place.spk("demo", "2.0-1", "")).0, 201);
    }
    let backup = place.path("backup");
    place.good(&["backup", backup.to_str().unwrap()]);
    place.good(&["token", "revoke", "ci"]);
    std::fs::rename(place.path("data"), place.path("before")).unwrap();
    place.good(&["restore", backup.to_str().unwrap()]);
    // A token that was revoked since must not live again, and what nobody
    // released is not there by accident.
    assert_eq!(place.lines(&["token", "list"]).len(), 0);
    assert_eq!(place.lines(&["waiting"]).len(), 0);
    assert_eq!(place.lines(&["list"]).len(), 1);
    let server = place.serve("");
    assert_eq!(upload(&server, &ci, &place.spk("demo", "3.0-1", "")).0, 401);
}
