//! Channels and private feeds through the finished program: who sees what, and
//! that nobody sees more.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Output;
use std::time::{Duration, Instant};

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

    fn add(&self, package: &str, version: &str, more: &[&str]) {
        let icon = "displayname=\"Demo\"\n";
        let file = spk(&self.path("in"), "x.spk", package, version, icon);
        let mut args = vec!["add", file.to_str().unwrap()];
        args.extend(more);
        self.good(&args);
    }

    /// The path of a private feed with a new key.
    fn key(&self, feed: &str, name: &str, more: &[&str]) -> String {
        let mut args = vec!["feed", "key", feed, name];
        args.extend(more);
        let line = self.good(&args);
        let path = line.trim().strip_suffix('/').unwrap().to_owned();
        assert!(path.starts_with("/f/nasdepotfeed_"), "{path}");
        path
    }

    fn lines(&self, args: &[&str]) -> Vec<Value> {
        let mut all = args.to_vec();
        all.extend(["--format", "json"]);
        self.good(&all)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn serve(&self, config: &str) -> Server {
        let data = self.path("data");
        let config = format!("data = \"{}\"\n{config}\n", data.display());
        Server::start(&self.path("folder"), &config)
    }
}

const QUERY: &str = "?unique=synology_kvmx64_virtualdsm&build=90080&language=enu&major=7&micro=1&arch=kvmx64&minor=4&package_update_channel=stable";

fn at(path: &str) -> String {
    format!("{path}{QUERY}")
}

/// Names and versions in a list, sorted.
fn listed(server: &Server, path: &str) -> Vec<String> {
    let mut all: Vec<_> = server
        .packages(&at(path))
        .iter()
        .map(|p| format!("{} {}", p["package"], p["version"]).replace('"', ""))
        .collect();
    all.sort();
    all
}

fn status(server: &Server, path: &str) -> u16 {
    let (head, _) = server.get(path);
    head.split(' ').nth(1).unwrap().parse().unwrap()
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Like [`wait_for`], for keys: wrong ones are counted, so one cannot ask often.
fn patiently(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..9 {
        std::thread::sleep(Duration::from_secs(2));
        if done() {
            return;
        }
    }
    panic!("{what}");
}

/// Paths of everything a list links to.
fn links(server: &Server, path: &str) -> Vec<String> {
    let mut all = Vec::new();
    for package in server.packages(&at(path)) {
        all.push(server.path_of(&package["link"]));
        for name in ["thumbnail", "thumbnail_retina"] {
            for link in package[name].as_array().into_iter().flatten() {
                all.push(server.path_of(link));
            }
        }
    }
    all
}

#[test]
fn a_channel_contains_everything_that_is_more_mature() {
    let place = Place::new();
    place.add("demo", "1.0-1", &[]);
    place.add("demo", "2.0-1", &["--channel", "beta"]);
    place.add("demo", "3.0-1", &["--channel", "canary"]);
    place.add("fresh", "1.0-1", &["--channel", "canary"]);
    spk(&place.path("folder"), "f.spk", "folder", "1.0-1", "");
    let server = place.serve("");
    let all = |path: &str| listed(&server, path);
    assert_eq!(all("/"), ["demo 1.0-1", "folder 1.0-1"]);
    assert_eq!(all("/stable/"), all("/"));
    assert_eq!(all("/beta/"), ["demo 2.0-1", "folder 1.0-1"]);
    assert_eq!(all("/beta"), all("/beta/"));
    let canary = ["demo 3.0-1", "folder 1.0-1", "fresh 1.0-1"];
    assert_eq!(all("/canary/"), canary);
    for unknown in ["/nightly/", "/Beta/", "/beta/x", "/beta//"] {
        assert_eq!(status(&server, &at(unknown)), 404, "{unknown}");
    }
    // Links work wherever they were found.
    for link in links(&server, "/canary/") {
        assert_eq!(status(&server, &link), 200, "{link}");
    }
    place.good(&["move", "demo", "3.0-1", "--channel", "stable"]);
    wait_for("moved", || all("/") == ["demo 3.0-1", "folder 1.0-1"]);
    place.good(&["move", "demo", "3.0-1", "--channel", "canary"]);
    wait_for("moved back", || all("/") == ["demo 1.0-1", "folder 1.0-1"]);
    // A restart remembers it.
    drop(server);
    let server = place.serve("");
    assert_eq!(listed(&server, "/beta/"), ["demo 2.0-1", "folder 1.0-1"]);
    let channels: Vec<_> = place
        .lines(&["list"])
        .iter()
        .map(|r| r["channel"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(channels, ["stable", "beta", "canary", "canary"]);
    assert_eq!(
        place
            .run(&["move", "demo", "1.0-1", "--channel", "x"])
            .status
            .code(),
        Some(2)
    );
    let page = server.get("/beta/");
    assert!(page.0.contains(" 400 "));
    let html = get(server.address, "/beta/", "Accept: text/html\r\n").1;
    let html = String::from_utf8(html).unwrap();
    assert!(html.contains("/beta/</code>") && html.contains("2.0-1"));
    assert!(!html.contains("3.0-1"), "{html}");
}

#[test]
fn a_private_package_is_only_in_its_feed() {
    let place = Place::new();
    place.add("demo", "1.0-1", &[]);
    place.add("secret", "1.0-1", &[]);
    place.add("secret", "2.0-1", &["--channel", "beta"]);
    place.add("other", "1.0-1", &[]);
    // Also through the folder it does not become public.
    spk(&place.path("folder"), "s.spk", "secret", "3.0-1", "");
    spk(&place.path("folder"), "t.spk", "Secret", "4.0-1", "");
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    place.good(&["feed", "create", "family"]);
    place.good(&["feed", "add", "family", "other"]);
    let team = place.key("team", "nas", &[]);
    let family = place.key("family", "nas", &[]);
    let server = place.serve("");
    for channel in ["/", "/beta/", "/canary/"] {
        assert_eq!(listed(&server, channel), ["demo 1.0-1"], "{channel}");
    }
    let html = |path: &str| {
        let (_, body) = get(server.address, path, "Accept: text/html\r\n");
        String::from_utf8(body).unwrap()
    };
    assert!(!html("/").contains("secret") && !html("/canary/").contains("secret"));
    assert!(html(&team).contains("secret") && !html(&team).contains("demo"));
    assert!(html(&team).contains(&format!("{team}/</code>")));
    let mine = ["Secret 4.0-1", "secret 3.0-1"];
    for path in [team.clone(), format!("{team}/"), format!("{team}/stable/")] {
        assert_eq!(listed(&server, &path), mine, "{path}");
    }
    assert_eq!(listed(&server, &family), ["other 1.0-1"]);
    let all = links(&server, &team);
    assert!(all.len() >= 2);
    for link in &all {
        assert_eq!(status(&server, link), 200, "{link}");
        // What DSM appends changes nothing.
        assert_eq!(
            status(&server, &format!("{link}&unique=x&build=90080")),
            200
        );
        // The same package without the proof, or with that of another one.
        let bare = link.split('?').next().unwrap();
        assert_eq!(status(&server, bare), 404, "{bare}");
        let foreign = links(&server, &family)[0].clone();
        let proof = foreign.split('?').nth(1).unwrap();
        assert_eq!(status(&server, &format!("{bare}?{proof}")), 404);
        let cut = &link[..link.len() - 1];
        assert_eq!(status(&server, cut), 404);
        // The key itself is in no link.
        assert!(!link.contains("nasdepotfeed"), "{link}");
    }
    // The folder of the storage is no way in either.
    place.add("demo", "2.0-1", &[]);
    wait_for("new version", || listed(&server, "/") == ["demo 2.0-1"]);
    assert_eq!(listed(&server, &team), mine);
}

/// Answers are prepared and remembered. Nobody may get those of others.
#[test]
fn prepared_answers_belong_to_one_audience() {
    let place = Place::new();
    place.add("demo", "1.0-1", &[]);
    place.add("demo", "2.0-1", &["--channel", "beta"]);
    place.add("secret", "1.0-1", &[]);
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    let (a, b) = (place.key("team", "a", &[]), place.key("team", "b", &[]));
    let server = place.serve("");
    let orders: [[&str; 4]; 3] = [
        ["/", "/beta/", &a, &b],
        [&b, &a, "/beta/", "/"],
        [&a, "/", &b, "/beta/"],
    ];
    for order in orders {
        for path in order {
            let expected = match path {
                "/" => "demo 1.0-1",
                "/beta/" => "demo 2.0-1",
                _ => "secret 1.0-1",
            };
            assert_eq!(listed(&server, path), [expected], "{path}");
        }
    }
    // Links contain the key they were made with, so they can be told apart.
    let of_a = links(&server, &a);
    assert_ne!(of_a, links(&server, &b));
    assert_eq!(links(&server, &a), of_a);
    place.good(&["feed", "revoke", "team", "b"]);
    wait_for("revoked", || status(&server, &at(&b)) == 404);
    assert_eq!(status(&server, &of_a[0]), 200);
}

#[test]
fn a_revoked_key_takes_its_links_with_it() {
    let place = Place::new();
    place.add("secret", "1.0-1", &[]);
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    let key = place.key("team", "nas", &[]);
    let server = place.serve("");
    let link = links(&server, &key)[0].clone();
    assert_eq!(status(&server, &link), 200);
    place.good(&["feed", "revoke", "team", "nas"]);
    wait_for("revoked", || status(&server, &link) == 404);
    assert_eq!(status(&server, &at(&key)), 404);
    // For good, and its name is not free either.
    let again = place.run(&["feed", "key", "team", "nas"]);
    assert_eq!(again.status.code(), Some(2));
    // A package that leaves the feed leaves the links as well.
    let key = place.key("team", "second", &[]);
    patiently("second key", || status(&server, &at(&key)) == 200);
    let link = links(&server, &key)[0].clone();
    place.good(&["feed", "create", "other"]);
    place.good(&["feed", "add", "other", "secret"]);
    place.good(&["feed", "remove", "team", "secret"]);
    wait_for("removed", || status(&server, &link) == 404);
}

/// DSM keeps the list for a while and uses the links in it, also after a restart.
#[test]
fn links_outlive_a_restart() {
    let place = Place::new();
    place.add("secret", "1.0-1", &[]);
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    let key = place.key("team", "nas", &[]);
    let config = format!("data = \"{}\"\n", place.path("data").display());
    let server = Server::start(&place.path("folder"), &config);
    let before = links(&server, &key);
    drop(server);
    let server = Server::start(&place.path("folder"), &config);
    for link in &before {
        assert_eq!(status(&server, link), 200, "{link}");
    }
    // What ends them is the key, then as well.
    place.good(&["feed", "revoke", "team", "nas"]);
    drop(server);
    let server = Server::start(&place.path("folder"), &config);
    for link in &before {
        assert_eq!(status(&server, link), 404, "{link}");
    }
}

#[test]
fn keys_are_limited_to_networks_and_time() {
    let place = Place::new();
    place.add("secret", "1.0-1", &[]);
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    let here = place.key("team", "here", &["--from", "127.0.0.0/8", "--days", "1"]);
    let away = place.key("team", "away", &["--from", "192.0.2.0/24"]);
    let server = place.serve("trusted_proxies = [\"127.0.0.1/32\"]");
    let asked = |path: &str, ip: &str| {
        let from = format!("X-Forwarded-For: {ip}\r\n");
        let (head, body) = get(server.address, path, &from);
        (head.contains(" 200 "), body)
    };
    assert!(asked(&at(&here), "127.0.0.1").0);
    assert!(!asked(&at(&here), "192.0.2.7").0);
    let (good, body) = asked(&at(&away), "192.0.2.7");
    assert!(good && !asked(&at(&away), "198.51.100.1").0);
    let list: Value = serde_json::from_slice(&body).unwrap();
    let link = server.path_of(&list["packages"][0]["link"]);
    // The link is bound to the network as well.
    assert!(asked(&link, "192.0.2.8").0);
    assert!(!asked(&link, "198.51.100.1").0);
    let keys = place.lines(&["feed", "list"]);
    let keys = keys[0]["keys"].as_array().unwrap();
    let expires = keys[0]["expires"].as_i64().unwrap();
    assert_eq!(expires - keys[0]["created"].as_i64().unwrap(), 24 * 60 * 60);
    assert_eq!(keys[1]["expires"], Value::Null);
}

#[test]
fn guessing_keys_is_stopped_early() {
    let place = Place::new();
    place.add("demo", "1.0-1", &[]);
    place.good(&["feed", "create", "team"]);
    let key = place.key("team", "nas", &[]);
    let server = place.serve("");
    let mut answers = Vec::new();
    for attempt in 0..14 {
        let guess = match attempt % 3 {
            0 => nasdepot::token::Secret::generate_key().unwrap(),
            _ => nasdepot::token::Secret::generate().unwrap(),
        };
        answers.push(status(&server, &at(&format!("/f/{}/", guess.reveal()))));
    }
    assert_eq!(answers[..10], [404; 10]);
    assert_eq!(answers[11..], [429; 3]);
    // A device with a good key does not suffer from the one next to it.
    assert_eq!(status(&server, &at(&key)), 200);
    let wrong = nasdepot::token::Secret::generate_key().unwrap();
    let wrong = format!("/f/{}/", wrong.reveal());
    assert_eq!(status(&server, &at(&wrong)), 429);
    assert_eq!(listed(&server, "/"), ["demo 1.0-1"]);
}

#[test]
fn a_private_server_tells_strangers_nothing() {
    let place = Place::new();
    place.add("demo", "1.0-1", &[]);
    place.add("secret", "1.0-1", &[]);
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    let key = place.key("team", "nas", &[]);
    let server = place.serve("main_feed = false");
    let sha = |name: &str| {
        let list = place.lines(&["list"]);
        let found = list.iter().find(|r| r["package"] == name).unwrap();
        found["sha256"].as_str().unwrap().to_owned()
    };
    for path in ["/", "/beta/", "/stable/", "/canary/"] {
        assert_eq!(status(&server, &at(path)), 404, "{path}");
        let html = get(server.address, path, "Accept: text/html\r\n");
        assert!(html.0.contains(" 404 "), "{path}");
    }
    for name in ["demo", "secret"] {
        assert_eq!(status(&server, &format!("/dl/{}/x.spk", sha(name))), 404);
        assert_eq!(status(&server, &format!("/icon/{}/64.png", sha(name))), 404);
    }
    assert_eq!(listed(&server, &key), ["secret 1.0-1"]);
    let link = links(&server, &key)[0].clone();
    assert_eq!(status(&server, &link), 200);
    // A proof for one package opens no other one of the same server.
    let proof = link.split('?').nth(1).unwrap();
    let demo = format!("/dl/{}/x.spk?{proof}", sha("demo"));
    assert_eq!(status(&server, &demo), 404);
}

#[test]
fn keys_are_in_no_log_and_nowhere_on_the_disk() {
    let place = Place::new();
    place.add("secret", "1.0-1", &[]);
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    let key = place.key("team", "nas", &[]);
    let log = place.path("log");
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let config = place.path("config.toml");
    std::fs::write(&config, format!("listen = \"{address}\"\n")).unwrap();
    let mut child = program(&["serve", "--config", config.to_str().unwrap()])
        .env("NASDEPOT_DATA", place.path("data"))
        .env("NASDEPOT_LOG", "trace")
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    wait_for("started", || TcpStream::connect(address).is_ok());
    wait_for("listed", || get(address, &at(&key), "").0.contains(" 200 "));
    let (_, body) = get(address, &at(&key), "");
    let list: Value = serde_json::from_slice(&body).unwrap();
    let link = list["packages"][0]["link"].as_str().unwrap().to_owned();
    let path = link.strip_prefix(&format!("http://{address}")).unwrap();
    assert!(get(address, path, "").0.contains(" 200 "));
    let broken = format!("{}x", at(&key).replace('?', "x?"));
    assert!(get(address, &broken, "").0.contains(" 404 "));
    child.kill().unwrap();
    child.wait().unwrap();
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("Download"), "{text}");
    let mut all = vec![text.into_bytes()];
    all.push(std::fs::read(place.path("data/nasdepot.db")).unwrap());
    place.good(&["backup", place.path("backup").to_str().unwrap()]);
    for file in std::fs::read_dir(place.path("backup")).unwrap().flatten() {
        if file.file_type().unwrap().is_file() {
            all.push(std::fs::read(file.path()).unwrap());
        }
    }
    for args in [vec!["feed", "list"], vec!["audit"]] {
        all.push(place.good(&args).into_bytes());
        let mut json = args;
        json.extend(["--format", "json"]);
        all.push(place.good(&json).into_bytes());
    }
    let signature = link.split("s=").nth(1).unwrap();
    for secret in [&key[3..40], &signature[..40]] {
        for content in &all {
            let part = secret.as_bytes();
            assert!(!content.windows(part.len()).any(|w| w == part), "{secret}");
        }
    }
}

/// A backup that forgets what is private would publish it.
#[test]
fn private_stays_private_after_a_restore() {
    let place = Place::new();
    place.add("demo", "1.0-1", &[]);
    place.add("secret", "1.0-1", &["--channel", "beta"]);
    place.add("gone", "1.0-1", &[]);
    place.good(&[
        "yank",
        "gone",
        "1.0-1",
        "--reason",
        "destroys \u{202e}data\n",
    ]);
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    let old = place.key("team", "nas", &[]);
    let backup = place.path("backup");
    place.good(&["backup", backup.to_str().unwrap()]);
    let before = place.lines(&["list"]);
    std::fs::rename(place.path("data"), place.path("before")).unwrap();
    place.good(&["restore", backup.to_str().unwrap()]);
    let after = place.lines(&["list"]);
    assert_eq!(before, after);
    assert_eq!(after[1]["channel"], "beta");
    let reason = after[2]["reason"].as_str().unwrap();
    assert!(reason.starts_with("destroys ") && !reason.contains('\u{202e}'));
    let feeds = place.lines(&["feed", "list"]);
    assert_eq!(feeds[0]["packages"], serde_json::json!(["secret"]));
    // Keys do not come back: one that was revoked since must not work again.
    assert_eq!(feeds[0]["keys"], serde_json::json!([]));
    let server = place.serve("");
    assert_eq!(listed(&server, "/canary/"), ["demo 1.0-1"]);
    assert_eq!(status(&server, &at(&old)), 404);
    let new = place.key("team", "nas", &[]);
    patiently("new key", || status(&server, &at(&new)) == 200);
    assert_eq!(listed(&server, &format!("{new}/beta/")), ["secret 1.0-1"]);
}

#[test]
fn nothing_becomes_public_by_accident() {
    let place = Place::new();
    place.add("secret", "1.0-1", &[]);
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    let refused = place.run(&["feed", "remove", "team", "secret"]);
    assert_eq!(refused.status.code(), Some(2));
    let server = place.serve("");
    assert_eq!(listed(&server, "/"), [""; 0]);
    // In two private feeds it may leave one of them.
    place.good(&["feed", "create", "family"]);
    place.good(&["feed", "add", "family", "secret"]);
    place.good(&["feed", "remove", "team", "secret"]);
    assert_eq!(
        place
            .run(&["feed", "remove", "family", "secret"])
            .status
            .code(),
        Some(2)
    );
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(listed(&server, "/"), [""; 0]);
    place.good(&["feed", "remove", "family", "secret", "--make-public"]);
    wait_for("public", || listed(&server, "/") == ["secret 1.0-1"]);
    for bad in ["", "a b", "a/b", "ä"] {
        assert_eq!(place.run(&["feed", "create", bad]).status.code(), Some(2));
        let add = place.run(&["feed", "add", "team", bad]);
        assert_eq!(add.status.code(), Some(2), "{bad}");
    }
    assert_eq!(
        place.run(&["feed", "create", "team"]).status.code(),
        Some(2)
    );
    assert_eq!(
        place.run(&["feed", "add", "x", "secret"]).status.code(),
        Some(2)
    );
    assert_eq!(
        place.run(&["feed", "key", "x", "nas"]).status.code(),
        Some(2)
    );
    assert_eq!(
        place.run(&["feed", "revoke", "team", "x"]).status.code(),
        Some(2)
    );
}

/// A withdrawn version leaves every list at once, also remembered ones.
#[test]
fn a_withdrawn_version_disappears_everywhere() {
    let place = Place::new();
    place.add("demo", "1.0-1", &[]);
    place.add("demo", "2.0-1", &["--channel", "beta"]);
    place.add("secret", "1.0-1", &[]);
    place.good(&["feed", "create", "team"]);
    place.good(&["feed", "add", "team", "secret"]);
    let key = place.key("team", "nas", &[]);
    let server = place.serve("");
    let paths = ["/", "/beta/", "/canary/", key.as_str()];
    let found: Vec<_> = paths.iter().flat_map(|path| links(&server, path)).collect();
    for link in &found {
        assert_eq!(status(&server, link), 200);
    }
    for (package, version) in [("demo", "1.0-1"), ("demo", "2.0-1"), ("secret", "1.0-1")] {
        place.good(&["yank", package, version, "--reason", "broken"]);
    }
    for path in paths {
        wait_for(path, || listed(&server, path).is_empty());
    }
    for link in &found {
        assert_eq!(status(&server, link), 404, "{link}");
    }
    assert!(place.good(&["list"]).contains("broken"));
    let log = place.lines(&["audit"]);
    let last = log.last().unwrap()["detail"].as_str().unwrap();
    assert!(last.ends_with("reason broken"), "{last}");
}

/// Package Center has to reach the links the way it reached the list. On the NAS
/// itself or at home the name of `public_url` may not resolve (4501).
#[test]
fn links_lead_back_the_way_the_device_came() {
    let place = Place::new();
    place.add("demo", "1.0-1", &[]);
    let server = place.serve("public_url = \"https://packages.example.com/spk/\"");
    let link = |host: &str, headers: &str| {
        let text = format!(
            "GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{headers}\r\n",
            at("/")
        );
        let (head, body) = request(server.address, &text);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let value: Value = serde_json::from_slice(&body).unwrap();
        value["packages"][0]["link"].as_str().unwrap().to_owned()
    };
    let own = server.address.to_string();
    let direct = link(&own, "");
    assert!(direct.starts_with(&format!("http://{own}/dl/")), "{direct}");
    assert_eq!(status(&server, &server.path_of(&Value::from(direct))), 200);
    let public = "https://packages.example.com/spk/dl/";
    for headers in [
        "X-Forwarded-For: 192.0.2.1\r\n",
        "X-Forwarded-Proto: https\r\n",
        "X-Forwarded-Host: packages.example.com\r\n",
        "X-Real-IP: 192.0.2.1\r\n",
        "Forwarded: for=192.0.2.1\r\n",
    ] {
        assert!(link(&own, headers).starts_with(public), "{headers}");
    }
    for host in ["packages.example.com", "PACKAGES.example.com:8443"] {
        assert!(link(host, "").starts_with(public), "{host}");
    }
    // Another name is the way this device came.
    let other = link("nas.example.com:5080", "");
    assert!(
        other.starts_with("http://nas.example.com:5080/dl/"),
        "{other}"
    );
    // Nothing a device sends ends up in a link unchecked.
    assert!(link("a\"b", "").starts_with(public));
}

/// DSM 7.4 files entries of other sources that say `"beta": true` under
/// `beta_packages`, where Package Center never looks: updates could not be installed.
#[test]
fn beta_versions_go_to_beta_devices_without_saying_so() {
    let place = Place::new();
    let file = spk(
        &place.path("in"),
        "x.spk",
        "trial",
        "1.0-1",
        "beta=\"yes\"\n",
    );
    place.good(&["add", file.to_str().unwrap()]);
    let server = place.serve("");
    assert_eq!(server.packages(&at("/")), [] as [Value; 0]);
    let beta = at("/").replace("channel=stable", "channel=beta");
    let listed = server.packages(&beta);
    assert_eq!(listed.len(), 1);
    assert!(listed[0].get("beta").is_none(), "{listed:?}");
}
