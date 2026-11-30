//! Taking over releases through the finished program, from a server of our own
//! that behaves well, badly, or like an attacker.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: String,
    body: Vec<u8>,
    /// Announce more than is sent.
    short: bool,
}

fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status: 200,
        headers: String::new(),
        body: body.into(),
        short: false,
    }
}

fn moved(to: &str) -> Reply {
    Reply {
        status: 302,
        headers: format!("Location: {to}\r\n"),
        ..ok("")
    }
}

/// Another server with a certificate of its own.
struct Far {
    address: SocketAddr,
    authority: String,
    config: Arc<rustls::ServerConfig>,
    replies: Arc<Mutex<HashMap<String, Reply>>>,
    /// Requests as they arrived: the first line and all headers.
    seen: Arc<Mutex<Vec<String>>>,
}

impl Far {
    fn new() -> Self {
        Self::called(&["localhost", "127.0.0.1"])
    }

    fn called(names: &[&str]) -> Self {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let made = rcgen::generate_simple_self_signed(names).unwrap();
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], PrivateKeyDer::Pkcs8(key))
            .unwrap();
        Self::with(Arc::new(config), made.cert.pem())
    }

    /// Another server on the same machine, with the same certificate.
    fn twin(&self) -> Self {
        Self::with(Arc::clone(&self.config), self.authority.clone())
    }

    fn with(config: Arc<rustls::ServerConfig>, authority: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let replies: Arc<Mutex<HashMap<String, Reply>>> = Arc::default();
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let (known, log) = (Arc::clone(&replies), Arc::clone(&seen));
        let shared = Arc::clone(&config);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (config, known, log) = (shared.clone(), known.clone(), log.clone());
                std::thread::spawn(move || answer(stream, config, &known, &log));
            }
        });
        Self {
            address,
            authority,
            config,
            replies,
            seen,
        }
    }

    fn url(&self) -> String {
        format!("https://localhost:{}", self.address.port())
    }

    fn put(&self, path: &str, reply: Reply) {
        self.replies.lock().unwrap().insert(path.to_owned(), reply);
    }

    fn seen(&self) -> Vec<String> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }

    /// Offers files as releases, the newest first: tag, name, content.
    fn release(&self, all: &[(&str, &str, &[u8])]) {
        let mut list = Vec::new();
        for (number, (tag, name, content)) in all.iter().enumerate() {
            let path = format!("/files/{tag}/{name}");
            self.put(&path, ok(*content));
            list.push(json!({
                "id": number, "tag_name": tag, "draft": false,
                "prerelease": tag.ends_with("rc"),
                "assets": [{
                    "id": Sha256::digest(content)[..4].iter().fold(0u64, |n, b| n * 256 + u64::from(*b)),
                    "name": name, "size": content.len(),
                    "browser_download_url": format!("{}{path}", self.url()),
                }],
            }));
        }
        self.list(&Value::from(list));
    }

    fn list(&self, list: &Value) {
        self.put(
            "/api/v1/repos/team/demo/releases?limit=30&draft=false",
            ok(list.to_string()),
        );
    }
}

fn answer(
    stream: TcpStream,
    config: Arc<rustls::ServerConfig>,
    known: &Mutex<HashMap<String, Reply>>,
    log: &Mutex<Vec<String>>,
) {
    let connection = rustls::ServerConnection::new(config).unwrap();
    let mut stream = BufReader::new(rustls::StreamOwned::new(connection, stream));
    let mut request = String::new();
    loop {
        let mut line = String::new();
        match stream.read_line(&mut line) {
            Ok(count) if count > 2 => request.push_str(&line),
            Ok(_) if !request.is_empty() => break,
            _ => return,
        }
    }
    let path = request.split(' ').nth(1).unwrap_or_default().to_owned();
    log.lock().unwrap().push(request.to_lowercase());
    let reply = known.lock().unwrap().get(&path).cloned();
    let reply = reply.unwrap_or(Reply {
        status: 404,
        ..ok("nothing here")
    });
    let length = reply.body.len() + if reply.short { 10 } else { 0 };
    let head = format!(
        "HTTP/1.1 {} X\r\nContent-Length: {length}\r\nConnection: close\r\n{}\r\n",
        reply.status, reply.headers
    );
    let stream = stream.get_mut();
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&reply.body);
    let _ = stream.flush();
    stream.conn.send_close_notify();
    let _ = stream.flush();
}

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
        command.env("SMARTSPK_DATA", self.path("data"));
        command.output().unwrap()
    }

    fn good(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        out(&output)
    }

    fn spk(&self, package: &str, version: &str) -> Vec<u8> {
        std::fs::read(spk(&self.path("in"), "x.spk", package, version, "")).unwrap()
    }

    /// Adds the source `demo` and returns the secret of its webhook.
    fn source(&self, far: &Far, more: &[&str]) -> String {
        let authority = self.path("ca.pem");
        std::fs::write(&authority, &far.authority).unwrap();
        let url = far.url();
        let mut args = vec!["source", "add", "demo", "--kind", "forgejo", "--url", &url];
        args.extend(["--repository", "team/demo", "--package", "demo"]);
        args.extend(["--ca-file", authority.to_str().unwrap()]);
        if !more.contains(&"--allow-network") {
            args.extend(["--allow-network", "127.0.0.0/8", "--allow-network", "::1"]);
        }
        args.extend(more);
        self.good(&args).trim().to_owned()
    }

    fn check(&self) -> String {
        let output = self.run(&["source", "check", "demo"]);
        out(&output)
    }

    fn lines(&self, args: &[&str]) -> Vec<Value> {
        let mut all = args.to_vec();
        all.extend(["--format", "json"]);
        self.good(&all)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Versions and channels of what is waiting, sorted.
    fn waiting(&self) -> Vec<String> {
        let mut all: Vec<_> = self
            .lines(&["waiting"])
            .iter()
            .map(|w| format!("{} {}", w["version"], w["channel"]).replace('"', ""))
            .collect();
        all.sort();
        all
    }

    fn serve(&self, config: &str) -> Server {
        let data = self.path("data");
        let config = format!(
            "data = \"{}\"\n{config}\n[imports]\nenabled = true\nevery_minutes = 0\n",
            data.display()
        );
        Server::start(&self.path("folder"), &config)
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn nothing_left(place: &Place) {
    let left = std::fs::read_dir(place.path("data/incoming"))
        .unwrap()
        .count();
    assert_eq!(left, 0);
}

#[test]
fn releases_are_taken_over_into_the_quarantine_and_only_once() {
    let (place, far) = (Place::new(), Far::new());
    place.source(&far, &["--prereleases", "beta"]);
    let (one, two) = (place.spk("demo", "1.0-1"), place.spk("demo", "2.0-1"));
    let foreign = place.spk("other", "1.0-1");
    far.release(&[
        ("v2rc", "demo-2.spk", &two),
        ("v1", "demo-1.spk", &one),
        ("v0", "other.spk", &foreign),
        ("old", "demo-0.spk", &place.spk("demo", "0.1-1")),
    ]);
    let text = place.check();
    assert!(text.contains("demo-1.spk: waits for its release"), "{text}");
    assert!(
        text.contains("other.spk: The source is not for this package."),
        "{text}"
    );
    assert!(!text.contains("demo-0.spk"), "{text}");
    assert_eq!(place.waiting(), ["1.0-1 stable", "2.0-1 beta"]);
    assert_eq!(place.lines(&["waiting"])[0]["token"], "source-demo");
    assert_eq!(place.lines(&["list"]).len(), 0);
    // Nothing is fetched twice, whatever became of it.
    far.seen();
    assert!(place.check().contains("Nothing new"));
    let seen = far.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    place.good(&["reject", "demo", "1.0-1"]);
    place.check();
    assert_eq!(place.waiting(), ["2.0-1 beta"]);
    place.good(&["source", "forget", "demo"]);
    place.check();
    assert_eq!(place.waiting(), ["1.0-1 stable", "2.0-1 beta"]);
    // A file that was replaced is another one, and cannot replace anything.
    place.good(&["approve", "demo", "1.0-1"]);
    assert_eq!(place.lines(&["list"])[0]["origin"], "source");
    let other = std::fs::read(spk(
        &place.path("in"),
        "y.spk",
        "demo",
        "1.0-1",
        "displayname=\"X\"\n",
    ))
    .unwrap();
    far.release(&[("v1", "demo-1.spk", &other)]);
    let text = place.check();
    assert!(text.contains("exists already"), "{text}");
    assert_eq!(place.lines(&["list"]).len(), 1);
    let shown = place.lines(&["source", "show", "demo"]);
    assert!(
        shown
            .iter()
            .any(|one| one["outcome"].as_str().unwrap().contains("exists already"))
    );
    nothing_left(&place);
}

#[test]
fn private_networks_are_out_of_reach_unless_named() {
    let (place, far) = (Place::new(), Far::new());
    place.source(&far, &["--allow-network", "192.0.2.0/24"]);
    far.release(&[("v1", "demo-1.spk", &place.spk("demo", "1.0-1"))]);
    let text = place.check();
    assert!(text.contains("not allowed"), "{text}");
    assert_eq!(far.seen(), [""; 0]);
    // Neither through the list nor through a redirect.
    let (place, near) = (Place::new(), Far::new());
    place.source(&near, &["--allow-network", "127.0.0.1/32"]);
    let target = "https://127.0.0.2:1/secret.spk";
    near.put(
        "/api/v1/repos/team/demo/releases?limit=30&draft=false",
        moved(target),
    );
    let text = place.check();
    assert!(text.contains("127.0.0.2"), "{text}");
    assert!(text.contains("not allowed"), "{text}");
    for target in [
        "https://169.254.169.254/latest/meta-data",
        "https://[::ffff:127.0.0.2]:1/x",
        "https://0x7f000002/x",
        "https://2130706434/x",
    ] {
        let list = json!([{ "tag_name": "v1", "assets": [
            { "id": 1, "name": "a.spk", "size": 5, "browser_download_url": target }
        ]}]);
        near.list(&list);
        let text = place.check();
        assert!(text.contains("not allowed"), "{target}: {text}");
    }
    assert_eq!(place.waiting(), [""; 0]);
}

#[test]
fn only_https_to_a_server_that_can_prove_who_it_is() {
    let (place, far) = (Place::new(), Far::new());
    // A certificate nobody vouches for.
    let other = Far::new();
    let authority = place.path("other.pem");
    std::fs::write(&authority, &other.authority).unwrap();
    let url = far.url();
    let add = |name: &str, url: &str, more: &[&str]| {
        let mut args = vec!["source", "add", name, "--kind", "gitea", "--url", url];
        args.extend(["--repository", "team/demo", "--package", "demo"]);
        args.extend(["--allow-network", "127.0.0.0/8", "--allow-network", "::1"]);
        args.extend(more);
        place.run(&args)
    };
    let named = ["--ca-file", authority.to_str().unwrap()];
    assert!(add("wrong", &url, &named).status.success());
    assert!(add("usual", &url, &[]).status.success());
    far.release(&[("v1", "demo-1.spk", &place.spk("demo", "1.0-1"))]);
    for name in ["wrong", "usual"] {
        let output = place.run(&["source", "check", name]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(out(&output).contains("certificate"), "{output:?}");
    }
    // The right certificate, but for another name.
    let elsewhere = Far::called(&["git.example.com"]);
    std::fs::write(&authority, &elsewhere.authority).unwrap();
    assert!(add("name", &elsewhere.url(), &named).status.success());
    let output = place.run(&["source", "check", "name"]);
    assert!(out(&output).contains("certificate"), "{output:?}");
    assert_eq!(elsewhere.seen(), [""; 0]);
    assert_eq!(far.seen(), [""; 0]);
    let plain = format!("http://localhost:{}", far.address.port());
    for bad in [
        plain.as_str(),
        "https://user@example.com",
        "https://",
        "ftp://example.com",
        "https://e.com/?x",
    ] {
        assert_eq!(add("bad", bad, &[]).status.code(), Some(2), "{bad}");
    }
    // Nor does a redirect lead there.
    let (place, far) = (Place::new(), Far::new());
    place.source(&far, &[]);
    far.put(
        "/api/v1/repos/team/demo/releases?limit=30&draft=false",
        moved("http://localhost/x"),
    );
    assert!(place.check().contains("cannot be used"));
    std::fs::write(place.path("bad.pem"), "nonsense").unwrap();
    let bad = place.path("bad.pem");
    let args = [
        "source",
        "add",
        "n",
        "--kind",
        "forgejo",
        "--url",
        "https://localhost:1",
        "--repository",
        "a/b",
        "--package",
        "demo",
        "--ca-file",
        bad.to_str().unwrap(),
        "--allow-network",
        "127.0.0.0/8",
        "--allow-network",
        "::1",
    ];
    let refused = place.run(&args);
    assert_eq!(refused.status.code(), Some(2));
    let text = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(text.contains("authority is unreadable"), "{text}");
    // Nothing is left of the attempt.
    let sources = place.lines(&["source", "list"]);
    assert_eq!(sources.len(), 1);
}

#[test]
fn the_access_token_stays_with_its_server() {
    let (place, far) = (Place::new(), Far::called(&["localhost"]));
    let secret = place.path("token");
    std::fs::write(&secret, "top-secret-token\n").unwrap();
    place.source(&far, &["--token-file", secret.to_str().unwrap()]);
    std::fs::remove_file(&secret).unwrap();
    let content = place.spk("demo", "1.0-1");
    far.release(&[("v1", "demo-1.spk", &content)]);
    place.check();
    let seen = far.seen();
    assert_eq!(seen.len(), 2);
    for request in &seen {
        assert!(
            request.contains("authorization: token top-secret-token"),
            "{request}"
        );
        assert!(request.contains("user-agent: smartspk\r\n"), "{request}");
    }
    assert_eq!(place.waiting(), ["1.0-1 stable"]);
    // Redirected to another port, it is another server.
    let content = place.spk("demo", "2.0-1");
    far.release(&[("v2", "demo-2.spk", &content)]);
    let other = Far::called(&["localhost"]);
    other.put("/stolen.spk", ok(content));
    far.put(
        "/files/v2/demo-2.spk",
        moved(&format!("{}/stolen.spk", other.url())),
    );
    place.check();
    // It has another certificate, so nothing arrives; what counts is the request.
    for request in other.seen() {
        assert!(!request.contains("top-secret-token"), "{request}");
    }
    // It is readable for this user alone, and in no output.
    let kept = place.path("data/secrets/demo.token");
    let mode = std::fs::metadata(&kept).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    place.good(&["backup", place.path("backup").to_str().unwrap()]);
    let mut all = std::fs::read(place.path("data/smartspk.db")).unwrap();
    for file in std::fs::read_dir(place.path("backup")).unwrap().flatten() {
        if file.file_type().unwrap().is_file() {
            all.extend(std::fs::read(file.path()).unwrap());
        }
    }
    all.extend(place.good(&["source", "list"]).into_bytes());
    all.extend(
        place
            .good(&["source", "list", "--format", "json"])
            .into_bytes(),
    );
    all.extend(place.good(&["audit", "--format", "json"]).into_bytes());
    assert!(!String::from_utf8_lossy(&all).contains("top-secret"));
    place.good(&["source", "remove", "demo"]);
    assert_eq!(
        std::fs::read_dir(place.path("data/secrets"))
            .unwrap()
            .count(),
        0
    );
}

/// The same server under the same certificate, so that the request arrives.
#[test]
fn the_access_token_does_not_follow_a_redirect() {
    let (place, far) = (Place::new(), Far::new());
    let secret = place.path("token");
    std::fs::write(&secret, "top-secret-token").unwrap();
    place.source(&far, &["--token-file", secret.to_str().unwrap()]);
    let content = place.spk("demo", "1.0-1");
    far.release(&[("v1", "demo-1.spk", &content)]);
    // Another name of the same machine is another server.
    let elsewhere = format!("https://127.0.0.1:{}/elsewhere.spk", far.address.port());
    far.put("/files/v1/demo-1.spk", moved(&elsewhere));
    far.put("/elsewhere.spk", ok(content));
    let text = place.check();
    assert!(text.contains("waits for its release"), "{text}");
    let seen = far.seen();
    let with = |path: &str| {
        let found = seen.iter().find(|request| request.contains(path)).unwrap();
        found.contains("top-secret-token")
    };
    assert!(with("/releases") && with("/files/v1/demo-1.spk"));
    assert!(!with("/elsewhere.spk"), "{seen:?}");
    // So is another port, where somebody else may be listening.
    place.good(&["source", "forget", "demo"]);
    place.good(&["reject", "demo", "1.0-1"]);
    let twin = far.twin();
    twin.put("/twin.spk", ok(place.spk("demo", "1.0-1")));
    far.put(
        "/files/v1/demo-1.spk",
        moved(&format!("{}/twin.spk", twin.url())),
    );
    assert!(place.check().contains("waits for its release"));
    let seen_there = twin.seen();
    assert_eq!(seen_there.len(), 1);
    assert!(
        !seen_there[0].contains("top-secret-token"),
        "{seen_there:?}"
    );
    far.seen();
    // A path on the same server is the same server.
    place.good(&["source", "forget", "demo"]);
    place.good(&["reject", "demo", "1.0-1"]);
    far.put("/files/v1/demo-1.spk", moved("/elsewhere.spk"));
    assert!(place.check().contains("waits for its release"));
    let seen = far.seen();
    let last = seen.last().unwrap();
    assert!(last.contains("/elsewhere.spk") && last.contains("top-secret-token"));
    // Going round in circles ends.
    place.good(&["source", "forget", "demo"]);
    place.good(&["reject", "demo", "1.0-1"]);
    far.put("/elsewhere.spk", moved("/elsewhere.spk"));
    assert!(place.check().contains("too often"));
    assert!(far.seen().len() < 12);
}

#[test]
fn a_server_that_behaves_badly_achieves_nothing() {
    let (place, far) = (Place::new(), Far::new());
    place.source(&far, &[]);
    let content = place.spk("demo", "1.0-1");
    let path = "/api/v1/repos/team/demo/releases?limit=30&draft=false";
    let answers = [
        (ok("nonsense"), "list of releases"),
        (ok("{}"), "list of releases"),
        (ok("[".repeat(100_000)), "list of releases"),
        (ok(" ".repeat(9 * 1024 * 1024)), "more than is allowed"),
        (
            Reply {
                status: 500,
                ..ok("[]")
            },
            "answers with 500",
        ),
        (
            Reply {
                status: 401,
                ..ok("[]")
            },
            "answers with 401",
        ),
        (
            Reply {
                short: true,
                ..ok("[]")
            },
            "interrupted",
        ),
    ];
    for (reply, expected) in answers {
        far.put(path, reply);
        let output = place.run(&["source", "check", "demo"]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(out(&output).contains(expected), "{output:?}");
    }
    let file = |size: usize, more: &Value| {
        let mut asset = json!({ "id": 1, "name": "a.spk", "size": size,
            "browser_download_url": format!("{}/a.spk", far.url()) });
        for (name, value) in more.as_object().unwrap() {
            asset[name] = value.clone();
        }
        far.list(&json!([{ "tag_name": "v1", "assets": [asset] }]));
        place.good(&["source", "forget", "demo"]);
        let text = place.check();
        assert!(place.waiting().is_empty(), "{text}");
        nothing_left(&place);
        text
    };
    far.put("/a.spk", ok(content.clone()));
    let size = content.len();
    // More or less than announced, another checksum, nothing at all.
    assert!(file(size - 1, &json!({})).contains("more than is allowed"));
    let remembered = || place.lines(&["source", "show", "demo"]).len();
    file(size + 1, &json!({}));
    // It broke off, which may be better next time. The rest is final.
    assert_eq!(remembered(), 0);
    let wrong = format!("sha256:{}", "0".repeat(64));
    assert!(file(size, &json!({ "digest": wrong })).contains("checksum"));
    for odd in [0, usize::MAX / 2] {
        assert!(file(odd, &json!({})).contains("larger"), "{odd}");
        assert_eq!(remembered(), 1);
    }
    let elsewhere = json!({ "browser_download_url": "file:///etc/passwd" });
    file(size, &elsewhere);
    assert_eq!(remembered(), 1);
    file(size, &json!({ "browser_download_url": "" }));
    file(size, &json!({ "name": "../../a.txt" }));
    file(size, &json!({ "name": "x".repeat(5000) + ".spk" }));
    far.put(
        "/a.spk",
        Reply {
            short: true,
            ..ok(content.clone())
        },
    );
    file(size + 10, &json!({}));
    far.put(
        "/a.spk",
        Reply {
            status: 404,
            ..ok(content.clone())
        },
    );
    file(size, &json!({}));
    far.put("/a.spk", ok(vec![0; size]));
    file(size, &json!({}));
    // Names from there cannot do anything to the terminal.
    let text = file(size, &json!({ "name": "\u{1b}[2J\u{202e}.spk" }));
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{202e}'),
        "{text:?}"
    );
    // And after all that, a good file is simply taken.
    far.put("/a.spk", ok(content.clone()));
    let right = Sha256::digest(&content);
    let right: Vec<_> = right.iter().map(|b| format!("{b:02X}")).collect();
    far.list(
        &json!([{ "tag_name": "v1", "assets": [{ "id": 1, "name": "a.spk", "size": size,
        "digest": format!("sha256:{}", right.concat()),
        "browser_download_url": format!("{}/a.spk", far.url()) }] }]),
    );
    place.good(&["source", "forget", "demo"]);
    let text = place.check();
    assert!(text.contains("waits for its release"), "{text}");
}

#[test]
fn what_a_source_may_bring_is_limited() {
    let (place, far) = (Place::new(), Far::new());
    place.source(&far, &[]);
    let (one, two) = (place.spk("demo", "1.0-1"), place.spk("demo", "2.0-1"));
    far.release(&[("v2", "demo-2.spk", &two), ("v1", "demo-1.spk", &one)]);
    let config = place.path("limits.toml");
    let check = |limits: &str| {
        std::fs::write(&config, format!("[uploads]\n{limits}\n")).unwrap();
        let args = [
            "source",
            "check",
            "demo",
            "--config",
            config.to_str().unwrap(),
        ];
        out(&place.run(&args))
    };
    let full = check(&format!("min_free_bytes = {}", i64::MAX));
    assert!(full.contains("no room"), "{full}");
    let total = check(&format!("max_total_bytes = {}", one.len() - 1));
    assert!(total.contains("no room"), "{total}");
    assert_eq!(place.waiting(), [""; 0]);
    let some = check("max_waiting = 1");
    assert!(some.contains("Too many packages"), "{some}");
    assert_eq!(place.waiting(), ["2.0-1 stable"]);
    // Limits are something passing.
    check("");
    assert_eq!(place.waiting(), ["1.0-1 stable", "2.0-1 stable"]);
    // Not everything at once, and nothing is left out.
    let assets: Vec<_> = (0..25)
        .map(|n| {
            let name = format!("{n}.spk");
            far.put(&format!("/many/{n}"), ok("nonsense"));
            json!({ "id": 1000 + n, "name": name, "size": 8,
                "browser_download_url": format!("{}/many/{n}", far.url()) })
        })
        .collect();
    far.list(&json!([{ "tag_name": "v3", "assets": assets }]));
    let known = || place.lines(&["source", "show", "demo"]).len();
    let before = known();
    check("");
    assert_eq!(known(), before + 20);
    check("");
    assert_eq!(known(), before + 25);
    nothing_left(&place);
}

#[test]
fn something_passing_is_tried_again() {
    let (place, far) = (Place::new(), Far::new());
    place.source(&far, &[]);
    let content = place.spk("demo", "1.0-1");
    far.release(&[("v1", "demo-1.spk", &content)]);
    far.put(
        "/files/v1/demo-1.spk",
        Reply {
            status: 503,
            ..ok("")
        },
    );
    assert!(place.check().contains("503"));
    assert_eq!(place.lines(&["source", "show", "demo"]).len(), 0);
    far.put("/files/v1/demo-1.spk", ok(content));
    assert!(place.check().contains("waits for its release"));
}

#[test]
fn a_revoked_or_removed_source_brings_nothing() {
    let (place, far) = (Place::new(), Far::new());
    place.source(&far, &[]);
    far.release(&[("v1", "demo-1.spk", &place.spk("demo", "1.0-1"))]);
    place.good(&["token", "revoke", "source-demo"]);
    assert!(place.check().contains("revoked"));
    place.good(&["source", "remove", "demo"]);
    assert_eq!(place.check(), "");
    assert_eq!(far.seen(), [""; 0]);
    assert_eq!(place.waiting(), [""; 0]);
    // For good: nobody gets a source or a token of the same name.
    let add = [
        "source",
        "add",
        "demo",
        "--kind",
        "github",
        "--repository",
        "a/b",
        "--package",
        "demo",
    ];
    assert_eq!(place.run(&add).status.code(), Some(2));
    assert_eq!(
        place.run(&["source", "remove", "demo"]).status.code(),
        Some(2)
    );
    for bad in ["a", "a/b/c", "a/", "/b", "../b", "a/..", "a b/c", "a/b?x"] {
        let add = [
            "source",
            "add",
            "n",
            "--kind",
            "github",
            "--repository",
            bad,
            "--package",
            "demo",
        ];
        assert_eq!(place.run(&add).status.code(), Some(2), "{bad}");
    }
    let reserved = [
        "source",
        "add",
        "n",
        "--kind",
        "github",
        "--repository",
        "a/b",
        "--package",
        "FileStation",
    ];
    assert_eq!(place.run(&reserved).status.code(), Some(2));
    // No address is needed for github.com, and the token of a source is not one
    // anybody could know.
    let add = [
        "source",
        "add",
        "hub",
        "--kind",
        "github",
        "--repository",
        "a/b",
        "--package",
        "demo",
    ];
    place.good(&add);
    let list = place.lines(&["source", "list"]);
    assert_eq!(list[1]["base"], "https://api.github.com");
}

fn hook(server: &Server, name: &str, header: &str, secret: &str, body: &[u8]) -> u16 {
    use hmac::{KeyInit as _, Mac as _};
    let mut mac = hmac::Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    let sum: Vec<_> = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let prefix = if header.starts_with("X-Hub") {
        "sha256="
    } else {
        ""
    };
    let mut request = format!(
        "POST /api/hooks/{name} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n{header}: {prefix}{}\r\n\r\n",
        body.len(),
        sum.concat()
    )
    .into_bytes();
    request.extend(body);
    let mut stream = TcpStream::connect(server.address).unwrap();
    let _ = stream.write_all(&request);
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    answer.split(' ').nth(1).unwrap_or("0").parse().unwrap()
}

#[test]
fn a_webhook_has_its_source_asked_and_nothing_else() {
    let (place, far) = (Place::new(), Far::new());
    let secret = place.source(&far, &[]);
    far.release(&[("v1", "demo-1.spk", &place.spk("demo", "1.0-1"))]);
    // Another source there, which nobody asks for.
    let authority = place.path("ca.pem");
    let url = far.url();
    let mut other = vec!["source", "add", "quiet", "--kind", "forgejo", "--url", &url];
    other.extend(["--repository", "team/quiet", "--package", "quiet"]);
    other.extend(["--ca-file", authority.to_str().unwrap()]);
    other.extend(["--allow-network", "127.0.0.0/8", "--allow-network", "::1"]);
    place.good(&other);
    let server = place.serve("");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(far.seen(), [""; 0]);
    // Whoever does not know the secret achieves nothing.
    let evil = json!({ "repository": { "html_url": "https://evil.example.com" } }).to_string();
    for wrong in ["", "x", &secret[..secret.len() - 1]] {
        let status = hook(
            &server,
            "demo",
            "X-Forgejo-Signature",
            wrong,
            evil.as_bytes(),
        );
        assert_eq!(status, 401, "{wrong}");
    }
    let other = hook(&server, "unknown", "X-Forgejo-Signature", &secret, b"{}");
    assert_eq!(other, 401);
    let unsigned = hook(&server, "demo", "X-Nothing", &secret, b"{}");
    assert_eq!(unsigned, 401);
    let huge = hook(
        &server,
        "demo",
        "X-Forgejo-Signature",
        &secret,
        &vec![b' '; 300_000],
    );
    assert!(huge == 413 || huge == 0, "{huge}");
    assert_eq!(far.seen(), [""; 0]);
    // What is in the message does not matter, only who signed it.
    let status = hook(
        &server,
        "demo",
        "X-Forgejo-Signature",
        &secret,
        evil.as_bytes(),
    );
    assert_eq!(status, 202);
    wait_for("taken over", || place.waiting() == ["1.0-1 stable"]);
    assert_eq!(far.seen().len(), 2);
    // Often is not oftener.
    for header in ["X-Gitea-Signature", "X-Hub-Signature-256"] {
        assert_eq!(hook(&server, "demo", header, &secret, b"{}"), 202);
    }
    std::thread::sleep(Duration::from_millis(1000));
    assert_eq!(far.seen(), [""; 0]);
    // Uploads are another thing, and they are off here.
    let token = place.good(&[
        "token",
        "create",
        "ci",
        "--right",
        "upload",
        "--package",
        "demo",
    ]);
    let login = format!("Authorization: Bearer {}\r\n", token.trim());
    let request = format!(
        "POST /api/packages HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{login}Content-Length: 3\r\n\r\nabc"
    );
    assert!(request_of(&server, &request).starts_with("HTTP/1.1 404"));
}

fn request_of(server: &Server, text: &str) -> String {
    let (head, _) = request(server.address, text);
    head
}

#[test]
fn guessing_signatures_is_stopped_early() {
    let (place, far) = (Place::new(), Far::new());
    let secret = place.source(&far, &[]);
    let server = place.serve("");
    let mut answers = Vec::new();
    for attempt in 0..14 {
        let guess = format!("guess {attempt}");
        answers.push(hook(&server, "demo", "X-Gitea-Signature", &guess, b"{}"));
    }
    assert_eq!(answers[..10], [401; 10]);
    assert_eq!(answers[11..], [429; 3]);
    assert_eq!(
        hook(&server, "demo", "X-Gitea-Signature", &secret, b"{}"),
        429
    );
}

#[test]
fn sources_are_asked_regularly_and_unchanged_lists_cost_nothing() {
    let (place, far) = (Place::new(), Far::new());
    place.source(&far, &[]);
    let path = "/api/v1/repos/team/demo/releases?limit=30&draft=false";
    far.release(&[("v1", "demo-1.spk", &place.spk("demo", "1.0-1"))]);
    let list = far.replies.lock().unwrap()[path].body.clone();
    far.put(
        path,
        Reply {
            headers: "ETag: \"abc\"\r\n".into(),
            ..ok(list)
        },
    );
    let data = place.path("data");
    let config = format!("data = \"{}\"\n[imports]\nenabled = true\n", data.display());
    let server = Server::start(&place.path("folder"), &config);
    wait_for("asked at the start", || place.waiting() == ["1.0-1 stable"]);
    let changed = || {
        std::fs::metadata(place.path("data/smartspk.db"))
            .unwrap()
            .modified()
            .unwrap()
    };
    let before = changed();
    drop(server);
    // Nothing new: nothing is written.
    far.seen();
    let server = Server::start(&place.path("folder"), &config);
    wait_for("asked again", || !far.seen().is_empty());
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(changed(), before);
    drop(server);
    for minutes in [1, 4] {
        std::fs::write(
            place.path("c.toml"),
            format!(
                "data = \"{}\"\n[imports]\nenabled = true\nevery_minutes = {minutes}\n",
                data.display()
            ),
        )
        .unwrap();
        let config = place.path("c.toml");
        let output = place.run(&["serve", "--config", config.to_str().unwrap()]);
        assert_eq!(output.status.code(), Some(2), "{minutes}");
    }
}

/// Three processes: only one of them has the network, and it has nothing else.
#[test]
fn the_process_with_the_network_has_nothing_else() {
    let (place, far) = (Place::new(), Far::new());
    place.source(&far, &[]);
    let server = place.serve("");
    assert_confined(&server.child);
    let keeper_pid = keeper(server.child.id());
    let fetcher = keeper(keeper_pid);
    let name = std::fs::read_to_string(format!("/proc/{fetcher}/comm")).unwrap();
    assert_eq!(name.trim(), "smartspk-fetch");
    assert_process_confined(fetcher, 1);
    assert_process_confined(keeper_pid, 3);
    let command = std::fs::read(format!("/proc/{fetcher}/cmdline")).unwrap();
    assert_eq!(command, b"smartspk\0fetch\0");
    let environment = std::fs::read(format!("/proc/{fetcher}/environ")).unwrap();
    assert_eq!(environment, b"");
    // One connection to the keeper, and no file of the data folder.
    let data = std::fs::canonicalize(place.path("data")).unwrap();
    for file in std::fs::read_dir(format!("/proc/{fetcher}/fd")).unwrap() {
        let target = std::fs::read_link(file.unwrap().path()).unwrap();
        assert!(!target.starts_with(&data), "{target:?}");
    }
    // To the keeper, and the two ends the runtime wakes itself up with.
    assert_eq!(sockets(fetcher), 3);
    drop(server);
    wait_for("the fetcher ends", || {
        !std::path::Path::new(&format!("/proc/{fetcher}/exe")).exists()
    });
    // Off means: it is not even started.
    let data = place.path("data");
    let server = Server::start(
        &place.path("folder"),
        &format!("data = \"{}\"\n", data.display()),
    );
    let keeper_pid = keeper(server.child.id());
    let children =
        std::fs::read_to_string(format!("/proc/{keeper_pid}/task/{keeper_pid}/children"));
    assert_eq!(children.unwrap().trim(), "");
}
