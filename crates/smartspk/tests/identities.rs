//! Workflows that upload without a stored secret, and attestations: through the
//! finished program, with a server of our own that signs statements.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;
#[path = "common/far.rs"]
mod far;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use far::*;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Output;

const HERE: &str = "https://packages.example.com";
const REAL: &str = include_str!("data/attestation.json");
const ABOUT: &str = "/_services/token/.well-known/openid-configuration";
const KEYS: &str = "/_services/token/keys";

/// A server like GitHub, and the key it signs with.
struct Forge {
    far: Far,
    key: EcdsaKeyPair,
}

impl Forge {
    fn new() -> Self {
        let random = SystemRandom::new();
        let way = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let key = EcdsaKeyPair::generate_pkcs8(way, &random).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(way, key.as_ref(), &random).unwrap();
        let this = Self {
            far: Far::new(),
            key,
        };
        let keys = this.url() + KEYS;
        this.about(&this.issuer(), &keys);
        this.far.put(
            KEYS,
            ok(json!({ "keys": [this.public("one")] }).to_string()),
        );
        this
    }

    fn url(&self) -> String {
        self.far.url()
    }

    fn issuer(&self) -> String {
        format!("{}/_services/token", self.url())
    }

    fn about(&self, issuer: &str, keys: &str) {
        let text = json!({ "issuer": issuer, "jwks_uri": keys }).to_string();
        self.far.put(ABOUT, ok(text));
    }

    fn public(&self, name: &str) -> Value {
        let point = self.key.public_key().as_ref();
        json!({
            "kty": "EC", "crv": "P-256", "kid": name, "use": "sig", "alg": "ES256",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..]),
        })
    }

    fn body(&self) -> Value {
        let now = smartspk::storage::now();
        json!({
            "iss": self.issuer(), "aud": HERE, "iat": now, "nbf": now, "exp": now + 300,
            "repository": "someone/demo", "repository_id": "12", "repository_owner_id": "34",
            "workflow_ref": "someone/demo/.github/workflows/release.yml@refs/tags/v1",
            "ref": "refs/tags/v1", "sha": "abc123", "event_name": "push",
            "runner_environment": "github-hosted", "run_id": "99",
        })
    }

    fn sign(&self, key: &str, body: &Value) -> String {
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let head = json!({ "alg": "ES256", "kid": key });
        let signed = format!("{}.{}", part(&head), part(body));
        let given = self.key.sign(&SystemRandom::new(), signed.as_bytes());
        format!(
            "{signed}.{}",
            URL_SAFE_NO_PAD.encode(given.unwrap().as_ref())
        )
    }

    fn good(&self) -> String {
        self.sign("one", &self.body())
    }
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

    fn bad(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    fn lines(&self, args: &[&str]) -> Vec<Value> {
        let args = [args, &["--format", "json"]].concat();
        let text = self.good(&args);
        let lines = text.lines();
        lines
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn file(&self, version: &str) -> PathBuf {
        spk(
            &self.path("in"),
            &format!("{version}.spk"),
            "demo",
            version,
            "",
        )
    }

    fn identity(&self, forge: &Forge, name: &str, more: &[&str]) -> Output {
        let authority = self.path("ca.pem");
        std::fs::write(&authority, &forge.far.authority).unwrap();
        let url = forge.url();
        let mut args = vec!["identity", "add", name, "--kind", "github", "--url", &url];
        args.extend(["--repository", "someone/demo", "--repository-id", "12"]);
        args.extend([
            "--owner-id",
            "34",
            "--workflow",
            ".github/workflows/release.yml",
        ]);
        args.extend(["--ref", "refs/tags/v*", "--package", "demo"]);
        args.extend(["--ca-file", authority.to_str().unwrap()]);
        args.extend(["--allow-network", "127.0.0.0/8", "--allow-network", "::1"]);
        args.extend(more);
        self.run(&args)
    }

    fn serve(&self, more: &str) -> Server {
        let config = format!(
            "data = \"{}\"\npublic_url = \"{HERE}\"\n[uploads]\nenabled = true\n{more}\n",
            self.path("data").display()
        );
        Server::start(&self.path("folder"), &config)
    }
}

/// Status and text of an answer.
fn post(server: &Server, path: &str, token: &str, body: &[u8]) -> (u16, String) {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend(body);
    let mut stream = TcpStream::connect(server.address).unwrap();
    // A refusal may come before everything was sent.
    let _ = stream.write_all(&request);
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    let status = answer.split(' ').nth(1).unwrap_or("0").parse().unwrap();
    (status, answer)
}

fn upload(server: &Server, token: &str, file: &PathBuf) -> u16 {
    post(
        server,
        "/api/packages",
        token,
        &std::fs::read(file).unwrap(),
    )
    .0
}

/// Ends it in order, and returns what it said.
fn stop(mut server: Server) -> String {
    let pid = server.child.id().to_string();
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status();
    assert!(status.unwrap().success());
    assert!(server.child.wait().unwrap().success());
    let mut text = String::new();
    let mut said = server.child.stderr.take().unwrap();
    said.read_to_string(&mut text).unwrap();
    text
}

const ON: &str = "identities = true";

#[test]
fn a_workflow_uploads_without_a_secret_and_can_do_nothing_else() {
    let (place, forge) = (Place::new(), Forge::new());
    assert!(place.identity(&forge, "ci", &[]).status.success());
    let server = place.serve(ON);
    assert_eq!(upload(&server, &forge.good(), &place.file("1.0-1")), 201);
    let waiting = place.lines(&["waiting"]);
    assert_eq!(waiting[0]["token"], "identity-ci");
    // The log says which run it was.
    let audit = place.good(&["audit", "--format", "json"]);
    assert!(
        audit.contains("run 99 commit abc123 of someone/demo"),
        "{audit}"
    );
    // A statement only ever uploads: it releases nothing and withdraws nothing.
    let sha = waiting[0]["sha256"].as_str().unwrap().to_owned();
    for what in ["release", "reject", "yank", "unyank", "move?channel=beta"] {
        let path = format!("/api/packages/{sha}/{what}");
        assert_eq!(post(&server, &path, &forge.good(), b"").0, 403, "{what}");
    }
    assert_eq!(place.lines(&["list"]).len(), 0);
    place.good(&["approve", "demo", "1.0-1"]);
    assert_eq!(place.lines(&["list"])[0]["origin"], "upload");
    // Only for its package, and only as Bearer.
    let other = spk(&place.path("in"), "o.spk", "other", "1.0-1", "");
    assert_eq!(upload(&server, &forge.good(), &other), 403);
    let basic = base64::engine::general_purpose::STANDARD.encode(format!("{}:", forge.good()));
    let (head, _) = get(
        server.address,
        "/api/waiting",
        &format!("Authorization: Basic {basic}\r\n"),
    );
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    let headers = format!("Authorization: Digest {}\r\n", forge.good());
    let (head, _) = get(server.address, "/api/waiting", &headers);
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    // Asking for the keys once was enough.
    let seen = forge.far.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen.iter()
            .all(|request| !request.contains("authorization"))
    );
    // Nobody can make a token that looks like the one of an identity.
    place.bad(&[
        "token",
        "create",
        "identity-x",
        "--right",
        "upload",
        "--package",
        "demo",
    ]);
    // Given up for good.
    place.good(&["identity", "remove", "ci"]);
    assert_eq!(upload(&server, &forge.good(), &place.file("2.0-1")), 401);
    assert!(!place.identity(&forge, "ci", &[]).status.success());
    place.bad(&["identity", "remove", "ci"]);
    // Its server is not asked any more either.
    drop(server);
    let server = place.serve(ON);
    assert_eq!(upload(&server, &forge.good(), &place.file("2.0-1")), 401);
    assert_eq!(forge.far.seen(), [""; 0]);
}

#[test]
fn statements_about_anything_else_are_refused() {
    let (place, forge) = (Place::new(), Forge::new());
    let more = ["--environment", "release"];
    assert!(place.identity(&forge, "ci", &more).status.success());
    let server = place.serve(&format!("{ON}\n[limits]\nrequests_per_minute = 1000"));
    let file = place.file("1.0-1");
    let mut body = forge.body();
    body["environment"] = json!("release");
    let good = forge.sign("one", &body);
    let now = smartspk::storage::now();
    // Few enough to stay below the limit for wrong ones.
    for (name, value) in [
        ("aud", json!("https://other.example.com")),
        ("environment", json!("test")),
        ("repository_id", json!("13")),
        ("repository_owner_id", json!("35")),
        ("ref", json!("refs/heads/v1")),
        ("event_name", json!("pull_request_target")),
        ("exp", json!(now - 100)),
    ] {
        let mut other = body.clone();
        other[name] = value;
        let token = forge.sign("one", &other);
        assert_eq!(upload(&server, &token, &file), 401, "{name}");
    }
    assert_eq!(upload(&server, &good, &file), 201);
}

#[test]
fn strangers_cause_no_connections() {
    let (place, forge) = (Place::new(), Forge::new());
    let file = place.file("1.0-1");
    assert!(place.identity(&forge, "ci", &[]).status.success());
    // Switched off, nobody is asked anything.
    let server = place.serve("");
    assert_eq!(upload(&server, &forge.good(), &file), 401);
    assert_eq!(forge.far.seen(), [] as [std::string::String; 0]);
    drop(server);
    let server = place.serve(ON);
    // Another issuer than those that are named: nobody asks there, least of all.
    let stranger = Forge::new();
    for _ in 0..2 {
        assert_eq!(upload(&server, &stranger.good(), &file), 401);
    }
    assert!(stranger.far.seen().is_empty() && forge.far.seen().is_empty());
    // Keys nobody knows: asked once, and not again for a while.
    for number in 0..4 {
        let token = forge.sign(&format!("unknown{number}"), &forge.body());
        assert_eq!(upload(&server, &token, &file), 401);
    }
    assert_eq!(forge.far.seen().len(), 2);
    assert_eq!(upload(&server, &forge.good(), &file), 201);
    assert_eq!(forge.far.seen(), [] as [std::string::String; 0]);
    // Not even reading what waits works without being known.
    let (head, _) = get(
        server.address,
        "/api/waiting",
        &format!("Authorization: Bearer {}\r\n", stranger.good()),
    );
    assert!(head.starts_with("HTTP/1.1 401"));
}

#[test]
fn keys_come_only_from_the_server_that_was_named() {
    let file = Place::new();
    let file = file.file("1.0-1");
    let content = std::fs::read(&file).unwrap();
    let try_with = |change: &dyn Fn(&Forge), expected: u16, text: &str| {
        let (place, forge) = (Place::new(), Forge::new());
        assert!(place.identity(&forge, "ci", &[]).status.success());
        change(&forge);
        let server = place.serve(ON);
        let (status, _) = post(&server, "/api/packages", &forge.good(), &content);
        let said = stop(server);
        assert_eq!(status, expected, "{text}: {said}");
        assert!(said.contains(text), "{text}: {said}");
    };
    let elsewhere = Far::new();
    let key = Forge::new();
    elsewhere.put(
        "/keys",
        ok(json!({ "keys": [key.public("one")] }).to_string()),
    );
    let other = elsewhere.url() + "/keys";
    try_with(&|f| f.about(&f.issuer(), &other), 401, "names another one");
    try_with(
        &|f| f.about(&f.issuer(), &(f.url().replace("https", "http") + KEYS)),
        401,
        "names another one",
    );
    try_with(
        &|f| f.about("https://example.com", &(f.url() + KEYS)),
        401,
        "names another one",
    );
    // Nobody is sent elsewhere, not even on the same server.
    try_with(&|f| f.far.put(KEYS, moved(&other)), 401, "302");
    try_with(&|f| f.far.put(ABOUT, moved(KEYS)), 401, "302");
    try_with(&|f| f.far.put(KEYS, ok("nonsense")), 401, "as expected");
    try_with(&|f| f.far.put(ABOUT, ok("[]")), 401, "names another one");
    try_with(
        &|f| f.far.put(KEYS, ok("x".repeat(2 * 1024 * 1024))),
        401,
        "sends more than is allowed",
    );
    assert_eq!(elsewhere.seen(), [] as [std::string::String; 0]);
    // A clock that is wrong makes tokens valid too long, or not at all.
    let late = |f: &Forge| {
        let about = json!({ "issuer": f.issuer(), "jwks_uri": f.url() + KEYS });
        let reply = Reply {
            headers: "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n".to_owned(),
            ..ok(about.to_string())
        };
        f.far.put(ABOUT, reply);
    };
    try_with(&late, 201, "differs from that of another server");
}

#[test]
fn identities_are_limited_to_networks_and_unmistakable() {
    let (place, forge) = (Place::new(), Forge::new());
    let more = ["--from", "192.0.2.0/24"];
    assert!(place.identity(&forge, "ci", &more).status.success());
    let again = place.identity(&forge, "again", &[]);
    assert!(!again.status.success());
    let text = String::from_utf8(again.stderr).unwrap();
    assert!(text.contains("the same workflow"), "{text}");
    let server = place.serve(ON);
    assert_eq!(upload(&server, &forge.good(), &place.file("1.0-1")), 401);
    drop(server);
    place.good(&["identity", "remove", "ci"]);
    assert!(place.identity(&forge, "again", &[]).status.success());
    let list = place.lines(&["identity", "list"]);
    assert_eq!(list.len(), 2);
    assert_eq!(
        (&list[0]["name"], &list[0]["removed"]),
        (&json!("again"), &json!(false))
    );
    let server = place.serve(ON);
    assert_eq!(upload(&server, &forge.good(), &place.file("1.0-1")), 201);
    // What makes no sense is refused before anything is written.
    for (option, value) in [
        ("--repository-id", "someone"),
        ("--ref", "*"),
        ("--workflow", "../x.yml"),
        ("--url", "http://example.com"),
        ("--repository", "only"),
    ] {
        let mut args = vec![
            "identity",
            "add",
            "x",
            "--kind",
            "github",
            "--package",
            "demo",
        ];
        for (name, usual) in [
            ("--repository", "a/b"),
            ("--repository-id", "1"),
            ("--owner-id", "2"),
            ("--workflow", "x.yml"),
            ("--ref", "refs/tags/*"),
        ] {
            args.extend([name, if name == option { value } else { usual }]);
        }
        if option == "--url" {
            args.extend([option, value]);
        }
        place.bad(&args);
    }
    assert_eq!(place.lines(&["identity", "list"]).len(), 2);
}

/// Without the attestation that is demanded, nothing gets out, whoever wants it.
#[test]
fn attestations_can_be_demanded() {
    let place = Place::new();
    let mut args = vec![
        "identity",
        "add",
        "ci",
        "--kind",
        "github",
        "--repository",
        "a/b",
    ];
    args.extend([
        "--repository-id",
        "1",
        "--owner-id",
        "2",
        "--workflow",
        "x.yml",
    ]);
    args.extend(["--ref", "refs/tags/*", "--package", "demo"]);
    place.good(&args);
    let upload_token = place.good(&[
        "token",
        "create",
        "up",
        "--right",
        "upload",
        "--package",
        "demo",
    ]);
    let release_token = place.good(&[
        "token",
        "create",
        "re",
        "--right",
        "release",
        "--package",
        "demo",
    ]);
    let (upload_token, release_token) = (upload_token.trim(), release_token.trim());
    for (package, identity) in [("demo", "nobody"), ("other", "ci")] {
        place.bad(&["attest", "require", package, "--identity", identity]);
    }
    place.good(&["attest", "require", "demo", "--identity", "ci"]);
    let file = place.file("1.0-1");
    let text = out(&place.run(&["add", file.to_str().unwrap()]));
    assert!(text.contains("needs an attestation"), "{text}");
    let server = place.serve("");
    assert_eq!(upload(&server, upload_token, &file), 201);
    let sha = place.lines(&["waiting"])[0]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, text) = post(
        &server,
        &format!("/api/packages/{sha}/release"),
        release_token,
        b"",
    );
    assert_eq!(status, 422, "{text}");
    let refused = place.run(&["approve", "demo", "1.0-1"]);
    assert!(!refused.status.success());
    // It still waits where it was, unharmed.
    assert_eq!(place.lines(&["waiting"]).len(), 1);
    assert!(place.path(&format!("data/waiting/{sha}.spk")).exists());
    // A genuine one, but for something else, and things that are none.
    let path = format!("/api/packages/{sha}/attestation");
    for (body, what) in [
        (REAL.as_bytes(), "genuine"),
        (b"{}".as_slice(), "empty"),
        (b"".as_slice(), "nothing"),
        (b"\xff\xfe".as_slice(), "no text"),
        (b"{\n{\n".as_slice(), "nonsense"),
    ] {
        let (status, text) = post(&server, &path, upload_token, body);
        assert_eq!(status, 422, "{what}");
        // Examined and refused, and not just impossible to examine.
        let examined = text.contains("does not prove anything: ") && !text.contains(": –");
        let empty = text.contains("There is no attestation in it");
        assert!(examined || empty, "{what}: {text}");
    }
    let long = vec![b'x'; 300 * 1024];
    assert_eq!(post(&server, &path, upload_token, &long).0, 413);
    // Not with the right to release, and not for what one does not cover.
    assert_eq!(post(&server, &path, release_token, REAL.as_bytes()).0, 403);
    let args = [
        "token",
        "create",
        "else",
        "--right",
        "upload",
        "--package",
        "other",
    ];
    let foreign = place.good(&args);
    assert_eq!(post(&server, &path, foreign.trim(), REAL.as_bytes()).0, 404);
    let none = format!("/api/packages/{}/attestation", "0".repeat(64));
    assert_eq!(post(&server, &none, upload_token, REAL.as_bytes()).0, 404);
    let statement = place.path("real.json");
    std::fs::write(&statement, REAL).unwrap();
    let text = place.bad(&[
        "attest",
        "add",
        file.to_str().unwrap(),
        statement.to_str().unwrap(),
    ]);
    assert!(text.contains("does not prove anything"), "{text}");
    let list = place.lines(&["attest", "list"]);
    assert_eq!(list, [json!({ "package": "demo", "requires": "ci" })]);
    place.bad(&["attest", "show", &sha, "ci"]);
    // Giving the identity up does not lift the demand.
    let text = place.good(&["identity", "remove", "ci"]);
    assert!(text.contains("demo still needs"), "{text}");
    assert!(!place.run(&["approve", "demo", "1.0-1"]).status.success());
    place.good(&["attest", "waive", "demo"]);
    place.bad(&["attest", "waive", "demo"]);
    place.good(&["approve", "demo", "1.0-1"]);
}

/// The action that people use, with a CI that hands out statements.
#[test]
fn the_action_uploads_without_a_secret() {
    use std::net::TcpListener;
    let (place, forge) = (Place::new(), Forge::new());
    assert!(place.identity(&forge, "ci", &[]).status.success());
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = free.local_addr().unwrap();
    drop(free);
    let url = format!("http://{address}");
    let config = format!(
        "data = \"{}\"\npublic_url = \"{url}/\"\n[uploads]\nenabled = true\nidentities = true\nallow_http = true\nlisten = \"{address}\"\n",
        place.path("data").display()
    );
    let _server = Server::start(&place.path("folder"), &config);
    // Where a runner gets its statements.
    let runner = TcpListener::bind("127.0.0.1:0").unwrap();
    let ask = format!(
        "http://{}/token?api-version=2.0",
        runner.local_addr().unwrap()
    );
    let mut body = forge.body();
    body["aud"] = json!(url);
    let statement = forge.sign("one", &body);
    let given = statement.clone();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = std::sync::Arc::clone(&asked);
    std::thread::spawn(move || {
        for mut stream in runner.incoming().flatten() {
            let mut request = [0u8; 4096];
            let count = stream.read(&mut request).unwrap_or(0);
            let text = String::from_utf8_lossy(&request[..count]).into_owned();
            log.lock().unwrap().push(text);
            let body = format!("{{\"count\":1234,\"value\":\"{given}\"}}");
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    let file = place.file("1.0-1");
    let real = place.path("real.json");
    std::fs::write(&real, REAL).unwrap();
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../actions/upload/upload.sh"
    );
    let upload = |more: &[(&str, &str)]| {
        let mut command = std::process::Command::new("bash");
        command
            .arg(script)
            .env_remove("SMARTSPK_TOKEN")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .env("SMARTSPK_URL", &url)
            .env("SMARTSPK_FILES", &file);
        command.envs(more.iter().copied()).output().unwrap()
    };
    let without = upload(&[]);
    assert!(!without.status.success());
    assert!(out(&without).contains("id-token"), "{without:?}");
    let able = [
        ("ACTIONS_ID_TOKEN_REQUEST_URL", ask.as_str()),
        ("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "runner-secret"),
    ];
    let done = upload(&able);
    assert!(done.status.success(), "{done:?}");
    assert!(out(&done).contains("waits for its release"));
    assert!(!out(&done).contains(&statement));
    let seen = asked.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let expected = format!(
        "GET /token?api-version=2.0&audience=http%3a%2f%2f127.0.0.1%3a{} ",
        address.port()
    );
    let first = seen[0].replace("%3A", "%3a").replace("%2F", "%2f");
    assert!(first.starts_with(&expected), "{first}");
    assert!(first.contains("Bearer runner-secret"));
    // An attestation that proves nothing makes the job fail, and does not hide it.
    let mut more = able.to_vec();
    more.push(("SMARTSPK_ATTESTATION", real.to_str().unwrap()));
    let refused = upload(&more);
    assert!(!refused.status.success());
    let text = out(&refused);
    assert!(text.contains("(attestation): 422"), "{text}");
    // Wrong tokens are not answered with a statement instead.
    let mut more = able.to_vec();
    more.push(("SMARTSPK_TOKEN", "smartspk_wrong"));
    let before = asked.lock().unwrap().len();
    assert!(!upload(&more).status.success());
    assert_eq!(asked.lock().unwrap().len(), before);
}

/// What strangers signed is examined by a process that can do nothing else.
#[test]
fn attestations_are_examined_without_any_rights() {
    let mut child = program(&["vouch"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // It waits for something to examine, and has given up everything by then.
    let before = std::time::Instant::now();
    let named = || {
        let status = std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap();
        status.contains("smartspk-vouch")
    };
    while !named() {
        assert!(before.elapsed() < std::time::Duration::from_secs(10));
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_process_confined(child.id(), 1);
    let sha = "4310ddb541185e5288f69f011f16cf493be76ab5d5ff0b9f99b598c004c0708f";
    let question = json!({ "sha256": sha, "bundle": REAL, "roots": null });
    let mut input = child.stdin.take().unwrap();
    input.write_all(question.to_string().as_bytes()).unwrap();
    drop(input);
    let text = out(&child.wait_with_output().unwrap());
    assert!(
        text.contains("\"Good\"") && text.contains("1476145448"),
        "{text}"
    );
}
