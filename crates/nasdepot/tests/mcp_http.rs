//! MCP over HTTP, as clients, strangers and web pages see it.
#![cfg(all(target_os = "linux", feature = "mcp"))]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Output, Stdio};
use std::time::{Duration, Instant};

struct Place {
    dir: tempfile::TempDir,
}

impl Place {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("spk")).unwrap();
        spk(&dir.path().join("spk"), "a.spk", "demo", "1.0-1", "");
        std::fs::write(dir.path().join("secret.spk"), "x").unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn tokens(&self) -> String {
        self.path("tokens").to_str().unwrap().to_owned()
    }

    fn token(&self, args: &[&str]) -> Output {
        let tokens = self.tokens();
        let args = [&["mcp-token"], args, &["--tokens", &tokens]].concat();
        run(&args)
    }

    fn create(&self, name: &str) -> String {
        let made = self.token(&["create", name]);
        assert!(made.status.success(), "{made:?}");
        out(&made).trim().to_owned()
    }

    /// The kernel chooses the port and the program says which one it is, so that
    /// two tests never share one.
    fn start(&self, more: &[&str]) -> Mcp {
        let root = self.path("spk");
        let tokens = self.tokens();
        let mut args = vec!["mcp", "--root", root.to_str().unwrap()];
        args.extend(["--listen", "127.0.0.1:0", "--tokens", &tokens]);
        args.extend(more);
        let mut child = program(&args).stderr(Stdio::piped()).spawn().unwrap();
        let mut said = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("listens on") {
            line.clear();
            assert!(said.read_line(&mut line).unwrap() > 0, "it stopped");
        }
        let (_, address) = line.trim().rsplit_once("http://").unwrap();
        let address = address.trim_end_matches('/').parse().unwrap();
        // Somebody has to read the rest, or it would stop at some point.
        std::thread::spawn(move || std::io::copy(&mut said, &mut std::io::sink()));
        Mcp { child, address }
    }

    fn refused(&self, more: &[&str]) -> String {
        let root = self.path("spk");
        let tokens = self.tokens();
        let mut args = vec!["mcp", "--root", root.to_str().unwrap(), "--tokens", &tokens];
        args.extend(more);
        // Whoever starts although they should not would run for ever.
        let mut child = program(&args).stderr(Stdio::piped()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("it started: {more:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(!output.status.success(), "{more:?}");
        String::from_utf8(output.stderr).unwrap()
    }
}

struct Mcp {
    child: Child,
    address: SocketAddr,
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Mcp {
    fn send(&self, method: &str, path: &str, headers: &str, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(self.address).unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(request.as_bytes());
        let mut answer = Vec::new();
        let _ = stream.read_to_end(&mut answer);
        let answer = String::from_utf8_lossy(&answer).into_owned();
        let status = answer.split(' ').nth(1).unwrap_or("0").parse().unwrap();
        (status, answer)
    }

    fn headers(&self, token: &str) -> String {
        format!(
            "Host: {}\r\nAuthorization: Bearer {token}\r\n",
            self.address
        )
    }

    /// The result of a request, in the older way of talking.
    fn ask(&self, token: &str, method: &str, params: &Value) -> Value {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let (status, answer) = self.send("POST", "/mcp", &self.headers(token), &body.to_string());
        assert_eq!(status, 200, "{answer}");
        let (_, text) = answer.split_once("\r\n\r\n").unwrap();
        let text = text.lines().find(|line| line.contains("jsonrpc")).unwrap();
        let text = text.trim_start_matches("data:").trim();
        let value: Value = serde_json::from_str(text).unwrap();
        value["result"].clone()
    }
}

fn initialize() -> Value {
    json!({
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": { "name": "test", "version": "1" },
    })
}

const LIST: &str = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}";

#[test]
fn clients_with_a_token_get_the_same_tools_and_nothing_more() {
    let place = Place::new();
    let token = place.create("laptop");
    assert!(token.starts_with("nasdepotmcp_"));
    let server = place.start(&[]);
    let hello = server.ask(&token, "initialize", &initialize());
    // Whoever gets an answer gets it from a process that has given up everything.
    assert_process_confined(server.child.id(), 2);
    assert_eq!(hello["serverInfo"]["name"], "nasdepot");
    let tools = server.ask(&token, "tools/list", &json!({}));
    let tools = tools["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 6);
    for tool in tools {
        assert_eq!(tool["annotations"]["readOnlyHint"], true, "{tool}");
    }
    let call = |name: &str, file: &str| {
        let params = json!({ "name": name, "arguments": { "file": file } });
        server.ask(&token, "tools/call", &params)
    };
    assert_eq!(call("lint_package", "a.spk")["isError"], json!(false));
    let inspected = call("inspect_package", "a.spk");
    assert!(inspected.to_string().contains("demo"));
    for outside in [
        "../secret.spk",
        "/etc/passwd",
        "../tokens",
        "x/../../secret.spk",
    ] {
        assert_eq!(
            call("lint_package", outside)["isError"],
            json!(true),
            "{outside}"
        );
    }
    // The newest way of talking, without a session.
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        "params": { "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
        }},
    });
    let headers = format!(
        "{}MCP-Protocol-Version: 2026-07-28\r\nMcp-Method: tools/list\r\n",
        server.headers(&token)
    );
    let (status, answer) = server.send("POST", "/mcp", &headers, &body.to_string());
    assert_eq!(status, 200, "{answer}");
    assert!(answer.contains("lint_package"));
    // There is nothing to be listened to, and nothing else to be found.
    for (method, path, expected) in [
        ("GET", "/mcp", 405),
        ("DELETE", "/mcp", 405),
        ("POST", "/", 404),
        ("POST", "/mcp/x", 404),
        ("GET", "/metrics", 404),
    ] {
        let (status, _) = server.send(method, path, &server.headers(&token), LIST);
        assert_eq!(status, expected, "{method} {path}");
    }
}

#[test]
fn strangers_learn_nothing() {
    let place = Place::new();
    let good = place.create("laptop");
    let server = place.start(&[]);
    let other = nasdepot::token::Secret::generate_mcp().unwrap();
    let upload = nasdepot::token::Secret::generate().unwrap();
    let host = format!("Host: {}\r\n", server.address);
    for headers in [
        String::new(),
        format!("Authorization: Bearer {}\r\n", other.reveal()),
        format!("Authorization: Bearer {}\r\n", upload.reveal()),
        format!("Authorization: Basic {good}\r\n"),
        format!("Authorization: {good}\r\n"),
        "Authorization: Bearer \r\n".to_owned(),
    ] {
        let headers = format!("{host}{headers}");
        for path in ["/mcp", "/else"] {
            let (status, answer) = server.send("POST", path, &headers, LIST);
            assert!([401, 429].contains(&status), "{headers}: {answer}");
            assert!(!answer.contains("lint_package"));
        }
    }
    // Guessing is stopped, and whoever has a good one does not notice.
    let (status, _) = server.send("POST", "/mcp", &host, LIST);
    assert_eq!(status, 429);
    let (status, _) = server.send("POST", "/mcp", &server.headers(&good), LIST);
    assert_eq!(status, 200);
}

/// A page that somebody visits can send requests to their own machine, also under a
/// name it controls (DNS rebinding).
#[test]
fn web_pages_and_other_names_get_nowhere() {
    let place = Place::new();
    let token = place.create("laptop");
    let server = place.start(&[]);
    let port = server.address.port();
    let auth = format!("Authorization: Bearer {token}\r\n");
    for host in [
        "evil.example.com",
        "127.0.0.1.evil.example.com",
        "localhost:1",
        "",
    ] {
        let (status, answer) =
            server.send("POST", "/mcp", &format!("Host: {host}\r\n{auth}"), LIST);
        assert!((400..500).contains(&status), "{host}: {answer}");
        assert!(!answer.contains("lint_package"));
    }
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        let headers = format!("Host: {host}:{port}\r\n{auth}");
        assert_eq!(server.send("POST", "/mcp", &headers, LIST).0, 200, "{host}");
    }
    let own = format!("http://127.0.0.1:{port}");
    for origin in ["https://evil.example.com", "null", "http://localhost", &own] {
        let headers = format!("{}Origin: {origin}\r\n", server.headers(&token));
        let (status, answer) = server.send("POST", "/mcp", &headers, LIST);
        assert_eq!(status, 403, "{origin}: {answer}");
        assert!(!answer.to_lowercase().contains("access-control-allow"));
    }
    let preflight = format!(
        "Host: {}\r\nOrigin: https://evil.example.com\r\nAccess-Control-Request-Method: POST\r\n",
        server.address
    );
    let (status, answer) = server.send("OPTIONS", "/mcp", &preflight, "");
    assert!(status >= 400 && !answer.to_lowercase().contains("access-control-allow"));
    drop(server);
    // With a public address, only that name counts.
    let server = place.start(&["--public-url", "https://mcp.example.com"]);
    let headers = format!("Host: mcp.example.com\r\n{auth}");
    assert_eq!(server.send("POST", "/mcp", &headers, LIST).0, 200);
    let (status, _) = server.send("POST", "/mcp", &server.headers(&token), LIST);
    assert!((400..500).contains(&status));
}

#[test]
fn tokens_end_at_once_and_for_good() {
    let place = Place::new();
    let token = place.create("laptop");
    let other = place.create("desktop");
    let server = place.start(&[]);
    let status = |token: &str| server.send("POST", "/mcp", &server.headers(token), LIST).0;
    assert_eq!((status(&token), status(&other)), (200, 200));
    assert!(place.token(&["revoke", "laptop"]).status.success());
    assert_eq!((status(&token), status(&other)), (401, 200));
    // A new one works at once, under a name that was never used.
    let later = place.create("later");
    assert_eq!(status(&later), 200);
    for (args, why) in [
        (vec!["create", "laptop"], "revoked name"),
        (vec!["create", "desktop"], "known name"),
        (vec!["create", "a b"], "bad name"),
        (vec!["create", "x", "--days", "0"], "no time"),
        (vec!["create", "x", "--days", "367"], "too long"),
        (vec!["revoke", "laptop"], "twice"),
        (vec!["revoke", "nobody"], "unknown"),
    ] {
        assert!(!place.token(&args).status.success(), "{why}");
    }
    let list = out(&place.token(&["list"]));
    assert!(
        list.contains("– laptop") && list.contains("✓ desktop"),
        "{list}"
    );
    let text = std::fs::read_to_string(place.tokens()).unwrap();
    assert!(!text.contains("nasdepotmcp_"));
    let mode = std::fs::metadata(place.tokens())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    // Adding the same line again revives nothing.
    let first = text.lines().next().unwrap().to_owned();
    std::fs::write(place.tokens(), format!("{text}{first}\n")).unwrap();
    assert_eq!(status(&token), 401);
    // Expired, of another kind, or without an end anybody could understand.
    let now = nasdepot::storage::now();
    let make = || nasdepot::token::Secret::generate_mcp().unwrap();
    let upload = nasdepot::token::Secret::generate().unwrap();
    let (old, odd, fresh) = (make(), make(), make());
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(place.tokens())
        .unwrap();
    for (name, secret, expires) in [
        ("old", &old, now.to_string()),
        ("odd", &odd, "never".to_owned()),
        ("upload", &upload, (now + 1000).to_string()),
        ("fresh", &fresh, (now + 1000).to_string()),
    ] {
        writeln!(file, "token {name} {} {expires}", secret.hash()).unwrap();
    }
    assert_eq!(status(fresh.reveal()), 200);
    for (what, secret) in [("old", old), ("odd", odd), ("upload", upload)] {
        assert_eq!(status(secret.reveal()), 401, "{what}");
    }
    // Whoever damages the file lets nobody in.
    let mut broken = std::fs::OpenOptions::new()
        .append(true)
        .open(place.tokens())
        .unwrap();
    broken.write_all(b"\xff\xfe\n").unwrap();
    assert_eq!(status(&other), 401);
}

#[test]
fn it_is_only_open_to_whom_it_was_opened() {
    let place = Place::new();
    let token = place.create("laptop");
    // Nothing that others could read along or use.
    for more in [
        &["--listen", "0.0.0.0:0"][..],
        &["--listen", "0.0.0.0:0", "--allow-from", "192.0.2.0/24"],
        &[
            "--listen",
            "0.0.0.0:0",
            "--public-url",
            "https://mcp.example.com",
        ],
        &[
            "--listen",
            "127.0.0.1:0",
            "--public-url",
            "http://mcp.example.com",
        ],
        &["--listen", "127.0.0.1:0", "--public-url", "nonsense"],
        &["--listen", "systemd"],
        &["--listen", "127.0.0.1:0", "--socket", "unix:/tmp/x.sock"],
    ] {
        place.refused(more);
    }
    let root = place.path("spk");
    let without = run(&[
        "mcp",
        "--root",
        root.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
    ]);
    assert!(!without.status.success());
    // Files that others could change.
    let tokens = PathBuf::from(place.tokens());
    for mode in [0o620, 0o602, 0o666] {
        std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(mode)).unwrap();
        let text = place.refused(&["--listen", "127.0.0.1:0"]);
        assert!(text.contains("nobody else can write"), "{text}");
    }
    std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(0o600)).unwrap();
    let moved = place.path("moved");
    std::fs::rename(&tokens, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &tokens).unwrap();
    place.refused(&["--listen", "127.0.0.1:0"]);
    std::fs::remove_file(&tokens).unwrap();
    place.refused(&["--listen", "127.0.0.1:0"]);
    std::fs::rename(&moved, &tokens).unwrap();
    // Large and broken requests do not stop it.
    let server = place.start(&[]);
    let large = "x".repeat(300 * 1024);
    let (status, _) = server.send("POST", "/mcp", &server.headers(&token), &large);
    assert_eq!(status, 413);
    for body in ["", "{", "[]", "null", "{\"jsonrpc\":\"2.0\"}"] {
        let (status, _) = server.send("POST", "/mcp", &server.headers(&token), body);
        assert!((400..500).contains(&status), "{body}");
    }
    let (status, _) = server.send("POST", "/mcp", &server.headers(&token), LIST);
    assert_eq!(status, 200);
}

/// Also whoever has a token gets only so much of the machine.
#[test]
fn requests_are_limited() {
    let place = Place::new();
    let token = place.create("laptop");
    let server = place.start(&[]);
    let mut refused = 0;
    for _ in 0..340 {
        let (status, _) = server.send("POST", "/mcp", &server.headers(&token), "{}");
        refused += u32::from(status == 429);
    }
    assert!(refused > 0);
}
