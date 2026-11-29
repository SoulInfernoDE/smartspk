//! Runs the finished program: exit codes, the server with its protections, and
//! the MCP server inside its sandbox.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use spk_format::testing;

const PROGRAM: &str = env!("CARGO_BIN_EXE_smartspk");
const DEVICE: &str = "/?package_update_channel=stable&unique=synology_kvmx64_virtualdsm&build=90080&language=ger&major=7&micro=1&arch=kvmx64&minor=4&timezone=Amsterdam&nano=0";

fn spk(folder: &Path, name: &str, package: &str, version: &str, extra: &str) -> PathBuf {
    let info = testing::INFO
        .replace("\"demo\"", &format!("\"{package}\""))
        .replace("1.0.0-1", version)
        + extra;
    let path = folder.join(name);
    std::fs::write(&path, testing::build(&testing::complete(&info))).unwrap();
    path
}

fn program(args: &[&str]) -> Command {
    let mut command = Command::new(PROGRAM);
    command
        .args(args)
        .env_clear()
        .env("SMARTSPK_LANGUAGE", "en");
    command
}

fn run(args: &[&str]) -> Output {
    program(args).output().unwrap()
}

fn out(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// The kernel confirms for every thread that it has one more filter than we do.
#[cfg(target_os = "linux")]
fn assert_confined(child: &Child) {
    let filters = |path: String| -> u32 {
        let status = std::fs::read_to_string(path).unwrap();
        let line = status.lines().find(|l| l.starts_with("Seccomp_filters:"));
        line.unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap()
    };
    let ours = filters("/proc/self/status".into());
    let mut threads = 0;
    for task in std::fs::read_dir(format!("/proc/{}/task", child.id())).unwrap() {
        let path = task.unwrap().path().join("status");
        assert!(filters(path.display().to_string()) > ours);
        threads += 1;
    }
    assert!(threads > 1);
}

struct Server {
    child: Child,
    address: SocketAddr,
}

impl Server {
    fn start(folder: &Path, config: &str) -> Self {
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), format!("listen = \"{address}\"\n{config}")).unwrap();
        let mut child = program(&[
            "serve",
            folder.to_str().unwrap(),
            "--config",
            file.path().to_str().unwrap(),
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while TcpStream::connect(address).is_err()
            || !get(address, "/healthz", "").0.contains(" 200 ")
        {
            assert!(Instant::now() < deadline, "the server did not start");
            assert!(child.try_wait().unwrap().is_none(), "the server stopped");
            std::thread::sleep(Duration::from_millis(20));
        }
        Self { child, address }
    }

    fn get(&self, path: &str) -> (String, Vec<u8>) {
        get(self.address, path, "")
    }

    fn packages(&self, path: &str) -> Vec<Value> {
        let (head, body) = self.get(path);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let value: Value = serde_json::from_slice(&body).unwrap();
        value["packages"].as_array().unwrap().clone()
    }

    /// Path and query of an absolute link to this server.
    fn path_of(&self, link: &Value) -> String {
        let base = format!("http://{}", self.address);
        link.as_str().unwrap().strip_prefix(&base).unwrap().into()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn get(address: SocketAddr, path: &str, headers: &str) -> (String, Vec<u8>) {
    request(
        address,
        &format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n{headers}\r\n"),
    )
}

fn request(address: SocketAddr, text: &str) -> (String, Vec<u8>) {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(text.as_bytes()).unwrap();
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    let Some(end) = answer.windows(4).position(|w| w == b"\r\n\r\n") else {
        return (String::from_utf8_lossy(&answer).into_owned(), Vec::new());
    };
    (
        String::from_utf8_lossy(&answer[..end]).into_owned(),
        answer[end + 4..].to_vec(),
    )
}

#[test]
fn lint_tells_good_from_bad_by_its_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    let good = spk(dir.path(), "good.spk", "good", "1.0-1", "");
    let warn = spk(dir.path(), "warn.spk", "warn", "1.0-1", "ctl_stop=\"1\"\n");
    let bad = spk(dir.path(), "bad.spk", "bad", "1.0-beta", "");
    let code = |args: &[&str]| run(args).status.code();
    let path = |p: &PathBuf| p.to_str().unwrap().to_owned();
    assert_eq!(code(&["lint", &path(&good)]), Some(0));
    assert_eq!(code(&["lint", &path(&warn)]), Some(0));
    assert_eq!(code(&["lint", "--strict", &path(&warn)]), Some(1));
    assert_eq!(code(&["lint", &path(&good), &path(&bad)]), Some(1));
    assert_eq!(code(&["lint", "/nonexistent.spk"]), Some(1));
    assert_eq!(code(&["lint"]), Some(2));
    let json = run(&["lint", "--format", "json", &path(&bad)]);
    let value: Value = serde_json::from_str(&out(&json)).unwrap();
    assert_eq!(value["files"][0]["findings"][0]["code"], "version-format");
    let german = run(&["--language", "de", "lint", &path(&bad)]);
    assert!(out(&german).contains("Ungültige Version"), "{german:?}");
}

#[test]
fn inspect_explain_and_preview_work() {
    let dir = tempfile::tempdir().unwrap();
    let file = spk(dir.path(), "a.spk", "demo", "1.0-1", "");
    spk(dir.path(), "b.spk", "demo", "1.0-2", "");
    std::fs::write(dir.path().join("c.spk"), "x").unwrap();
    let text = out(&run(&["inspect", file.to_str().unwrap()]));
    assert!(text.contains("SHA-256: ") && text.contains("start-stop-status"));
    assert!(out(&run(&["explain", "icon-size"])).contains("64×64"));
    assert_eq!(run(&["explain", "nonsense"]).status.code(), Some(2));
    let folder = dir.path().to_str().unwrap();
    let preview = run(&["preview", folder, "--arch", "r1000", "--dsm", "7.2-72806"]);
    let text = out(&preview);
    assert!(text.contains("✓ demo 1.0-2"), "{text}");
    assert!(text.contains("– demo 1.0-1"), "{text}");
    assert!(text.contains("c.spk"), "{text}");
    let wrong = run(&["preview", folder, "--arch", "r 1", "--dsm", "7.2-72806"]);
    assert_eq!(wrong.status.code(), Some(2));
}

#[test]
fn a_device_gets_its_list_and_its_packages() {
    let dir = tempfile::tempdir().unwrap();
    let file = spk(
        dir.path(),
        "a.spk",
        "demo",
        "1.0-1",
        "displayname_ger=\"Vorführung\"\n",
    );
    spk(dir.path(), "beta.spk", "early", "1.0-1", "beta=\"yes\"\n");
    spk(dir.path(), "bad.spk", "bad", "x", "");
    let server = Server::start(dir.path(), "");
    let packages = server.packages(DEVICE);
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0]["dname"], "Vorführung");
    let beta = server.packages(&DEVICE.replace("channel=stable", "channel=beta"));
    assert_eq!(beta.len(), 2);
    let (head, body) = server.get(&server.path_of(&packages[0]["link"]));
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, std::fs::read(&file).unwrap());
    let (head, body) = server.get(&server.path_of(&packages[0]["thumbnail"][1]));
    assert!(head.contains("image/png"), "{head}");
    assert_eq!(body, testing::png(256, 256));
    #[cfg(target_os = "linux")]
    assert_confined(&server.child);
    // POST with a form, as some servers are said to receive it.
    let form = DEVICE.trim_start_matches("/?");
    let (head, body) = request(
        server.address,
        &format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
            server.address,
            form.len()
        ),
    );
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(String::from_utf8_lossy(&body).contains("demo"));
}

#[test]
fn requests_that_are_not_from_a_device() {
    let dir = tempfile::tempdir().unwrap();
    spk(
        dir.path(),
        "a.spk",
        "demo",
        "1.0-1",
        "displayname=\"<script>alert(1)</script>\"\n",
    );
    let server = Server::start(dir.path(), "");
    let (head, body) = get(
        server.address,
        "/",
        "Accept: text/html\r\nAccept-Language: de\r\n",
    );
    let page = String::from_utf8(body).unwrap();
    assert!(page.contains("Paketquelle"), "{page}");
    assert!(page.contains("&lt;script&gt;") && !page.contains("<script"));
    for header in [
        "content-security-policy: default-src 'none'",
        "x-content-type-options: nosniff",
        "x-frame-options: DENY",
        "referrer-policy: no-referrer",
    ] {
        assert!(head.contains(header), "{header}: {head}");
    }
    for (path, status) in [
        ("/", 400),
        ("/?arch=kvmx64", 400),
        ("/?arch=../x&build=1", 400),
        ("/nothing", 404),
        ("/dl/../../etc/passwd", 404),
        ("/dl/%2e%2e%2f/etc", 404),
        ("/icon/x/64.png", 404),
    ] {
        let (head, _) = server.get(path);
        assert!(
            head.starts_with(&format!("HTTP/1.1 {status}")),
            "{path}: {head}"
        );
    }
    for method in ["PUT", "DELETE", "PATCH", "OPTIONS"] {
        let (head, _) = request(
            server.address,
            &format!("{method} / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
        );
        assert!(head.starts_with("HTTP/1.1 405"), "{method}: {head}");
    }
    let (head, _) = request(
        server.address,
        &format!("GET /{} HTTP/1.1\r\nHost: x\r\n\r\n", "x".repeat(100_000)),
    );
    assert!(!head.starts_with("HTTP/1.1 200"));
    assert!(server.get("/healthz").0.starts_with("HTTP/1.1 200"));
}

#[test]
fn changed_files_are_never_delivered_unchecked() {
    let dir = tempfile::tempdir().unwrap();
    let file = spk(dir.path(), "a.spk", "demo", "1.0-1", "");
    let server = Server::start(dir.path(), "");
    let link = server.path_of(&server.packages(DEVICE)[0]["link"]);
    let mut bytes = std::fs::read(&file).unwrap();
    let end = bytes.len() - 2000;
    bytes[end] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    let (head, body) = server.get(&link);
    assert!(!head.starts_with("HTTP/1.1 200"), "{head}");
    assert_ne!(body, bytes);
    // A new version appears on its own.
    spk(dir.path(), "a.spk", "demo", "1.0-2", "");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let packages = server.packages(DEVICE);
        if packages.first().is_some_and(|p| p["version"] == "1.0-2") {
            break;
        }
        assert!(Instant::now() < deadline, "{packages:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn networks_and_rates_are_limited() {
    let dir = tempfile::tempdir().unwrap();
    spk(dir.path(), "a.spk", "demo", "1.0-1", "");
    let server = Server::start(
        dir.path(),
        "allow_from = [\"192.0.2.0/24\"]\ntrusted_proxies = [\"127.0.0.1/32\"]\n\
         [limits]\nrequests_per_minute = 5\n",
    );
    let status = |client: &str| {
        let header = format!("X-Forwarded-For: {client}\r\n");
        let (head, _) = get(server.address, DEVICE, &header);
        head.split(' ').nth(1).unwrap().to_owned()
    };
    assert_eq!(status("192.0.2.1"), "200");
    // Same answer as for an unknown path.
    assert_eq!(status("198.51.100.1"), "404");
    assert_eq!(status("192.0.2.9, 198.51.100.2"), "404");
    let results: Vec<_> = (0..8).map(|_| status("192.0.2.7")).collect();
    assert_eq!(results.iter().filter(|s| *s == "200").count(), 5);
    assert_eq!(results.last().unwrap(), "429");
    assert_eq!(status("192.0.2.8"), "200");
}

#[test]
fn unsafe_settings_do_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().to_str().unwrap();
    let refused = |args: &[&str]| {
        let mut all = vec!["serve", folder];
        all.extend_from_slice(args);
        let output = run(&all);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        String::from_utf8(output.stderr).unwrap()
    };
    assert!(refused(&["--listen", "0.0.0.0:0"]).contains("allow_from"));
    assert!(refused(&["--listen", "[::]:0", "--public"]).contains("public_url"));
    let doctor = run(&["doctor", folder, "--listen", "0.0.0.0:8080"]);
    assert_eq!(doctor.status.code(), Some(1));
    assert_eq!(run(&["doctor", folder]).status.code(), Some(0));
    assert_eq!(run(&["serve"]).status.code(), Some(2));
    assert_eq!(run(&["serve", "/nonexistent"]).status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn an_unreadable_folder_is_explained() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("packages");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&locked).is_ok() {
        return; // Running as root, nothing is unreadable.
    }
    let output = run(&["serve", locked.to_str().unwrap()]);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    let text = String::from_utf8(output.stderr).unwrap();
    let owner = std::fs::metadata(&locked).unwrap().uid().to_string();
    assert_eq!(output.status.code(), Some(2));
    for part in ["packages", "0000", owner.as_str()] {
        assert!(text.contains(part), "{part}: {text}");
    }
}

/// The container image names a configuration file that need not exist. Then the
/// safe defaults apply. A file somebody named on the command line has to exist.
#[test]
fn a_configuration_file_from_the_environment_is_optional() {
    let dir = tempfile::tempdir().unwrap();
    spk(dir.path(), "a.spk", "demo", "1.0-1", "");
    let folder = dir.path().to_str().unwrap();
    let missing = dir.path().join("missing.toml");
    let missing = missing.to_str().unwrap();
    let doctor = |config: &Path| {
        let mut command = program(&["doctor", folder]);
        command.env("SMARTSPK_CONFIG", config).output().unwrap()
    };
    let output = doctor(Path::new(missing));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let note = String::from_utf8(output.stderr.clone()).unwrap();
    assert!(note.contains("missing.toml"), "{note}");
    // The defaults are private.
    assert!(out(&output).contains("Only this machine"), "{output:?}");
    // Everything else that is wrong with the file is still an error.
    let broken = dir.path().join("broken.toml");
    std::fs::write(&broken, "publik = true").unwrap();
    assert_eq!(doctor(&broken).status.code(), Some(2));
    assert_eq!(doctor(dir.path()).status.code(), Some(2));
    let named = run(&["doctor", folder, "--config", missing]);
    assert_eq!(named.status.code(), Some(2));
}

#[test]
fn the_health_check_follows_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), "");
    let address = server.address.to_string();
    let check = || run(&["healthcheck", "--listen", &address]).status.code();
    assert_eq!(check(), Some(0));
    drop(server);
    assert_ne!(check(), Some(0));
}

#[cfg(target_os = "linux")]
#[test]
fn the_server_shuts_down_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Server::start(dir.path(), "");
    let pid = server.child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if let Some(status) = server.child.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "still running");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(all(feature = "mcp", target_os = "linux"))]
#[test]
fn the_mcp_server_speaks_only_the_protocol_and_ends_with_its_client() {
    use serde_json::json;
    use std::io::{BufRead, BufReader};
    let dir = tempfile::tempdir().unwrap();
    spk(dir.path(), "a.spk", "demo", "1.0-1", "");
    let mut child = program(&["mcp", "--root", dir.path().to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut send = |value: Value| writeln!(input, "{value}").unwrap();
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    send(
        json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": { "_meta": meta } }),
    );
    send(
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "_meta": meta, "name": "lint_package", "arguments": { "file": "a.spk" } } }),
    );
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}"));
        assert_eq!(value["jsonrpc"], "2.0");
        seen.push(value["id"].as_u64().unwrap());
    }
    seen.sort_unstable();
    assert_eq!(seen, [1, 2]);
    assert_confined(&child);
    drop(send);
    drop(input);
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "still running without a client");
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut rest = String::new();
    output.read_to_string(&mut rest).unwrap();
    assert!(rest.is_empty(), "{rest}");
    let mut log = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut log)
        .unwrap();
    assert!(log.contains("lint_package a.spk"), "{log}");
    // Libraries must not log what the client says about itself.
    assert!(
        !log.contains("clientInfo") && !log.contains("serve_inner"),
        "{log}"
    );
}

#[cfg(feature = "mcp")]
#[test]
fn the_mcp_server_needs_existing_folders() {
    assert_eq!(run(&["mcp"]).status.code(), Some(2));
    let missing = run(&["mcp", "--root", "/nonexistent"]);
    assert_eq!(missing.status.code(), Some(2));
}

#[cfg(unix)]
mod sockets {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;

    const URL: &str = "public_url = \"https://packages.example.com\"\n";

    struct Running(Child);

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn ask(socket: &Path, path: &str, headers: &str) -> std::io::Result<String> {
        let mut stream = UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(Duration::from_secs(10)))?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n{headers}\r\n"
        );
        stream.write_all(request.as_bytes())?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        Ok(answer)
    }

    fn wait(what: &str, mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ready() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn start(folder: &Path, socket: &Path, config: &str) -> Running {
        let file = folder.join("config.toml");
        let text = format!("listen = \"unix:{}\"\n{URL}{config}", socket.display());
        std::fs::write(&file, text).unwrap();
        let child = program(&[
            "serve",
            folder.to_str().unwrap(),
            "--config",
            file.to_str().unwrap(),
        ])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
        let running = Running(child);
        wait("the socket appears", || socket.exists());
        running
    }

    #[test]
    fn the_package_source_works_over_a_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        spk(dir.path(), "a.spk", "demo", "1.0-1", "");
        let socket = dir.path().join("http.sock");
        for (config, mode) in [("", 0o660), ("socket_mode = \"0600\"\n", 0o600)] {
            // The second round finds the socket the first one left behind.
            let _running = start(dir.path(), &socket, config);
            wait("it answers", || {
                ask(&socket, "/healthz", "").is_ok_and(|a| a.contains(" 200 "))
            });
            let meta = std::fs::metadata(&socket).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, mode);
            let answer = ask(&socket, DEVICE, "").unwrap();
            assert!(
                answer.contains("https://packages.example.com/dl/"),
                "{answer}"
            );
            assert!(!answer.contains("evil.example"), "{answer}");
            let target = format!("unix:{}", socket.display());
            let health = run(&["healthcheck", "--listen", &target]);
            assert_eq!(health.status.code(), Some(0));
            // A second server must not take the socket over.
            let second = run(&[
                "serve",
                dir.path().to_str().unwrap(),
                "--listen",
                &target,
                "--public-url",
                "https://packages.example.com",
            ]);
            assert_eq!(second.status.code(), Some(2));
            assert!(ask(&socket, "/healthz", "").is_ok());
        }
    }

    #[test]
    fn a_unix_socket_admits_only_the_named_users() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("http.sock");
        let me = std::fs::metadata(dir.path()).unwrap().uid();
        let other = me + 1;
        let running = start(dir.path(), &socket, &format!("socket_users = [{other}]\n"));
        for _ in 0..5 {
            let answer = ask(&socket, "/healthz", "");
            assert!(answer.is_err() || answer.is_ok_and(|a| a.is_empty()));
        }
        drop(running);
        let _running = start(
            dir.path(),
            &socket,
            &format!("socket_users = [{other}, {me}]\n"),
        );
        wait("it answers", || {
            ask(&socket, "/healthz", "").is_ok_and(|a| a.contains(" 200 "))
        });
    }

    #[test]
    fn addresses_behind_a_unix_socket_count_only_if_that_was_decided() {
        let dir = tempfile::tempdir().unwrap();
        spk(dir.path(), "a.spk", "demo", "1.0-1", "");
        let socket = dir.path().join("http.sock");
        let config = "trust_socket_proxy = true\nallow_from = [\"192.0.2.0/24\"]\n";
        let _running = start(dir.path(), &socket, config);
        let status = |client: &str| {
            let answer = ask(&socket, DEVICE, &format!("X-Forwarded-For: {client}\r\n"));
            answer
                .unwrap_or_default()
                .split(' ')
                .nth(1)
                .unwrap_or_default()
                .to_owned()
        };
        wait("it answers", || status("192.0.2.1") == "200");
        assert_eq!(status("198.51.100.1"), "404");
        assert_eq!(status("192.0.2.1, 198.51.100.1"), "404");
    }

    /// Runs the program the way systemd starts it for a socket unit.
    #[test]
    fn sockets_passed_by_systemd_are_used() {
        let tool = "/usr/bin/systemd-socket-activate";
        if !Path::new(tool).exists() {
            let required = std::env::var("SMARTSPK_REQUIRE").unwrap_or_default();
            assert!(!required.contains("activation"), "{tool} is missing");
            eprintln!("skipped: {tool} is missing");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        spk(dir.path(), "a.spk", "demo", "1.0-1", "");
        let socket = dir.path().join("activated.sock");
        let file = dir.path().join("config.toml");
        std::fs::write(&file, format!("listen = \"systemd\"\n{URL}")).unwrap();
        let activate = |address: &str, extra: &[&str]| {
            let child = Command::new(tool)
                .args(["--listen", address])
                .args(extra)
                .args([PROGRAM, "serve", dir.path().to_str().unwrap()])
                .args(["--config", file.to_str().unwrap()])
                .env_clear()
                .stderr(Stdio::null())
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            Running(child)
        };
        let running = activate(socket.to_str().unwrap(), &[]);
        wait("the socket appears", || socket.exists());
        wait("it answers", || {
            ask(&socket, DEVICE, "").is_ok_and(|a| a.contains("demo"))
        });
        drop(running);
        // A socket the network can reach needs the same decision as ever. The
        // program refuses and ends, so nobody answers.
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut running = activate(&format!("0.0.0.0:{port}"), &[]);
        wait("it listens", || {
            TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        wait("it ends", || running.0.try_wait().unwrap().is_some());
        assert!(!running.0.wait().unwrap().success());
        // Without systemd there is nothing to use.
        let alone = run(&[
            "serve",
            dir.path().to_str().unwrap(),
            "--config",
            file.to_str().unwrap(),
        ]);
        assert_eq!(alone.status.code(), Some(2));
    }

    #[cfg(all(feature = "mcp", target_os = "linux"))]
    #[test]
    fn mcp_clients_share_a_unix_socket() {
        use serde_json::json;
        use std::io::{BufRead, BufReader};
        let dir = tempfile::tempdir().unwrap();
        spk(dir.path(), "a.spk", "demo", "1.0-1", "");
        let socket = dir.path().join("mcp.sock");
        let target = format!("unix:{}", socket.display());
        let root = dir.path().to_str().unwrap();
        let child = program(&["mcp", "--root", root, "--socket", &target])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut running = Running(child);
        wait("the socket appears", || socket.exists());
        let meta = std::fs::metadata(&socket).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let request = |id: u64| {
            json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
                "name": "lint_package", "arguments": { "file": "a.spk" } } })
        };
        // Several sessions at once, each with its own numbering.
        let mut clients: Vec<_> = (0..4)
            .map(|_| UnixStream::connect(&socket).unwrap())
            .collect();
        for client in &mut clients {
            client
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            writeln!(client, "{}", request(7)).unwrap();
        }
        for client in &clients {
            let mut line = String::new();
            BufReader::new(client).read_line(&mut line).unwrap();
            let value: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(value["id"], 7, "{value}");
            assert_eq!(
                value["result"]["structuredContent"]["data"]["file"],
                "a.spk"
            );
        }
        // The bridge for clients that can only start programs.
        let mut bridge = program(&["mcp-connect", socket.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = bridge.stdin.take().unwrap();
        let mut output = BufReader::new(bridge.stdout.take().unwrap());
        writeln!(input, "{}", request(8)).unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["id"], 8);
        drop(input);
        wait("the bridge ends", || bridge.try_wait().unwrap().is_some());
        assert!(running.0.try_wait().unwrap().is_none(), "the server ended");
        assert_confined(&running.0);
        let bad = run(&["mcp-connect", "/nonexistent/mcp.sock"]);
        assert_eq!(bad.status.code(), Some(2));
    }

    #[cfg(feature = "mcp")]
    #[test]
    fn mcp_never_listens_on_the_network() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        for address in ["127.0.0.1:0", "[::1]:0", "0.0.0.0:0"] {
            let output = run(&["mcp", "--root", root, "--socket", address]);
            assert_eq!(output.status.code(), Some(2), "{address}");
        }
        // The user that stands for all strangers cannot be admitted either.
        let socket = format!("unix:{}", dir.path().join("s.sock").display());
        let output = run(&[
            "mcp",
            "--root",
            root,
            "--socket",
            &socket,
            "--allow-user",
            "65534",
        ]);
        assert_eq!(output.status.code(), Some(2));
        assert!(!dir.path().join("s.sock").exists());
    }
}

/// Nothing on the disk is read or written while there is nothing to do: not the
/// folder, not the files in it, not the configuration. Asking for the list does
/// not change that. The kernel reports every access to this test.
#[cfg(target_os = "linux")]
#[test]
fn an_idle_server_leaves_the_disk_alone() {
    use rustix::fs::inotify::{self, CreateFlags, WatchFlags};
    use std::mem::MaybeUninit;
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("packages");
    let sub = folder.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    spk(&folder, "a.spk", "demo", "1.0-1", "");
    spk(&sub, "b.spk", "other", "1.0-1", "");
    let server = Server::start(&folder, "");
    assert_eq!(server.packages(DEVICE).len(), 2);
    std::thread::sleep(Duration::from_secs(3));
    let observer = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK).unwrap();
    for path in [&folder, &sub] {
        inotify::add_watch(&observer, path, WatchFlags::ALL_EVENTS).unwrap();
    }
    let accesses = || {
        let mut buffer = [MaybeUninit::uninit(); 4096];
        let mut reader = inotify::Reader::new(&observer, &mut buffer);
        let mut count = 0;
        while reader.next().is_ok() {
            count += 1;
        }
        count
    };
    let written = || -> String {
        let io = std::fs::read_to_string(format!("/proc/{}/io", server.child.id())).unwrap();
        let of = |name: &str| io.lines().find(|l| l.starts_with(name)).unwrap().to_owned();
        of("read_bytes") + &of("write_bytes")
    };
    let before = written();
    for _ in 0..30 {
        assert_eq!(server.packages(DEVICE).len(), 2);
        get(server.address, "/", "Accept: text/html\r\n");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(accesses(), 0);
    assert_eq!(written(), before);
    // The observer does notice a server that looks at the folder.
    Command::new("kill")
        .args(["-HUP", &server.child.id().to_string()])
        .status()
        .unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert!(accesses() > 0);
    // A new file is found without any polling.
    spk(&sub, "c.spk", "third", "1.0-1", "");
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.packages(DEVICE).len() != 3 {
        assert!(Instant::now() < deadline, "the new file was not noticed");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn folders_that_appear_later_are_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path(), "");
    let sub = dir.path().join("a/b");
    std::fs::create_dir_all(&sub).unwrap();
    spk(&sub, "a.spk", "demo", "1.0-1", "");
    let deadline = Instant::now() + Duration::from_secs(15);
    while server.packages(DEVICE).len() != 1 {
        assert!(Instant::now() < deadline, "the new folder was not noticed");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Like a file on a network drive that another machine changes: the kernel does
/// not report a change made under another name.
#[cfg(unix)]
#[test]
fn a_folder_can_also_be_read_regularly() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("packages");
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&folder).unwrap();
    std::fs::create_dir(&elsewhere).unwrap();
    let file = spk(&folder, "a.spk", "demo", "1.0-1", "");
    std::fs::hard_link(&file, elsewhere.join("a.spk")).unwrap();
    let server = Server::start(&folder, "rescan_seconds = 1\n");
    assert_eq!(server.packages(DEVICE)[0]["version"], "1.0-1");
    std::thread::sleep(Duration::from_secs(2));
    spk(&elsewhere, "a.spk", "demo", "1.0-2", "");
    let deadline = Instant::now() + Duration::from_secs(15);
    while server
        .packages(DEVICE)
        .first()
        .is_none_or(|p| p["version"] != "1.0-2")
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(100));
    }
}
