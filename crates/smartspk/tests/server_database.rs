//! With a database on a server, through the finished program: the same things work,
//! packages are offered while it is away, and nobody reads along.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::Value;
use sha2::Digest as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn server() -> Option<String> {
    let place = std::env::var("SMARTSPK_TEST_POSTGRES").ok();
    let required = std::env::var("SMARTSPK_REQUIRE").unwrap_or_default();
    assert!(
        place.is_some() || !required.split(',').any(|what| what == "postgres"),
        "there is no server for tests"
    );
    place
}

/// What a server says that refuses to start. One that starts although it should not
/// would run for ever.
fn refuses_to_start(config: &std::path::Path) -> String {
    let mut child = program(&["serve", "--config", config.to_str().unwrap()])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("it started");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

/// A statement as the owner of the server.
fn command(place: &str, database: &str, sql: &str) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let stream = tokio::net::TcpStream::connect(place).await.unwrap();
        let mut config = tokio_postgres::Config::new();
        config.user("postgres").password("test").dbname(database);
        config.ssl_mode(tokio_postgres::config::SslMode::Disable);
        let connected = config.connect_raw(stream, tokio_postgres::NoTls).await;
        let (client, connection) = connected.map_err(|error| error.to_string())?;
        tokio::spawn(connection);
        for part in sql.split(";;") {
            let done = client.batch_execute(part).await;
            done.map_err(|error| error.to_string())?;
        }
        Ok(())
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Manner {
    Plain,
    Tls,
    /// Says that there is no TLS.
    Refuses,
    /// Continues in the open before the encryption begins.
    Injects,
}

/// What is between smartspk and the database: it can be cut, and it sees everything.
struct Wire {
    address: SocketAddr,
    authority: String,
    open: Arc<AtomicBool>,
    made: Arc<AtomicUsize>,
    streams: Arc<Mutex<Vec<TcpStream>>>,
    seen: Arc<Mutex<Vec<u8>>>,
}

impl Wire {
    fn new(to: &str, manner: Manner) -> Self {
        Self::on("127.0.0.1", to, manner, "localhost")
    }

    fn on(address: &str, to: &str, manner: Manner, name: &str) -> Self {
        let made = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], PrivateKeyDer::Pkcs8(key))
            .unwrap();
        let listener = TcpListener::bind((address, 0)).unwrap();
        let wire = Self {
            address: listener.local_addr().unwrap(),
            authority: made.cert.pem(),
            open: Arc::new(AtomicBool::new(true)),
            made: Arc::default(),
            streams: Arc::default(),
            seen: Arc::default(),
        };
        let (open, count, streams, seen) = (
            wire.open.clone(),
            wire.made.clone(),
            wire.streams.clone(),
            wire.seen.clone(),
        );
        let (to, config) = (to.to_owned(), Arc::new(config));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if !open.load(Ordering::SeqCst) {
                    continue;
                }
                count.fetch_add(1, Ordering::SeqCst);
                streams.lock().unwrap().push(stream.try_clone().unwrap());
                let (to, config, seen) = (to.clone(), config.clone(), seen.clone());
                std::thread::spawn(move || serve(stream, &to, manner, config, &seen));
            }
        });
        wire
    }

    fn cut(&self) {
        self.open.store(false, Ordering::SeqCst);
        for stream in self.streams.lock().unwrap().drain(..) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }

    fn mend(&self) {
        self.open.store(true, Ordering::SeqCst);
    }

    fn saw(&self, text: &str) -> bool {
        let seen = self.seen.lock().unwrap();
        seen.windows(text.len()).any(|part| part == text.as_bytes())
    }
}

fn serve(
    mut stream: TcpStream,
    to: &str,
    manner: Manner,
    config: Arc<rustls::ServerConfig>,
    seen: &Mutex<Vec<u8>>,
) {
    let Ok(there) = TcpStream::connect(to) else {
        return;
    };
    if manner != Manner::Plain {
        let mut request = [0u8; 8];
        if stream.read_exact(&mut request).is_err() {
            return;
        }
        assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]);
        let answer: &[u8] = match manner {
            Manner::Refuses => b"N",
            Manner::Injects => b"SR\0\0\0\x08\0\0\0\0",
            _ => b"S",
        };
        let _ = stream.write_all(answer);
        if manner == Manner::Refuses {
            // Whoever goes on in the open shows everything.
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
            seen.lock().unwrap().extend(rest);
            return;
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        stream.set_nonblocking(true).unwrap();
        there.set_nonblocking(true).unwrap();
        let mut here = tokio::net::TcpStream::from_std(stream).unwrap();
        let mut there = tokio::net::TcpStream::from_std(there).unwrap();
        if manner == Manner::Plain {
            let _ = tokio::io::copy_bidirectional(&mut here, &mut there).await;
        } else {
            let acceptor = tokio_rustls::TlsAcceptor::from(config);
            if let Ok(mut here) = acceptor.accept(here).await {
                let _ = tokio::io::copy_bidirectional(&mut here, &mut there).await;
            }
        }
    });
}

static NUMBER: AtomicUsize = AtomicUsize::new(0);

/// A folder and a database of its own.
struct Place {
    dir: tempfile::TempDir,
    server: String,
    name: String,
}

impl Place {
    fn new() -> Option<Self> {
        let server = server()?;
        let dir = tempfile::tempdir().unwrap();
        for name in ["in", "folder"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        let number = NUMBER.fetch_add(1, Ordering::SeqCst);
        let name = format!("smartspk_p{}_{number}", std::process::id());
        command(&server, "postgres", &format!("CREATE DATABASE {name}")).unwrap();
        std::fs::write(dir.path().join("password"), "test\n").unwrap();
        let private = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(dir.path().join("password"), private).unwrap();
        Some(Self { dir, server, name })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The part of a configuration that names the database.
    fn database(&self, host: &str, port: u16, more: &str) -> String {
        format!(
            "[database]\nkind = \"postgres\"\nhost = \"{host}\"\nport = {port}\nname = \"{}\"\nuser = \"postgres\"\npassword_file = \"{}\"\n{more}\n",
            self.name,
            self.path("password").display()
        )
    }

    fn direct(&self) -> String {
        let address: SocketAddr = self.server.parse().unwrap();
        self.database(&address.ip().to_string(), address.port(), "")
    }

    fn config(&self, database: &str) -> PathBuf {
        let path = self.path("config.toml");
        std::fs::write(&path, database).unwrap();
        path
    }

    fn run(&self, database: &str, args: &[&str]) -> Output {
        let mut command = program(args);
        command.env("SMARTSPK_DATA", self.path("data"));
        command.env("SMARTSPK_CONFIG", self.config(database));
        command.output().unwrap()
    }

    fn good(&self, database: &str, args: &[&str]) -> String {
        let output = self.run(database, args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        out(&output)
    }

    fn bad(&self, database: &str, args: &[&str]) -> String {
        let output = self.run(database, args);
        assert!(!output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    fn lines(&self, database: &str, args: &[&str]) -> Vec<Value> {
        let args = [args, &["--format", "json"]].concat();
        let text = self.good(database, &args);
        let lines = text.lines();
        lines
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn add(&self, database: &str, package: &str, version: &str) {
        let file = spk(&self.path("in"), "x.spk", package, version, "");
        self.good(database, &["add", file.to_str().unwrap()]);
    }

    fn serve(&self, database: &str, more: &str) -> Server {
        let config = format!(
            "data = \"{}\"\n{more}\n{database}",
            self.path("data").display()
        );
        Server::start(&self.path("folder"), &config)
    }

    fn sql(&self, sql: &str) -> Result<(), String> {
        command(&self.server, &self.name, sql)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let sql = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name);
        let _ = command(&self.server, "postgres", &sql);
    }
}

fn wait_for(what: &str, seconds: u64, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn post(server: &Server, path: &str, token: &str, body: &[u8]) -> u16 {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend(body);
    let mut stream = TcpStream::connect(server.address).unwrap();
    let _ = stream.write_all(&request);
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    answer.split(' ').nth(1).unwrap_or("0").parse().unwrap()
}

fn versions(server: &Server) -> Vec<String> {
    let mut all: Vec<_> = server
        .packages(DEVICE)
        .iter()
        .map(|p| format!("{} {}", p["package"], p["version"]).replace('"', ""))
        .collect();
    all.sort();
    all
}

fn children(pid: u32) -> Vec<(u32, String)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(id) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let value = |name: &str| {
            let line = status.lines().find(|line| line.starts_with(name));
            line.map(|line| line[name.len()..].trim().to_owned())
        };
        if value("PPid:") == Some(pid.to_string()) {
            found.push((id, value("Name:").unwrap_or_default()));
        }
    }
    found
}

#[test]
fn everything_works_as_with_a_file() {
    let Some(place) = Place::new() else { return };
    let db = place.direct();
    place.add(&db, "demo", "1.0-1");
    place.add(&db, "demo", "2.0-1");
    place.add(&db, "secret", "1.0-1");
    assert!(!place.path("data/smartspk.db").exists());
    assert_eq!(place.lines(&db, &["list"]).len(), 3);
    place.good(&db, &["feed", "create", "team"]);
    place.good(&db, &["feed", "add", "team", "secret"]);
    let key = place.good(&db, &["feed", "key", "team", "nas"]);
    let upload = place.good(
        &db,
        &[
            "token",
            "create",
            "up",
            "--right",
            "upload",
            "--package",
            "demo",
        ],
    );
    let release = place.good(
        &db,
        &[
            "token",
            "create",
            "re",
            "--right",
            "release",
            "--package",
            "demo",
        ],
    );
    let server = place.serve(
        &db,
        "[uploads]\nenabled = true\n[statistics]\nenabled = true",
    );
    assert_eq!(versions(&server), ["demo 2.0-1"]);
    let query = DEVICE.trim_start_matches('/');
    let private = format!("{}{query}", key.trim());
    let theirs = server.packages(&private);
    assert_eq!(
        (theirs.len(), &theirs[0]["package"]),
        (1, &Value::from("secret"))
    );
    // Uploading, releasing, withdrawing, everything while it runs.
    let file = spk(&place.path("in"), "u.spk", "demo", "3.0-1", "");
    let body = std::fs::read(&file).unwrap();
    assert_eq!(post(&server, "/api/packages", upload.trim(), &body), 201);
    assert_eq!(post(&server, "/api/packages", "smartspk_wrong", &body), 401);
    let sha = place.lines(&db, &["waiting"])[0]["sha256"].clone();
    let path = format!("/api/packages/{}/release", sha.as_str().unwrap());
    assert_eq!(post(&server, &path, upload.trim(), b""), 403);
    assert_eq!(post(&server, &path, release.trim(), b""), 200);
    wait_for("released", 20, || versions(&server) == ["demo 3.0-1"]);
    place.good(&db, &["yank", "demo", "3.0-1", "--reason", "broken"]);
    wait_for("withdrawn", 20, || versions(&server) == ["demo 2.0-1"]);
    let link = server.packages(DEVICE)[0]["link"].clone();
    let link = server.path_of(&link);
    let (_, content) = server.get(&link);
    assert_ne!(content, b"");
    // Who talks to whom: only one process has the network, and it has nothing else.
    let keeper = keeper(server.child.id());
    let links: Vec<_> = children(keeper)
        .into_iter()
        .filter(|(_, name)| name == "smartspk-link")
        .collect();
    assert_eq!(links.len(), 1);
    assert_process_confined(links[0].0, 1);
    assert_process_confined(keeper, 1);
    for (pid, _) in [(keeper, 0), (server.child.id(), 0)] {
        let environment = std::fs::read(format!("/proc/{pid}/environ")).unwrap();
        assert!(!environment.windows(4).any(|part| part == b"test"));
        let arguments = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap();
        assert!(!arguments.windows(4).any(|part| part == b"test"));
    }
    drop(server);
    place.good(&db, &["verify"]);
    let audit = place.good(&db, &["audit"]);
    assert!(audit.contains("token re release demo 3.0-1"), "{audit}");
    // A backup of this, restored into a file.
    let backup = place.path("backup");
    place.good(&db, &["backup", backup.to_str().unwrap()]);
    std::fs::rename(place.path("data"), place.path("before")).unwrap();
    place.good("", &["restore", backup.to_str().unwrap()]);
    assert_eq!(place.lines("", &["list"]).len(), 4);
}

/// Packages are offered while the database is away, also after a restart, private ones
/// only to whom they belong, and withdrawn ones to nobody.
#[test]
fn packages_are_offered_without_the_database() {
    let Some(place) = Place::new() else { return };
    let wire = Wire::new(&place.server, Manner::Plain);
    let db = place.database("127.0.0.1", wire.address.port(), "");
    place.add(&db, "demo", "1.0-1");
    place.add(&db, "bad", "1.0-1");
    place.add(&db, "secret", "1.0-1");
    place.good(&db, &["yank", "bad", "1.0-1"]);
    place.good(&db, &["feed", "create", "team"]);
    place.good(&db, &["feed", "add", "team", "secret"]);
    let key = place.good(&db, &["feed", "key", "team", "nas"]);
    let token = place.good(
        &db,
        &[
            "token",
            "create",
            "up",
            "--right",
            "upload",
            "--package",
            "demo",
        ],
    );
    let query = DEVICE.trim_start_matches('/');
    let private = format!("{}{query}", key.trim());
    let body = std::fs::read(spk(&place.path("in"), "u.spk", "demo", "2.0-1", "")).unwrap();
    let own = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let on = &format!("[uploads]\nenabled = true\n[metrics]\nlisten = \"{own}\"");
    let up = || {
        let (_, body) = get(own, "/metrics", "");
        let text = String::from_utf8(body).unwrap();
        let line = text
            .lines()
            .find(|l| l.starts_with("smartspk_database_up "));
        line.unwrap().ends_with(" 1")
    };
    let check = |server: &Server| {
        assert_eq!(versions(server), ["demo 1.0-1"]);
        let theirs = server.packages(&private);
        assert_eq!(
            (theirs.len(), &theirs[0]["package"]),
            (1, &Value::from("secret"))
        );
        let link = server.path_of(&server.packages(DEVICE)[0]["link"]);
        assert!(server.get(&link).0.starts_with("HTTP/1.1 200"));
        assert!(server.get("/healthz").0.starts_with("HTTP/1.1 200"));
    };
    let server = place.serve(&db, on);
    check(&server);
    assert!(up());
    let saved = place.path("data/smartspk.catalog");
    let first = std::fs::metadata(&saved).unwrap().modified().unwrap();
    let mode = std::fs::metadata(&saved).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let text = std::fs::read_to_string(&saved).unwrap();
    assert!(!text.contains("smartspk_") && !text.contains("smartspkfeed_"));
    // Away while it runs.
    wire.cut();
    check(&server);
    assert_eq!(post(&server, "/api/packages", token.trim(), &body), 503);
    let error = place.bad(&db, &["list"]);
    assert!(error.contains("cannot be reached"), "{error}");
    check(&server);
    // Something changes in the folder meanwhile.
    spk(&place.path("folder"), "f.spk", "folder", "1.0-1", "");
    wait_for("the folder", 20, || {
        versions(&server) == ["demo 1.0-1", "folder 1.0-1"]
    });
    std::fs::remove_file(place.path("folder/f.spk")).unwrap();
    wait_for("the folder", 20, || versions(&server) == ["demo 1.0-1"]);
    assert!(!up());
    drop(server);
    // Away when it starts. It is found again by itself.
    let server = place.serve(&db, on);
    check(&server);
    assert_eq!(post(&server, "/api/packages", token.trim(), &body), 503);
    assert!(!up());
    wire.mend();
    // Nobody reports that it is back.
    wait_for("the database", 60, up);
    place.add(&db, "demo", "1.1-1");
    wait_for("back again", 60, || versions(&server) == ["demo 1.1-1"]);
    assert_eq!(post(&server, "/api/packages", token.trim(), &body), 201);
    drop(server);
    // Nothing is written as long as nothing changes.
    let second = std::fs::metadata(&saved).unwrap().modified().unwrap();
    assert_ne!(first, second);
    let server = place.serve(&db, on);
    server.packages(DEVICE);
    drop(server);
    assert_eq!(
        std::fs::metadata(&saved).unwrap().modified().unwrap(),
        second
    );
}

/// What was kept is only believed if it is complete and belongs to this database.
#[test]
fn what_was_kept_is_not_believed_blindly() {
    let Some(place) = Place::new() else { return };
    let wire = Wire::new(&place.server, Manner::Plain);
    let db = place.database("127.0.0.1", wire.address.port(), "");
    place.add(&db, "demo", "1.0-1");
    drop(place.serve(&db, ""));
    let saved = place.path("data/smartspk.catalog");
    let good = std::fs::read_to_string(&saved).unwrap();
    wire.cut();
    let refused = |text: Option<&str>, what: &str| {
        match text {
            Some(text) => std::fs::write(&saved, text).unwrap(),
            None => std::fs::remove_file(&saved).unwrap(),
        }
        let path = place.path("data");
        let config = format!(
            "data = \"{}\"\nlisten = \"127.0.0.1:0\"\n{db}",
            path.display()
        );
        let file = place.path("serve.toml");
        std::fs::write(&file, config).unwrap();
        let text = refuses_to_start(&file);
        assert!(text.contains("cannot be reached"), "{what}: {text}");
    };
    refused(Some(&good.replace("1.0-1", "9.0-1")), "changed");
    refused(Some(&good[..good.len() / 2]), "cut off");
    refused(Some(good.trim_end()), "without its end");
    refused(Some(""), "empty");
    let (_, body) = good.split_once('\n').unwrap();
    let id = body
        .split("\"id\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let other = body
        .trim_end()
        .replace(id, "00000000-0000-0000-0000-000000000000");
    let sum = smartspk::storage::hex(&sha2::Sha256::digest(other.as_bytes()));
    refused(
        Some(&format!("smartspk-catalog-1 {sum}\n{other}\n")),
        "of another database",
    );
    refused(None, "missing");
    std::fs::write(&saved, &good).unwrap();
    let server = place.serve(&db, "");
    assert_eq!(versions(&server), ["demo 1.0-1"]);
    // What it names has to be there and unharmed as well.
    drop(server);
    let blob = walk(&place.path("data/blobs")).pop().unwrap();
    std::fs::set_permissions(&blob, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&blob, "x").unwrap();
    let server = place.serve(&db, "");
    assert_eq!(versions(&server), [""; 0]);
}

fn walk(folder: &PathBuf) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for entry in std::fs::read_dir(folder).unwrap().flatten() {
        if entry.file_type().unwrap().is_dir() {
            all.extend(walk(&entry.path()));
        } else {
            all.push(entry.path());
        }
    }
    all
}

/// Over the network only encrypted, to the right server, and without a way back.
#[test]
fn nobody_reads_along() {
    let Some(place) = Place::new() else { return };
    let authority = place.path("ca.pem");
    let with = |wire: &Wire, host: &str, more: &str| {
        std::fs::write(&authority, &wire.authority).unwrap();
        place.database(
            host,
            wire.address.port(),
            &format!("ca_file = \"{}\"\n{more}", authority.display()),
        )
    };
    let wire = Wire::new(&place.server, Manner::Tls);
    let db = with(&wire, "localhost", "tls = true");
    place.add(&db, "demo", "1.0-1");
    assert_eq!(place.lines(&db, &["list"]).len(), 1);
    assert!(wire.made.load(Ordering::SeqCst) > 0);
    let server = place.serve(&db, "");
    assert_eq!(versions(&server), ["demo 1.0-1"]);
    drop(server);
    // Somebody else's certificate, another name, and none at all.
    let other = Wire::new(&place.server, Manner::Tls);
    let mixed = with(&other, "localhost", "tls = true");
    std::fs::write(&authority, &wire.authority).unwrap();
    assert!(place.bad(&mixed, &["list"]).contains("cannot be reached"));
    let named = with(&other, "127.0.0.1", "tls = true");
    assert!(place.bad(&named, &["list"]).contains("cannot be reached"));
    let unnamed = place.database("localhost", other.address.port(), "tls = true");
    assert!(place.bad(&unnamed, &["list"]).contains("cannot be reached"));
    // A server without TLS gets no password, and no second chance.
    let open = Wire::new(&place.server, Manner::Refuses);
    let db = with(&open, "localhost", "tls = true");
    let text = place.bad(&db, &["list"]);
    assert!(text.contains("does not offer TLS"), "{text}");
    for secret in ["postgres", "test", "SCRAM", &place.name] {
        assert!(!open.saw(secret), "{secret}");
    }
    // Whoever is in between cannot slip in an answer before the encryption begins.
    let injecting = Wire::new(&place.server, Manner::Injects);
    let db = with(&injecting, "localhost", "tls = true");
    assert!(place.bad(&db, &["list"]).contains("cannot be reached"));
    // Without TLS only within this machine, whatever a name leads to.
    for host in [
        "192.0.2.1",
        "db.example.com",
        "[2001:db8::1]",
        "127.0.0.1.example.com",
    ] {
        let db = place.database(host, 5432, "tls = false");
        let text = place.bad(&db, &["list"]);
        assert!(text.contains("only be on this machine"), "{host}: {text}");
    }
}

#[test]
fn settings_that_make_no_sense_are_refused() {
    let Some(place) = Place::new() else { return };
    let password = place.path("password");
    let with = |line: &str| format!("{}{line}\n", place.direct());
    place.add(&place.direct(), "demo", "1.0-1");
    for (mode, why) in [(0o640, "group"), (0o604, "others"), (0o666, "all")] {
        std::fs::set_permissions(&password, std::fs::Permissions::from_mode(mode)).unwrap();
        let text = place.bad(&place.direct(), &["list"]);
        assert!(text.contains("chmod 600"), "{why}: {text}");
    }
    std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&password, "wrong").unwrap();
    let text = place.bad(&place.direct(), &["list"]);
    assert!(text.contains("password authentication failed"), "{text}");
    assert!(!text.contains("wrong"), "{text}");
    std::fs::write(&password, "test").unwrap();
    place.good(&place.direct(), &["list"]);
    for line in [
        "host = \"a b\"",
        "host = \"../x\"",
        "host = \"/run/../x\"",
        "host = \"\"",
        "port = 0",
        "name = \"a'b\"",
        "user = \"a b\"",
        "password = \"test\"",
    ] {
        let key = line.split(' ').next().unwrap();
        let rest: Vec<String> = place
            .direct()
            .lines()
            .filter(|known| !known.starts_with(&format!("{key} ")))
            .map(str::to_owned)
            .collect();
        place.bad(&format!("{}\n{line}\n", rest.join("\n")), &["list"]);
    }
    place.bad(&with("tls = true"), &["list"]);
    // Settings without a kind would silently be a file.
    let config = place.direct().replace("kind = \"postgres\"\n", "");
    let file = place.path("serve.toml");
    let data = place.path("data");
    let text = format!(
        "data = \"{}\"\nlisten = \"127.0.0.1:0\"\n{config}",
        data.display()
    );
    std::fs::write(&file, text).unwrap();
    assert!(refuses_to_start(&file).contains("no kind"));
}

/// With the wrong configuration, nothing is begun and nothing offered.
#[test]
fn a_folder_belongs_to_one_database() {
    let (Some(place), Some(other)) = (Place::new(), Place::new()) else {
        return;
    };
    let db = place.direct();
    place.add(&db, "demo", "1.0-1");
    let text = place.bad("", &["list"]);
    assert!(text.contains("belongs to a database on a server"), "{text}");
    assert!(!place.path("data/smartspk.db").exists());
    for args in [&["list"][..], &["token", "list"], &["verify"]] {
        let text = place.bad(&other.direct(), args);
        assert!(text.contains("another database"), "{text}");
    }
    // The other one is still empty.
    assert!(other.sql("SELECT 1 FROM smartspk.about").is_err());
    // A folder with a file is not taken for an empty one.
    other.add("", "demo", "1.0-1");
    let text = other.bad(&other.direct(), &["list"]);
    assert!(text.contains("database in a file"), "{text}");
    // And a database that has packages of another folder is not taken over.
    let third = Place::new().unwrap();
    let text = third.bad(&db, &["token", "list"]);
    assert_ne!(text, "");
    std::fs::create_dir(third.path("data")).unwrap();
    std::fs::set_permissions(third.path("data"), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = spk(&third.path("in"), "x.spk", "demo", "5.0-1", "");
    let text = third.bad(&db, &["add", file.to_str().unwrap()]);
    assert!(text.contains("does not know"), "{text}");
    assert_eq!(place.lines(&db, &["list"]).len(), 1);
    // A mark nobody can read is no reason to begin again.
    std::fs::write(place.path("data/smartspk.database"), "x").unwrap();
    for config in ["", &db] {
        assert!(place.bad(config, &["list"]).contains("cannot be read"));
    }
}

#[test]
fn everything_can_be_moved_and_moved_back() {
    let (Some(place), Some(second)) = (Place::new(), Place::new()) else {
        return;
    };
    let (db, next) = (place.direct(), second.direct());
    place.add("", "demo", "1.0-1");
    place.add("", "demo", "2.0-1");
    place.good("", &["yank", "demo", "2.0-1", "--reason", "broken"]);
    place.good("", &["feed", "create", "team"]);
    let key = place.good("", &["feed", "key", "team", "nas"]);
    let token = place.good(
        "",
        &[
            "token",
            "create",
            "up",
            "--right",
            "upload",
            "--package",
            "demo",
        ],
    );
    let list = place.good("", &["list", "--format", "json"]);
    let tokens = place.good("", &["token", "list", "--format", "json"]);
    let audit = place.good("", &["audit", "--format", "json"]);
    let target = place.path("target.toml");
    let to = |config: &str| {
        std::fs::write(&target, config).unwrap();
        ["move-database", "--to", target.to_str().unwrap()]
            .map(str::to_owned)
            .to_vec()
    };
    let call = |from: &str, config: &str| {
        let args = to(config);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        place.run(from, &args)
    };
    // Not while somebody uses it, and then nothing happens.
    let server = place.serve("", "");
    let output = call("", &db);
    assert!(!output.status.success());
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("Stop the server"), "{text}");
    drop(server);
    assert!(place.sql("SELECT 1 FROM smartspk.about").is_err());
    let output = call("", "");
    assert!(!output.status.success(), "into itself");
    // Into one that silently swallows something.
    let swallowing = Place::new().unwrap();
    std::fs::create_dir(swallowing.path("data")).unwrap();
    let private = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(swallowing.path("data"), private).unwrap();
    let args = [
        "token",
        "create",
        "x",
        "--right",
        "upload",
        "--package",
        "*",
    ];
    swallowing.good(&swallowing.direct(), &args);
    for table in ["token", "event"] {
        let sql = format!("SET session_replication_role = replica;; DELETE FROM smartspk.{table}");
        swallowing.sql(&sql).unwrap();
    }
    swallowing
        .sql("CREATE FUNCTION smartspk.swallow() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;; CREATE TRIGGER swallow BEFORE INSERT ON smartspk.feed_key FOR EACH ROW EXECUTE FUNCTION smartspk.swallow()")
        .unwrap();
    let text = String::from_utf8(call("", &swallowing.direct()).stderr).unwrap();
    assert!(text.contains("not the same"), "{text}");
    place.good("", &["list"]);
    // Where the folder cannot be handed over, it stays where it was.
    let way = place.path("data/smartspk.database.part");
    std::fs::create_dir(&way).unwrap();
    std::fs::write(way.join("x"), "x").unwrap();
    let spare = Place::new().unwrap();
    assert!(!call("", &spare.direct()).status.success());
    assert_eq!(place.good("", &["list", "--format", "json"]), list);
    std::fs::remove_dir_all(&way).unwrap();
    place.good("", &["list"]);
    // To a server.
    let output = call("", &db);
    assert!(output.status.success(), "{output:?}");
    assert!(out(&output).contains("2 releases"));
    place.bad("", &["list"]);
    assert!(!place.path("data/smartspk.db").exists());
    assert_eq!(place.good(&db, &["list", "--format", "json"]), list);
    assert_eq!(
        place.good(&db, &["token", "list", "--format", "json"]),
        tokens
    );
    let now = place.good(&db, &["audit", "--format", "json"]);
    assert!(now.starts_with(&audit) && now.contains("move-database"));
    place.good(&db, &["verify"]);
    // Tokens and keys still open what they opened.
    let server = place.serve(&db, "[uploads]\nenabled = true");
    let body = std::fs::read(spk(&place.path("in"), "u.spk", "demo", "3.0-1", "")).unwrap();
    assert_eq!(post(&server, "/api/packages", token.trim(), &body), 201);
    let query = DEVICE.trim_start_matches('/');
    server.packages(&format!("{}{query}", key.trim()));
    drop(server);
    place.good(&db, &["approve", "demo", "3.0-1"]);
    // To itself, and into one that is not empty.
    let text = String::from_utf8(call(&db, &db).stderr).unwrap();
    assert!(text.contains("everything is in already"), "{text}");
    second.add(&next, "other", "1.0-1");
    let output = call(&db, &next);
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("in the database already")
    );
    assert_eq!(place.lines(&db, &["list"]).len(), 3);
    assert_eq!(second.lines(&next, &["list"]).len(), 1);
    // From server to server, and back into a file.
    let third = Place::new().unwrap();
    let output = call(&db, &third.direct());
    assert!(output.status.success(), "{output:?}");
    assert!(place.bad(&db, &["list"]).contains("another database"));
    let list = place.good(&third.direct(), &["list", "--format", "json"]);
    let output = call(&third.direct(), "");
    assert!(output.status.success(), "{output:?}");
    assert!(
        place
            .bad(&third.direct(), &["list"])
            .contains("database in a file")
    );
    assert_eq!(place.good("", &["list", "--format", "json"]), list);
    place.good("", &["verify"]);
    let server = place.serve("", "");
    assert_eq!(versions(&server), ["demo 3.0-1"]);
    // What was before is still there, under another name.
    let names: Vec<String> = std::fs::read_dir(place.path("data"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names
            .iter()
            .any(|name| name.starts_with("smartspk.db.moved-"))
    );
    assert!(
        names
            .iter()
            .any(|name| name.starts_with("smartspk.database.moved-"))
    );
    for left in ["moving", "smartspk.catalog"] {
        assert!(!names.iter().any(|name| name == left), "{left}");
    }
}

/// Interrupted at any point: the folder belongs to one of them, and everything is there.
#[test]
fn an_interrupted_move_loses_nothing() {
    let Some(place) = Place::new() else { return };
    for version in 1..6 {
        place.add("", "demo", &format!("{version}.0-1"));
    }
    let target = place.path("target.toml");
    let mut moved = 0;
    for delay in [1, 3, 5, 8, 12, 16, 20, 25, 30, 40, 60, 100] {
        let other = Place::new().unwrap();
        std::fs::write(&target, other.direct()).unwrap();
        let mut command = program(&["move-database", "--to", target.to_str().unwrap()]);
        command.env("SMARTSPK_DATA", place.path("data"));
        command.stdout(std::process::Stdio::null());
        command.stderr(std::process::Stdio::null());
        let mut child = command.spawn().unwrap();
        std::thread::sleep(Duration::from_millis(delay));
        let _ = child.kill();
        let _ = child.wait();
        if place.path("data/smartspk.database").exists() {
            assert_eq!(place.lines(&other.direct(), &["list"]).len(), 5);
            place.good(&other.direct(), &["verify"]);
            std::fs::write(&target, "").unwrap();
            let args = ["move-database", "--to", target.to_str().unwrap()];
            let back = place.run(&other.direct(), &args);
            assert!(back.status.success(), "{back:?}");
            moved += 1;
        }
        assert_eq!(place.lines("", &["list"]).len(), 5, "after {delay} ms");
        place.good("", &["verify"]);
    }
    println!("moved {moved} times");
}
