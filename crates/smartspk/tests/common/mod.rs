//! What the tests of the finished program share.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use spk_format::testing;

pub(crate) const PROGRAM: &str = env!("CARGO_BIN_EXE_smartspk");
pub(crate) const DEVICE: &str = "/?package_update_channel=stable&unique=synology_kvmx64_virtualdsm&build=90080&language=ger&major=7&micro=1&arch=kvmx64&minor=4&timezone=Amsterdam&nano=0";

pub(crate) fn spk(folder: &Path, name: &str, package: &str, version: &str, extra: &str) -> PathBuf {
    let info = testing::INFO
        .replace("\"demo\"", &format!("\"{package}\""))
        .replace("1.0.0-1", version)
        + extra;
    let path = folder.join(name);
    std::fs::write(&path, testing::build(&testing::complete(&info))).unwrap();
    path
}

pub(crate) fn program(args: &[&str]) -> Command {
    let mut command = Command::new(PROGRAM);
    command
        .args(args)
        .env_clear()
        .env("SMARTSPK_LANGUAGE", "en");
    command
}

pub(crate) fn run(args: &[&str]) -> Output {
    program(args).output().unwrap()
}

pub(crate) fn out(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

/// The kernel confirms for every thread that it has one more filter than we do.
#[cfg(target_os = "linux")]
pub(crate) fn assert_confined(child: &Child) {
    assert_process_confined(child.id(), 2);
}

/// Like [`assert_confined`], for any process with at least so many threads.
#[cfg(target_os = "linux")]
pub(crate) fn assert_process_confined(pid: u32, least: usize) {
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
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let path = task.unwrap().path().join("status");
        assert!(filters(path.display().to_string()) > ours);
        threads += 1;
    }
    assert!(threads >= least);
}

pub(crate) struct Server {
    pub(crate) child: Child,
    pub(crate) address: SocketAddr,
}

impl Server {
    pub(crate) fn start(folder: &Path, config: &str) -> Self {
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
        let deadline = Instant::now() + Duration::from_secs(60);
        while TcpStream::connect(address).is_err()
            || !get(address, "/healthz", "").0.contains(" 200 ")
        {
            assert!(Instant::now() < deadline, "the server did not start");
            assert!(child.try_wait().unwrap().is_none(), "the server stopped");
            std::thread::sleep(Duration::from_millis(20));
        }
        Self { child, address }
    }

    pub(crate) fn get(&self, path: &str) -> (String, Vec<u8>) {
        get(self.address, path, "")
    }

    pub(crate) fn packages(&self, path: &str) -> Vec<Value> {
        let (head, body) = self.get(path);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let value: Value = serde_json::from_slice(&body).unwrap();
        value["packages"].as_array().unwrap().clone()
    }

    /// Path and query of an absolute link to this server.
    pub(crate) fn path_of(&self, link: &Value) -> String {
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

pub(crate) fn get(address: SocketAddr, path: &str, headers: &str) -> (String, Vec<u8>) {
    request(
        address,
        &format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n{headers}\r\n"),
    )
}

pub(crate) fn request(address: SocketAddr, text: &str) -> (String, Vec<u8>) {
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

/// The process that keeps the database.
#[cfg(target_os = "linux")]
pub(crate) fn keeper(server: u32) -> u32 {
    let mut found = Vec::new();
    for process in std::fs::read_dir("/proc").unwrap().flatten() {
        let name = process.file_name().to_string_lossy().into_owned();
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let fields = stat.rsplit(") ").next().unwrap_or_default();
        let parent = fields.split(' ').nth(1).and_then(|p| p.parse().ok());
        if parent == Some(server) {
            found.push(pid);
        }
    }
    assert_eq!(found.len(), 1);
    found[0]
}

/// How many different sockets a process has. The keeper has one, to its server.
#[cfg(target_os = "linux")]
pub(crate) fn sockets(pid: u32) -> usize {
    let mut all: Vec<_> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter_map(|fd| std::fs::read_link(fd.unwrap().path()).ok())
        .filter(|target| target.to_string_lossy().starts_with("socket:"))
        .collect();
    all.sort();
    all.dedup();
    all.len()
}
