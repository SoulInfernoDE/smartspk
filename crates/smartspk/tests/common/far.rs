//! Another server that answers as it is told.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

#[derive(Clone)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) headers: String,
    pub(crate) body: Vec<u8>,
    /// Announce more than is sent.
    pub(crate) short: bool,
}

pub(crate) fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status: 200,
        headers: String::new(),
        body: body.into(),
        short: false,
    }
}

pub(crate) fn moved(to: &str) -> Reply {
    Reply {
        status: 302,
        headers: format!("Location: {to}\r\n"),
        ..ok("")
    }
}

/// Another server with a certificate of its own.
pub(crate) struct Far {
    pub(crate) address: SocketAddr,
    pub(crate) authority: String,
    config: Arc<rustls::ServerConfig>,
    pub(crate) replies: Arc<Mutex<HashMap<String, Reply>>>,
    /// Requests as they arrived: the first line and all headers.
    seen: Arc<Mutex<Vec<String>>>,
}

impl Far {
    pub(crate) fn new() -> Self {
        Self::called(&["localhost", "127.0.0.1"])
    }

    pub(crate) fn called(names: &[&str]) -> Self {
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
    pub(crate) fn twin(&self) -> Self {
        Self::with(Arc::clone(&self.config), self.authority.clone())
    }

    pub(crate) fn with(config: Arc<rustls::ServerConfig>, authority: String) -> Self {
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

    pub(crate) fn url(&self) -> String {
        format!("https://localhost:{}", self.address.port())
    }

    pub(crate) fn put(&self, path: &str, reply: Reply) {
        self.replies.lock().unwrap().insert(path.to_owned(), reply);
    }

    pub(crate) fn seen(&self) -> Vec<String> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }

    /// Offers files as releases, the newest first: tag, name, content.
    pub(crate) fn release(&self, all: &[(&str, &str, &[u8])]) {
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

    pub(crate) fn list(&self, list: &Value) {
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
