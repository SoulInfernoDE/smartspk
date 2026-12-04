//! MCP over HTTP, for clients on other machines. It is off unless it is asked for,
//! offers the same read-only tools, and has tokens that open nothing else. Nothing of
//! a request is passed on to anybody.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse as _, Response};
use ipnet::IpNet;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use spk_format::printable;

use crate::config::{canonical, explain, uid, valid_url};
use crate::conn::{self, Peer};
use crate::limiter::Limiter;
use crate::listen::{self, Listen, SocketMode};
use crate::mcp::{Folders, MAX_MESSAGE, Server, runtime};
use crate::server::{error, not_found, protect_with, too_many};
use crate::storage::now;
use crate::token::{self, DAY, Secret};
use crate::{sandbox, t};

const PATH: &str = "/mcp";
const CONNECTIONS: usize = 32;
const REQUESTS: u32 = 300;
/// Wrong tokens per minute and address.
const WRONG: u32 = 10;
const TIMEOUT: Duration = Duration::from_secs(120);
/// Larger files of tokens are none.
const MAX_FILE: u64 = 256 * 1024;

/// How to be reached.
#[derive(Clone, Debug)]
pub struct Reach {
    pub listen: Listen,
    /// What clients connect to. Nothing else is answered.
    pub public_url: Option<String>,
    /// File with the hashes of the tokens.
    pub tokens: PathBuf,
    pub allow_from: Vec<IpNet>,
}

/// One line of the file. A name that was revoked never becomes valid again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub hash: String,
    pub expires: i64,
    pub revoked: bool,
}

/// The file only grows. It stays open, so that the sandbox can forbid everything
/// else and a token that is revoked is worthless at once.
#[derive(Debug)]
pub struct Tokens {
    file: File,
    known: Mutex<(u64, Vec<Entry>)>,
}

/// Whoever can change the file can let anybody in.
fn open(path: &Path) -> Result<File, String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
        .map_err(|error| explain(path, &error))?;
    let meta = file.metadata().map_err(|error| explain(path, &error))?;
    let mine = meta.uid() == 0 || Some(meta.uid()) == uid();
    if !meta.is_file() || !mine || meta.mode() & 0o022 != 0 || meta.len() > MAX_FILE {
        let path = spk_format::printable_path(path);
        return Err(t!("mcp-tokens-open", path = path));
    }
    Ok(file)
}

fn parse(text: &str) -> Vec<Entry> {
    let mut all: Vec<Entry> = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["token", name, hash, expires] => {
                // What cannot be understood admits nobody.
                let expires = expires.parse().unwrap_or(0);
                let used = all.iter().any(|one| one.name == *name);
                all.push(Entry {
                    name: (*name).to_owned(),
                    hash: (*hash).to_owned(),
                    expires,
                    revoked: used,
                });
            }
            ["revoke", name] => {
                for one in all.iter_mut().filter(|one| one.name == *name) {
                    one.revoked = true;
                }
            }
            _ => {}
        }
    }
    all
}

impl Tokens {
    pub fn open(path: &Path) -> Result<Self, String> {
        let this = Self {
            file: open(path)?,
            known: Mutex::default(),
        };
        this.refresh().map_err(|error| explain(path, &error))?;
        Ok(this)
    }

    /// Reads the file again if it grew.
    fn refresh(&self) -> std::io::Result<()> {
        let size = self.file.metadata()?.len();
        let mut known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        if size == known.0 {
            return Ok(());
        }
        if size > MAX_FILE {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        let mut text = vec![0u8; usize::try_from(size).unwrap_or(0)];
        self.file.read_exact_at(&mut text, 0)?;
        let text = String::from_utf8(text).map_err(|_| std::io::ErrorKind::InvalidData)?;
        *known = (size, parse(&text));
        Ok(())
    }

    /// The name of a token that is good. If the file cannot be read, none is.
    pub fn admits(&self, text: &str, now: i64) -> Option<String> {
        let hash = Secret::parse_mcp(text)?.hash();
        self.refresh().ok()?;
        let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        let good = |one: &&Entry| one.hash == hash && !one.revoked && now < one.expires;
        known.1.iter().find(good).map(|one| one.name.clone())
    }

    pub fn all(&self) -> Vec<Entry> {
        let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        known.1.clone()
    }
}

fn append(path: &Path, line: &str) -> Result<(), String> {
    let failed = |error: std::io::Error| explain(path, &error);
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
        .map_err(failed)?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(failed)
}

/// A new token, whose text is shown once.
pub fn create(path: &Path, name: &str, days: u32) -> Result<(Secret, i64), String> {
    if !token::plain(name) {
        return Err(t!("token-bad-name"));
    }
    if days == 0 || days > token::MAX_DAYS {
        return Err(t!("token-bad-days", max = token::MAX_DAYS));
    }
    if path.exists() && Tokens::open(path)?.all().iter().any(|one| one.name == name) {
        return Err(t!("token-name-taken"));
    }
    let secret = Secret::generate_mcp()?;
    let expires = now().saturating_add(i64::from(days).saturating_mul(DAY));
    append(path, &format!("token {name} {} {expires}\n", secret.hash()))?;
    Ok((secret, expires))
}

pub fn revoke(path: &Path, name: &str) -> Result<(), String> {
    let known = Tokens::open(path)?.all();
    if !known.iter().any(|one| one.name == name && !one.revoked) {
        return Err(t!("token-missing"));
    }
    append(path, &format!("revoke {name}\n"))
}

/// What of `reach` makes no sense, or would let others listen in.
fn check(reach: &Reach) -> Result<(), String> {
    if let Some(url) = &reach.public_url
        && (!valid_url(url) || (!url.starts_with("https://") && !local(url)))
    {
        return Err(t!("mcp-http-url"));
    }
    match &reach.listen {
        Listen::Tcp(address) if address.ip().is_loopback() => Ok(()),
        // Over the network only with TLS in front, and for those who were named.
        Listen::Tcp(_) if reach.allow_from.is_empty() || reach.public_url.is_none() => {
            Err(t!("mcp-http-open"))
        }
        Listen::Systemd => Err(t!("mcp-http-systemd")),
        _ => Ok(()),
    }
}

fn local(url: &str) -> bool {
    let host = url.parse::<Uri>().ok();
    let host = host.as_ref().and_then(Uri::host).unwrap_or_default();
    ["localhost", "127.0.0.1", "[::1]"].contains(&host)
}

struct Gate {
    tokens: Tokens,
    requests: Limiter,
    wrong: Limiter,
    allow_from: Vec<IpNet>,
}

/// Nobody gets further without a token, whatever they ask for.
async fn guard(
    State(gate): State<Arc<Gate>>,
    Extension(peer): Extension<Peer>,
    mut request: Request,
    next: Next,
) -> Response {
    let ip = match peer {
        Peer::Tcp(ip) => canonical(ip),
        Peer::Unix => std::net::Ipv4Addr::LOCALHOST.into(),
    };
    if !gate.requests.allow(ip) {
        return too_many();
    }
    if !ip.is_loopback() && !gate.allow_from.iter().any(|net| net.contains(&ip)) {
        return not_found();
    }
    // It is for us and for nobody behind us.
    let given = request.headers_mut().remove(header::AUTHORIZATION);
    let given = given.as_ref().and_then(|value| value.to_str().ok());
    let given = given.and_then(|value| value.split_once(' '));
    let given = given.filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"));
    let name = given.and_then(|(_, text)| gate.tokens.admits(text.trim(), now()));
    let Some(name) = name else {
        if !gate.wrong.allow(ip) {
            return too_many();
        }
        let mut response = error(StatusCode::UNAUTHORIZED, "http-unauthorized");
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"nasdepot\""),
        );
        return response;
    };
    tracing::info!("{}", t!("mcp-http-request", name = printable(&name)));
    next.run(request).await
}

fn router(server: &Server, reach: &Reach, tokens: Tokens, port: Option<u16>) -> Router {
    let url = reach.public_url.as_deref().unwrap_or_default();
    let authority = url.parse::<Uri>().ok();
    let authority = authority.as_ref().and_then(Uri::authority);
    let hosts = match (authority, port) {
        (Some(authority), _) => vec![authority.to_string()],
        (None, Some(port)) => ["localhost", "127.0.0.1", "[::1]"]
            .iter()
            .map(|host| format!("{host}:{port}"))
            .collect(),
        (None, None) => vec!["localhost".to_owned()],
    };
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_max_request_body_bytes(MAX_MESSAGE)
        .with_allowed_hosts(hosts)
        // Browsers say where a page comes from. No page has any business here.
        .enforce_origin_validation();
    let server = server.clone();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(NeverSessionManager::default()),
        config,
    );
    let gate = Gate {
        tokens,
        requests: Limiter::new(REQUESTS),
        wrong: Limiter::new(WRONG),
        allow_from: reach.allow_from.clone(),
    };
    let routes = Router::new()
        .route_service(PATH, service)
        .fallback(|| async { not_found().into_response() })
        .layer(middleware::from_fn_with_state(Arc::new(gate), guard));
    protect_with(routes, TIMEOUT)
}

/// Like [`crate::mcp::run`], for clients that connect over HTTP.
pub fn run(roots: &[PathBuf], reach: &Reach) -> Result<(), String> {
    check(reach)?;
    let folders = Folders::new(roots)?;
    let tokens = Tokens::open(&reach.tokens)?;
    let mut sockets = Vec::new();
    let mut port = None;
    for bound in listen::bind(&reach.listen, SocketMode::PRIVATE)? {
        let address = bound.address().map_err(|error| error.to_string())?;
        if let listen::Address::Tcp(address) = &address {
            port = Some(address.port());
        }
        tracing::info!("{}", t!("mcp-http-listening", address = address));
        sockets.push(bound);
    }
    for message in sandbox::enter(folders.roots()).messages() {
        tracing::info!("{}", t!(message));
    }
    let runtime = runtime()?;
    runtime.block_on(async move {
        let mut listeners = Vec::new();
        for socket in sockets {
            listeners.push(socket.start().map_err(|error| error.to_string())?);
        }
        let router = router(&Server::new(folders), reach, tokens, port);
        let limits = conn::Limits {
            connections: CONNECTIONS,
            users: Vec::new(),
        };
        conn::serve(listeners, router, limits, conn::shutdown_signal()).await;
        Ok(())
    })
}

/// Reads a file of tokens that was named on the command line.
pub fn entries(path: &Path) -> Result<Vec<Entry>, String> {
    let mut text = String::new();
    let file = open(path)?;
    file.take(MAX_FILE)
        .read_to_string(&mut text)
        .map_err(|error| explain(path, &error))?;
    Ok(parse(&text))
}
