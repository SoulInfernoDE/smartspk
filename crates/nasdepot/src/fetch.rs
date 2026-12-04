//! The process that asks other servers for releases. It has the network and
//! nothing else: no database, no packages, no way to write a file. What it
//! brings is examined like an upload and waits for its release like one.
//!
//! It connects only to addresses of the public network, unless others were named,
//! and only over TLS. The address is checked after it was looked up and is then
//! the one that is used, so a name cannot lead somewhere else afterwards.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt as _, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio_rustls::TlsConnector;

use crate::config::canonical;
use crate::keeper::{receive, send};
use crate::{check, i18n, sandbox, t};

/// The largest piece of a file in one message.
pub(crate) const PIECE: usize = 256 * 1024;
/// Lists of releases are text. Nobody needs more.
const MAX_LIST: usize = 8 * 1024 * 1024;
/// Keys of a server, or statements about a file.
const MAX_DOCUMENT: usize = 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const CONNECT: Duration = Duration::from_secs(20);
const IDLE: Duration = Duration::from_secs(60);
/// For a whole list, or until a file begins to arrive. The keeper waits longer, so
/// that a slow server never looks like a lost process.
const WHOLE: Duration = Duration::from_secs(180);
/// Somebody who uploads waits for it.
const SHORT: Duration = Duration::from_secs(10);
const BYTES_PER_SECOND: u64 = 16 * 1024;

/// Where to ask, and what is allowed there.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Target {
    pub(crate) kind: String,
    /// Address of the API, without a slash at the end.
    pub(crate) base: String,
    pub(crate) repository: String,
    pub(crate) token: Option<String>,
    /// Certificate authority in PEM. Without it, the usual ones count.
    pub(crate) authority: Option<String>,
    /// Networks besides the public one.
    pub(crate) networks: Vec<String>,
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Target({} {})", self.base, self.repository)
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Order {
    Language(String),
    List {
        target: Target,
        etag: Option<String>,
    },
    Get {
        target: Target,
        url: String,
        max: u64,
    },
    /// A short text, from exactly this address.
    Document {
        target: Target,
        url: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Reply {
    Ready {
        calls: bool,
    },
    List {
        etag: Option<String>,
        assets: Vec<Asset>,
        date: Option<i64>,
    },
    Document {
        text: String,
        /// The time at the other server.
        date: Option<i64>,
    },
    Unchanged,
    /// Followed by so many bytes.
    Piece(usize),
    End,
    Failed(String),
}

/// A file of a release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Asset {
    /// Position of its release, the newest first.
    pub(crate) release: usize,
    pub(crate) tag: String,
    pub(crate) prerelease: bool,
    /// Identifies exactly this content, as far as the server says.
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) url: String,
    pub(crate) size: u64,
    pub(crate) sha256: Option<String>,
}

#[derive(Deserialize)]
struct ReleaseJson {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<AssetJson>,
}

#[derive(Deserialize)]
struct AssetJson {
    id: u64,
    name: String,
    #[serde(default)]
    size: u64,
    /// Address in the API, which GitHub wants for private repositories.
    url: Option<String>,
    browser_download_url: Option<String>,
    digest: Option<String>,
    updated_at: Option<String>,
}

/// Runs in the process until the keeper is gone.
pub fn run() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    check::name_process(c"nasdepot-fetch");
    let stdin = std::io::stdin().as_fd().try_clone_to_owned();
    let Ok(mut stream) = stdin.map(UnixStream::from) else {
        return ExitCode::FAILURE;
    };
    let sandbox = sandbox::enter_fetch();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    let Ok(runtime) = runtime else {
        return ExitCode::FAILURE;
    };
    let ready = Reply::Ready {
        calls: sandbox.calls,
    };
    if send(&mut stream, &ready).is_err() {
        return ExitCode::FAILURE;
    }
    while let Ok(Some(order)) = receive::<Order>(&mut stream) {
        let done = match order {
            Order::Language(language) => {
                i18n::set_language(&language);
                Ok(())
            }
            Order::List { target, etag } => {
                let work = in_time(WHOLE, list(&target, etag.as_deref()));
                let reply = runtime.block_on(work);
                send(&mut stream, &reply.unwrap_or_else(Reply::Failed))
            }
            Order::Document { target, url } => {
                let reply = runtime.block_on(in_time(SHORT, document(&target, &url)));
                send(&mut stream, &reply.unwrap_or_else(Reply::Failed))
            }
            Order::Get { target, url, max } => {
                let done = runtime.block_on(get(&target, &url, max, &mut stream));
                let reply = match done {
                    Ok(()) => Reply::End,
                    Err(message) => Reply::Failed(message),
                };
                send(&mut stream, &reply)
            }
        };
        if done.is_err() {
            break;
        }
    }
    ExitCode::SUCCESS
}

/// Addresses that everybody in the public network can reach.
pub(crate) fn public(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 168, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    // Translation to IPv4: what counts is where it leads.
    if ip
        .octets()
        .starts_with(&[0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0])
    {
        return public_v4(Ipv4Addr::from_bits(low(ip)));
    }
    let global = a & 0xe000 == 0x2000;
    let special =
        (a == 0x2001 && (b < 0x200 || b == 0xdb8)) || a == 0x2002 || (a & 0xfff0 == 0x3ff0);
    global && !special
}

/// The last 32 bits.
fn low(ip: Ipv6Addr) -> u32 {
    u32::try_from(ip.to_bits() & u128::from(u32::MAX)).unwrap_or(0)
}

fn allowed(ip: IpAddr, networks: &[String]) -> bool {
    let ip = canonical(ip);
    let named = |text: &String| text.parse::<IpNet>().is_ok_and(|net| net.contains(&ip));
    public(ip) || networks.iter().any(named)
}

/// Host and port of an https address.
fn place(uri: &Uri) -> Option<(String, u16)> {
    let authority = uri.authority()?;
    if uri.scheme_str() != Some("https") || authority.as_str().contains('@') {
        return None;
    }
    let host = authority.host().trim_matches(['[', ']']).to_lowercase();
    (!host.is_empty()).then(|| (host, authority.port_u16().unwrap_or(443)))
}

fn parse(url: &str) -> Result<Uri, String> {
    let shown = || t!("fetch-bad-url", url = spk_format::printable(url));
    let uri: Uri = url.parse().map_err(|_| shown())?;
    place(&uri).ok_or_else(shown)?;
    Ok(uri)
}

/// Who may vouch for a server. An own authority replaces the usual ones instead
/// of joining them.
fn roots(authority: Option<&str>) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    let Some(pem) = authority else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        return Ok(roots);
    };
    let unreadable = || t!("fetch-bad-authority");
    for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let certificate = certificate.map_err(|_| unreadable())?;
        roots.add(certificate).map_err(|_| unreadable())?;
    }
    if roots.is_empty() {
        return Err(unreadable());
    }
    Ok(roots)
}

/// Whether an authority can be used at all.
pub fn check_authority(pem: &str) -> Result<(), String> {
    roots(Some(pem)).map(|_| ())
}

/// Certificates are always examined.
pub(crate) fn tls(authority: Option<&str>) -> Result<rustls::ClientConfig, String> {
    let roots = roots(authority)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

async fn in_time<T>(
    time: Duration,
    work: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    match tokio::time::timeout(time, work).await {
        Ok(result) => result,
        Err(_) => Err(t!("fetch-timeout")),
    }
}

/// One request to exactly this address.
async fn exchange(
    target: &Target,
    uri: &Uri,
    accept: &'static str,
    etag: Option<&str>,
) -> Result<Response<Incoming>, String> {
    let (host, port) = place(uri).ok_or_else(|| t!("fetch-timeout"))?;
    let failed = |error: &dyn std::fmt::Display| t!("fetch-failed", host = host, error = error);
    let stream = in_time(CONNECT, async {
        let found: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| failed(&error))?
            .collect();
        let mut last = t!("fetch-private", host = host);
        for address in found
            .into_iter()
            .filter(|a| allowed(a.ip(), &target.networks))
        {
            // The address that was checked, not the name.
            match tokio::net::TcpStream::connect(address).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last = failed(&error),
            }
        }
        Err(last)
    })
    .await?;
    let name = ServerName::try_from(host.clone()).map_err(|error| failed(&error))?;
    let mut config = tls(target.authority.as_deref())?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let stream = in_time(CONNECT, async {
        connector
            .connect(name, stream)
            .await
            .map_err(|error| failed(&error))
    })
    .await?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(64 * 1024)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
        .await
        .map_err(|error| failed(&error))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    let mut request = Request::get(path)
        .header(header::HOST, uri.authority().map_or("", |a| a.as_str()))
        .header(header::USER_AGENT, "nasdepot")
        .header(header::ACCEPT, accept);
    // The token is for one server and nobody else, wherever it sends us.
    let home = target
        .base
        .parse::<Uri>()
        .ok()
        .and_then(|base| place(&base));
    if let (Some(token), true) = (&target.token, home == Some((host.clone(), port))) {
        let value = match target.kind.as_str() {
            "github" => format!("Bearer {token}"),
            _ => format!("token {token}"),
        };
        let mut value = HeaderValue::from_str(&value).map_err(|_| t!("fetch-bad-token"))?;
        value.set_sensitive(true);
        request = request.header(header::AUTHORIZATION, value);
    }
    if let Some(etag) = etag {
        request = request.header(header::IF_NONE_MATCH, etag);
    }
    let request = request.body(Empty::new()).map_err(|error| failed(&error))?;
    in_time(IDLE, async {
        sender
            .send_request(request)
            .await
            .map_err(|error| failed(&error))
    })
    .await
}

/// A request that may be sent elsewhere a few times.
async fn ask(
    target: &Target,
    url: &str,
    accept: &'static str,
    etag: Option<&str>,
) -> Result<Response<Incoming>, String> {
    let mut uri = parse(url)?;
    for _ in 0..=MAX_REDIRECTS {
        let response = exchange(target, &uri, accept, etag).await?;
        if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            return Ok(response);
        }
        let next = response
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        // Only to a complete address, or to a path on the same server.
        let next = match (
            next.starts_with('/') && !next.starts_with("//"),
            uri.authority(),
        ) {
            (true, Some(authority)) => format!("https://{authority}{next}"),
            _ => next.to_owned(),
        };
        uri = parse(&next)?;
    }
    Err(t!("fetch-redirects"))
}

fn unexpected(url: &str, status: StatusCode) -> String {
    let host = url.split('/').nth(2).unwrap_or_default();
    let host = spk_format::printable(host);
    t!("fetch-status", host = host, status = status.as_u16())
}

async fn list(target: &Target, etag: Option<&str>) -> Result<Reply, String> {
    let (repository, base) = (&target.repository, &target.base);
    let url = match target.kind.as_str() {
        "github" => format!("{base}/repos/{repository}/releases?per_page=30"),
        _ => format!("{base}/repos/{repository}/releases?limit=30&draft=false"),
    };
    let response = ask(target, &url, "application/json", etag).await?;
    if response.status() == StatusCode::NOT_MODIFIED {
        return Ok(Reply::Unchanged);
    }
    if response.status() != StatusCode::OK {
        return Err(unexpected(&url, response.status()));
    }
    let etag = response.headers().get(header::ETAG);
    let etag = etag
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() <= 200)
        .map(str::to_owned);
    let date = date_of(&response);
    let mut body = response.into_body();
    let mut text = Vec::new();
    while let Some(part) = next(&mut body).await? {
        text.extend_from_slice(&part);
        if text.len() > MAX_LIST {
            return Err(t!("fetch-too-much"));
        }
    }
    let assets = read_list(&target.kind, &text)?;
    Ok(Reply::List { etag, assets, date })
}

/// Whether two addresses lead to the same server, over TLS.
pub(crate) fn same_server(one: &str, other: &str) -> bool {
    let place_of = |url: &str| url.parse::<Uri>().ok().as_ref().and_then(place);
    place_of(one).is_some_and(|place| place_of(other) == Some(place))
}

/// The time at the other server, if it says so.
fn date_of(response: &Response<Incoming>) -> Option<i64> {
    let date = response.headers().get(header::DATE)?.to_str().ok()?;
    let date = httpdate::parse_http_date(date).ok()?;
    let date = date.duration_since(std::time::UNIX_EPOCH).ok()?;
    i64::try_from(date.as_secs()).ok()
}

/// Nobody sends us elsewhere here.
async fn document(target: &Target, url: &str) -> Result<Reply, String> {
    let response = exchange(target, &parse(url)?, "application/json", None).await?;
    if response.status() != StatusCode::OK {
        return Err(unexpected(url, response.status()));
    }
    let date = date_of(&response);
    let mut body = response.into_body();
    let mut text = Vec::new();
    while let Some(part) = next(&mut body).await? {
        text.extend_from_slice(&part);
        if text.len() > MAX_DOCUMENT {
            return Err(t!("fetch-too-much"));
        }
    }
    let text = String::from_utf8(text).map_err(|_| t!("fetch-unreadable"))?;
    Ok(Reply::Document { text, date })
}

fn read_list(kind: &str, text: &[u8]) -> Result<Vec<Asset>, String> {
    let releases: Vec<ReleaseJson> =
        serde_json::from_slice(text).map_err(|_| t!("fetch-unreadable"))?;
    let mut assets = Vec::new();
    let finished = releases.into_iter().filter(|release| !release.draft);
    for (position, release) in finished.enumerate() {
        for asset in release.assets {
            let url = match kind {
                "github" => asset.url,
                _ => asset.browser_download_url,
            };
            let sha256 = asset
                .digest
                .as_deref()
                .and_then(|digest| digest.strip_prefix("sha256:"))
                .map(str::to_lowercase);
            let changed = asset.updated_at.unwrap_or_default();
            assets.push(Asset {
                release: position,
                tag: release.tag_name.clone(),
                prerelease: release.prerelease,
                id: format!("{} {} {changed}", asset.id, asset.size)
                    .trim()
                    .to_owned(),
                name: asset.name,
                url: url.unwrap_or_default(),
                size: asset.size,
                sha256,
            });
        }
    }
    Ok(assets)
}

/// The next part of an answer.
async fn next(body: &mut Incoming) -> Result<Option<Bytes>, String> {
    loop {
        let frame = tokio::time::timeout(IDLE, body.frame())
            .await
            .map_err(|_| t!("fetch-timeout"))?;
        match frame {
            None => return Ok(None),
            Some(Err(_)) => return Err(t!("http-aborted")),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    return Ok(Some(data));
                }
            }
        }
    }
}

async fn get(target: &Target, url: &str, max: u64, out: &mut UnixStream) -> Result<(), String> {
    let response = in_time(WHOLE, ask(target, url, "application/octet-stream", None)).await?;
    if response.status() != StatusCode::OK {
        return Err(unexpected(url, response.status()));
    }
    let mut body = response.into_body();
    let started = Instant::now();
    let patience = max.checked_div(BYTES_PER_SECOND).unwrap_or_default();
    let patience = IDLE.saturating_add(Duration::from_secs(patience));
    let mut size = 0u64;
    while let Some(part) = next(&mut body).await? {
        size = size.saturating_add(part.len() as u64);
        if size > max {
            return Err(t!("fetch-too-much"));
        }
        if started.elapsed() > patience {
            return Err(t!("fetch-timeout"));
        }
        for piece in part.chunks(PIECE) {
            let gone = |_| t!("keeper-lost");
            send(out, &Reply::Piece(piece.len())).map_err(gone)?;
            std::io::Write::write_all(out, piece).map_err(gone)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_public_network_is_reachable() {
        for private in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2002:a00:1::1",
            "3fff::1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "::10.0.0.1",
        ] {
            assert!(!public(private.parse().unwrap()), "{private}");
        }
        let home = Ipv4Addr::new(192, 168, 1, 1);
        assert!(!public(home.into()) && !public(home.to_ipv6_mapped().into()));
        for open in [
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "2606:4700::1111",
            "2a00:1450::1",
            "::ffff:1.1.1.1",
            "64:ff9b::1.1.1.1",
        ] {
            assert!(public(open.parse().unwrap()), "{open}");
        }
        let named = ["10.0.0.0/8".to_owned(), "nonsense".to_owned()];
        assert!(allowed("10.1.1.1".parse().unwrap(), &named));
        assert!(allowed("1.1.1.1".parse().unwrap(), &named));
        assert!(allowed("1.1.1.1".parse().unwrap(), &[]));
        assert!(allowed("::ffff:10.1.1.1".parse().unwrap(), &named));
        assert!(!allowed(home.into(), &named));
    }

    #[test]
    fn an_own_authority_replaces_the_usual_ones() {
        assert!(roots(None).unwrap().len() > 50);
        let made = rcgen::generate_simple_self_signed(["git.example.com".to_owned()]).unwrap();
        let pem = made.cert.pem();
        assert_eq!(roots(Some(&pem)).unwrap().len(), 1);
        assert!(roots(Some("")).is_err() && roots(Some("nonsense")).is_err());
        let broken = pem.replacen("MII", "XXX", 1);
        assert!(roots(Some(&broken)).is_err());
    }

    #[test]
    fn only_https_addresses_without_login_are_used() {
        for bad in [
            "",
            "/x",
            "http://example.com/",
            "ftp://example.com/",
            "file:///etc/passwd",
            "https://user@example.com/",
            "https://user:pw@example.com/",
            "https://",
            "//example.com/",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let place = |url: &str| place(&parse(url).unwrap()).unwrap();
        assert_eq!(place("https://EXAMPLE.com/x"), ("example.com".into(), 443));
        assert_eq!(
            place("https://[2001:db8::1]:8443/"),
            ("2001:db8::1".into(), 8443)
        );
    }

    #[test]
    fn lists_of_all_three_kinds_are_understood() {
        let github = br#"[
            {"tag_name":"d","draft":true,"assets":[{"id":9,"name":"x.spk","size":1}]},
            {"tag_name":"v2","prerelease":true,"assets":[{"id":1,"name":"a.spk","size":5,
              "url":"https://api.example.com/a/1","browser_download_url":"https://example.com/a.spk",
              "digest":"sha256:ABCD","updated_at":"2026-01-01T00:00:00Z"}]},
            {"tag_name":"v1","prerelease":false,"assets":[{"id":2,"name":"b.spk","size":6,
              "url":"https://api.example.com/a/2"}]}]"#;
        let all = read_list("github", github).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!((all[0].release, all[1].release), (0, 1));
        assert_eq!(all[0].url, "https://api.example.com/a/1");
        assert_eq!(all[0].sha256.as_deref(), Some("abcd"));
        assert!(all[0].prerelease && !all[1].prerelease);
        assert_eq!(all[0].id, "1 5 2026-01-01T00:00:00Z");
        assert_eq!(all[1].id, "2 6");
        let forgejo = br#"[{"id":3,"tag_name":"v1","assets":[{"id":7,"uuid":"u","name":"a.spk",
            "size":5,"browser_download_url":"https://git.example.com/a.spk"}]}]"#;
        for kind in ["forgejo", "gitea"] {
            let all = read_list(kind, forgejo).unwrap();
            assert_eq!(all[0].url, "https://git.example.com/a.spk");
            assert_eq!(all[0].sha256, None);
        }
        for bad in [&b"{}"[..], b"", b"[1]", b"<html>", b"[{\"assets\":[{}]}]"] {
            assert!(read_list("github", bad).is_err());
        }
        assert_eq!(read_list("github", b"[]").unwrap(), []);
    }
}
