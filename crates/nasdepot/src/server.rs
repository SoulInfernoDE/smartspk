//! HTTP front end: the feed, downloads, icons and a page for browsers.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use futures_util::{FutureExt as _, StreamExt as _};
use ipnet::IpNet;
use nasdepot_db::{Channel, Key};
use sha2::{Digest as _, Sha256};
use spk_format::{Device, DeviceError, DeviceQuery, Limits};
use tokio::sync::Semaphore;
use tokio_util::io::ReaderStream;

use crate::catalog::{self, Catalog, Places, Source, stamp_of};
use crate::config::{Config, canonical};
use crate::conn::Peer;
use crate::limiter::Limiter;
use crate::metrics::{Metrics, Now};
use crate::statistics::{self, Statistics};
use crate::storage;
use crate::token::Secret;
use crate::view::{self, Link, View};
use crate::watch::Watcher;
use crate::{feed, i18n, t, web};

/// Until a database that cannot be reached is asked again.
const AWAY: Duration = Duration::from_secs(30);

/// Memory for prepared answers. Different devices are few, so this is plenty.
const MAX_CACHED_BYTES: usize = 8 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Uploads have limits of their own. This one is for mistakes in them.
#[cfg(unix)]
const UPLOAD_TIMEOUT: Duration = Duration::from_hours(48);
/// Wrong tokens per minute and address.
const FAILURES: u32 = 10;

/// Everything an answer depends on. Who asks is part of it, so that nobody gets
/// what was prepared for somebody else.
type CacheKey = (Device, String, Option<Audience>);

/// Who a list is for, if it is not simply everybody who looks at the stable one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Audience {
    view: View,
    /// Hash of the key, and when the links end.
    key: Option<(String, i64)>,
}

/// Prepared answers in bounded memory.
#[derive(Debug, Default)]
struct Answers {
    known: HashMap<CacheKey, Bytes>,
    bytes: usize,
}

impl Answers {
    fn insert(&mut self, key: CacheKey, answer: Bytes) {
        if self.bytes.saturating_add(answer.len()) > MAX_CACHED_BYTES {
            self.known.clear();
            self.bytes = 0;
        }
        if answer.len() <= MAX_CACHED_BYTES {
            self.bytes = self.bytes.saturating_add(answer.len());
            self.known.insert(key, answer);
        }
    }
}

/// The published catalog together with the answers made from it.
#[derive(Debug, Default)]
struct Published {
    catalog: Catalog,
    answers: Mutex<Answers>,
    ready: bool,
}

#[derive(Debug)]
pub struct App {
    config: Config,
    published: RwLock<Arc<Published>>,
    requests: Limiter,
    downloads: Limiter,
    slots: Arc<Semaphore>,
    rescan: tokio::sync::Notify,
    places: Places,
    source: Mutex<Box<dyn Source>>,
    /// The process that knows about changes is gone.
    lost: AtomicBool,
    stopping: AtomicBool,
    started: std::time::Instant,
    pub(crate) metrics: Metrics,
    statistics: Statistics,
    /// Downloads per package, if they are shown.
    totals: RwLock<Arc<HashMap<String, (u64, u64)>>>,
    pub(crate) failures: Limiter,
    #[cfg(unix)]
    intake: Mutex<Option<Arc<crate::intake::Intake>>>,
}

impl App {
    /// `config` names the folder and the data folder as absolute paths.
    pub fn new(config: Config, source: Box<dyn Source>) -> Arc<Self> {
        let folder = Some(&config.folder).filter(|folder| !folder.as_os_str().is_empty());
        let places = Places {
            folder: folder.cloned(),
            blobs: config.data.as_deref().map(storage::blobs),
        };
        Arc::new(Self {
            requests: Limiter::new(config.limits.requests_per_minute),
            downloads: Limiter::new(config.limits.downloads_per_minute),
            slots: Arc::new(Semaphore::new(config.limits.concurrent_downloads)),
            published: RwLock::default(),
            rescan: tokio::sync::Notify::new(),
            places,
            source: Mutex::new(source),
            lost: AtomicBool::new(false),
            stopping: AtomicBool::new(false),
            started: std::time::Instant::now(),
            metrics: Metrics::default(),
            statistics: Statistics::default(),
            totals: RwLock::default(),
            failures: Limiter::new(FAILURES),
            #[cfg(unix)]
            intake: Mutex::new(None),
            config,
        })
    }

    /// Opens the way for uploads.
    #[cfg(unix)]
    pub fn accept_uploads(&self, intake: crate::intake::Intake) {
        let mut place = self.intake.lock().unwrap_or_else(PoisonError::into_inner);
        *place = Some(Arc::new(intake));
    }

    #[cfg(unix)]
    pub(crate) fn intake(&self) -> Option<Arc<crate::intake::Intake>> {
        let place = self.intake.lock().unwrap_or_else(PoisonError::into_inner);
        place.clone()
    }

    fn published(&self) -> Arc<Published> {
        Arc::clone(
            &self
                .published
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Reads the folder and publishes the result. On failure the previous
    /// catalog stays.
    pub fn refresh(&self) -> Result<(), String> {
        let result = self.read_everything();
        self.metrics.refreshed(result.is_ok());
        result
    }

    fn read_everything(&self) -> Result<(), String> {
        let current = self.published();
        let next = {
            let mut source = self.source.lock().unwrap_or_else(PoisonError::into_inner);
            Catalog::scan(
                &self.places,
                &self.config.limits,
                &current.catalog,
                source.as_mut(),
            )?
        };
        if !current.ready || !next.same_packages(&current.catalog) {
            tracing::info!(
                "{}",
                t!(
                    "catalog-loaded",
                    count = next.packages.len(),
                    rejected = next.rejected.len()
                )
            );
        }
        if current.ready && current.catalog.current != next.current {
            if next.current {
                tracing::info!("{}", t!("database-back"));
            } else {
                tracing::error!("{}", t!("database-away"));
            }
        } else if !current.ready && !next.current {
            tracing::error!("{}", t!("database-away"));
        }
        for rejected in &next.rejected {
            let known = current
                .catalog
                .rejected
                .iter()
                .any(|old| old.path == rejected.path);
            if !known {
                tracing::warn!(
                    "{}",
                    t!(
                        "catalog-rejected",
                        file = spk_format::printable_path(&rejected.path),
                        reason = rejected.describe(i18n::language())
                    )
                );
            }
        }
        if next.incomplete && !current.catalog.incomplete {
            tracing::warn!(
                "{}",
                t!("catalog-incomplete", max = self.config.limits.max_files)
            );
        }
        let published = Arc::new(Published {
            catalog: next,
            answers: Mutex::default(),
            ready: true,
        });
        *self
            .published
            .write()
            .unwrap_or_else(PoisonError::into_inner) = published;
        Ok(())
    }

    /// Reads the folder again when there is a reason to: the system reported a
    /// change, somebody asked for it (SIGHUP), a download found a changed file,
    /// or, only if that is configured, after some time. Otherwise neither the
    /// folder nor anything else on the disk is touched.
    pub async fn watch(self: Arc<Self>, mut watcher: Watcher) {
        let poll = self.config.rescan_seconds.map(Duration::from_secs);
        let mut reload = Reload::new();
        loop {
            let mut folders = self.published().catalog.folders.clone();
            folders.extend(self.config.data.clone());
            // Folders that appeared before they were watched may hold files already.
            let missed = watcher.follow(&folders);
            if !missed {
                let mut time = poll.or(watcher.fallback());
                // Nobody reports that the database is back.
                if !self.published().catalog.current {
                    time = Some(time.map_or(AWAY, |time| time.min(AWAY)));
                }
                tokio::select! {
                    () = watcher.changed() => {}
                    () = self.rescan.notified() => {}
                    () = reload.asked() => {}
                    () = pause(time) => {}
                }
            }
            let app = Arc::clone(&self);
            match tokio::task::spawn_blocking(move || app.refresh()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::error!("{error}"),
                Err(error) => tracing::error!("{error}"),
            }
            // Not more often than once a second, however often it is requested.
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    fn totals(&self) -> Arc<HashMap<String, (u64, u64)>> {
        let totals = self.totals.read().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&totals)
    }

    /// Whether numbers of downloads are shown.
    fn counted(&self) -> bool {
        self.config.statistics.enabled && self.config.statistics.publish
    }

    /// Reads the numbers that are shown.
    pub fn read_totals(&self) -> Result<(), String> {
        if !self.counted() {
            return Ok(());
        }
        let totals = {
            let mut source = self.source.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::new(source.totals()?)
        };
        *self.totals.write().unwrap_or_else(PoisonError::into_inner) = totals;
        // Prepared answers contain the old ones.
        let published = self.published();
        let mut answers = published
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *answers = Answers::default();
        Ok(())
    }

    /// Writes what was counted, if anything was.
    pub fn write_statistics(&self) {
        let taken = self.statistics.take();
        if taken.is_empty() {
            return;
        }
        let days = i64::from(self.config.statistics.keep_days);
        let oldest = statistics::today().saturating_sub(days);
        let written = {
            let mut source = self.source.lock().unwrap_or_else(PoisonError::into_inner);
            source.count(&taken, oldest)
        };
        match written {
            Ok(()) => {
                if let Err(error) = self.read_totals() {
                    tracing::warn!("{error}");
                }
            }
            Err(error) => {
                tracing::warn!("{}", t!("statistics-failed", error = error));
                self.statistics.put_back(taken);
            }
        }
    }

    /// Writes numbers now and then. Without downloads there is nothing to write.
    pub async fn count_regularly(self: Arc<Self>) {
        let minutes = u64::from(self.config.statistics.write_minutes);
        let pause = Duration::from_secs(minutes.saturating_mul(60));
        loop {
            tokio::time::sleep(pause).await;
            let app = Arc::clone(&self);
            let _ = tokio::task::spawn_blocking(move || app.write_statistics()).await;
        }
    }

    /// From now on the end of the keeper is expected.
    pub fn stopping(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }

    /// Called when the keeper ended. What is known is still offered.
    pub fn keeper_lost(&self) {
        let expected = self.stopping.load(Ordering::Relaxed);
        if !self.lost.swap(true, Ordering::Relaxed) && !expected {
            tracing::error!("{}", t!("keeper-lost"));
        }
    }

    /// Lets go of the keeper, which then ends in order.
    pub fn close(&self) {
        self.lost.store(true, Ordering::Relaxed);
        let mut source = self.source.lock().unwrap_or_else(PoisonError::into_inner);
        *source = Box::new(catalog::Direct(self.config.limits));
        #[cfg(unix)]
        {
            let mut intake = self.intake.lock().unwrap_or_else(PoisonError::into_inner);
            *intake = None;
        }
    }

    pub(crate) fn client(&self, peer: Peer, headers: &HeaderMap) -> IpAddr {
        let config = &self.config;
        client_ip(
            &config.trusted_proxies,
            config.trust_socket_proxy,
            peer,
            headers,
        )
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        let nets = &self.config.allow_from;
        nets.is_empty() || nets.iter().any(|net| net.contains(&ip))
    }

    /// Who may use the interface for uploads. Where the feed is as well, its
    /// networks count in addition.
    #[cfg(unix)]
    fn allowed_to_upload(&self, ip: IpAddr) -> bool {
        let uploads = &self.config.uploads;
        let named = uploads.allow_from.iter().any(|net| net.contains(&ip));
        match (&uploads.listen, uploads.allow_from.is_empty()) {
            (_, true) => self.allowed(ip),
            (Some(_), false) => named,
            (None, false) => named && self.allowed(ip),
        }
    }

    /// Address for links. See [`link_base`].
    fn base(&self, asked: &Asked) -> String {
        link_base(self.config.base_url(), asked.peer, &asked.headers)
    }
}

/// Address for links. A device has to reach them the way it reached the list:
/// whoever came through a proxy or asked for the configured host gets the
/// configured address; whoever asked directly, for example Package Center on
/// the same NAS, gets the host it asked for. Without a configured address the
/// server only listens on loopback.
fn link_base(configured: Option<&str>, peer: Option<Peer>, headers: &HeaderMap) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .filter(|h| {
            h.len() <= 255
                && !h.is_empty()
                && h.chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
        });
    if let Some(base) = configured {
        let proxied =
            peer == Some(Peer::Unix) || PROXY_HEADERS.iter().any(|h| headers.contains_key(*h));
        let authority = base.split_once("://").map_or(base, |(_, rest)| rest);
        let named = host.is_some_and(|host| {
            host_name(host)
                .eq_ignore_ascii_case(host_name(authority.split('/').next().unwrap_or_default()))
        });
        if proxied || named || host.is_none() {
            return base.to_owned();
        }
    }
    format!("http://{}", host.unwrap_or("localhost"))
}

/// What a proxy adds to a request. Package Center adds none of them.
const PROXY_HEADERS: [&str; 5] = [
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-real-ip",
];

/// The host of `host:port`, `[v6]:port` or a host alone.
fn host_name(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or_default();
    }
    authority.split(':').next().unwrap_or_default()
}

/// Waits for some time, or forever.
async fn pause(time: Option<Duration>) {
    match time {
        Some(time) => tokio::time::sleep(time).await,
        None => std::future::pending().await,
    }
}

/// The request to look at the folder again (SIGHUP).
#[derive(Debug)]
struct Reload {
    #[cfg(unix)]
    signal: Option<tokio::signal::unix::Signal>,
}

impl Reload {
    fn new() -> Self {
        Self {
            #[cfg(unix)]
            signal: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok(),
        }
    }

    async fn asked(&mut self) {
        #[cfg(unix)]
        if let Some(signal) = &mut self.signal {
            signal.recv().await;
            return;
        }
        std::future::pending::<()>().await;
    }
}

/// The client address. `X-Forwarded-For` counts only from trusted proxies, and
/// of its addresses only the last one no trusted proxy added.
fn client_ip(trusted: &[IpNet], socket: bool, peer: Peer, headers: &HeaderMap) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|net| net.contains(ip));
    // Whoever is behind a Unix socket has no address. It counts as this machine,
    // but is only believed if that was decided, not because 127.0.0.1 is.
    let (mut client, mut believed) = match peer {
        Peer::Tcp(ip) => (canonical(ip), is_trusted(&canonical(ip))),
        Peer::Unix => (IpAddr::V4(Ipv4Addr::LOCALHOST), socket),
    };
    let chain: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    for hop in chain.into_iter().rev() {
        if !believed {
            break;
        }
        // An unreadable hop ends the chain: what stands before it is unproven.
        let Ok(ip) = hop.trim().parse::<IpAddr>() else {
            break;
        };
        client = canonical(ip);
        believed = is_trusted(&client);
    }
    client
}

pub fn router(app: &Arc<App>) -> Router {
    let feed = Router::new()
        .route("/", get(feed).post(feed))
        .route("/p/{package}", get(package_page))
        .route("/{channel}/p/{package}", get(package_page))
        .route("/f/{key}/p/{package}", get(private_package_page))
        .route("/f/{key}/{channel}/p/{package}", get(private_package_page))
        .route("/{channel}", get(channel_feed).post(channel_feed))
        .route("/{channel}/", get(channel_feed).post(channel_feed))
        .route("/f/{key}", get(private_feed).post(private_feed))
        .route("/f/{key}/", get(private_feed).post(private_feed))
        .route("/f/{key}/{channel}", get(private_feed).post(private_feed))
        .route("/f/{key}/{channel}/", get(private_feed).post(private_feed))
        .route("/healthz", get(health))
        .route("/dl/{sha256}/{name}", get(download))
        .route("/icon/{sha256}/{file}", get(icon))
        .fallback(|| async { not_found() })
        .with_state(Arc::clone(app))
        .layer(middleware::from_fn_with_state(Arc::clone(app), guard));
    let feed = protect(feed, REQUEST_TIMEOUT);
    let feed = feed.layer(middleware::from_fn_with_state(Arc::clone(app), count));
    #[cfg(unix)]
    let config = &app.config;
    #[cfg(unix)]
    if (config.uploads.enabled || config.imports.enabled) && config.uploads.listen.is_none() {
        return feed.merge(uploads(app));
    }
    feed
}

/// The interface for uploads on an address of its own.
#[cfg(unix)]
pub fn upload_router(app: &Arc<App>) -> Router {
    let other = Router::new().fallback(|| async { not_found() });
    uploads(app).merge(protect(other, REQUEST_TIMEOUT))
}

#[cfg(unix)]
fn uploads(app: &Arc<App>) -> Router {
    let routes = crate::api::routes(app);
    let routes = routes
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(
            Arc::clone(app),
            guard_uploads,
        ));
    wrap(routes, UPLOAD_TIMEOUT).layer(middleware::from_fn_with_state(Arc::clone(app), count))
}

/// Numbers about the server, on an address of their own.
pub fn metrics_router(app: &Arc<App>) -> Router {
    let routes = Router::new()
        .route("/metrics", get(metrics))
        .fallback(|| async { not_found() })
        .with_state(Arc::clone(app));
    protect(routes, REQUEST_TIMEOUT)
}

/// Only for this machine and the named networks. Who is at the other end of the
/// connection counts, whatever a header says.
async fn metrics(State(app): State<Arc<App>>, Extension(peer): Extension<Peer>) -> Response {
    let allowed = match peer {
        Peer::Unix => true,
        Peer::Tcp(ip) => {
            let ip = canonical(ip);
            let mut nets = app.config.metrics.allow_from.iter();
            ip.is_loopback() || nets.any(|net| net.contains(&ip))
        }
    };
    if !allowed {
        return not_found();
    }
    let published = app.published();
    let keeper = !app.lost.load(Ordering::Relaxed);
    let now = Now {
        offered: published.catalog.packages.len(),
        current: published.catalog.current,
        refused: published.catalog.rejected.len(),
        ready: published.ready && keeper,
        keeper,
        seconds: app.started.elapsed().as_secs(),
    };
    (
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        app.metrics.render(now),
    )
        .into_response()
}

/// Counts requests by purpose and result. Nothing of what was asked for is kept.
async fn count(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let response = next.run(request).await;
    let kind = response.headers().get(header::CONTENT_TYPE);
    let html = kind.is_some_and(|kind| kind.as_bytes().starts_with(b"text/html"));
    app.metrics.request(&path, response.status().as_u16(), html);
    response
}

/// Wraps routes in the protections that apply to every request.
fn protect(router: Router, time: Duration) -> Router {
    wrap(router.layer(DefaultBodyLimit::max(16 * 1024)), time)
}

/// For another kind of server with limits of its own.
#[cfg(all(feature = "mcp", unix))]
pub(crate) fn protect_with(router: Router, time: Duration) -> Router {
    wrap(router, time)
}

fn wrap(router: Router, time: Duration) -> Router {
    router
        .layer(middleware::from_fn_with_state(time, isolate))
        .layer(middleware::from_fn(security_headers))
}

/// Rate limit and network check. Refused networks get the same answer as an
/// unknown path.
async fn guard(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    request: Request,
    next: Next,
) -> Response {
    let ip = app.client(peer, request.headers());
    let local = match peer {
        Peer::Tcp(ip) => canonical(ip).is_loopback(),
        Peer::Unix => true,
    };
    let health = local && request.uri().path() == "/healthz";
    if !health && !app.requests.allow(ip) {
        return too_many();
    }
    if !health && !app.allowed(ip) {
        return not_found();
    }
    next.run(request).await
}

/// The same for uploads.
#[cfg(unix)]
async fn guard_uploads(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    request: Request,
    next: Next,
) -> Response {
    let ip = app.client(peer, request.headers());
    if !app.requests.allow(ip) {
        return too_many();
    }
    if !app.allowed_to_upload(ip) {
        return not_found();
    }
    next.run(request).await
}

/// One failing or stuck request must not affect others.
async fn isolate(State(time): State<Duration>, request: Request, next: Next) -> Response {
    let work = AssertUnwindSafe(next.run(request)).catch_unwind();
    match tokio::time::timeout(time, work).await {
        Ok(Ok(response)) => response,
        Ok(Err(_)) => {
            tracing::error!("{}", t!("http-panic"));
            error(StatusCode::INTERNAL_SERVER_ERROR, "http-internal")
        }
        Err(_) => error(StatusCode::GATEWAY_TIMEOUT, "http-timeout"),
    }
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"text/html"));
    // Pages may show icons, be searched and offer packages, and nothing else. All
    // other answers are not meant to be looked at.
    let policy = if html {
        let hash = Sha256::digest(web::STYLE.as_bytes());
        let hash = base64::engine::general_purpose::STANDARD.encode(hash);
        format!(
            "default-src 'none'; style-src 'sha256-{hash}'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; sandbox allow-forms allow-downloads"
        )
    } else {
        "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox"
            .to_owned()
    };
    let headers = response.headers_mut();
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("cross-origin-resource-policy", "cross-origin"),
        ("permissions-policy", "interest-cohort=()"),
        ("content-security-policy", policy.as_str()),
    ] {
        if let Ok(value) = HeaderValue::from_str(value) {
            headers.insert(HeaderName::from_static(name), value);
        }
    }
    response
}

pub(crate) fn error(status: StatusCode, message: &str) -> Response {
    let body = serde_json::json!({ "error": t!(message) }).to_string();
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

pub(crate) fn too_many() -> Response {
    let mut response = error(StatusCode::TOO_MANY_REQUESTS, "http-rate-limited");
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    response
}

pub(crate) fn not_found() -> Response {
    error(StatusCode::NOT_FOUND, "http-not-found")
}

async fn health(State(app): State<Arc<App>>) -> Response {
    if app.published().ready && !app.lost.load(Ordering::Relaxed) {
        (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")], "ok").into_response()
    } else {
        StatusCode::SERVICE_UNAVAILABLE.into_response()
    }
}

/// What Package Center sends. DSM 7.4.1 uses GET; a form is accepted as well.
#[derive(Debug)]
struct Asked {
    method: Method,
    /// Who sent it, where the connection said so.
    peer: Option<Peer>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
}

impl<S: Send + Sync> axum::extract::FromRequest<S> for Asked {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Response> {
        let (parts, body) = request.into_parts();
        let peer = parts.extensions.get::<Peer>().copied();
        let (method, headers, uri) = (
            parts.method.clone(),
            parts.headers.clone(),
            parts.uri.clone(),
        );
        let body = Bytes::from_request(Request::from_parts(parts, body), state)
            .await
            .map_err(IntoResponse::into_response)?;
        Ok(Self {
            method,
            peer,
            headers,
            uri,
            body,
        })
    }
}

async fn feed(State(app): State<Arc<App>>, asked: Asked) -> Response {
    public_feed(&app, &asked, Channel::Stable)
}

async fn channel_feed(
    State(app): State<Arc<App>>,
    Path(channel): Path<String>,
    asked: Asked,
) -> Response {
    match Channel::from_name(&channel) {
        Some(channel) => public_feed(&app, &asked, channel),
        None => not_found(),
    }
}

fn public_feed(app: &App, asked: &Asked, channel: Channel) -> Response {
    if !app.config.main_feed {
        return not_found();
    }
    let base = app.base(asked);
    let address = address_of(&base, None, channel);
    list(app, asked, &View::public(channel), None, &address)
}

/// What a visitor may ask a page for.
#[derive(Debug, Default, serde::Deserialize)]
struct Wishes {
    q: Option<String>,
    page: Option<usize>,
    lang: Option<String>,
}

/// Makes a page, if pages are wanted at all.
fn page(
    app: &App,
    asked: &Asked,
    view: &View,
    key: Option<&Key>,
    address: &str,
    package: Option<&str>,
) -> Response {
    if !app.config.catalog {
        return not_found();
    }
    let wishes = Query::<Wishes>::try_from_uri(&asked.uri).map_or_default(|query| query.0);
    let chosen = ["en", "de"]
        .into_iter()
        .find(|lang| wishes.lang.as_deref() == Some(lang));
    let accept = asked.headers.get(header::ACCEPT_LANGUAGE);
    let accept = accept.and_then(|value| value.to_str().ok());
    let published = app.published();
    let totals = app.totals();
    let place = web::Place {
        view,
        address,
        key,
        end: view::link_end(storage::now()),
        lang: chosen.unwrap_or_else(|| i18n::negotiate(accept.unwrap_or_default())),
        chosen: chosen.is_some(),
        totals: &totals,
        counted: app.counted(),
    };
    let html = if let Some(name) = package {
        let Some(html) = web::package(&place, &published.catalog, name) else {
            return not_found();
        };
        html
    } else {
        let page = wishes.page.unwrap_or(1).saturating_sub(1);
        let query = wishes.q.unwrap_or_default();
        web::index(&place, &published.catalog, &query, page)
    };
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::VARY, "Accept, Accept-Language"),
        ],
        html,
    )
        .into_response()
}

async fn package_page(
    State(app): State<Arc<App>>,
    Path(path): Path<HashMap<String, String>>,
    asked: Asked,
) -> Response {
    let name = path.get("channel").map_or("stable", String::as_str);
    let Some(channel) = Channel::from_name(name).filter(|_| app.config.main_feed) else {
        return not_found();
    };
    let address = address_of(&app.base(&asked), None, channel);
    let package = path.get("package").map(String::as_str);
    page(
        &app,
        &asked,
        &View::public(channel),
        None,
        &address,
        package,
    )
}

/// What people enter in Package Center.
fn address_of(base: &str, key: Option<&str>, channel: Channel) -> String {
    let base = match key {
        Some(key) => format!("{base}/f/{key}"),
        None => base.to_owned(),
    };
    match channel {
        Channel::Stable => format!("{base}/"),
        other => format!("{base}/{}/", other.name()),
    }
}

async fn private_package_page(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    Path(path): Path<HashMap<String, String>>,
    asked: Asked,
) -> Response {
    let (key, view, address) = match opened(&app, peer, &path, &asked) {
        Ok(opened) => opened,
        Err(response) => return *response,
    };
    let package = path.get("package").map(String::as_str);
    page(&app, &asked, &view, Some(&key), &address, package)
}

async fn private_feed(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    Path(path): Path<HashMap<String, String>>,
    asked: Asked,
) -> Response {
    match opened(&app, peer, &path, &asked) {
        Ok((key, view, address)) => list(&app, &asked, &view, Some(&key), &address),
        Err(response) => *response,
    }
}

/// The private feed that the key in an address opens.
fn opened(
    app: &App,
    peer: Peer,
    path: &HashMap<String, String>,
    asked: &Asked,
) -> Result<(Key, View, String), Box<Response>> {
    let ip = app.client(peer, &asked.headers);
    let text = path.get("key").map_or("", String::as_str);
    let published = app.published();
    let secret = Secret::parse_key(text);
    let key = secret.and_then(|secret| published.catalog.feeds.open(&secret, ip).cloned());
    let Some(key) = key else {
        app.metrics.wrong();
        // Whoever has a good key is never refused because of somebody else, for
        // example behind the same proxy. Guessing is hopeless either way.
        return Err(Box::new(if app.failures.allow(ip) {
            not_found()
        } else {
            too_many()
        }));
    };
    let name = path.get("channel").map_or("stable", String::as_str);
    let Some(channel) = Channel::from_name(name) else {
        return Err(Box::new(not_found()));
    };
    let view = View {
        feed: Some(key.feed.clone()),
        channel,
    };
    let address = address_of(&app.base(asked), Some(text), channel);
    Ok((key, view, address))
}

/// Whether a request may have a package: everybody may have what is public, and
/// the rest takes a link that was made for it.
fn may_have(
    app: &App,
    published: &Published,
    package: &catalog::Package,
    uri: &Uri,
    ip: IpAddr,
) -> bool {
    let feeds = &published.catalog.feeds;
    let shown = |view: &View| published.catalog.shows(package, view);
    if app.config.main_feed && shown(&View::public(Channel::Canary)) {
        return true;
    }
    let link = Query::<Link>::try_from_uri(uri).map_or_default(|query| query.0);
    let key = view::check_link(feeds, &link, &package.spk.sha256, ip);
    key.is_some_and(|key| {
        shown(&View {
            feed: Some(key.feed.clone()),
            channel: Channel::Canary,
        })
    })
}

fn list(app: &App, asked: &Asked, view: &View, key: Option<&Key>, address: &str) -> Response {
    let Asked {
        method,
        headers,
        uri,
        body,
        ..
    } = asked;
    let mut query = Query::<DeviceQuery>::try_from_uri(uri).map_or_default(|q| q.0);
    if *method == Method::POST
        && let Ok(form) = serde_urlencoded::from_bytes::<DeviceQuery>(body)
    {
        query = form;
    }
    let device = match Device::from_query(&query) {
        Ok(device) => device,
        Err(DeviceError::Missing) if wants_html(headers) => {
            return page(app, asked, view, key, address, None);
        }
        Err(DeviceError::Missing) => {
            return error(StatusCode::BAD_REQUEST, "http-missing-params");
        }
        Err(DeviceError::Invalid(_)) => {
            return error(StatusCode::BAD_REQUEST, "http-invalid-param");
        }
    };
    let published = app.published();
    let base = app.base(asked);
    let end = view::link_end(storage::now());
    let audience = Audience {
        view: view.clone(),
        key: key.map(|key| (key.hash.clone(), end)),
    };
    let sign = |sha256: &str| key.map_or_default(|key| view::sign(key, sha256, end));
    let key = (device, base, Some(audience));
    let cached = published
        .answers
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .known
        .get(&key)
        .cloned();
    let totals = app.totals();
    let answer = cached.unwrap_or_else(|| {
        let (device, base, _) = &key;
        let packages: Vec<_> = published
            .catalog
            .select(device, app.config.beta, view)
            .into_iter()
            .map(|package| {
                let counts = totals.get(package.spk.package()).copied();
                let proof = sign(&package.spk.sha256);
                feed::render(package, device, base, &proof, counts.unwrap_or_default())
            })
            .collect();
        let answer = Bytes::from(serde_json::json!({ "packages": packages }).to_string());
        let mut answers = published
            .answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        answers.insert(key, answer.clone());
        answer
    });
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        answer,
    )
        .into_response()
}

fn wants_html(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"))
}

async fn download(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
    Path((sha256, _name)): Path<(String, String)>,
) -> Response {
    let ip = app.client(peer, &headers);
    if !app.downloads.allow(ip) {
        return too_many();
    }
    let published = app.published();
    let package = published.catalog.by_sha256(&sha256).cloned();
    let package = package.filter(|package| may_have(&app, &published, package, &uri, ip));
    let Some(package) = package else {
        return not_found();
    };
    drop(published);
    let name = feed::safe_name(&package.spk);
    let response = Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CACHE_CONTROL, "private, max-age=3600")
        .header(header::CONTENT_LENGTH, package.spk.size)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        );
    if method == Method::HEAD {
        return response.body(Body::empty()).unwrap_or_else(|_| not_found());
    }
    let Ok(permit) = Arc::clone(&app.slots).try_acquire_owned() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "http-busy");
    };
    let path = package.path.clone();
    let opened = tokio::task::spawn_blocking(move || catalog::open_regular(&path)).await;
    // The file on disk must still be the one that was checked.
    let file = match opened {
        Ok(Ok((file, stamp))) if stamp == package.stamp => file,
        _ => {
            tracing::warn!("{}", t!("http-changed", file = name));
            app.rescan.notify_one();
            return error(StatusCode::SERVICE_UNAVAILABLE, "http-changed-client");
        }
    };
    tracing::info!("{}", t!("http-download", file = name));
    let asked = Query::<statistics::Asked>::try_from_uri(&uri).map_or_default(|query| query.0);
    let mut missing = package.spk.size;
    let expected = package.stamp;
    let probe = file.try_clone();
    let content = ReaderStream::with_capacity(tokio::fs::File::from_std(file), 64 * 1024);
    let checked = content.map(move |chunk| {
        let _held = &permit;
        // Aborts the transfer if somebody writes to the file meanwhile.
        match probe.as_ref().map(std::fs::File::metadata) {
            Ok(Ok(meta)) if stamp_of(&meta) == expected => {}
            _ => return Err(std::io::Error::other("file changed")),
        }
        if let Ok(chunk) = &chunk {
            let size = chunk.len() as u64;
            app.metrics.sent(size);
            missing = missing.saturating_sub(size);
            // Only what was delivered to the end counts.
            if missing == 0 && size > 0 {
                app.metrics.delivered();
                if app.config.statistics.enabled {
                    app.statistics.add(&package.spk, &asked);
                }
            }
        }
        chunk
    });
    response
        .body(Body::from_stream(checked))
        .unwrap_or_else(|_| not_found())
}

async fn icon(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    uri: Uri,
    Path((sha256, file)): Path<(String, String)>,
) -> Response {
    let published = app.published();
    let ip = app.client(peer, &headers);
    let icon = published
        .catalog
        .by_sha256(&sha256)
        .filter(|package| may_have(&app, &published, package, &uri, ip))
        .and_then(|package| match file.as_str() {
            "64.png" => package.spk.icon.as_ref(),
            "256.png" => package.spk.icon_256.as_ref(),
            _ => None,
        })
        // Nobody needs huge pictures here, and decoders have had bugs.
        .filter(|icon| icon.width <= 1024 && icon.height <= 1024)
        .filter(|icon| icon.data.len() as u64 <= Limits::default().max_icon_bytes);
    match icon {
        Some(icon) => (
            [
                (header::CONTENT_TYPE, "image/png"),
                (header::CACHE_CONTROL, "private, max-age=86400, immutable"),
            ],
            icon.data.clone(),
        )
            .into_response(),
        None => not_found(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct() -> Box<dyn Source> {
        Box::new(catalog::Direct(crate::config::LimitsConfig::default()))
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for value in values {
            map.append("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn forwarded_addresses_count_only_from_trusted_proxies() {
        let trusted: Vec<IpNet> = vec![
            "198.51.100.0/24".parse().unwrap(),
            "::1/128".parse().unwrap(),
        ];
        let ip = |peer: &str, values: &[&str]| {
            let peer = Peer::Tcp(peer.parse().unwrap());
            client_ip(&trusted, false, peer, &headers(values)).to_string()
        };
        // Nobody else may name an address.
        assert_eq!(ip("192.0.2.1", &["203.0.113.9"]), "192.0.2.1");
        assert_eq!(ip("198.51.100.1", &["203.0.113.9"]), "203.0.113.9");
        // A client can only prepend addresses; the last untrusted one counts.
        assert_eq!(
            ip("198.51.100.1", &["192.0.2.99, 203.0.113.9"]),
            "203.0.113.9"
        );
        assert_eq!(
            ip("198.51.100.1", &["192.0.2.99", "203.0.113.9"]),
            "203.0.113.9"
        );
        assert_eq!(
            ip("198.51.100.1", &["203.0.113.9, 198.51.100.2"]),
            "203.0.113.9"
        );
        // A claim to be a trusted proxy leads nowhere.
        assert_eq!(
            ip("198.51.100.1", &["198.51.100.3, 203.0.113.9"]),
            "203.0.113.9"
        );
        assert_eq!(ip("198.51.100.1", &["192.0.2.99, garbage"]), "198.51.100.1");
        assert_eq!(
            ip("198.51.100.1", &["192.0.2.99, garbage, 198.51.100.2"]),
            "198.51.100.2"
        );
        assert_eq!(ip("198.51.100.1", &[]), "198.51.100.1");
        assert_eq!(ip("::ffff:198.51.100.1", &["203.0.113.9"]), "203.0.113.9");
        assert_eq!(ip("::1", &["::ffff:203.0.113.9"]), "203.0.113.9");
    }

    #[test]
    fn links_lead_back_the_way_the_device_came() {
        fn host(value: &str) -> Vec<(&'static str, &str)> {
            vec![("host", value)]
        }
        let base =
            |configured: Option<&str>, peer: Option<Peer>, pairs: &[(&'static str, &str)]| {
                let mut map = HeaderMap::new();
                for (name, value) in pairs {
                    map.append(*name, HeaderValue::from_str(value).unwrap());
                }
                link_base(configured, peer, &map)
            };
        let tcp = Some(Peer::Tcp(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let url = "https://packages.example.com/spk";
        let public = Some(url);
        assert_eq!(
            base(None, tcp, &host("127.0.0.1:5080")),
            "http://127.0.0.1:5080"
        );
        assert_eq!(base(None, tcp, &[]), "http://localhost");
        assert_eq!(base(None, tcp, &host("a b")), "http://localhost");
        assert_eq!(
            base(public, tcp, &host("127.0.0.1:5080")),
            "http://127.0.0.1:5080"
        );
        assert_eq!(
            base(public, None, &host("nas.example.com")),
            "http://nas.example.com"
        );
        for value in ["packages.example.com", "Packages.Example.COM:8443"] {
            assert_eq!(base(public, tcp, &host(value)), url, "{value}");
        }
        assert_eq!(base(public, tcp, &[]), url);
        assert_eq!(base(public, tcp, &host(&"a".repeat(256))), url);
        assert_eq!(
            base(public, Some(Peer::Unix), &host("nas.example.com")),
            url
        );
        for name in PROXY_HEADERS {
            let pairs = [("host", "127.0.0.1:5080"), (name, "for=192.0.2.1")];
            assert_eq!(base(public, tcp, &pairs), url, "{name}");
        }
        let v6 = "https://[2001:db8::1]:8443";
        let six = Some(v6);
        assert_eq!(base(six, tcp, &host("[2001:DB8::1]")), v6);
        assert_eq!(
            base(six, tcp, &host("[2001:db8::2]:8443")),
            "http://[2001:db8::2]:8443"
        );
        assert_eq!(host_name("[2001:db8::1]:80"), "2001:db8::1");
        assert_eq!(host_name("example.com:80"), "example.com");
        assert_eq!(host_name("example.com"), "example.com");
    }

    #[test]
    fn a_socket_is_believed_only_if_that_was_decided() {
        let ip = |trusted: &[&str], socket: bool, value: &str| {
            let nets: Vec<IpNet> = trusted.iter().map(|n| n.parse().unwrap()).collect();
            client_ip(&nets, socket, Peer::Unix, &headers(&[value])).to_string()
        };
        assert_eq!(ip(&[], false, "203.0.113.9"), "127.0.0.1");
        // Trusting the loopback address is another decision.
        assert_eq!(ip(&["127.0.0.0/8"], false, "203.0.113.9"), "127.0.0.1");
        assert_eq!(ip(&[], true, "203.0.113.9"), "203.0.113.9");
        assert_eq!(ip(&[], true, "192.0.2.99, 203.0.113.9"), "203.0.113.9");
        assert_eq!(ip(&[], true, "garbage"), "127.0.0.1");
    }

    #[test]
    fn prepared_answers_stay_in_bounded_memory() {
        let mut answers = Answers::default();
        let key = |build: u32| {
            let device = Device {
                platform: "r1000".into(),
                major: 7,
                minor: 2,
                build,
                language: "enu".into(),
                unique: None,
                beta: false,
            };
            (device, String::new(), None)
        };
        for build in 0..500 {
            answers.insert(key(build), Bytes::from(vec![0; 100_000]));
            let stored: usize = answers.known.values().map(Bytes::len).sum();
            assert_eq!(stored, answers.bytes);
            assert!(stored <= MAX_CACHED_BYTES);
        }
        assert!(answers.known.contains_key(&key(499)));
        answers.insert(key(1000), Bytes::from(vec![0; MAX_CACHED_BYTES + 1]));
        assert!(!answers.known.contains_key(&key(1000)));
    }

    /// Keeps numbers, or cannot.
    #[derive(Debug)]
    struct Counting {
        kept: Arc<Mutex<Vec<Vec<nasdepot_db::Download>>>>,
        broken: Arc<AtomicBool>,
    }

    impl Source for Counting {
        fn read(&mut self, _: &std::path::Path) -> Result<catalog::Outcome, String> {
            Err(String::new())
        }

        fn releases(&mut self) -> Result<Vec<nasdepot_db::Release>, String> {
            Ok(Vec::new())
        }

        fn feeds(&mut self) -> Result<(Vec<nasdepot_db::Feed>, Vec<Key>), String> {
            Ok((Vec::new(), Vec::new()))
        }

        fn count(&mut self, all: &[nasdepot_db::Download], _: i64) -> Result<(), String> {
            if self.broken.load(Ordering::Relaxed) {
                return Err("broken".into());
            }
            self.kept.lock().unwrap().push(all.to_vec());
            Ok(())
        }

        fn totals(&mut self) -> Result<statistics::Totals, String> {
            let kept = self.kept.lock().unwrap().concat();
            Ok(statistics::totals(&kept))
        }

        fn release(
            &mut self,
            _: &str,
            _: &std::path::Path,
            _: nasdepot_db::Stamp,
        ) -> Result<catalog::Outcome, String> {
            Err(String::new())
        }

        fn finish(&mut self, _: &[std::path::PathBuf]) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn numbers_are_written_once_and_never_for_nothing() {
        use crate::catalog::tests::{info, write};
        let dir = tempfile::tempdir().unwrap();
        let file = write(dir.path(), "a.spk", &info("demo", "1.0-1", ""));
        let data = std::fs::File::open(&file).unwrap();
        let spk = spk_format::read(data, &spk_format::Limits::default()).unwrap();
        let (kept, broken) = (Arc::default(), Arc::default());
        let mut config = Config::default();
        config.statistics.enabled = true;
        config.statistics.publish = true;
        let source = Counting {
            kept: Arc::clone(&kept),
            broken: Arc::clone(&broken),
        };
        let app = App::new(config, Box::new(source));
        // Nobody downloaded anything, so nobody is woken.
        app.write_statistics();
        assert!(kept.lock().unwrap().is_empty());
        // What could not be written is not lost.
        broken.store(true, Ordering::Relaxed);
        app.statistics.add(&spk, &statistics::Asked::default());
        app.write_statistics();
        assert!(app.totals().is_empty());
        app.statistics.add(&spk, &statistics::Asked::default());
        broken.store(false, Ordering::Relaxed);
        let device = Device {
            platform: "r1000".into(),
            major: 7,
            minor: 2,
            build: 1,
            language: "enu".into(),
            unique: None,
            beta: false,
        };
        let published = app.published();
        let mut answers = published.answers.lock().unwrap();
        answers.insert((device, String::new(), None), Bytes::from_static(b"old"));
        drop(answers);
        app.write_statistics();
        assert_eq!(app.totals()["demo"], (2, 2));
        // Prepared answers with the old numbers are gone.
        assert!(published.answers.lock().unwrap().known.is_empty());
        app.write_statistics();
        let kept = kept.lock().unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0][0].count, 2);
    }

    /// A file that appears in a folder after it was read and before it is
    /// observed causes no event, and must be found nevertheless.
    #[tokio::test(flavor = "multi_thread")]
    async fn files_that_fall_into_the_gap_are_found() {
        use crate::catalog::tests::{info, write};
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let sub = root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let app = App::new(
            Config {
                folder: root.clone(),
                ..Config::default()
            },
            direct(),
        );
        let mut watcher = Watcher::new(&root, false);
        watcher.follow(std::slice::from_ref(&root));
        app.refresh().unwrap();
        write(&sub, "a.spk", &info("demo", "1.0-1", ""));
        let task = tokio::spawn(Arc::clone(&app).watch(watcher));
        let mut found = false;
        for _ in 0..100 {
            found = !app.published().catalog.packages.is_empty();
            if found {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        task.abort();
        assert!(found);
    }

    #[tokio::test]
    async fn a_panicking_request_does_not_take_the_server_down() {
        let routes = Router::new()
            .route("/boom", get(|| async { panic!("deliberate") as () }))
            .route("/fine", get(|| async { "fine" }));
        let protected = protect(routes, REQUEST_TIMEOUT);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(crate::conn::serve(
            vec![crate::listen::Listener::Tcp(listener)],
            protected,
            crate::conn::Limits {
                connections: 8,
                users: Vec::new(),
            },
            std::future::pending(),
        ));
        for round in 0..20 {
            let boom = crate::conn::tests::get(address, "/boom").await;
            assert!(boom.starts_with("HTTP/1.1 500"), "{round}: {boom}");
            let fine = crate::conn::tests::get(address, "/fine").await;
            assert!(fine.starts_with("HTTP/1.1 200"), "{round}: {fine}");
        }
    }
}
