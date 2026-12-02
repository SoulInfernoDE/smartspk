//! The HTTP interface for uploads and decisions. `POST /api/packages` is what
//! spksrc's `make publish` uses: the package as the body, the token as the name
//! of a Basic login.

#![allow(clippy::result_large_err)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures_util::StreamExt as _;
use serde_json::{Value, json};

use crate::conn::Peer;
use crate::intake::{Decision, Denial, Described, Guard, Intake, PIECE};
use crate::server::{App, error, not_found, too_many};
use crate::t;
use crate::token::Secret;

/// How long a client may send nothing at all.
const IDLE: Duration = Duration::from_secs(60);
/// Slower clients are not worth a place.
const BYTES_PER_SECOND: u64 = 16 * 1024;

pub(crate) fn routes(app: &Arc<App>) -> Router {
    Router::new()
        .route("/api/packages", post(upload).put(upload))
        .route("/api/packages/{sha256}/{decision}", post(decide))
        .route("/api/packages/{sha256}/attestation", post(attest))
        .route("/api/waiting", get(waiting))
        .route("/api/hooks/{source}", post(hook))
        .with_state(Arc::clone(app))
}

/// What can be a token: one of ours, or a statement of a CI. The latter only as
/// `Bearer`, and it is for the keeper to examine it.
fn credential(headers: &HeaderMap) -> Option<String> {
    if let Some(secret) = secret(headers) {
        return Some(secret.reveal().to_owned());
    }
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = value.split_once(' ')?;
    let rest = rest.trim();
    let bearer = scheme.eq_ignore_ascii_case("bearer");
    (bearer && crate::identity::looks_like(rest)).then(|| rest.to_owned())
}

/// The token, from `Bearer` or as the name of `Basic`.
fn secret(headers: &HeaderMap) -> Option<Secret> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = value.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return Secret::parse(rest.trim());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let login = String::from_utf8(STANDARD.decode(rest.trim()).ok()?).ok()?;
    let name = login
        .split_once(':')
        .map_or(login.as_str(), |(name, _)| name);
    Secret::parse(name)
}

fn answer(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body.to_string(),
    )
        .into_response()
}

fn refuse(status: StatusCode, text: &str) -> Response {
    answer(status, &json!({ "error": text, "message": text }))
}

fn unauthorized() -> Response {
    let mut response = error(StatusCode::UNAUTHORIZED, "http-unauthorized");
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"smartspk\""),
    );
    response
}

fn denied(denial: &Denial) -> Response {
    match denial {
        Denial::Unauthorized => unauthorized(),
        Denial::Forbidden => error(StatusCode::FORBIDDEN, "http-forbidden"),
        Denial::Missing => not_found(),
        Denial::Limited(text) => refuse(StatusCode::TOO_MANY_REQUESTS, text),
        Denial::Exists(text) => refuse(StatusCode::CONFLICT, text),
        Denial::Invalid(text) => refuse(StatusCode::UNPROCESSABLE_ENTITY, text),
        Denial::TooLarge => error(StatusCode::PAYLOAD_TOO_LARGE, "archive-too-large"),
        Denial::Full => error(StatusCode::INSUFFICIENT_STORAGE, "upload-full"),
        Denial::Away(text) => {
            tracing::warn!("{text}");
            let mut response = error(StatusCode::SERVICE_UNAVAILABLE, "http-away");
            let soon = HeaderValue::from_static("60");
            response.headers_mut().insert(header::RETRY_AFTER, soon);
            response
        }
        Denial::Failed(text) => {
            // Details are for whoever runs the server.
            tracing::error!("{text}");
            error(StatusCode::INTERNAL_SERVER_ERROR, "http-internal")
        }
    }
}

/// What every request needs: a token that could be one, from somebody who did
/// not guess too often. Whether it is good is for the keeper to say.
fn enter(
    app: &App,
    peer: Peer,
    headers: &HeaderMap,
) -> Result<(Arc<Intake>, String, std::net::IpAddr), Response> {
    let ip = app.client(peer, headers);
    if app.failures.exhausted(ip) {
        return Err(too_many());
    }
    let Some(token) = credential(headers) else {
        app.failures.allow(ip);
        app.metrics.wrong();
        return Err(unauthorized());
    };
    match app.intake() {
        Some(intake) => Ok((intake, token, ip)),
        None => Err(not_found()),
    }
}

/// Runs `work` where waiting is allowed, and counts wrong tokens.
async fn ask<T: Send + 'static>(
    app: &App,
    ip: std::net::IpAddr,
    work: impl FnOnce() -> Result<T, Denial> + Send + 'static,
) -> Result<T, Response> {
    let result = tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "http-internal"))?;
    result.map_err(|denial| {
        if denial == Denial::Unauthorized {
            app.failures.allow(ip);
            app.metrics.wrong();
        }
        denied(&denial)
    })
}

fn describe(package: &Described, state: &str) -> Value {
    json!({
        "package": package.package,
        "version": package.version,
        "architectures": package.archs,
        "sha256": package.sha256,
        "size": package.size,
        "uploaded": package.uploaded,
        "token": package.token,
        "channel": package.channel,
        "state": state,
    })
}

/// What may stand behind the address of a request.
#[derive(Debug, Default, serde::Deserialize)]
struct Options {
    channel: Option<String>,
    reason: Option<String>,
}

impl Options {
    fn of(uri: &Uri) -> Self {
        Query::<Self>::try_from_uri(uri).map_or_default(|query| query.0)
    }
}

async fn upload(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let channel = Options::of(&uri).channel.unwrap_or_default();
    receive(&app, peer, &headers, body, channel)
        .await
        .unwrap_or_else(|response| response)
}

async fn receive(
    app: &App,
    peer: Peer,
    headers: &HeaderMap,
    body: Body,
    channel: String,
) -> Result<Response, Response> {
    let (intake, token, ip) = enter(app, peer, headers)?;
    let size = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|size| *size > 0)
        .ok_or_else(|| error(StatusCode::LENGTH_REQUIRED, "http-length"))?;
    let upload = {
        let intake = Arc::clone(&intake);
        ask(app, ip, move || intake.begin(&token, ip, size, &channel)).await?
    };
    let mut guard = Guard {
        intake: Arc::clone(&intake),
        upload: Some(upload),
    };
    let late = || error(StatusCode::REQUEST_TIMEOUT, "http-timeout");
    let started = Instant::now();
    let patience = IDLE.saturating_add(Duration::from_secs(
        size.checked_div(BYTES_PER_SECOND).unwrap_or_default(),
    ));
    let mut content = body.into_data_stream();
    let mut gathered: Vec<u8> = Vec::with_capacity(PIECE);
    loop {
        let next = tokio::time::timeout(IDLE, content.next())
            .await
            .map_err(|_| late())?;
        if started.elapsed() > patience {
            return Err(late());
        }
        let end = next.is_none();
        let mut part = match next {
            Some(Ok(part)) => part,
            // The connection broke.
            Some(Err(_)) => return Err(error(StatusCode::BAD_REQUEST, "http-aborted")),
            None => Bytes::new(),
        };
        while !part.is_empty() || (end && !gathered.is_empty()) {
            let room = PIECE.saturating_sub(gathered.len()).min(part.len());
            gathered.extend_from_slice(&part.split_to(room));
            if gathered.len() < PIECE && !end {
                break;
            }
            let piece = std::mem::replace(&mut gathered, Vec::with_capacity(PIECE));
            let intake = Arc::clone(&intake);
            ask(app, ip, move || intake.piece(upload, &piece)).await?;
        }
        if end {
            break;
        }
    }
    guard.upload = None;
    let (package, new) = ask(app, ip, move || intake.finish(upload)).await?;
    let status = if new {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok(answer(status, &describe(&package, "waiting")))
}

async fn waiting(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
) -> Response {
    let (intake, token, ip) = match enter(&app, peer, &headers) {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    match ask(&app, ip, move || intake.list(&token, ip)).await {
        Ok(all) => {
            let all: Vec<_> = all.iter().map(|one| describe(one, "waiting")).collect();
            answer(StatusCode::OK, &json!({ "packages": all }))
        }
        Err(response) => response,
    }
}

async fn decide(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    uri: Uri,
    headers: HeaderMap,
    Path((sha256, decision)): Path<(String, String)>,
) -> Response {
    let options = Options::of(&uri);
    let decision = match decision.as_str() {
        "release" => Decision::Release,
        "reject" => Decision::Reject,
        "yank" => Decision::Yank,
        "unyank" => Decision::Unyank,
        "move" => Decision::Move,
        _ => return not_found(),
    };
    let (intake, token, ip) = match enter(&app, peer, &headers) {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    let done = ask(&app, ip, move || {
        let channel = options.channel.unwrap_or_default();
        let reason = options.reason.unwrap_or_default();
        intake.decide(&token, ip, &sha256, decision, &channel, &reason)
    });
    match done.await {
        Ok(()) => answer(StatusCode::OK, &json!({ "message": t!("http-done") })),
        Err(response) => response,
    }
}

/// A statement about a package that is waiting.
async fn attest(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    Path(sha256): Path<String>,
    body: Body,
) -> Response {
    let (intake, token, ip) = match enter(&app, peer, &headers) {
        Ok(entered) => entered,
        Err(response) => return response,
    };
    let body = match tokio::time::timeout(IDLE, axum::body::to_bytes(body, PIECE)).await {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return error(StatusCode::PAYLOAD_TOO_LARGE, "archive-too-large"),
        Err(_) => return error(StatusCode::REQUEST_TIMEOUT, "http-timeout"),
    };
    match ask(&app, ip, move || intake.attest(&token, ip, &sha256, &body)).await {
        Ok(()) => answer(StatusCode::OK, &json!({ "message": t!("http-done") })),
        Err(response) => response,
    }
}

/// Another server says that there is something new. Only who sends it counts,
/// not what: the source is then asked as usual.
async fn hook(
    State(app): State<Arc<App>>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    Path(source): Path<String>,
    body: Body,
) -> Response {
    let ip = app.client(peer, &headers);
    if app.failures.exhausted(ip) {
        return too_many();
    }
    let names = [
        "x-hub-signature-256",
        "x-forgejo-signature",
        "x-gitea-signature",
    ];
    let mut given = names.iter().filter_map(|name| headers.get(*name));
    let signature = given.next().and_then(|value| value.to_str().ok());
    let Some(signature) = signature
        .filter(|text| text.len() <= 100)
        .map(str::to_owned)
    else {
        app.failures.allow(ip);
        app.metrics.wrong();
        return unauthorized();
    };
    let Some(intake) = app.intake() else {
        return not_found();
    };
    let body = match tokio::time::timeout(IDLE, axum::body::to_bytes(body, PIECE)).await {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return error(StatusCode::PAYLOAD_TOO_LARGE, "archive-too-large"),
        Err(_) => return error(StatusCode::REQUEST_TIMEOUT, "http-timeout"),
    };
    match ask(&app, ip, move || intake.hook(&source, &signature, &body)).await {
        Ok(()) => answer(StatusCode::ACCEPTED, &json!({ "message": t!("http-done") })),
        Err(response) => response,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_taken_from_bearer_and_basic_only() {
        let token = Secret::generate().unwrap();
        let text = token.reveal();
        let read = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
            secret(&headers).map(|found| found.hash())
        };
        let basic = |login: &str| format!("Basic {}", STANDARD.encode(login));
        for good in [
            format!("Bearer {text}"),
            format!("bearer {text}"),
            basic(&format!("{text}:")),
            basic(&format!("{text}:anything")),
            basic(text),
        ] {
            assert_eq!(read(&good), Some(token.hash()), "{good}");
        }
        for bad in [
            text.to_owned(),
            format!("Digest {text}"),
            format!("Bearer {text}x"),
            basic(&format!("user:{text}")),
            "Basic ???".to_owned(),
            "Bearer".to_owned(),
        ] {
            assert_eq!(read(&bad), None, "{bad}");
        }
        assert!(secret(&HeaderMap::new()).is_none());
    }
}
