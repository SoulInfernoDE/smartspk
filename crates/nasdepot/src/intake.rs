//! Uploads and decisions over the network. The server only passes on what it is
//! told: the keeper looks up the token itself for every single action, writes
//! the file, has it examined and decides. A server that was taken over can
//! therefore do nothing without a token, and packages that wait for their
//! release are out of its reach.

use std::collections::{HashMap, VecDeque};
use std::io::{Read as _, Write as _};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nasdepot_db::{Channel, Token, Waiting};
use serde::{Deserialize, Serialize};
use spk_format::printable;

use crate::config::{LimitsConfig, UploadsConfig};
use crate::identity::{self, Statement};
use crate::import::Trigger;
use crate::keeper::{receive, send};
use crate::keyring::Keyring;
use crate::storage::{Held, Storage, Upload, actor_of, now};
use crate::t;
use crate::token::{self, DAY, Secret};

/// The largest piece of a package in one message.
pub const PIECE: usize = 256 * 1024;

/// An upload that nobody continues for so long is given up.
const IDLE: Duration = Duration::from_secs(180);
const HOUR: Duration = Duration::from_hours(1);

/// What can be decided about a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Release,
    Reject,
    Yank,
    Unyank,
    /// Into another channel.
    Move,
}

impl Decision {
    fn right(self) -> &'static str {
        match self {
            Self::Release | Self::Reject | Self::Move => token::RELEASE,
            Self::Yank | Self::Unyank => token::YANK,
        }
    }
}

/// Why something is not done.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Denial {
    /// No valid token, from an address where it is valid.
    Unauthorized,
    /// The token is valid, but not for this.
    Forbidden,
    Missing,
    /// Too often, too many at once or too much that is waiting.
    Limited(String),
    Exists(String),
    Invalid(String),
    TooLarge,
    Full,
    /// The database cannot be reached at the moment.
    Away(String),
    Failed(String),
}

/// A package that waits for its release, or was released.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Described {
    pub package: String,
    pub version: String,
    pub archs: Vec<String>,
    pub sha256: String,
    pub size: u64,
    pub uploaded: i64,
    pub token: String,
    pub channel: String,
}

impl From<Waiting> for Described {
    fn from(held: Waiting) -> Self {
        Self {
            package: held.package,
            version: held.version,
            archs: held.archs,
            sha256: held.sha256,
            size: held.size,
            uploaded: held.uploaded,
            token: held.token,
            channel: held.channel.name().to_owned(),
        }
    }
}

#[derive(Serialize, Deserialize)]
enum Request {
    Begin {
        token: String,
        ip: IpAddr,
        size: u64,
        channel: String,
    },
    /// Followed by so many bytes.
    Piece {
        upload: u64,
        length: usize,
    },
    Finish {
        upload: u64,
    },
    Abort {
        upload: u64,
    },
    /// Another server says that something happened. Followed by so many bytes.
    Hook {
        source: String,
        signature: String,
        length: usize,
    },
    /// A statement about a package that is waiting. Followed by so many bytes.
    Attest {
        token: String,
        ip: IpAddr,
        sha256: String,
        length: usize,
    },
    List {
        token: String,
        ip: IpAddr,
    },
    Decide {
        token: String,
        ip: IpAddr,
        sha256: String,
        decision: Decision,
        /// Empty: the channel it was uploaded for.
        channel: String,
        reason: String,
    },
}

#[derive(Serialize, Deserialize)]
enum Answer {
    Begun(u64),
    Done,
    Held { package: Described, new: bool },
    List(Vec<Described>),
    Denied(Denial),
}

/// The server's side.
#[derive(Debug)]
pub struct Intake {
    stream: Mutex<UnixStream>,
}

impl Intake {
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream: Mutex::new(stream),
        }
    }

    fn ask(&self, request: &Request, bytes: &[u8]) -> Result<Answer, Denial> {
        let lost = || Denial::Failed(t!("keeper-lost"));
        let mut stream = self.stream.lock().unwrap_or_else(PoisonError::into_inner);
        let exchange = |stream: &mut UnixStream| -> std::io::Result<Option<Answer>> {
            send(stream, request)?;
            stream.write_all(bytes)?;
            receive(stream)
        };
        match exchange(&mut stream) {
            Ok(Some(Answer::Denied(denial))) => Err(denial),
            Ok(Some(answer)) => Ok(answer),
            Ok(None) | Err(_) => Err(lost()),
        }
    }

    pub fn begin(&self, token: &str, ip: IpAddr, size: u64, channel: &str) -> Result<u64, Denial> {
        let request = Request::Begin {
            token: token.to_owned(),
            ip,
            size,
            channel: channel.to_owned(),
        };
        match self.ask(&request, &[])? {
            Answer::Begun(upload) => Ok(upload),
            _ => Err(Denial::Failed(t!("keeper-lost"))),
        }
    }

    pub fn piece(&self, upload: u64, bytes: &[u8]) -> Result<(), Denial> {
        let length = bytes.len();
        self.ask(&Request::Piece { upload, length }, bytes)
            .map(|_| ())
    }

    /// The package and whether it was new.
    pub fn finish(&self, upload: u64) -> Result<(Described, bool), Denial> {
        match self.ask(&Request::Finish { upload }, &[])? {
            Answer::Held { package, new } => Ok((package, new)),
            _ => Err(Denial::Failed(t!("keeper-lost"))),
        }
    }

    pub fn abort(&self, upload: u64) {
        let _ = self.ask(&Request::Abort { upload }, &[]);
    }

    pub fn hook(&self, source: &str, signature: &str, body: &[u8]) -> Result<(), Denial> {
        let request = Request::Hook {
            source: source.to_owned(),
            signature: signature.to_owned(),
            length: body.len(),
        };
        self.ask(&request, body).map(|_| ())
    }

    pub fn attest(&self, token: &str, ip: IpAddr, sha256: &str, body: &[u8]) -> Result<(), Denial> {
        let request = Request::Attest {
            token: token.to_owned(),
            ip,
            sha256: sha256.to_owned(),
            length: body.len(),
        };
        self.ask(&request, body).map(|_| ())
    }

    pub fn list(&self, token: &str, ip: IpAddr) -> Result<Vec<Described>, Denial> {
        let request = Request::List {
            token: token.to_owned(),
            ip,
        };
        match self.ask(&request, &[])? {
            Answer::List(all) => Ok(all),
            _ => Err(Denial::Failed(t!("keeper-lost"))),
        }
    }

    pub fn decide(
        &self,
        token: &str,
        ip: IpAddr,
        sha256: &str,
        decision: Decision,
        channel: &str,
        reason: &str,
    ) -> Result<(), Denial> {
        let request = Request::Decide {
            token: token.to_owned(),
            ip,
            sha256: sha256.to_owned(),
            decision,
            channel: channel.to_owned(),
            reason: reason.to_owned(),
        };
        self.ask(&request, &[]).map(|_| ())
    }
}

/// An upload on its way.
#[derive(Debug)]
struct Running {
    upload: Upload,
    token: Token,
    channel: Channel,
    last: Instant,
    /// Which run of a workflow it is, if one uploads.
    run: Option<String>,
}

/// The keeper's side.
#[derive(Debug)]
pub struct Desk {
    storage: Storage,
    limits: LimitsConfig,
    uploads: UploadsConfig,
    running: HashMap<u64, Running>,
    next: u64,
    /// When which token began an upload within the last hour.
    recent: HashMap<String, VecDeque<Instant>>,
    /// Where wishes to ask a source go.
    wishes: Option<Sender<Trigger>>,
    /// For workflows that upload without a secret.
    keyring: Option<Keyring>,
}

impl Desk {
    pub fn new(
        storage: Storage,
        limits: LimitsConfig,
        uploads: UploadsConfig,
        wishes: Option<Sender<Trigger>>,
        keyring: Option<Keyring>,
    ) -> Self {
        Self {
            storage,
            limits,
            uploads,
            running: HashMap::new(),
            next: 1,
            recent: HashMap::new(),
            wishes,
            keyring,
        }
    }

    /// Answers until the server is gone.
    pub fn run(mut self, mut stream: UnixStream) {
        while let Ok(Some(request)) = receive(&mut stream) {
            let answer = match self.answer(request, &mut stream) {
                Ok(answer) => answer,
                Err(Broken::Denied(denial)) => Answer::Denied(denial),
                Err(Broken::Stream) => return,
            };
            if send(&mut stream, &answer).is_err() {
                return;
            }
        }
    }

    fn answer(&mut self, request: Request, stream: &mut UnixStream) -> Result<Answer, Broken> {
        match request {
            Request::Begin {
                token,
                ip,
                size,
                channel,
            } => {
                let (token, run) = self.authorize(&token, ip, token::UPLOAD)?;
                if !self.uploads.enabled {
                    return Err(Denial::Missing.into());
                }
                let channel = named(&channel, Channel::Stable)?;
                Ok(Answer::Begun(self.begin(token, run, size, channel)?))
            }
            Request::Piece { upload, length } => {
                // The bytes have to be read even if nobody wants them.
                if length > PIECE {
                    return Err(Broken::Stream);
                }
                let mut bytes = vec![0u8; length];
                if stream.read_exact(&mut bytes).is_err() {
                    return Err(Broken::Stream);
                }
                let running = self.running.get_mut(&upload).ok_or(Denial::Missing)?;
                running.last = Instant::now();
                if let Err(error) = running.upload.write(&bytes) {
                    self.running.remove(&upload);
                    return Err(match error.kind() {
                        std::io::ErrorKind::StorageFull => Denial::Full,
                        std::io::ErrorKind::FileTooLarge => Denial::TooLarge,
                        _ => Denial::Failed(error.to_string()),
                    }
                    .into());
                }
                Ok(Answer::Done)
            }
            Request::Finish { upload } => {
                let running = self.running.remove(&upload).ok_or(Denial::Missing)?;
                Ok(self.finish(running)?)
            }
            Request::Abort { upload } => {
                self.running.remove(&upload);
                Ok(Answer::Done)
            }
            Request::Hook {
                source,
                signature,
                length,
            } => {
                if length > PIECE {
                    return Err(Broken::Stream);
                }
                let mut body = vec![0u8; length];
                if stream.read_exact(&mut body).is_err() {
                    return Err(Broken::Stream);
                }
                self.hook(&source, &signature, &body)?;
                Ok(Answer::Done)
            }
            Request::Attest {
                token,
                ip,
                sha256,
                length,
            } => {
                if length > PIECE {
                    return Err(Broken::Stream);
                }
                let mut text = vec![0u8; length];
                if stream.read_exact(&mut text).is_err() {
                    return Err(Broken::Stream);
                }
                let (token, _) = self.authorize(&token, ip, token::UPLOAD)?;
                self.attest(&token, &sha256, text)?;
                Ok(Answer::Done)
            }
            Request::List { token, ip } => {
                let (token, _) = self.known(&token, ip)?;
                let all = self.storage.db.waiting();
                let all = all.map_err(|e| self.failed(&e))?;
                let mut mine = Vec::new();
                for held in all {
                    if token::covers(&token, &held.package, true) {
                        mine.push(held.into());
                    }
                }
                Ok(Answer::List(mine))
            }
            Request::Decide {
                token,
                ip,
                sha256,
                decision,
                channel,
                reason,
            } => {
                let (token, _) = self.authorize(&token, ip, decision.right())?;
                self.decide(&token, &sha256, decision, &channel, &reason)?;
                Ok(Answer::Done)
            }
        }
    }

    fn failed(&self, error: &nasdepot_db::DbError) -> Denial {
        let text = self.storage.explain(error);
        match error {
            nasdepot_db::DbError::Away(_) | nasdepot_db::DbError::Busy => Denial::Away(text),
            _ => Denial::Failed(text),
        }
    }

    /// Who shows a statement of a CI is taken for the token of the identity it fits.
    fn identified(&mut self, text: &str, ip: IpAddr) -> Result<(Token, Option<String>), Denial> {
        let statement = Statement::parse(text).ok_or(Denial::Unauthorized)?;
        let all = self.storage.db.identities().map_err(|e| self.failed(&e))?;
        let mine = |identity: &nasdepot_db::Identity| {
            !identity.removed && identity.issuer == statement.issuer()
        };
        let all: Vec<_> = all.into_iter().filter(mine).collect();
        let keyring = self.keyring.as_mut().ok_or(Denial::Unauthorized)?;
        let audience = keyring.audience().to_owned();
        let keys = keyring
            .keys(&self.storage, &all, &statement)
            .ok_or(Denial::Unauthorized)?;
        let claims = statement
            .examine(keys, &audience, now())
            .ok_or(Denial::Unauthorized)?;
        let fitting = all.iter().find(|one| identity::fits(one, &claims));
        let name = identity::token_name(&fitting.ok_or(Denial::Unauthorized)?.name);
        let tokens = self.storage.db.tokens().map_err(|e| self.failed(&e))?;
        let token = tokens.into_iter().find(|token| token.name == name);
        let token = token.filter(|token| token::valid(token, ip, now()));
        let run = format!(
            "run {} commit {} of {}",
            printable(&claims.run),
            printable(&claims.commit),
            printable(&claims.repository)
        );
        Ok((token.ok_or(Denial::Unauthorized)?, Some(run)))
    }

    /// The token, if it is good for anything at all, and which run of a workflow
    /// shows it.
    fn known(&mut self, text: &str, ip: IpAddr) -> Result<(Token, Option<String>), Denial> {
        if identity::looks_like(text) {
            return self.identified(text, ip);
        }
        let secret = Secret::parse(text).ok_or(Denial::Unauthorized)?;
        let found = self.storage.db.token(&secret.hash());
        match found.map_err(|e| self.failed(&e))? {
            Some(token) if token::valid(&token, ip, now()) => Ok((token, None)),
            _ => Err(Denial::Unauthorized),
        }
    }

    fn authorize(
        &mut self,
        text: &str,
        ip: IpAddr,
        right: &str,
    ) -> Result<(Token, Option<String>), Denial> {
        let (token, run) = self.known(text, ip)?;
        if token::may(&token, right) {
            Ok((token, run))
        } else {
            Err(Denial::Forbidden)
        }
    }

    fn begin(
        &mut self,
        token: Token,
        run: Option<String>,
        size: u64,
        channel: Channel,
    ) -> Result<u64, Denial> {
        self.running
            .retain(|_, running| running.last.elapsed() < IDLE);
        if size > self.limits.max_spk_bytes {
            return Err(Denial::TooLarge);
        }
        if self.running.len() >= self.uploads.concurrent {
            return Err(Denial::Limited(t!("http-busy")));
        }
        let recent = self.recent.entry(token.name.clone()).or_default();
        while recent.front().is_some_and(|at| at.elapsed() > HOUR) {
            recent.pop_front();
        }
        if recent.len() >= self.uploads.per_hour {
            return Err(Denial::Limited(t!("upload-too-often")));
        }
        recent.push_back(Instant::now());
        self.expire()?;
        let waiting = self.storage.db.waiting().map_err(|e| self.failed(&e))?;
        let mine = waiting.iter().filter(|w| w.token == token.name).count();
        let coming = self
            .running
            .values()
            .filter(|running| running.token.name == token.name)
            .count();
        if mine.saturating_add(coming) >= self.uploads.max_waiting {
            return Err(Denial::Limited(t!("upload-too-many-waiting")));
        }
        let coming = self.running.values().fold(size, |sum, running| {
            sum.saturating_add(running.upload.missing())
        });
        let room = self.storage.room(coming, &self.uploads);
        if !room.map_err(Denial::Failed)? {
            return Err(Denial::Full);
        }
        let upload = self.storage.begin_upload(size).map_err(Denial::Failed)?;
        let number = self.next;
        self.next = self.next.saturating_add(1);
        let running = Running {
            upload,
            token,
            channel,
            last: Instant::now(),
            run,
        };
        self.running.insert(number, running);
        Ok(number)
    }

    /// Whoever knows the secret of a source may have it asked. Nothing of what
    /// they send is used for anything else.
    fn hook(&mut self, source: &str, signature: &str, body: &[u8]) -> Result<(), Denial> {
        let sources = self.storage.db.sources().map_err(|e| self.failed(&e))?;
        let known = sources.iter().any(|s| s.name == source && !s.removed);
        let wishes = self.wishes.as_ref().filter(|_| known);
        let wishes = wishes.ok_or(Denial::Unauthorized)?;
        let secret = self
            .storage
            .secret(source, "hook")
            .map_err(Denial::Failed)?;
        let secret = secret.filter(|secret| secret.len() >= 32);
        let secret = secret.ok_or(Denial::Unauthorized)?;
        let signature = signature.strip_prefix("sha256=").unwrap_or(signature);
        if !crate::view::signed(secret.as_bytes(), body, signature) {
            return Err(Denial::Unauthorized);
        }
        wishes
            .send(source.to_owned())
            .map_err(|_| Denial::Failed(t!("fetch-lost")))
    }

    /// What nobody wanted for a long time makes room.
    fn expire(&mut self) -> Result<(), Denial> {
        let age = i64::from(self.uploads.waiting_days).saturating_mul(DAY);
        let oldest = now().saturating_sub(age);
        let waiting = self.storage.db.waiting().map_err(|e| self.failed(&e))?;
        for held in waiting.iter().filter(|held| held.uploaded < oldest) {
            self.storage
                .discard(held, "expired", Some("nasdepot".to_owned()))
                .map_err(Denial::Failed)?;
        }
        Ok(())
    }

    fn finish(&mut self, running: Running) -> Result<Answer, Denial> {
        let Running {
            upload,
            token,
            channel,
            run,
            ..
        } = running;
        // It may have been revoked while the package was on its way.
        let current = self.storage.db.token(&token.hash);
        let current = current.map_err(|e| self.failed(&e))?;
        if current.is_none_or(|token| token.revoked || now() >= token.expires) {
            return Err(Denial::Unauthorized);
        }
        let allowed = |package: &str, known: bool| token::covers(&token, package, known);
        let held = self
            .storage
            .finish_upload(upload, &self.limits, &token.name, channel, allowed)
            .map_err(Denial::Failed)?;
        let (held, new) = match held {
            Held::New(held) => (held, true),
            Held::Known(held) => (held, false),
            Held::Exists(text) => return Err(Denial::Exists(text)),
            Held::Forbidden => return Err(Denial::Forbidden),
            Held::Refused(text) => return Err(Denial::Invalid(text)),
        };
        if let (Some(run), true) = (run, new) {
            let subject = format!("{} {}", held.package, held.version);
            let draft = Storage::draft_by(actor_of(&token.name), "built", subject, run);
            let done = self.storage.db.log(&draft);
            done.map_err(|e| self.failed(&e))?;
        }
        // Whoever runs the server should learn about every upload.
        tracing::warn!(
            "{}",
            t!(
                "upload-waiting",
                package = printable(&held.package),
                version = printable(&held.version),
                arch = printable(&held.archs.join(" ")),
                token = printable(&held.token)
            )
        );
        let package = held.into();
        Ok(Answer::Held { package, new })
    }

    /// Keeps a statement about a package that is waiting. Whoever may upload it may
    /// bring one: what counts is who signed it.
    fn attest(&mut self, token: &Token, sha256: &str, text: Vec<u8>) -> Result<(), Denial> {
        let held = self.storage.held(sha256).map_err(Denial::Failed)?;
        let held = held
            .filter(|held| token::covers(token, &held.package, true))
            .ok_or(Denial::Missing)?;
        let text = String::from_utf8(text).map_err(|_| Denial::Invalid(t!("vouch-none")))?;
        let actor = actor_of(&token.name);
        let done = self
            .storage
            .vouch(&held.package, sha256, &text, Some(&actor));
        done.map(|_| ()).map_err(Denial::Invalid)
    }

    /// Packages are named by their content, so nobody can decide about another
    /// one than they looked at. What a token does not cover does not exist.
    fn decide(
        &mut self,
        token: &Token,
        sha256: &str,
        what: Decision,
        channel: &str,
        reason: &str,
    ) -> Result<(), Denial> {
        let actor = Some(actor_of(&token.name));
        match what {
            Decision::Release | Decision::Reject => {
                let held = self.storage.held(sha256).map_err(Denial::Failed)?;
                let held = held
                    .filter(|held| token::covers(token, &held.package, true))
                    .ok_or(Denial::Missing)?;
                if what == Decision::Release {
                    let channel = named(channel, held.channel)?;
                    let sound = self.storage.attested(&held.package, sha256);
                    if !sound.map_err(Denial::Failed)? {
                        return Err(Denial::Invalid(t!("db-unattested")));
                    }
                    let done = self.storage.approve(&held, channel, actor);
                    done.map_err(Denial::Exists)
                } else {
                    let done = self.storage.discard(&held, "reject", actor);
                    done.map_err(Denial::Failed)
                }
            }
            Decision::Yank | Decision::Unyank | Decision::Move => {
                let all = self.storage.db.releases().map_err(|e| self.failed(&e))?;
                let release = all
                    .into_iter()
                    .find(|r| r.sha256 == sha256 && token::covers(token, &r.package, true))
                    .ok_or(Denial::Missing)?;
                if what == Decision::Move {
                    let channel = named(channel, release.channel)?;
                    if channel == release.channel {
                        return Ok(());
                    }
                    let done = self.storage.set_channel(&release, channel, actor);
                    return done.map_err(Denial::Failed);
                }
                let withdrawn = what == Decision::Yank;
                if release.withdrawn == withdrawn {
                    return Ok(());
                }
                self.storage
                    .set_withdrawn(&release, withdrawn, reason, actor)
                    .map_err(Denial::Failed)
            }
        }
    }
}

/// The channel of this name, or the usual one if none is named.
fn named(name: &str, usual: Channel) -> Result<Channel, Denial> {
    if name.is_empty() {
        return Ok(usual);
    }
    Channel::from_name(name).ok_or_else(|| Denial::Invalid(t!("channel-unknown")))
}

/// Why a request cannot be answered.
enum Broken {
    Denied(Denial),
    /// Nobody knows any more where a message begins.
    Stream,
}

impl From<Denial> for Broken {
    fn from(denial: Denial) -> Self {
        Self::Denied(denial)
    }
}

/// Gives up the upload unless it was finished.
#[derive(Debug)]
pub struct Guard {
    pub intake: Arc<Intake>,
    pub upload: Option<u64>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        let Some(upload) = self.upload.take() else {
            return;
        };
        let intake = Arc::clone(&self.intake);
        // Talking to the keeper takes time, and this is a thread for requests.
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn_blocking(move || intake.abort(upload));
            }
            Err(_) => intake.abort(upload),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage;
    use crate::token::{RELEASE, UPLOAD, Wish, YANK};

    const IP: &str = "192.0.2.1";

    fn desk(dir: &std::path::Path) -> Desk {
        let data = storage::prepare(&dir.join("data")).unwrap();
        let storage = Storage::open(&data).unwrap();
        let uploads = UploadsConfig {
            enabled: true,
            ..UploadsConfig::default()
        };
        Desk::new(storage, LimitsConfig::default(), uploads, None, None)
    }

    fn token(desk: &mut Desk, right: &str) -> String {
        let secret = Secret::generate().unwrap();
        let wish = Wish {
            name: right.to_owned(),
            rights: vec![right.to_owned()],
            packages: vec!["demo".into()],
            days: 1,
            ..Wish::default()
        };
        let token = wish.grant(&secret).unwrap();
        let draft = Storage::draft("token-create", String::new(), String::new());
        desk.storage.db.add_token(&token, &draft).unwrap();
        secret.reveal().to_owned()
    }

    /// What a server that was taken over could send.
    #[test]
    fn the_keeper_believes_nobody() {
        let dir = tempfile::tempdir().unwrap();
        let mut desk = desk(dir.path());
        let upload = token(&mut desk, UPLOAD);
        let release = token(&mut desk, RELEASE);
        let yank = token(&mut desk, YANK);
        let (mut stream, mut server) = UnixStream::pair().unwrap();
        let ip: IpAddr = IP.parse().unwrap();
        let mut ask = |request: Request| match desk.answer(request, &mut stream) {
            Ok(_) => "done",
            Err(Broken::Denied(Denial::Unauthorized)) => "unauthorized",
            Err(Broken::Denied(Denial::Forbidden)) => "forbidden",
            Err(Broken::Denied(Denial::Missing)) => "missing",
            Err(Broken::Denied(Denial::TooLarge)) => "too large",
            Err(Broken::Denied(_)) => "denied",
            Err(Broken::Stream) => "stream",
        };
        let unknown = Secret::generate().unwrap().reveal().to_owned();
        for token in [String::new(), "x".repeat(100_000), unknown] {
            for decision in [Decision::Release, Decision::Yank] {
                let sha256 = "0".repeat(64);
                let token = token.clone();
                let request = Request::Decide {
                    token,
                    ip,
                    sha256,
                    decision,
                    channel: String::new(),
                    reason: String::new(),
                };
                assert_eq!(ask(request), "unauthorized");
            }
            let request = Request::List {
                token: token.clone(),
                ip,
            };
            assert_eq!(ask(request), "unauthorized");
            let request = Request::Begin {
                token,
                ip,
                size: 1,
                channel: String::new(),
            };
            assert_eq!(ask(request), "unauthorized");
        }
        // Every right is needed for exactly its purpose.
        for (token, decision, expected) in [
            (&upload, Decision::Release, "forbidden"),
            (&upload, Decision::Reject, "forbidden"),
            (&yank, Decision::Release, "forbidden"),
            (&yank, Decision::Reject, "forbidden"),
            (&release, Decision::Yank, "forbidden"),
            (&release, Decision::Unyank, "forbidden"),
            (&release, Decision::Release, "missing"),
            (&yank, Decision::Yank, "missing"),
        ] {
            let request = Request::Decide {
                token: token.clone(),
                ip,
                sha256: "0".repeat(64),
                decision,
                channel: String::new(),
                reason: String::new(),
            };
            assert_eq!(ask(request), expected, "{decision:?}");
        }
        for token in [&release, &yank] {
            let token = token.clone();
            assert_eq!(
                ask(Request::Begin {
                    token,
                    ip,
                    size: 1,
                    channel: String::new()
                }),
                "forbidden"
            );
        }
        // More than was announced, or for an upload that does not exist.
        let request = Request::Begin {
            token: upload.clone(),
            ip,
            size: 3,
            channel: String::new(),
        };
        assert_eq!(ask(request), "done");
        server.write_all(b"abcd").unwrap();
        let piece = |upload, length| Request::Piece { upload, length };
        assert_eq!(ask(piece(1, 4)), "too large");
        assert_eq!(ask(Request::Finish { upload: 1 }), "missing");
        server.write_all(b"abcd").unwrap();
        assert_eq!(ask(piece(77, 4)), "missing");
        assert_eq!(ask(piece(1, PIECE + 1)), "stream");
        // Less than was announced.
        let request = Request::Begin {
            token: upload.clone(),
            ip,
            size: 3,
            channel: String::new(),
        };
        assert_eq!(ask(request), "done");
        server.write_all(b"ab").unwrap();
        assert_eq!(ask(piece(2, 2)), "done");
        assert_eq!(ask(Request::Finish { upload: 2 }), "denied");
        assert_eq!(ask(Request::Abort { upload: 2 }), "done");
    }

    /// A token that is revoked while its package is on the way.
    #[test]
    fn a_revocation_counts_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut desk = desk(dir.path());
        let text = token(&mut desk, UPLOAD);
        let (found, _) = desk.known(&text, IP.parse().unwrap()).unwrap();
        let upload = desk.begin(found, None, 1, Channel::Stable).unwrap();
        let draft = Storage::draft("token-revoke", String::new(), String::new());
        desk.storage.db.revoke_token(UPLOAD, &draft).unwrap();
        let running = desk.running.remove(&upload).unwrap();
        assert!(matches!(desk.finish(running), Err(Denial::Unauthorized)));
    }

    /// An upload nobody continues does not keep its place forever.
    #[test]
    fn what_stands_still_is_given_up() {
        let dir = tempfile::tempdir().unwrap();
        let mut desk = desk(dir.path());
        desk.uploads.concurrent = 1;
        let text = token(&mut desk, UPLOAD);
        let known = |desk: &mut Desk| desk.known(&text, IP.parse().unwrap()).unwrap().0;
        let first = known(&mut desk);
        let number = desk.begin(first.clone(), None, 1, Channel::Stable).unwrap();
        assert!(matches!(
            desk.begin(first.clone(), None, 1, Channel::Stable),
            Err(Denial::Limited(_))
        ));
        let long_ago = Instant::now().checked_sub(IDLE + Duration::from_secs(1));
        desk.running.get_mut(&number).unwrap().last = long_ago.unwrap();
        assert!(desk.begin(first, None, 1, Channel::Stable).is_ok());
    }
}
