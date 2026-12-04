//! Takes over releases from other servers. The keeper decides what is fetched,
//! [`crate::fetch`] fetches it. Everything lands in the quarantine, like an upload
//! with the token that belongs to the source.

use std::collections::HashMap;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use nasdepot_db::{Channel, DbError, Imported, Source};
use serde::de::DeserializeOwned;
use spk_format::printable;

use crate::config::{LimitsConfig, UploadsConfig, explain};
use crate::fetch::{Asset, Order, PIECE, Reply, Target};
use crate::keeper::{receive, send};
use crate::storage::{Held, Storage, Upload, now};
use crate::token;
use crate::{check, i18n, t};

/// A source is not asked more often than this, whoever wants it.
const PAUSE: Duration = Duration::from_secs(30);
/// Longer than anything the fetcher waits for by itself.
const PATIENCE: Duration = Duration::from_secs(300);
/// Files of one source in one go.
const MAX_FILES: usize = 20;
const MAX_ASSETS: usize = 2000;

/// The token a source uploads with.
pub fn token_name(source: &str) -> String {
    format!("{}{source}", token::SOURCE)
}

/// What a server answered: how to recognize it, and the files.
type List = (Option<String>, Vec<Asset>);

/// The other process, seen from the keeper.
#[derive(Debug)]
pub struct Fetcher {
    stream: UnixStream,
    child: Child,
    lost: bool,
}

impl Drop for Fetcher {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        let _ = self.child.wait();
    }
}

impl Fetcher {
    /// Starts the process. Has to happen before the sandbox is entered, because
    /// what the sandbox forbids is forbidden to every process started later.
    pub fn start() -> Result<Self, String> {
        let program = check::this_program();
        let failed = |error: &std::io::Error| explain(&program, error);
        let (ours, theirs) = UnixStream::pair().map_err(|e| failed(&e))?;
        for time in [
            ours.set_read_timeout(Some(PATIENCE)),
            ours.set_write_timeout(Some(PATIENCE)),
        ] {
            time.map_err(|e| failed(&e))?;
        }
        let child = Command::new(&program)
            .arg0("nasdepot")
            .arg("fetch")
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| failed(&e))?;
        let mut this = Self {
            stream: ours,
            child,
            lost: false,
        };
        match this.reply::<Reply>()? {
            Reply::Ready { calls } => {
                if !calls {
                    tracing::warn!("{}", t!("fetch-unconfined"));
                }
            }
            _ => return Err(t!("fetch-lost")),
        }
        this.order(&Order::Language(i18n::language().to_owned()))?;
        Ok(this)
    }

    fn lose(&mut self) -> String {
        // Whatever comes now does not belong to what is asked for.
        self.lost = true;
        t!("fetch-lost")
    }

    fn order(&mut self, order: &Order) -> Result<(), String> {
        if self.lost {
            return Err(t!("fetch-lost"));
        }
        send(&mut self.stream, order).map_err(|_| self.lose())
    }

    fn reply<T: DeserializeOwned>(&mut self) -> Result<T, String> {
        match receive(&mut self.stream) {
            Ok(Some(reply)) => Ok(reply),
            _ => Err(self.lose()),
        }
    }

    /// The files of the newest releases, or nothing if nothing changed.
    fn list(&mut self, target: &Target, etag: Option<String>) -> Result<Option<List>, String> {
        let target = target.clone();
        self.order(&Order::List { target, etag })?;
        match self.reply()? {
            Reply::List { etag, assets, date } if assets.len() <= MAX_ASSETS => {
                if let Some(seconds) = crate::keyring::strange(date, now()) {
                    tracing::warn!("{}", t!("clock-differs", seconds = seconds));
                }
                Ok(Some((etag, assets)))
            }
            Reply::Unchanged => Ok(None),
            Reply::Failed(message) => Err(message),
            _ => Err(self.lose()),
        }
    }

    /// A short text, and the time at the other server.
    pub(crate) fn document(
        &mut self,
        target: &Target,
        url: &str,
    ) -> Result<(String, Option<i64>), String> {
        self.order(&Order::Document {
            target: target.clone(),
            url: url.to_owned(),
        })?;
        match self.reply()? {
            Reply::Document { text, date } => Ok((text, date)),
            Reply::Failed(message) => Err(message),
            _ => Err(self.lose()),
        }
    }

    fn get(&mut self, target: &Target, url: &str, upload: &mut Upload) -> Result<(), String> {
        let max = upload.missing();
        self.order(&Order::Get {
            target: target.clone(),
            url: url.to_owned(),
            max,
        })?;
        let mut failed = None;
        let mut size = 0u64;
        loop {
            match self.reply()? {
                Reply::Piece(length) if length <= PIECE => {
                    size = size.saturating_add(length as u64);
                    if size > max {
                        return Err(self.lose());
                    }
                    let mut bytes = vec![0u8; length];
                    if self.stream.read_exact(&mut bytes).is_err() {
                        return Err(self.lose());
                    }
                    // A full drive is no reason to lose the process: what is still
                    // on its way is read and thrown away.
                    if failed.is_none() {
                        failed = upload.write(&bytes).err();
                    }
                }
                Reply::End => return failed.map_or(Ok(()), |error| Err(error.to_string())),
                Reply::Failed(message) => return Err(message),
                _ => return Err(self.lose()),
            }
        }
    }
}

/// Somebody wants a source to be asked.
pub type Trigger = String;

#[derive(Debug)]
pub struct Importer {
    pub storage: Storage,
    pub limits: LimitsConfig,
    pub uploads: UploadsConfig,
    pub fetcher: Fetcher,
    etags: HashMap<String, String>,
    asked: HashMap<String, Instant>,
}

impl Importer {
    pub fn new(
        storage: Storage,
        limits: LimitsConfig,
        uploads: UploadsConfig,
        fetcher: Fetcher,
    ) -> Self {
        Self {
            storage,
            limits,
            uploads,
            fetcher,
            etags: HashMap::new(),
            asked: HashMap::new(),
        }
    }

    /// Asks regularly and when somebody wants it, until the sender is gone.
    pub fn run(mut self, wanted: &Receiver<Trigger>, every: Option<Duration>) {
        let mut next = Instant::now();
        loop {
            let wait = match every {
                Some(_) => next.saturating_duration_since(Instant::now()),
                None => Duration::from_hours(24),
            };
            let name = match wanted.recv_timeout(wait) {
                Ok(name) => Some(name),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            };
            if name.is_none() {
                let Some(every) = every else { continue };
                next = Instant::now().checked_add(every).unwrap_or(next);
            }
            match self.storage.db.sources() {
                Ok(sources) => {
                    for source in sources.iter().filter(|source| !source.removed) {
                        if name.as_ref().is_none_or(|name| *name == source.name) {
                            self.ask(source);
                        }
                    }
                }
                Err(error) => tracing::error!("{}", self.storage.explain(&error)),
            }
        }
    }

    fn ask(&mut self, source: &Source) {
        let recently = |at: &Instant| at.elapsed() < PAUSE;
        if self.asked.get(&source.name).is_some_and(recently) {
            return;
        }
        self.asked.insert(source.name.clone(), Instant::now());
        if let Err(error) = self.check(source) {
            let source = printable(&source.name);
            tracing::warn!("{}", t!("import-failed", source = source, error = error));
        }
    }

    /// Asks a source once. The results are what happened to every new file.
    pub fn check(&mut self, source: &Source) -> Result<Vec<(String, String)>, String> {
        let name = token_name(&source.name);
        let tokens = self.storage.db.tokens();
        let tokens = tokens.map_err(|e| self.storage.explain(&e))?;
        let token = tokens.into_iter().find(|token| token.name == name);
        let good = |token: &nasdepot_db::Token| !token.revoked && now() < token.expires;
        let Some(token) = token.filter(good) else {
            return Err(t!("import-revoked", token = printable(&name)));
        };
        let target = Target {
            kind: source.kind.clone(),
            base: source.base.clone(),
            repository: source.repository.clone(),
            token: self.storage.secret(&source.name, "token")?,
            authority: self.storage.secret(&source.name, "ca")?,
            networks: source.networks.clone(),
        };
        let etag = self.etags.get(&source.name).cloned();
        let Some((etag, assets)) = self.fetcher.list(&target, etag)? else {
            return Ok(Vec::new());
        };
        let mut results = Vec::new();
        let mut all = true;
        let known = self.storage.db.imported(&source.name);
        let known = known.map_err(|e| self.storage.explain(&e))?;
        for asset in assets {
            let Some(channel) = wanted(source, &asset) else {
                continue;
            };
            if known.iter().any(|one| one.asset == asset.id) {
                continue;
            }
            if results.len() >= MAX_FILES {
                all = false;
                break;
            }
            let outcome = match self.take(&target, &token, &asset, channel) {
                Ok(outcome) => outcome,
                // Something passing. The next time may be better.
                Err(error) => {
                    all = false;
                    results.push((asset.name, error));
                    if self.fetcher.lost {
                        break;
                    }
                    continue;
                }
            };
            let record = Imported {
                source: source.name.clone(),
                asset: asset.id,
                name: printable(&asset.name),
                outcome: outcome.clone(),
                time: now(),
            };
            match self.storage.db.remember_import(&record) {
                Ok(()) | Err(DbError::NameTaken) => {}
                Err(error) => return Err(self.storage.explain(&error)),
            }
            results.push((asset.name, outcome));
        }
        for (name, outcome) in &results {
            let (source, file) = (printable(&source.name), printable(name));
            let text = t!(
                "import-result",
                source = source,
                file = file,
                outcome = outcome
            );
            tracing::warn!("{text}");
        }
        // Only if there is nothing left to do, "unchanged" means "done".
        match etag.filter(|_| all) {
            Some(etag) => self.etags.insert(source.name.clone(), etag),
            None => self.etags.remove(&source.name),
        };
        Ok(results)
    }

    /// Fetches a file into the quarantine. An error is something passing, other
    /// results are final.
    fn take(
        &mut self,
        target: &Target,
        token: &nasdepot_db::Token,
        asset: &Asset,
        channel: Channel,
    ) -> Result<String, String> {
        if asset.size == 0 || asset.size > self.limits.max_spk_bytes {
            return Ok(t!("archive-too-large"));
        }
        if !asset.url.starts_with("https://") || asset.url.len() > 2048 {
            return Ok(t!("fetch-bad-url", url = printable(&asset.url)));
        }
        let waiting = self.storage.db.waiting();
        let waiting = waiting.map_err(|e| self.storage.explain(&e))?;
        let mine = waiting.iter().filter(|w| w.token == token.name).count();
        if mine >= self.uploads.max_waiting {
            return Err(t!("upload-too-many-waiting"));
        }
        if !self.storage.room(asset.size, &self.uploads)? {
            return Err(t!("upload-full"));
        }
        let mut upload = self.storage.begin_upload(asset.size)?;
        self.fetcher.get(target, &asset.url, &mut upload)?;
        if upload.missing() > 0 {
            return Err(t!("archive-truncated"));
        }
        if asset
            .sha256
            .as_ref()
            .is_some_and(|sum| *sum != upload.sha256())
        {
            return Err(t!("import-checksum"));
        }
        let allowed = |package: &str, known: bool| token::covers(token, package, known);
        let held =
            self.storage
                .finish_upload(upload, &self.limits, &token.name, channel, allowed)?;
        if let Held::New(held) | Held::Known(held) = &held {
            self.vouch(target, held);
        }
        Ok(match held {
            Held::New(_) | Held::Known(_) => t!("import-waiting"),
            Held::Exists(text) | Held::Refused(text) => text,
            Held::Forbidden => t!("import-forbidden"),
        })
    }
}

impl Importer {
    /// Asks GitHub for statements about a file that was taken over, if anybody here
    /// cares. Without them the package waits all the same.
    fn vouch(&mut self, target: &Target, held: &nasdepot_db::Waiting) {
        let cared = |identity: &nasdepot_db::Identity| {
            !identity.removed && identity.kind == crate::identity::GITHUB
        };
        match self.storage.db.identities() {
            Ok(all) if target.kind == "github" && all.iter().any(cared) => {}
            _ => return,
        }
        let url = format!(
            "{}/repos/{}/attestations/sha256:{}",
            target.base, target.repository, held.sha256
        );
        let done = self.fetcher.document(target, &url).and_then(|(text, _)| {
            let all: serde_json::Value =
                serde_json::from_str(&text).map_err(|_| t!("identity-unreadable"))?;
            let all = all
                .get("attestations")
                .and_then(|all| all.as_array().cloned());
            let all = all.unwrap_or_default();
            let bundles: Vec<String> = all
                .iter()
                .filter_map(|one| one.get("bundle"))
                .filter(|bundle| bundle.is_object())
                .map(ToString::to_string)
                .collect();
            let actor = crate::storage::actor_of(&held.token);
            self.storage.vouch(
                &held.package,
                &held.sha256,
                &bundles.join("\n"),
                Some(&actor),
            )
        });
        if let Err(error) = done {
            let package = printable(&held.package);
            tracing::info!(
                "{}",
                t!("import-unattested", package = package, error = error)
            );
        }
    }
}

/// The channel for a file, or nothing if it is not wanted.
fn wanted(source: &Source, asset: &Asset) -> Option<Channel> {
    let newest = usize::try_from(source.newest).unwrap_or(usize::MAX);
    let sound = asset.id.len() <= 200 && asset.name.len() <= 200;
    if !sound || asset.release >= newest || !matches(&source.pattern, &asset.name) {
        return None;
    }
    if asset.prerelease {
        Channel::from_name(&source.prereleases)
    } else {
        Some(Channel::Stable)
    }
}

/// Whether a name fits a pattern in which `*` stands for anything.
pub(crate) fn matches(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut rest) = name.strip_prefix(parts.next().unwrap_or_default()) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        let Some((_, after)) = rest.split_once(part) else {
            return false;
        };
        rest = after;
    }
    rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_are_simple_and_exact() {
        for (pattern, name, fits) in [
            ("*.spk", "a.spk", true),
            ("*.spk", ".spk", true),
            ("*.spk", "a.spk.asc", false),
            ("*", "anything", true),
            ("a.spk", "a.spk", true),
            ("a.spk", "a.spk2", false),
            ("demo-*-x86_64*.spk", "demo-1.0-x86_64-7.2.spk", true),
            ("demo-*-x86_64*.spk", "demo-1.0-armv8-7.2.spk", false),
            ("*a*a", "a", false),
            ("ab*ba", "aba", false),
            ("", "", true),
            ("", "a", false),
        ] {
            assert_eq!(matches(pattern, name), fits, "{pattern} {name}");
        }
    }

    #[test]
    fn only_what_was_asked_for_is_taken() {
        let source = Source {
            name: "demo".into(),
            kind: "github".into(),
            base: String::new(),
            repository: String::new(),
            pattern: "*.spk".into(),
            prereleases: "beta".into(),
            newest: 2,
            networks: Vec::new(),
            removed: false,
        };
        let asset = Asset {
            release: 1,
            tag: "v1".into(),
            prerelease: false,
            id: "1 5".into(),
            name: "a.spk".into(),
            url: String::new(),
            size: 5,
            sha256: None,
        };
        assert_eq!(wanted(&source, &asset), Some(Channel::Stable));
        let old = Asset {
            release: 2,
            ..asset.clone()
        };
        assert_eq!(wanted(&source, &old), None);
        let other = Asset {
            name: "a.txt".into(),
            ..asset.clone()
        };
        assert_eq!(wanted(&source, &other), None);
        let long = Asset {
            id: "x".repeat(201),
            ..asset.clone()
        };
        assert_eq!(wanted(&source, &long), None);
        let early = Asset {
            prerelease: true,
            ..asset
        };
        assert_eq!(wanted(&source, &early), Some(Channel::Beta));
        let skip = Source {
            prereleases: "skip".into(),
            ..source
        };
        assert_eq!(wanted(&skip, &early), None);
    }

    /// A process that a server has taken over can send anything. Whatever does
    /// not fit ends the conversation, because nobody knows any more what belongs
    /// to what.
    #[test]
    fn a_lying_fetcher_is_not_believed() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let data = crate::storage::prepare(&dir.path().join("data")).unwrap();
        let storage = Storage::open(&data).unwrap();
        let target = Target {
            kind: "github".into(),
            base: "https://api.example.com".into(),
            repository: "a/b".into(),
            token: None,
            authority: None,
            networks: Vec::new(),
        };
        let try_with = |replies: Vec<(Reply, usize)>, list: bool| {
            let (ours, mut theirs) = UnixStream::pair().unwrap();
            let child = Command::new("/bin/true").spawn().unwrap();
            let mut fetcher = Fetcher {
                stream: ours,
                child,
                lost: false,
            };
            let liar = std::thread::spawn(move || {
                for (reply, bytes) in replies {
                    let _ = send(&mut theirs, &reply);
                    let _ = theirs.write_all(&vec![0; bytes]);
                }
                // The end of what it says, while it still listens.
                let _ = theirs.shutdown(std::net::Shutdown::Write);
                while let Ok(Some(_)) = receive::<Order>(&mut theirs) {}
            });
            let result = if list {
                fetcher.list(&target, None).map(|_| ())
            } else {
                let mut upload = storage.begin_upload(10).unwrap();
                fetcher.get(&target, "https://example.com/a", &mut upload)
            };
            let lost = fetcher.lost;
            drop(fetcher);
            liar.join().unwrap();
            (result.is_ok(), lost)
        };
        let piece = |size: usize| (Reply::Piece(size), size);
        let fine = vec![piece(4), piece(6), (Reply::End, 0)];
        assert_eq!(try_with(fine, false), (true, false));
        let failed = || (Reply::Failed("x".into()), 0);
        assert_eq!(try_with(vec![piece(4), failed()], false), (false, false));
        assert_eq!(try_with(vec![failed()], true), (false, false));
        assert_eq!(try_with(vec![(Reply::Unchanged, 0)], true), (true, false));
        let asset = Asset {
            release: 0,
            tag: String::new(),
            prerelease: false,
            id: "1".into(),
            name: "a".into(),
            url: String::new(),
            size: 1,
            sha256: None,
        };
        let many = Reply::List {
            date: None,
            etag: None,
            assets: vec![asset; MAX_ASSETS + 1],
        };
        for (replies, list) in [
            (vec![piece(4), piece(7), (Reply::End, 0)], false),
            (vec![(Reply::Piece(PIECE + 1), 0)], false),
            (vec![(Reply::Unchanged, 0)], false),
            (vec![piece(3)], false),
            (vec![(Reply::Piece(4), 1)], false),
            (vec![(many, 0)], true),
            (vec![(Reply::End, 0)], true),
            (vec![piece(1)], true),
            (Vec::new(), true),
        ] {
            let shown = format!("{:?}", replies.first().map(|(reply, _)| reply));
            let shown: String = shown.chars().take(60).collect();
            assert_eq!(try_with(replies, list), (false, true), "{shown}");
        }
    }

    /// "Unchanged" must not be believed as long as something is left to do.
    #[test]
    fn a_list_counts_as_known_only_when_everything_is_done() {
        use std::sync::{Arc, Mutex};
        let dir = tempfile::tempdir().unwrap();
        let data = crate::storage::prepare(&dir.path().join("data")).unwrap();
        let mut storage = Storage::open(&data).unwrap();
        let secret = token::Secret::generate().unwrap();
        let wish = token::Wish {
            name: token_name("demo"),
            rights: vec![token::UPLOAD.into()],
            packages: vec!["demo".into()],
            days: 1,
            ..token::Wish::default()
        };
        let source = Source {
            name: "demo".into(),
            kind: "github".into(),
            base: "https://api.example.com".into(),
            repository: "a/b".into(),
            pattern: "*.spk".into(),
            prereleases: "skip".into(),
            newest: 1,
            networks: Vec::new(),
            removed: false,
        };
        let draft = Storage::draft("source-add", String::new(), String::new());
        let token = wish.grant(&secret).unwrap();
        storage.db.add_source(&source, &token, &draft).unwrap();
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let asked: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
        let log = Arc::clone(&asked);
        let peer = std::thread::spawn(move || {
            while let Ok(Some(order)) = receive::<Order>(&mut theirs) {
                let reply = match order {
                    Order::List { etag, .. } => {
                        log.lock().unwrap().push(etag);
                        let asset = Asset {
                            release: 0,
                            tag: "v1".into(),
                            prerelease: false,
                            id: "1 1".into(),
                            name: "a.spk".into(),
                            url: "https://example.com/a.spk".into(),
                            size: 1,
                            sha256: None,
                        };
                        Reply::List {
                            date: None,
                            etag: Some("x".into()),
                            assets: vec![asset],
                        }
                    }
                    // The first time it fails.
                    _ if log.lock().unwrap().len() == 1 => Reply::Failed("later".into()),
                    _ => {
                        send(&mut theirs, &Reply::Piece(1)).unwrap();
                        std::io::Write::write_all(&mut theirs, b"x").unwrap();
                        Reply::End
                    }
                };
                send(&mut theirs, &reply).unwrap();
            }
        });
        let fetcher = Fetcher {
            stream: ours,
            child: Command::new("/bin/true").spawn().unwrap(),
            lost: false,
        };
        let limits = LimitsConfig::default();
        let uploads = UploadsConfig {
            min_free_bytes: 0,
            ..UploadsConfig::default()
        };
        let mut importer = Importer::new(storage, limits, uploads, fetcher);
        assert_eq!(importer.check(&source).unwrap()[0].1, "later");
        assert_eq!(importer.storage.db.imported("demo").unwrap(), []);
        // Nonsense is refused for good, and then everything is done.
        assert_eq!(importer.check(&source).unwrap().len(), 1);
        assert_eq!(importer.storage.db.imported("demo").unwrap().len(), 1);
        assert_eq!(importer.check(&source).unwrap(), []);
        drop(importer);
        peer.join().unwrap();
        assert_eq!(*asked.lock().unwrap(), [None, None, Some("x".to_owned())]);
    }
}
