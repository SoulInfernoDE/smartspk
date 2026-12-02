//! The commands that work with the data folder.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::ArgMatches;
use smartspk::config::{Config, explain};
use smartspk::storage::{self, Added, Storage, Terms};
use smartspk::token::{self, Secret, Wish};
use smartspk::{backup, sandbox, t};
use smartspk_db::Channel;
use spk_format::{printable, printable_path};

use crate::{absolute, load_config, print, take_data};

/// The data folder of a command that needs one. `more` are folders it reads
/// besides, `also` folders it writes to.
fn open_storage(
    args: &ArgMatches,
    create: bool,
    read: &[PathBuf],
    write: &[PathBuf],
) -> Result<(Storage, Config), String> {
    let mut config = load_config(args)?.unwrap_or_default();
    take_data(args, &mut config);
    let Some(data) = config.data.clone() else {
        return Err(t!("data-missing"));
    };
    let data = if create {
        storage::prepare(&data)?
    } else {
        let data = std::fs::canonicalize(&data).map_err(|error| explain(&data, &error))?;
        if smartspk::database::mark(&data)?.is_none() {
            let database = data.join(smartspk_db::FILE);
            std::fs::symlink_metadata(&database).map_err(|error| explain(&database, &error))?;
        }
        storage::prepare(&data)?
    };
    config.database.check_for_use()?;
    let opener = smartspk::database::Opener::start(&config.database)?;
    let mut writable = write.to_vec();
    writable.push(data.clone());
    sandbox::enter_keeper(read, &writable);
    Ok((Storage::open_with(&data, &opener)?, config))
}

pub(crate) fn add(args: &ArgMatches) -> Result<ExitCode, String> {
    let files: Vec<PathBuf> = args
        .get_many::<PathBuf>("files")
        .into_iter()
        .flatten()
        .map(|path| absolute(path))
        .collect::<Result<_, _>>()?;
    let (mut storage, config) = open_storage(args, true, &files, &[])?;
    let mut failed = false;
    for path in &files {
        let file = printable_path(path);
        let terms = Terms {
            channel: channel(args).unwrap_or_default(),
            ..Terms::new()
        };
        let added = storage.add_as(path, &config.limits, &terms)?;
        let (sign, text) = match &added {
            Added::New(package) => {
                let spk = &package.spk;
                let (name, version) = (printable(spk.package()), printable(spk.version()));
                let arch = printable(&spk.archs().join(" "));
                (
                    '✓',
                    t!("add-done", package = name, version = version, arch = arch),
                )
            }
            Added::Known(_) => ('✓', t!("add-known")),
            Added::Refused(reason) => {
                failed = true;
                ('✗', t!("add-refused", reason = reason))
            }
        };
        print(|out| writeln!(out, "{sign} {file}: {text}"))?;
    }
    Ok(ExitCode::from(u8::from(failed)))
}

/// The channel on the command line.
fn channel(args: &ArgMatches) -> Option<Channel> {
    let name = args.get_one::<String>("channel")?;
    Channel::from_name(name)
}

fn wants_json(args: &ArgMatches) -> bool {
    args.get_one::<String>("format").map(String::as_str) == Some("json")
}

pub(crate) fn list(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let releases = storage.db.releases().map_err(|e| storage.explain(&e))?;
    let json = wants_json(args);
    print(|out| {
        for release in &releases {
            if json {
                let line = serde_json::json!({
                    "package": release.package,
                    "version": release.version,
                    "archs": release.archs,
                    "sha256": release.sha256,
                    "size": release.size,
                    "withdrawn": release.withdrawn,
                    "reason": release.reason,
                    "channel": release.channel.name(),
                    "origin": release.origin,
                    "added": release.added,
                });
                writeln!(out, "{line}")?;
            } else {
                let (sign, note) = if release.withdrawn {
                    let reason = printable(&release.reason);
                    ('–', format!("  {} {reason}", t!("list-withdrawn")))
                } else {
                    let channel = match release.channel {
                        Channel::Stable => String::new(),
                        other => format!("  {}", other.name()),
                    };
                    ('✓', channel)
                };
                writeln!(
                    out,
                    "{sign} {} {} ({})  {}{note}",
                    printable(&release.package),
                    printable(&release.version),
                    printable(&release.archs.join(" ")),
                    backup::readable_time(release.added)
                )?;
            }
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn withdraw(args: &ArgMatches, withdrawn: bool) -> Result<ExitCode, String> {
    let get = |name: &str| args.get_one::<String>(name).map(String::as_str);
    let (package, version) = (
        get("package").unwrap_or_default(),
        get("version").unwrap_or_default(),
    );
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let found = storage.find(package, version, get("arch"))?;
    if found.is_empty() {
        return Err(t!("db-missing"));
    }
    for release in &found {
        let message = if release.withdrawn == withdrawn {
            "yank-unchanged"
        } else {
            let reason = if withdrawn { get("reason") } else { None };
            storage.set_withdrawn(release, withdrawn, reason.unwrap_or_default(), None)?;
            if withdrawn {
                "yank-done"
            } else {
                "unyank-done"
            }
        };
        let text = t!(
            message,
            package = printable(&release.package),
            version = printable(&release.version),
            arch = printable(&release.archs.join(" "))
        );
        print(|out| writeln!(out, "{text}"))?;
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn audit(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let events = storage.events()?;
    let json = wants_json(args);
    print(|out| {
        for event in &events {
            let draft = &event.draft;
            if json {
                let line = serde_json::json!({
                    "seq": event.seq,
                    "time": draft.time,
                    "actor": draft.actor,
                    "action": draft.action,
                    "subject": draft.subject,
                    "detail": draft.detail,
                    "hash": event.hash,
                });
                writeln!(out, "{line}")?;
            } else {
                writeln!(
                    out,
                    "{} {} {} {} {}",
                    event.seq,
                    backup::readable_time(draft.time),
                    printable(&draft.actor),
                    printable(&draft.action),
                    printable(&draft.subject)
                )?;
            }
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn verify(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let problems = storage.verify()?;
    print(|out| {
        for problem in &problems {
            let sign = if problem.serious() { '✗' } else { '!' };
            writeln!(out, "{sign} {}", problem.describe())?;
        }
        Ok(())
    })?;
    let failed = problems.iter().any(storage::Problem::serious);
    if !failed {
        print(|out| writeln!(out, "✓ {}", t!("verify-good")))?;
    }
    Ok(ExitCode::from(u8::from(failed)))
}

pub(crate) fn make_backup(args: &ArgMatches) -> Result<ExitCode, String> {
    let target = args
        .get_one::<PathBuf>("target")
        .cloned()
        .unwrap_or_default();
    std::fs::create_dir_all(&target).map_err(|error| explain(&target, &error))?;
    let target = absolute(&target)?;
    let (mut storage, _) = open_storage(args, false, &[], std::slice::from_ref(&target))?;
    let written = backup::backup(&mut storage, &target, args.get_flag("full"))?;
    let text = t!(
        "backup-done",
        path = printable_path(&written.file),
        count = written.releases,
        new = written.new
    );
    print(|out| writeln!(out, "✓ {text}"))?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn restore(args: &ArgMatches) -> Result<ExitCode, String> {
    let source = args
        .get_one::<PathBuf>("source")
        .cloned()
        .unwrap_or_default();
    let source = absolute(&source)?;
    let (folder, file) = if source.is_dir() {
        let file = backup::newest(&source)?;
        (source, file)
    } else {
        let folder = source.parent().unwrap_or(&source).to_owned();
        (folder, source)
    };
    let (mut storage, config) = open_storage(args, true, std::slice::from_ref(&folder), &[])?;
    let (restored, failed) = backup::restore(&mut storage, &file, &config.limits)?;
    print(|out| {
        for text in &failed {
            writeln!(out, "✗ {text}")?;
        }
        writeln!(out, "✓ {}", t!("restore-done", count = restored))
    })?;
    Ok(ExitCode::from(u8::from(!failed.is_empty())))
}

pub(crate) fn waiting(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let all = storage.db.waiting().map_err(|e| storage.explain(&e))?;
    let json = wants_json(args);
    print(|out| {
        for held in &all {
            let file = storage.waiting_path(&held.sha256);
            if json {
                let line = serde_json::json!({
                    "package": held.package,
                    "version": held.version,
                    "archs": held.archs,
                    "sha256": held.sha256,
                    "size": held.size,
                    "uploaded": held.uploaded,
                    "token": held.token,
                    "channel": held.channel.name(),
                    "file": file.to_string_lossy(),
                });
                writeln!(out, "{line}")?;
            } else {
                writeln!(
                    out,
                    "? {} {} ({})  {}  {}\n  {}",
                    printable(&held.package),
                    printable(&held.version),
                    printable(&held.archs.join(" ")),
                    backup::readable_time(held.uploaded),
                    t!("waiting-token", token = printable(&held.token)),
                    printable_path(&file)
                )?;
            }
        }
        if all.is_empty() && !json {
            writeln!(out, "{}", t!("waiting-none"))?;
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

/// Releases or rejects what is waiting.
pub(crate) fn decide(args: &ArgMatches, approve: bool) -> Result<ExitCode, String> {
    let get = |name: &str| args.get_one::<String>(name).map(String::as_str);
    let package = get("package").unwrap_or_default();
    let version = get("version").unwrap_or_default();
    let pinned = if approve { get("sha256") } else { None };
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let all = storage.db.waiting().map_err(|e| storage.explain(&e))?;
    let found: Vec<_> = all
        .into_iter()
        .filter(|held| held.package == package && held.version == version)
        .filter(|held| get("arch").is_none_or(|arch| held.archs.iter().any(|a| a == arch)))
        .filter(|held| pinned.is_none_or(|sha256| held.sha256 == sha256))
        .collect();
    if found.is_empty() {
        return Err(t!("waiting-missing"));
    }
    for held in &found {
        let message = if approve {
            storage.approve(held, channel(args).unwrap_or(held.channel), None)?;
            "approve-done"
        } else {
            storage.discard(held, "reject", None)?;
            "reject-done"
        };
        let text = t!(
            message,
            package = printable(&held.package),
            version = printable(&held.version),
            arch = printable(&held.archs.join(" "))
        );
        print(|out| writeln!(out, "✓ {text}"))?;
    }
    Ok(ExitCode::SUCCESS)
}

fn texts(args: &ArgMatches, name: &str) -> Vec<String> {
    let given = args.get_many::<String>(name).into_iter().flatten();
    given.cloned().collect()
}

pub(crate) fn create_token(args: &ArgMatches) -> Result<ExitCode, String> {
    let name = args.get_one::<String>("name").cloned().unwrap_or_default();
    let wish = Wish {
        name: name.clone(),
        rights: texts(args, "rights"),
        packages: texts(args, "packages"),
        networks: texts(args, "networks"),
        days: args.get_one::<u32>("days").copied().unwrap_or_default(),
        reserved: args.get_flag("reserved"),
    };
    for prefix in [token::SOURCE, token::IDENTITY] {
        if name.starts_with(prefix) {
            return Err(t!("token-source-name", prefix = prefix));
        }
    }
    let secret = Secret::generate()?;
    let token = wish.grant(&secret)?;
    let (mut storage, _) = open_storage(args, true, &[], &[])?;
    let detail = format!(
        "{} for {}",
        token.rights.join(" "),
        token.packages.join(" ")
    );
    let draft = Storage::draft("token-create", name, detail);
    let added = storage.db.add_token(&token, &draft);
    added.map_err(|e| storage.explain(&e))?;
    let until = backup::readable_time(token.expires);
    // The note goes elsewhere, so that the token can be piped into a file.
    let note = t!("token-created", until = until);
    let _ = writeln!(std::io::stderr(), "{note}");
    print(|out| writeln!(out, "{}", secret.reveal()))?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn list_tokens(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let all = storage.db.tokens().map_err(|e| storage.explain(&e))?;
    let json = wants_json(args);
    print(|out| {
        for token in &all {
            if json {
                let line = serde_json::json!({
                    "name": token.name,
                    "rights": token.rights,
                    "packages": token.packages,
                    "networks": token.networks,
                    "created": token.created,
                    "expires": token.expires,
                    "revoked": token.revoked,
                });
                writeln!(out, "{line}")?;
                continue;
            }
            let (sign, note) = if token.revoked {
                ('–', t!("token-revoked"))
            } else if storage::now() >= token.expires {
                ('–', t!("token-expired"))
            } else {
                let until = backup::readable_time(token.expires);
                ('✓', t!("token-until", until = until))
            };
            writeln!(
                out,
                "{sign} {}: {} ({}) {} {note}",
                printable(&token.name),
                printable(&token.rights.join(" ")),
                printable(&token.packages.join(" ")),
                printable(&token.networks.join(" "))
            )?;
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn revoke_token(args: &ArgMatches) -> Result<ExitCode, String> {
    let name = args.get_one::<String>("name").cloned().unwrap_or_default();
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let draft = Storage::draft("token-revoke", name.clone(), String::new());
    match storage.db.revoke_token(&name, &draft) {
        Err(smartspk_db::DbError::Missing) => return Err(t!("token-missing")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    let text = t!("token-revoke-done", name = printable(&name));
    print(|out| writeln!(out, "✓ {text}"))?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn move_release(args: &ArgMatches) -> Result<ExitCode, String> {
    let get = |name: &str| args.get_one::<String>(name).map(String::as_str);
    let package = get("package").unwrap_or_default();
    let version = get("version").unwrap_or_default();
    let channel = channel(args).unwrap_or_default();
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let found = storage.find(package, version, get("arch"))?;
    if found.is_empty() {
        return Err(t!("db-missing"));
    }
    for release in &found {
        if release.channel != channel {
            storage.set_channel(release, channel, None)?;
        }
        let text = t!(
            "move-done",
            package = printable(&release.package),
            version = printable(&release.version),
            arch = printable(&release.archs.join(" ")),
            channel = channel.name()
        );
        print(|out| writeln!(out, "✓ {text}"))?;
    }
    Ok(ExitCode::SUCCESS)
}

fn text(args: &ArgMatches, name: &str) -> String {
    args.get_one::<String>(name).cloned().unwrap_or_default()
}

pub(crate) fn create_feed(args: &ArgMatches) -> Result<ExitCode, String> {
    let name = text(args, "feed");
    if !token::plain(&name) {
        return Err(t!("feed-bad-name"));
    }
    let (mut storage, _) = open_storage(args, true, &[], &[])?;
    let draft = Storage::draft("feed-create", name.clone(), String::new());
    match storage.db.add_feed(&name, &draft) {
        Err(smartspk_db::DbError::NameTaken) => return Err(t!("feed-exists")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    storage.announce()?;
    print(|out| writeln!(out, "✓ {}", t!("feed-created", feed = printable(&name))))?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn list_feeds(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let feeds = storage.db.feeds().map_err(|e| storage.explain(&e))?;
    let keys = storage.db.keys().map_err(|e| storage.explain(&e))?;
    let json = wants_json(args);
    print(|out| {
        for feed in &feeds {
            let keys = keys.iter().filter(|key| key.feed == feed.name);
            if json {
                let keys: Vec<_> = keys
                    .map(|key| {
                        serde_json::json!({
                            "name": key.name,
                            "networks": key.networks,
                            "created": key.created,
                            "expires": key.expires,
                            "revoked": key.revoked,
                        })
                    })
                    .collect();
                let line = serde_json::json!({
                    "feed": feed.name,
                    "packages": feed.packages,
                    "keys": keys,
                });
                writeln!(out, "{line}")?;
                continue;
            }
            let packages = printable(&feed.packages.join(" "));
            writeln!(out, "{}: {packages}", printable(&feed.name))?;
            for key in keys {
                let (sign, note) = match key.expires {
                    _ if key.revoked => ('–', t!("token-revoked")),
                    Some(end) if storage::now() >= end => ('–', t!("token-expired")),
                    Some(end) => {
                        let until = backup::readable_time(end);
                        ('✓', t!("token-until", until = until))
                    }
                    None => ('✓', t!("feed-key-forever")),
                };
                let networks = printable(&key.networks.join(" "));
                writeln!(out, "  {sign} {} {networks} {note}", printable(&key.name))?;
            }
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn change_feed(args: &ArgMatches, add: bool) -> Result<ExitCode, String> {
    let name = text(args, "feed");
    let packages = texts(args, "packages");
    if let Some(bad) = packages.iter().find(|package| !token::plain(package)) {
        return Err(t!("token-bad-package", package = printable(bad)));
    }
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let feeds = storage.db.feeds().map_err(|e| storage.explain(&e))?;
    if !add && !args.get_flag("publish") {
        // Whoever is in no private feed any more is visible to everybody.
        let others = feeds.iter().filter(|feed| feed.name != name);
        let kept: Vec<_> = others.flat_map(|feed| &feed.packages).collect();
        if let Some(open) = packages.iter().find(|package| !kept.contains(package)) {
            return Err(t!("feed-would-publish", package = printable(open)));
        }
    }
    let (action, none): (_, &[String]) = ("feed-change", &[]);
    let sign = if add { '+' } else { '-' };
    let detail = format!("{sign} {}", packages.join(" "));
    let draft = Storage::draft(action, name.clone(), detail);
    let (added, removed) = if add {
        (packages.as_slice(), none)
    } else {
        (none, packages.as_slice())
    };
    match storage.db.change_feed(&name, added, removed, &draft) {
        Err(smartspk_db::DbError::Missing) => return Err(t!("feed-missing")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    storage.announce()?;
    print(|out| writeln!(out, "✓ {}", t!("feed-changed", feed = printable(&name))))?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn create_key(args: &ArgMatches) -> Result<ExitCode, String> {
    let (feed, name) = (text(args, "feed"), text(args, "key"));
    let days = args.get_one::<u32>("days").copied();
    let secret = Secret::generate_key()?;
    let key = token::key(&secret, &feed, &name, &texts(args, "from"), days)?;
    let (mut storage, config) = open_storage(args, false, &[], &[])?;
    let feeds = storage.db.feeds().map_err(|e| storage.explain(&e))?;
    if !feeds.iter().any(|known| known.name == feed) {
        return Err(t!("feed-missing"));
    }
    let draft = Storage::draft("key-create", format!("{feed} {name}"), String::new());
    match storage.db.add_key(&key, &draft) {
        Err(smartspk_db::DbError::NameTaken) => return Err(t!("feed-key-taken")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    storage.announce()?;
    let _ = writeln!(std::io::stderr(), "{}", t!("feed-key-created"));
    let base = config.base_url().unwrap_or_default().to_owned();
    print(|out| writeln!(out, "{base}/f/{}/", secret.reveal()))?;
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn revoke_key(args: &ArgMatches) -> Result<ExitCode, String> {
    let (feed, name) = (text(args, "feed"), text(args, "key"));
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let draft = Storage::draft("key-revoke", format!("{feed} {name}"), String::new());
    match storage.db.revoke_key(&feed, &name, &draft) {
        Err(smartspk_db::DbError::Missing) => return Err(t!("feed-key-missing")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    storage.announce()?;
    let text = t!("feed-key-revoked", name = printable(&name));
    print(|out| writeln!(out, "✓ {text}"))?;
    Ok(ExitCode::SUCCESS)
}

/// What an option names, as text.
fn read_option(args: &ArgMatches, name: &str) -> Result<Option<String>, String> {
    let path = args.get_one::<PathBuf>(name);
    path.map(|path| smartspk::config::read_text(path))
        .transpose()
}

#[cfg(unix)]
pub(crate) fn add_source(args: &ArgMatches) -> Result<ExitCode, String> {
    let name = text(args, "name");
    let kind = text(args, "kind");
    let repository = text(args, "repository");
    let parts: Vec<&str> = repository.split('/').collect();
    let dots = |part: &&str| part.chars().all(|c| c == '.');
    if parts.len() != 2 || parts.iter().any(|part| !token::plain(part) || dots(part)) {
        return Err(t!("source-bad-repository"));
    }
    let given = args
        .get_one::<String>("url")
        .map(|url| url.trim_end_matches('/'));
    let base = match (kind.as_str(), given) {
        ("github", None) => "https://api.github.com".to_owned(),
        // GitHub on a server of one's own has its API below the address.
        ("github", Some(url)) => format!("{url}/api/v3"),
        (_, Some(url)) => format!("{url}/api/v1"),
        (_, None) => return Err(t!("source-no-url")),
    };
    if !base.starts_with("https://") || !smartspk::config::valid_url(&base) {
        return Err(t!("source-bad-url"));
    }
    let wish = Wish {
        name: smartspk::import::token_name(&name),
        rights: vec![token::UPLOAD.to_owned()],
        packages: texts(args, "packages"),
        networks: Vec::new(),
        days: token::MAX_DAYS,
        reserved: args.get_flag("reserved"),
    };
    // Nobody ever learns this one: it only says what the source may bring.
    let mut token = wish.grant(&Secret::generate()?)?;
    token.expires = i64::MAX;
    let source = smartspk_db::Source {
        name: name.clone(),
        kind,
        base,
        repository,
        pattern: text(args, "files"),
        prereleases: text(args, "prereleases"),
        newest: args.get_one::<u32>("newest").copied().unwrap_or(1),
        networks: token::networks(&texts(args, "networks"))?,
        removed: false,
    };
    let secret = read_option(args, "token-file")?;
    let authority = read_option(args, "ca-file")?;
    if let Some(authority) = &authority {
        smartspk::fetch::check_authority(authority)?;
    }
    let (mut storage, config) = open_storage(args, true, &[], &[])?;
    let detail = format!("{} {}", source.base, source.repository);
    let draft = Storage::draft("source-add", name.clone(), detail);
    let known = storage.db.sources().map_err(|e| storage.explain(&e))?;
    if known.iter().any(|source| source.name == name) {
        return Err(t!("source-exists"));
    }
    // Left over from an attempt that was interrupted.
    storage.forget_secrets(&name);
    let hook = Secret::generate()?;
    storage.keep_secret(&name, "hook", hook.reveal())?;
    if let Some(secret) = secret {
        storage.keep_secret(&name, "token", secret.trim())?;
    }
    if let Some(authority) = authority {
        storage.keep_secret(&name, "ca", &authority)?;
    }
    match storage.db.add_source(&source, &token, &draft) {
        Err(smartspk_db::DbError::NameTaken) => return Err(t!("source-exists")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    let base = config.base_url().unwrap_or_default();
    let address = format!("{base}/api/hooks/{name}");
    let _ = writeln!(
        std::io::stderr(),
        "{}",
        t!("source-added", address = address)
    );
    print(|out| writeln!(out, "{}", hook.reveal()))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
fn find_source(storage: &mut Storage, name: &str) -> Result<smartspk_db::Source, String> {
    let all = storage.db.sources().map_err(|e| storage.explain(&e))?;
    let found = all.into_iter().find(|source| source.name == name);
    found.ok_or_else(|| t!("source-missing"))
}

#[cfg(unix)]
pub(crate) fn list_sources(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let sources = storage.db.sources().map_err(|e| storage.explain(&e))?;
    let json = wants_json(args);
    print(|out| {
        for source in &sources {
            if json {
                let line = serde_json::json!({
                    "name": source.name,
                    "kind": source.kind,
                    "base": source.base,
                    "repository": source.repository,
                    "files": source.pattern,
                    "prereleases": source.prereleases,
                    "newest": source.newest,
                    "networks": source.networks,
                    "removed": source.removed,
                });
                writeln!(out, "{line}")?;
                continue;
            }
            let (sign, note) = if source.removed {
                ('–', t!("source-removed-note"))
            } else {
                ('✓', String::new())
            };
            let (base, repository) = (printable(&source.base), printable(&source.repository));
            writeln!(
                out,
                "{sign} {}: {base} {repository} {note}",
                printable(&source.name)
            )?;
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
pub(crate) fn show_source(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let source = find_source(&mut storage, &text(args, "name"))?;
    let all = storage.db.imported(&source.name);
    let all = all.map_err(|e| storage.explain(&e))?;
    let json = wants_json(args);
    print(|out| {
        for one in &all {
            if json {
                let line = serde_json::json!({
                    "asset": one.asset,
                    "name": one.name,
                    "outcome": one.outcome,
                    "time": one.time,
                });
                writeln!(out, "{line}")?;
            } else {
                let time = backup::readable_time(one.time);
                writeln!(
                    out,
                    "{time} {}: {}",
                    printable(&one.name),
                    printable(&one.outcome)
                )?;
            }
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

/// Asks sources now, in this process.
#[cfg(unix)]
pub(crate) fn check_sources(args: &ArgMatches) -> Result<ExitCode, String> {
    use smartspk::import::{Fetcher, Importer};
    // Before the sandbox, which takes the network away.
    let fetcher = Fetcher::start()?;
    let (mut storage, config) = open_storage(args, false, &[], &[])?;
    let sources = match args.get_one::<String>("name") {
        Some(name) => vec![find_source(&mut storage, name)?],
        None => storage.db.sources().map_err(|e| storage.explain(&e))?,
    };
    let mut importer = Importer::new(storage, config.limits, config.uploads, fetcher);
    let mut failed = false;
    for source in sources.iter().filter(|source| !source.removed) {
        let name = printable(&source.name);
        match importer.check(source) {
            Ok(results) if results.is_empty() => {
                print(|out| writeln!(out, "✓ {name}: {}", t!("source-nothing-new")))?;
            }
            Ok(results) => print(|out| {
                for (file, outcome) in &results {
                    writeln!(out, "{name}: {}: {outcome}", printable(file))?;
                }
                Ok(())
            })?,
            Err(error) => {
                failed = true;
                print(|out| writeln!(out, "✗ {name}: {error}"))?;
            }
        }
    }
    Ok(ExitCode::from(u8::from(failed)))
}

#[cfg(unix)]
pub(crate) fn forget_source(args: &ArgMatches) -> Result<ExitCode, String> {
    let name = text(args, "name");
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let source = find_source(&mut storage, &name)?;
    let draft = Storage::draft("source-forget", name, String::new());
    let done = storage.db.forget_imports(&source.name, &draft);
    done.map_err(|e| storage.explain(&e))?;
    print(|out| writeln!(out, "✓ {}", t!("source-forgotten")))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
pub(crate) fn remove_source(args: &ArgMatches) -> Result<ExitCode, String> {
    let name = text(args, "name");
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let token = smartspk::import::token_name(&name);
    let draft = Storage::draft("source-remove", name.clone(), String::new());
    match storage.db.remove_source(&name, &token, &draft) {
        Err(smartspk_db::DbError::Missing) => return Err(t!("source-missing")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    storage.forget_secrets(&name);
    print(|out| writeln!(out, "✓ {}", t!("source-removed")))?;
    Ok(ExitCode::SUCCESS)
}

/// How often packages were downloaded.
pub(crate) fn stats(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let days = args.get_one::<u32>("days").copied().unwrap_or_default();
    let since = smartspk::statistics::today().saturating_sub(i64::from(days));
    let all = storage
        .db
        .downloads(since)
        .map_err(|e| storage.explain(&e))?;
    let only = args.get_one::<String>("package");
    let all = all
        .iter()
        .filter(|one| only.is_none_or(|name| *name == one.package));
    let json = wants_json(args);
    let mut sums: std::collections::BTreeMap<(String, String), [u64; 3]> =
        std::collections::BTreeMap::new();
    print(|out| {
        for one in all {
            if json {
                let time = one.day.saturating_mul(token::DAY);
                let date = backup::readable_time(time);
                let line = serde_json::json!({
                    "date": date.split(' ').next(),
                    "package": one.package,
                    "version": one.version,
                    "platform": one.platform,
                    "dsm": one.dsm,
                    "kind": one.kind,
                    "count": one.count,
                });
                writeln!(out, "{line}")?;
                continue;
            }
            let key = (one.package.clone(), one.version.clone());
            let [install, upgrade, other] = sums.entry(key).or_default();
            let sum = match one.kind.as_str() {
                "install" => install,
                "upgrade" => upgrade,
                _ => other,
            };
            *sum = sum.saturating_add(one.count);
        }
        for ((package, version), [install, upgrade, other]) in &sums {
            let text = t!(
                "stats-line",
                install = install,
                upgrade = upgrade,
                other = other
            );
            writeln!(out, "{} {}: {text}", printable(package), printable(version))?;
        }
        if sums.is_empty() && !json {
            writeln!(out, "{}", t!("stats-none"))?;
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
pub(crate) fn add_identity(args: &ArgMatches) -> Result<ExitCode, String> {
    use smartspk::identity;
    let name = text(args, "name");
    let kind = text(args, "kind");
    let repository = text(args, "repository");
    let parts: Vec<&str> = repository.split('/').collect();
    if parts.len() != 2 || parts.iter().any(|part| !token::plain(part)) {
        return Err(t!("source-bad-repository"));
    }
    let given = args
        .get_one::<String>("url")
        .map(|url| url.trim_end_matches('/'));
    let issuer = match (kind.as_str(), given) {
        (identity::GITHUB, None) => identity::GITHUB_ISSUER.to_owned(),
        (identity::GITHUB, Some(url)) => format!("{url}/_services/token"),
        (_, Some(url)) => format!("{url}/api/actions"),
        (_, None) => return Err(t!("source-no-url")),
    };
    if !issuer.starts_with("https://") || !smartspk::config::valid_url(&issuer) {
        return Err(t!("source-bad-url"));
    }
    let one = smartspk_db::Identity {
        name: name.clone(),
        kind,
        issuer,
        repository,
        repository_id: text(args, "repository-id"),
        owner_id: text(args, "owner-id"),
        workflow: text(args, "workflow"),
        reference: text(args, "ref"),
        environment: text(args, "environment"),
        self_hosted: args.get_flag("self-hosted"),
        public: args.get_flag("public"),
        networks: token::networks(&texts(args, "networks"))?,
        removed: false,
    };
    identity::check(&one)?;
    let wish = Wish {
        name: identity::token_name(&name),
        rights: vec![token::UPLOAD.to_owned()],
        packages: texts(args, "packages"),
        networks: texts(args, "from"),
        days: token::MAX_DAYS,
        reserved: args.get_flag("reserved"),
    };
    // Nobody ever learns this one: it only says what the workflow may bring.
    let mut token = wish.grant(&Secret::generate()?)?;
    token.expires = i64::MAX;
    let authority = read_option(args, "ca-file")?;
    if let Some(authority) = &authority {
        smartspk::fetch::check_authority(authority)?;
    }
    let (mut storage, _) = open_storage(args, true, &[], &[])?;
    let known = storage.db.identities().map_err(|e| storage.explain(&e))?;
    if known.iter().any(|known| known.name == name) {
        return Err(t!("identity-exists"));
    }
    // Two for the same run: nobody could tell which of them counts.
    let same = |known: &&smartspk_db::Identity| {
        !known.removed
            && known.issuer == one.issuer
            && known.repository_id == one.repository_id
            && known.workflow == one.workflow
    };
    if let Some(known) = known.iter().find(same) {
        return Err(t!("identity-same", name = printable(&known.name)));
    }
    let secrets = smartspk::keyring::secret_name(&name);
    storage.forget_secrets(&secrets);
    if let Some(authority) = authority {
        storage.keep_secret(&secrets, "ca", &authority)?;
    }
    let detail = format!(
        "{} {} {} {} {}",
        one.issuer, one.repository_id, one.owner_id, one.workflow, one.reference
    );
    let draft = Storage::draft("identity-add", name, detail);
    match storage.db.add_identity(&one, &token, &draft) {
        Err(smartspk_db::DbError::NameTaken) => return Err(t!("identity-exists")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    print(|out| writeln!(out, "✓ {}", t!("identity-added")))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
pub(crate) fn list_identities(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let all = storage.db.identities().map_err(|e| storage.explain(&e))?;
    let json = wants_json(args);
    print(|out| {
        for one in &all {
            if json {
                let line = serde_json::json!({
                    "name": one.name,
                    "kind": one.kind,
                    "issuer": one.issuer,
                    "repository": one.repository,
                    "repository_id": one.repository_id,
                    "owner_id": one.owner_id,
                    "workflow": one.workflow,
                    "ref": one.reference,
                    "environment": one.environment,
                    "self_hosted": one.self_hosted,
                    "public": one.public,
                    "networks": one.networks,
                    "removed": one.removed,
                });
                writeln!(out, "{line}")?;
                continue;
            }
            let (sign, note) = if one.removed {
                ('–', t!("identity-removed-note"))
            } else {
                ('✓', String::new())
            };
            writeln!(
                out,
                "{sign} {}: {} ({}) {} {} {} {note}",
                printable(&one.name),
                printable(&one.repository),
                printable(&one.repository_id),
                printable(&one.workflow),
                printable(&one.reference),
                printable(&one.environment)
            )?;
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
pub(crate) fn remove_identity(args: &ArgMatches) -> Result<ExitCode, String> {
    let name = text(args, "name");
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let token = smartspk::identity::token_name(&name);
    let draft = Storage::draft("identity-remove", name.clone(), String::new());
    match storage.db.remove_identity(&name, &token, &draft) {
        Err(smartspk_db::DbError::Missing) => return Err(t!("identity-missing")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    storage.forget_secrets(&smartspk::keyring::secret_name(&name));
    storage.announce()?;
    let demands = storage.db.demands().map_err(|e| storage.explain(&e))?;
    print(|out| {
        writeln!(out, "✓ {}", t!("identity-removed"))?;
        for (package, _) in demands.iter().filter(|(_, by)| *by == name) {
            writeln!(
                out,
                "! {}",
                t!("identity-demanded", package = printable(package))
            )?;
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

/// Keeps a statement about a file, whether it is waiting or about to be added.
#[cfg(unix)]
pub(crate) fn attest(args: &ArgMatches) -> Result<ExitCode, String> {
    let path = |name: &str| {
        let path = args.get_one::<PathBuf>(name).cloned().unwrap_or_default();
        absolute(&path)
    };
    let (file, statement) = (path("file")?, path("statement")?);
    let read = [file.clone(), statement.clone()];
    let (mut storage, config) = open_storage(args, true, &read, &[])?;
    let package = match storage.examine(&file, &config.limits)? {
        Ok(package) => package,
        Err(reason) => return Err(t!("add-refused", reason = reason)),
    };
    let text = smartspk::config::read_text(&statement)?;
    let spk = &package.spk;
    let found = storage.vouch(spk.package(), &spk.sha256, &text, None)?;
    storage.announce()?;
    let text = t!("attest-done", names = printable(&found.join(", ")));
    print(|out| writeln!(out, "✓ {}: {text}", printable_path(&file)))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
pub(crate) fn list_attestations(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let all = storage.db.attestations(None);
    let all = all.map_err(|e| storage.explain(&e))?;
    let demands = storage.db.demands().map_err(|e| storage.explain(&e))?;
    let json = wants_json(args);
    print(|out| {
        for (package, identity) in &demands {
            if json {
                let line = serde_json::json!({ "package": package, "requires": identity });
                writeln!(out, "{line}")?;
            } else {
                let (package, name) = (printable(package), printable(identity));
                let text = t!("attest-demand", package = package, name = name);
                writeln!(out, "! {text}")?;
            }
        }
        for one in &all {
            if json {
                let line = serde_json::json!({
                    "sha256": one.sha256,
                    "identity": one.identity,
                    "repository": one.repository,
                    "commit": one.commit,
                    "ref": one.reference,
                    "run": one.run,
                    "time": one.time,
                });
                writeln!(out, "{line}")?;
            } else {
                writeln!(
                    out,
                    "{} {}: {} {} {}",
                    one.sha256,
                    printable(&one.identity),
                    printable(&one.repository),
                    printable(&one.reference),
                    printable(&one.commit)
                )?;
            }
        }
        Ok(())
    })?;
    Ok(ExitCode::SUCCESS)
}

/// The statement itself, so that others can examine it as well.
#[cfg(unix)]
pub(crate) fn show_attestation(args: &ArgMatches) -> Result<ExitCode, String> {
    let (mut storage, _) = open_storage(args, false, &[], &[])?;
    let found = storage
        .db
        .bundle(&text(args, "sha256"), &text(args, "name"));
    let found = found.map_err(|e| storage.explain(&e))?;
    let found = found.ok_or_else(|| t!("attest-missing"))?;
    print(|out| writeln!(out, "{found}"))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
pub(crate) fn demand(args: &ArgMatches, wanted: bool) -> Result<ExitCode, String> {
    let package = text(args, "package");
    let (mut storage, _) = open_storage(args, true, &[], &[])?;
    let identity = wanted.then(|| text(args, "identity"));
    if let Some(name) = &identity {
        let all = storage.db.identities().map_err(|e| storage.explain(&e))?;
        // Only GitHub signs statements that everybody can examine.
        let usable = |one: &smartspk_db::Identity| {
            one.name == *name && !one.removed && one.kind == smartspk::identity::GITHUB
        };
        if !all.iter().any(usable) {
            return Err(t!("identity-missing"));
        }
        let tokens = storage.db.tokens().map_err(|e| storage.explain(&e))?;
        let token = smartspk::identity::token_name(name);
        let covers = |t: &smartspk_db::Token| t.name == token && token::covers(t, &package, true);
        if !tokens.iter().any(covers) {
            return Err(t!("identity-not-for-this"));
        }
    }
    let action = if wanted {
        "attest-require"
    } else {
        "attest-waive"
    };
    let detail = identity.clone().unwrap_or_default();
    let draft = Storage::draft(action, package.clone(), detail);
    match storage.db.demand(&package, identity.as_deref(), &draft) {
        Err(smartspk_db::DbError::Missing) => return Err(t!("attest-not-demanded")),
        done => done.map_err(|e| storage.explain(&e))?,
    }
    let package = printable(&package);
    let text = match identity {
        Some(name) => t!("attest-demand", package = package, name = printable(&name)),
        None => t!("attest-waived", package = package),
    };
    print(|out| writeln!(out, "✓ {text}"))?;
    Ok(ExitCode::SUCCESS)
}

/// Moves everything into the database another configuration names.
pub(crate) fn move_database(args: &ArgMatches) -> Result<ExitCode, String> {
    use smartspk::database::{self, Opener};
    let mut config = load_config(args)?.unwrap_or_default();
    take_data(args, &mut config);
    let data = config.data.clone().ok_or_else(|| t!("data-missing"))?;
    let data = std::fs::canonicalize(&data).map_err(|error| explain(&data, &error))?;
    let path = args.get_one::<PathBuf>("to").cloned().unwrap_or_default();
    let target = Config::load(&path)?;
    config.database.check_for_use()?;
    target.database.check_for_use()?;
    let data = storage::prepare(&data)?;
    let from = Opener::start(&config.database)?;
    let to = Opener::start(&target.database)?;
    sandbox::enter_keeper(&[], std::slice::from_ref(&data));
    let moved = database::relocate(&data, &from, &to)?;
    storage::announce(&data)?;
    let text = t!(
        "database-moved",
        releases = moved.releases,
        events = moved.events
    );
    print(|out| {
        writeln!(out, "✓ {text}")?;
        writeln!(out, "! {}", t!("database-moved-next"))
    })?;
    Ok(ExitCode::SUCCESS)
}
