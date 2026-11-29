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
        let database = data.join(smartspk_db::FILE);
        std::fs::symlink_metadata(&database).map_err(|error| explain(&database, &error))?;
        storage::prepare(&data)?
    };
    let mut writable = write.to_vec();
    writable.push(data.clone());
    sandbox::enter_keeper(read, &writable);
    Ok((Storage::open(&data)?, config))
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
