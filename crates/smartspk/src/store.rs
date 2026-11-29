//! The commands that work with the data folder.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::ArgMatches;
use smartspk::config::{Config, explain};
use smartspk::storage::{self, Added, Storage};
use smartspk::{backup, sandbox, t};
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
        let added = storage.add(path, &config.limits)?;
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
                    "added": release.added,
                });
                writeln!(out, "{line}")?;
            } else {
                let (sign, note) = if release.withdrawn {
                    ('–', format!("  {}", t!("list-withdrawn")))
                } else {
                    ('✓', String::new())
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
            storage.set_withdrawn(release, withdrawn)?;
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
