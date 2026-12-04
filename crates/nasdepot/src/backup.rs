//! Backup and restore in a format that belongs to no database:
//!
//! ```text
//! backup-20261129T180000Z.jsonl   releases, audit log and a checksum
//! blobs/ab/ab12….spk              packages, shared by all backups in the folder
//! ```
//!
//! A backup is only finished once it was read back from the disk. Packages that
//! are in the folder already are not written again.

use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};

use nasdepot_db::{Channel, Draft, Event, Feed, Release};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use spk_format::printable;

use crate::catalog::{blob_path, open_regular};
use crate::config::{LimitsConfig, explain};
use crate::storage::{
    self, Added, Storage, Terms, copy, create_new, hash, hex, make_read_only, sync_folder,
};
use crate::t;

const FORMAT: u32 = 2;
/// Before channels and private feeds.
const OLD_FORMAT: u32 = 1;
const PREFIX: &str = "backup-";
const SUFFIX: &str = ".jsonl";

/// Longer lines are not ours.
const MAX_LINE: u64 = 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
enum Line {
    Backup {
        format: u32,
        program: String,
        created: i64,
    },
    Release {
        package: String,
        version: String,
        archs: Vec<String>,
        sha256: String,
        size: u64,
        withdrawn: bool,
        #[serde(default)]
        reason: String,
        #[serde(default)]
        channel: Option<String>,
        #[serde(default)]
        origin: String,
        added: i64,
    },
    /// Without it, private packages would be public after a restore.
    Feed { name: String, packages: Vec<String> },
    Event {
        seq: i64,
        time: i64,
        actor: String,
        action: String,
        subject: String,
        detail: String,
        hash: String,
    },
    End {
        #[serde(default)]
        feeds: usize,
        releases: usize,
        events: usize,
        sha256: String,
    },
}

/// What a backup contains.
#[derive(Debug, Default)]
pub struct Content {
    pub feeds: Vec<Feed>,
    pub releases: Vec<Release>,
    pub events: Vec<Event>,
}

/// Result of a backup.
#[derive(Debug)]
pub struct Written {
    pub file: PathBuf,
    pub releases: usize,
    /// Packages that were not in the folder before.
    pub new: usize,
}

/// Date and time (UTC) as `20261129T180000Z`.
pub fn compact_time(seconds: i64) -> String {
    let [year, month, day, hour, minute, second] = civil(seconds);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// Date and time (UTC) as `2026-11-29 18:00:00`.
pub fn readable_time(seconds: i64) -> String {
    let [year, month, day, hour, minute, second] = civil(seconds);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

/// Year, month, day, hour, minute, second of a time since 1970. (Howard
/// Hinnant's algorithm.)
#[allow(clippy::arithmetic_side_effects, clippy::many_single_char_names)]
fn civil(seconds: i64) -> [i64; 6] {
    // The year 9999 is far enough away.
    let seconds = seconds.clamp(0, 253_402_300_799);
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    [y, m, d, rest / 3600, rest / 60 % 60, rest % 60]
}

/// Writes a backup into a folder and reads it back.
pub fn backup(storage: &mut Storage, target: &Path, full: bool) -> Result<Written, String> {
    let created = storage::now();
    storage.db.examine().map_err(|e| storage.explain(&e))?;
    let content = Content {
        feeds: storage.db.feeds().map_err(|e| storage.explain(&e))?,
        releases: storage.db.releases().map_err(|e| storage.explain(&e))?,
        events: storage.events()?,
    };
    let blobs = storage::blobs(target);
    let mut new = 0usize;
    for release in &content.releases {
        let from = blob_path(&storage.blobs(), &release.sha256);
        let to = blob_path(&blobs, &release.sha256);
        new = new.saturating_add(usize::from(copy_blob(&from, &to, release, full)?));
    }
    let name = format!("{PREFIX}{}{SUFFIX}", compact_time(created));
    let file = target.join(name);
    let temporary = target.join(format!("{PREFIX}{}.part", std::process::id()));
    let failed = |error: &std::io::Error| explain(&file, error);
    let written = (|| -> std::io::Result<()> {
        let _ = std::fs::remove_file(&temporary);
        let mut out = create_new(&temporary)?;
        out.write_all(&render(&content, created)?)?;
        out.sync_all()?;
        forget_cached(&out);
        Ok(())
    })();
    written.map_err(|e| failed(&e))?;
    // What cannot be read back is no backup.
    let back = read(&temporary)?;
    if back.feeds != content.feeds
        || back.releases != content.releases
        || back.events != content.events
    {
        return Err(t!("backup-unreadable", path = shown(&file)));
    }
    std::fs::rename(&temporary, &file)
        .and_then(|()| sync_folder(target))
        .map_err(|e| failed(&e))?;
    let draft = Storage::draft(
        "backup",
        String::new(),
        format!("releases {}", content.releases.len()),
    );
    storage.db.log(&draft).map_err(|e| storage.explain(&e))?;
    Ok(Written {
        file,
        releases: content.releases.len(),
        new,
    })
}

fn shown(path: &Path) -> String {
    spk_format::printable_path(path)
}

/// So that reading back reads the disk and not the memory.
fn forget_cached(file: &File) {
    #[cfg(target_os = "linux")]
    let _ = rustix::fs::fadvise(file, 0, None, rustix::fs::Advice::DontNeed);
    #[cfg(not(target_os = "linux"))]
    let _ = file;
}

/// True if the package was not there before.
fn copy_blob(from: &Path, to: &Path, release: &Release, full: bool) -> Result<bool, String> {
    let wrong = || t!("backup-wrong", path = shown(to));
    let expected = (release.size, release.sha256.clone());
    if let Ok(meta) = std::fs::symlink_metadata(to) {
        let sound = meta.is_file() && meta.len() == release.size;
        if !sound || (full && hash(to).ok().as_ref() != Some(&expected)) {
            return Err(wrong());
        }
        return Ok(false);
    }
    let folder = to.parent().unwrap_or(to);
    let failed = |error: &std::io::Error| explain(to, error);
    std::fs::create_dir_all(folder).map_err(|e| failed(&e))?;
    let temporary = to.with_extension(format!("{}.part", std::process::id()));
    let (mut source, _) = open_regular(from).map_err(|e| explain(from, &e))?;
    let copied = (|| -> std::io::Result<(u64, String)> {
        let _ = std::fs::remove_file(&temporary);
        let mut out = create_new(&temporary)?;
        let result = copy(&mut source, &mut out, u64::MAX)?;
        make_read_only(&out)?;
        out.sync_all()?;
        forget_cached(&out);
        Ok(result)
    })();
    let result = match copied {
        // The source is damaged: rather no backup than one nobody can use.
        Ok(copied) if copied != expected => Err(t!("verify-changed", file = shown(from))),
        Ok(_) if hash(&temporary).ok().as_ref() != Some(&expected) => Err(wrong()),
        Ok(_) => std::fs::rename(&temporary, to)
            .and_then(|()| sync_folder(folder))
            .and_then(|()| sync_folder(folder.parent().unwrap_or(folder)))
            .map_err(|e| failed(&e)),
        Err(error) => Err(failed(&error)),
    };
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result.map(|()| true)
}

fn render(content: &Content, created: i64) -> std::io::Result<Vec<u8>> {
    let mut lines = vec![Line::Backup {
        format: FORMAT,
        program: env!("CARGO_PKG_VERSION").to_owned(),
        created,
    }];
    lines.extend(content.feeds.iter().map(|feed| Line::Feed {
        name: feed.name.clone(),
        packages: feed.packages.clone(),
    }));
    lines.extend(content.releases.iter().map(|r| Line::Release {
        package: r.package.clone(),
        version: r.version.clone(),
        archs: r.archs.clone(),
        sha256: r.sha256.clone(),
        size: r.size,
        withdrawn: r.withdrawn,
        reason: r.reason.clone(),
        channel: Some(r.channel.name().to_owned()),
        origin: r.origin.clone(),
        added: r.added,
    }));
    lines.extend(content.events.iter().map(|e| Line::Event {
        seq: e.seq,
        time: e.draft.time,
        actor: e.draft.actor.clone(),
        action: e.draft.action.clone(),
        subject: e.draft.subject.clone(),
        detail: e.draft.detail.clone(),
        hash: e.hash.clone(),
    }));
    let mut out = Vec::new();
    for line in &lines {
        serde_json::to_writer(&mut out, line)?;
        out.push(b'\n');
    }
    let end = Line::End {
        feeds: content.feeds.len(),
        releases: content.releases.len(),
        events: content.events.len(),
        sha256: hex(&Sha256::digest(&out)),
    };
    serde_json::to_writer(&mut out, &end)?;
    out.push(b'\n');
    Ok(out)
}

/// Reads a backup file and checks everything in it: checksum, numbers, and that
/// the audit log has no gap.
pub fn read(file: &Path) -> Result<Content, String> {
    let wrong = || t!("backup-unreadable", path = shown(file));
    let (opened, _) = open_regular(file).map_err(|error| explain(file, &error))?;
    let mut input = BufReader::new(opened);
    let mut content = Content::default();
    let mut hash = Sha256::new();
    let mut first = true;
    loop {
        let mut bytes = Vec::new();
        input
            .by_ref()
            .take(MAX_LINE)
            .read_until(b'\n', &mut bytes)
            .map_err(|error| explain(file, &error))?;
        if bytes.last() != Some(&b'\n') {
            return Err(wrong());
        }
        let line: Line = serde_json::from_slice(&bytes).map_err(|_| wrong())?;
        match (first, line) {
            (true, Line::Backup { format, .. }) if [FORMAT, OLD_FORMAT].contains(&format) => {}
            (false, Line::Feed { name, packages })
                if content.releases.is_empty() && content.events.is_empty() =>
            {
                content.feeds.push(Feed { name, packages });
            }
            (true, Line::Backup { format, .. }) => {
                return Err(t!("backup-format", path = shown(file), format = format));
            }
            (
                false,
                Line::Release {
                    package,
                    version,
                    archs,
                    sha256,
                    size,
                    withdrawn,
                    reason,
                    channel,
                    origin,
                    added,
                },
            ) if content.events.is_empty() => {
                let channel = match channel {
                    Some(name) => Channel::from_name(&name).ok_or_else(wrong)?,
                    None => Channel::Stable,
                };
                content.releases.push(Release {
                    package,
                    version,
                    archs,
                    sha256,
                    size,
                    withdrawn,
                    reason,
                    channel,
                    origin,
                    added,
                });
            }
            (
                false,
                Line::Event {
                    seq,
                    time,
                    actor,
                    action,
                    subject,
                    detail,
                    hash,
                },
            ) => {
                let draft = Draft {
                    time,
                    actor,
                    action,
                    subject,
                    detail,
                };
                let event = Event { seq, draft, hash };
                let last = content.events.last().map(|e| (e.seq, e.hash.as_str()));
                if !event.follows(last) {
                    return Err(wrong());
                }
                content.events.push(event);
            }
            (
                false,
                Line::End {
                    feeds,
                    releases,
                    events,
                    sha256,
                },
            ) => {
                let complete = feeds == content.feeds.len()
                    && releases == content.releases.len()
                    && events == content.events.len()
                    && sha256 == hex(&hash.finalize())
                    && input.read(&mut [0u8]).ok() == Some(0);
                return if complete { Ok(content) } else { Err(wrong()) };
            }
            _ => return Err(wrong()),
        }
        hash.update(&bytes);
        first = false;
    }
}

/// The newest backup in a folder. Their names sort by time.
pub fn newest(folder: &Path) -> Result<PathBuf, String> {
    let files = std::fs::read_dir(folder).map_err(|error| explain(folder, &error))?;
    files
        .flatten()
        .filter(|file| {
            let name = file.file_name();
            let name = name.to_string_lossy();
            name.starts_with(PREFIX) && name.ends_with(SUFFIX)
        })
        .map(|file| file.path())
        .max()
        .ok_or_else(|| t!("backup-none", path = shown(folder)))
}

/// Restores a backup into an empty data folder. Returns the number of packages
/// and the ones that could not be restored, with the reason.
pub fn restore(
    storage: &mut Storage,
    file: &Path,
    limits: &LimitsConfig,
) -> Result<(usize, Vec<String>), String> {
    let content = read(file)?;
    let used = !storage
        .db
        .releases()
        .map_err(|e| storage.explain(&e))?
        .is_empty()
        || !storage.events()?.is_empty();
    if used {
        return Err(t!("restore-not-empty"));
    }
    let blobs = storage::blobs(file.parent().unwrap_or(file));
    storage
        .db
        .import_events(&content.events)
        .map_err(|e| storage.explain(&e))?;
    // Before the packages: what is private is so from the first moment.
    for feed in &content.feeds {
        let draft = Storage::draft("feed-create", feed.name.clone(), String::new());
        let created = storage.db.add_feed(&feed.name, &draft);
        created.map_err(|e| storage.explain(&e))?;
        let draft = Storage::draft("feed-change", feed.name.clone(), feed.packages.join(" "));
        let filled = storage
            .db
            .change_feed(&feed.name, &feed.packages, &[], &draft);
        filled.map_err(|e| storage.explain(&e))?;
    }
    let mut restored = 0usize;
    let mut failed = Vec::new();
    for release in &content.releases {
        let result = restore_one(storage, release, &blobs, limits);
        match result {
            Ok(()) => restored = restored.saturating_add(1),
            Err(reason) => failed.push(format!(
                "{} {}: {reason}",
                printable(&release.package),
                printable(&release.version)
            )),
        }
    }
    let draft = Storage::draft(
        "restored",
        String::new(),
        format!("releases {restored} of {}", content.releases.len()),
    );
    storage.db.log(&draft).map_err(|e| storage.explain(&e))?;
    Ok((restored, failed))
}

fn restore_one(
    storage: &mut Storage,
    release: &Release,
    blobs: &Path,
    limits: &LimitsConfig,
) -> Result<(), String> {
    let path = blob_path(blobs, &release.sha256);
    let wrong = || t!("verify-changed", file = shown(&path));
    // First the content: nothing else may get into the storage.
    let (size, sha256) = hash(&path).map_err(|error| explain(&path, &error))?;
    if size != release.size || sha256 != release.sha256 {
        return Err(wrong());
    }
    let (mut source, _) = open_regular(&path).map_err(|error| explain(&path, &error))?;
    let added = storage.add_from(
        &mut source,
        limits,
        "restore",
        &Terms {
            added: release.added,
            withdrawn: release.withdrawn,
            reason: release.reason.clone(),
            channel: release.channel,
            origin: release.origin.clone(),
        },
    )?;
    match added {
        Added::New(package) if package.spk.sha256 == release.sha256 => Ok(()),
        Added::New(_) | Added::Known(_) => Err(wrong()),
        Added::Refused(reason) => Err(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content() -> Content {
        let mut events = Vec::new();
        for action in ["add", "yank"] {
            let last: Option<(i64, String)> =
                events.last().map(|e: &Event| (e.seq, e.hash.clone()));
            let last = last.as_ref().map(|(seq, hash)| (*seq, hash.as_str()));
            events.push(Event::following(
                last,
                Draft {
                    time: 1_800_000_000,
                    actor: "uid 1000".into(),
                    action: action.into(),
                    subject: "demo 1.0-1 (noarch) \"ä\"\n".into(),
                    detail: String::new(),
                },
            ));
        }
        Content {
            feeds: vec![Feed {
                name: "team".into(),
                packages: vec!["demo".into(), "other".into()],
            }],
            releases: vec![Release {
                package: "demo".into(),
                version: "1.0-1".into(),
                archs: vec!["noarch".into()],
                sha256: "ab".repeat(32),
                size: u64::MAX,
                withdrawn: true,
                reason: "broken \"ä\"".into(),
                channel: Channel::Beta,
                origin: "upload".into(),
                added: 1_800_000_000,
            }],
            events,
        }
    }

    #[test]
    fn times_are_readable() {
        assert_eq!(readable_time(0), "1970-01-01 00:00:00");
        assert_eq!(compact_time(951_782_400), "20000229T000000Z");
        assert_eq!(readable_time(1_795_975_199), "2026-11-29 17:59:59");
        assert_eq!(readable_time(4_107_542_399), "2100-02-28 23:59:59");
        assert_eq!(readable_time(4_107_542_400), "2100-03-01 00:00:00");
        assert_eq!(readable_time(-1), "1970-01-01 00:00:00");
        assert_eq!(readable_time(i64::MAX), "9999-12-31 23:59:59");
    }

    #[test]
    fn a_backup_reads_back_exactly_what_was_written() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("backup.jsonl");
        std::fs::write(&file, render(&content(), 0).unwrap()).unwrap();
        let back = read(&file).unwrap();
        assert_eq!(back.releases, content().releases);
        assert_eq!(back.events, content().events);
        assert_eq!(back.feeds, content().feeds);
    }

    /// Backups of 0.2 and 0.3 know neither channels nor private feeds.
    #[test]
    fn backups_of_earlier_versions_can_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("backup.jsonl");
        let sha256 = "ab".repeat(32);
        let mut text = format!(
            "{{\"backup\":{{\"format\":1,\"program\":\"0.2.0\",\"created\":0}}}}\n\
             {{\"release\":{{\"package\":\"demo\",\"version\":\"1.0-1\",\"archs\":[\"noarch\"],\
             \"sha256\":\"{sha256}\",\"size\":1,\"withdrawn\":true,\"added\":7}}}}\n"
        );
        let sum = hex(&Sha256::digest(text.as_bytes()));
        text.push_str("{\"end\":{\"releases\":1,\"events\":0,\"sha256\":\"");
        text.push_str(&sum);
        text.push_str("\"}}\n");
        std::fs::write(&file, text).unwrap();
        let back = read(&file).unwrap();
        assert_eq!(back.releases.len(), 1);
        assert_eq!(back.releases[0].channel, Channel::Stable);
        assert!(back.releases[0].withdrawn && back.feeds.is_empty());
        // A channel nobody knows must not become the one for everybody.
        let good = String::from_utf8(render(&content(), 0).unwrap()).unwrap();
        let (lines, _) = good.trim_end().rsplit_once('\n').unwrap();
        let bad = format!("{}\n", lines.replace("\"beta\"", "\"nightly\""));
        assert_ne!(bad, format!("{lines}\n"));
        let sum = hex(&Sha256::digest(bad.as_bytes()));
        let end = "{\"end\":{\"feeds\":1,\"releases\":1,\"events\":2,\"sha256\":\"";
        std::fs::write(&file, format!("{bad}{end}{sum}\"}}}}\n")).unwrap();
        assert!(read(&file).is_err());
        let sum = hex(&Sha256::digest(format!("{lines}\n").as_bytes()));
        std::fs::write(&file, format!("{lines}\n{end}{sum}\"}}}}\n")).unwrap();
        assert!(read(&file).is_ok());
    }

    /// Every single changed, missing or additional byte is noticed.
    #[test]
    fn damaged_backups_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("backup.jsonl");
        let good = render(&content(), 0).unwrap();
        let refused = |bytes: &[u8]| {
            std::fs::write(&file, bytes).unwrap();
            read(&file).is_err()
        };
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 1;
            assert!(refused(&bad), "byte {at}");
            assert!(refused(&good[..at]), "cut at {at}");
        }
        let mut more = good.clone();
        more.push(b'\n');
        assert!(refused(&more));
        assert!(refused(&[good.as_slice(), good.as_slice()].concat()));
        let text = String::from_utf8(good).unwrap();
        let newer = text.replacen("\"format\":2", "\"format\":3", 1);
        assert!(refused(newer.as_bytes()));
        // A gap in the log, even if somebody calculates the checksum again.
        let mut gap = content();
        gap.events.remove(0);
        assert!(refused(&render(&gap, 0).unwrap()));
    }
}
