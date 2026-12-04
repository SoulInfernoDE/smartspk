//! Which database a data folder belongs to, and how to open it.
//!
//! The folder says so itself: whoever opens it with another configuration would
//! otherwise find an empty database, and offer nothing or everything again.

use std::path::Path;

#[cfg(unix)]
use nasdepot_db::mysql::{Mysql, Transport};
#[cfg(unix)]
use nasdepot_db::postgres::Postgres;
#[cfg(unix)]
use nasdepot_db::remote::Login;
use nasdepot_db::{Database, DbError, FILE, Sqlite};
use serde::{Deserialize, Serialize};

use crate::config::{DatabaseConfig, DatabaseKind, explain};
use crate::storage::{create_new, explain_db, sync_folder};
use crate::t;

/// Says which database on a server a data folder belongs to.
pub const MARK: &str = "nasdepot.database";
/// Held by whoever uses the folder, so that nobody moves it meanwhile.
pub const LOCK: &str = "nasdepot.lock";
/// Where a file is written before it takes its place.
const MOVING: &str = "moving";
/// What is offered while a server cannot be reached.
pub(crate) const CATALOG: &str = "nasdepot.catalog";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mark {
    pub kind: String,
    pub id: String,
}

/// What a data folder says about its database.
pub fn mark(data: &Path) -> Result<Option<Mark>, String> {
    adopt_old_names(data)?;
    let path = data.join(MARK);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let shown = spk_format::printable_path(&path);
            let mark = serde_json::from_str(&text);
            mark.map(Some)
                .map_err(|_| t!("database-bad-mark", path = shown))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(explain(&path, &error)),
    }
}

/// Writes it, completely or not at all.
pub fn set_mark(data: &Path, mark: &Mark) -> Result<(), String> {
    use std::io::Write as _;
    let path = data.join(MARK);
    let part = data.join(format!("{MARK}.part"));
    let write = || -> std::io::Result<()> {
        let _ = std::fs::remove_file(&part);
        let mut file = create_new(&part)?;
        file.write_all(serde_json::to_string(mark)?.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&part, &path)?;
        sync_folder(data)
    };
    write().map_err(|error| explain(&path, &error))
}

/// Opens the database that was configured, as often as it is needed.
#[derive(Clone, Debug)]
pub enum Opener {
    File,
    #[cfg(unix)]
    Server {
        link: crate::link::Link,
        login: Login,
        /// `postgres` or `mysql`, as in the mark of the folder.
        family: &'static str,
        transport: Transport,
    },
}

impl Opener {
    /// Has to happen before the sandbox is entered: it reads the password and
    /// starts the process that connects.
    pub fn start(config: &DatabaseConfig) -> Result<Self, String> {
        match config.kind {
            DatabaseKind::Sqlite => Ok(Self::File),
            #[cfg(unix)]
            DatabaseKind::Postgres | DatabaseKind::Mariadb | DatabaseKind::Mysql => {
                let password = match &config.password_file {
                    Some(path) => Some(secret(path)?),
                    None => None,
                };
                let authority = match &config.ca_file {
                    Some(path) => Some(crate::config::read_text(path)?),
                    None => None,
                };
                if let Some(authority) = &authority {
                    crate::fetch::check_authority(authority)?;
                }
                let family = config.kind.family();
                let protocol = if family == "mysql" {
                    crate::link::Protocol::Mysql
                } else {
                    crate::link::Protocol::Postgres
                };
                let link = crate::link::Link::start(&crate::link::Target {
                    protocol,
                    host: config.host.clone(),
                    port: config.port(),
                    tls: config.tls(),
                    authority,
                })?;
                let login = Login {
                    user: config.user.clone(),
                    password,
                    database: config.name.clone(),
                };
                let transport = Transport {
                    tls: config.tls(),
                    socket: config.host.starts_with('/'),
                };
                Ok(Self::Server {
                    link,
                    login,
                    family,
                    transport,
                })
            }
            #[cfg(not(unix))]
            DatabaseKind::Postgres | DatabaseKind::Mariadb | DatabaseKind::Mysql => {
                Err(t!("database-not-here"))
            }
        }
    }

    /// The database of this folder, if it is the one that was configured.
    pub fn open(&self, data: &Path) -> Result<Box<dyn Database>, String> {
        let known = mark(data)?;
        let failed = |error: DbError| explain_db(data, &error);
        match self {
            Self::File => {
                if known.is_some() {
                    return Err(t!("database-on-server"));
                }
                Ok(Box::new(Sqlite::open(data).map_err(failed)?))
            }
            #[cfg(unix)]
            Self::Server { family, .. } => {
                if let Some(mark) = known {
                    if mark.kind != *family {
                        return Err(t!("database-other-kind", kind = mark.kind));
                    }
                    return self.server(Some(&mark.id)).map_err(failed);
                }
                // Nothing of what is in there would be found.
                if std::fs::symlink_metadata(data.join(FILE)).is_ok() {
                    return Err(t!("database-in-file"));
                }
                let mut db = self.server(None).map_err(failed)?;
                // A database somebody else uses has packages this folder has not.
                if !db.releases().map_err(failed)?.is_empty() {
                    return Err(t!("database-of-others"));
                }
                let mark = Mark {
                    kind: (*family).to_owned(),
                    id: db.id().map_err(failed)?,
                };
                set_mark(data, &mark)?;
                Ok(db)
            }
        }
    }

    /// The database on the server: the one with this id, or whichever is there.
    #[cfg(unix)]
    fn server(&self, id: Option<&str>) -> Result<Box<dyn Database>, DbError> {
        let Self::Server {
            link,
            login,
            family,
            transport,
        } = self
        else {
            return Err(DbError::Missing);
        };
        let link = Box::new(link.clone());
        let login = login.clone();
        Ok(match (*family, id) {
            ("mysql", Some(id)) => Box::new(Mysql::later(link, login, *transport, id)?),
            ("mysql", None) => Box::new(Mysql::open(link, login, *transport)?),
            (_, Some(id)) => Box::new(Postgres::later(link, login, id)?),
            (_, None) => Box::new(Postgres::open(link, login)?),
        })
    }
}

impl Opener {
    /// A database to move into, which nothing belongs to yet. One in a file is created
    /// in `folder`.
    fn open_new(&self, data: &Path, folder: &Path) -> Result<Box<dyn Database>, String> {
        let failed = |error: DbError| explain_db(data, &error);
        match self {
            Self::File => Ok(Box::new(Sqlite::open(folder).map_err(failed)?)),
            #[cfg(unix)]
            Self::Server { .. } => self.server(None).map_err(failed),
        }
    }
}

/// How much was moved.
#[derive(Debug, PartialEq, Eq)]
pub struct Moved {
    pub releases: usize,
    pub events: usize,
}

/// Moves everything into another database, and only then makes the folder belong to
/// it. The old one stays as it was, whatever happens on the way.
pub fn relocate(data: &Path, from: &Opener, to: &Opener) -> Result<Moved, String> {
    #[cfg(unix)]
    let family = match to {
        Opener::Server { family, .. } => *family,
        Opener::File => "",
    };
    let _alone = hold(data, true)?;
    if matches!((from, to), (Opener::File, Opener::File)) {
        return Err(t!("database-same"));
    }
    let failed = |error: DbError| explain_db(data, &error);
    let mut old = from.open(data)?;
    old.examine().map_err(failed)?;
    let all = old.dump().map_err(failed)?;
    // Not at its final place yet, and not among what is there already.
    let folder = data.join(MOVING);
    let io = |error: std::io::Error| explain(&folder, &error);
    let file = matches!(to, Opener::File);
    if file {
        match std::fs::remove_dir_all(&folder) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(io(error)),
            _ => std::fs::create_dir(&folder).map_err(io)?,
        }
    }
    let mut new = to.open_new(data, &folder)?;
    let id = new.id().map_err(failed)?;
    if !id.is_empty() && old.id().map_err(failed)? == id {
        return Err(t!("database-same"));
    }
    new.load(&all).map_err(failed)?;
    new.examine().map_err(failed)?;
    // Neither is anything missing, nor did anybody change anything meanwhile.
    if new.dump().map_err(failed)? != all || old.dump().map_err(failed)? != all {
        return Err(t!("database-differs"));
    }
    let detail = format!(
        "releases {} events {}",
        all.releases.len(),
        all.events.len()
    );
    let draft = crate::storage::Storage::draft("move-database", String::new(), detail);
    new.log(&draft).map_err(failed)?;
    drop((old, new));
    #[cfg(not(unix))]
    let family = "";
    switch(data, file.then_some(folder.as_path()), family, &id).map_err(io)?;
    Ok(Moved {
        releases: all.releases.len(),
        events: all.events.len(),
    })
}

/// Whoever opens the folder finds either the old database or the new one, at every
/// moment: the mark decides, and it appears and disappears in one step.
fn switch(data: &Path, file: Option<&Path>, family: &str, id: &str) -> std::io::Result<()> {
    let now = crate::backup::compact_time(crate::storage::now());
    let aside = |name: &str| {
        let path = data.join(name);
        if std::fs::symlink_metadata(&path).is_err() {
            return Ok(());
        }
        std::fs::rename(&path, data.join(format!("{name}.moved-{now}")))
    };
    if let Some(folder) = file {
        aside(FILE)?;
        std::fs::rename(folder.join(FILE), data.join(FILE))?;
        sync_folder(data)?;
        aside(MARK)?;
        let _ = std::fs::remove_dir_all(folder);
        // Only needed with a server, and of no use any more.
        let _ = std::fs::remove_file(data.join(CATALOG));
    } else {
        let mark = Mark {
            kind: family.to_owned(),
            id: id.to_owned(),
        };
        set_mark(data, &mark).map_err(std::io::Error::other)?;
        aside(FILE)?;
    }
    sync_folder(data)
}

/// A password. Whoever else can read the file knows it.
#[cfg(unix)]
fn secret(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    let failed = |error: std::io::Error| explain(path, &error);
    let (file, _) = crate::catalog::open_regular(path).map_err(failed)?;
    let meta = file.metadata().map_err(failed)?;
    if meta.mode() & 0o077 != 0 {
        let mode = format!("{:04o}", meta.mode() & 0o7777);
        let path = spk_format::printable_path(path);
        return Err(t!("database-open-password", path = path, mode = mode));
    }
    let mut text = String::new();
    file.take(64 * 1024)
        .read_to_string(&mut text)
        .map_err(failed)?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

/// Whoever holds it uses the folder. Several can, but then nobody moves it.
#[derive(Debug)]
pub struct Hold(#[allow(dead_code)] std::fs::File);

/// What the files of the data folder were called while the program was smartspk,
/// in the order they are renamed: the journal of the database before the database,
/// so that an interrupted change is never separated from it.
const OLD_NAMES: [(&str, &str); 5] = [
    ("smartspk.db-journal", "nasdepot.db-journal"),
    ("smartspk.db", FILE),
    ("smartspk.database", MARK),
    ("smartspk.catalog", CATALOG),
    ("smartspk.revision", crate::storage::REVISION),
];
const OLD_LOCK: &str = "smartspk.lock";

/// Gives the files of a data folder their new names, once. Nobody may use the folder
/// meanwhile, neither an older version nor this one. Whatever is renamed, nothing is
/// lost: if it is interrupted, the next start goes on.
pub fn adopt_old_names(data: &Path) -> Result<(), String> {
    let old = |name: &str| std::fs::symlink_metadata(data.join(name)).is_ok();
    if !OLD_NAMES.iter().any(|(name, _)| old(name)) {
        // What is left of the lock of an older version is of no use any more.
        if old(OLD_LOCK) && !old("smartspk.db") {
            let _ = std::fs::remove_file(data.join(OLD_LOCK));
        }
        return Ok(());
    }
    // An older version that still runs holds its lock. Another process of this version
    // may be renaming at the same moment: then it is done in a moment.
    let mut tries: u32 = 0;
    let (_theirs, _ours) = loop {
        let theirs = if old(OLD_LOCK) {
            lock(data, OLD_LOCK, true).map(Some)
        } else {
            Ok(None)
        };
        let both = theirs.and_then(|theirs| Ok((theirs, lock(data, LOCK, true)?)));
        match both {
            Ok(both) => break both,
            Err(_) if !OLD_NAMES.iter().any(|(name, _)| old(name)) => return Ok(()),
            Err(_) if tries < 50 => {
                tries = tries.saturating_add(1);
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(_) => return Err(t!("data-old-version")),
        }
    };
    for (from, to) in OLD_NAMES {
        let (from, to) = (data.join(from), data.join(to));
        if std::fs::symlink_metadata(&from).is_err() {
            continue;
        }
        if std::fs::symlink_metadata(&to).is_ok() {
            let old = spk_format::printable_path(&from);
            let new = spk_format::printable_path(&to);
            return Err(t!("data-old-and-new", old = old, new = new));
        }
        std::fs::rename(&from, &to).map_err(|error| explain(&from, &error))?;
    }
    sync_folder(data).map_err(|error| explain(data, &error))?;
    // Released only at the end, together with ours.
    let _ = std::fs::remove_file(data.join(OLD_LOCK));
    Ok(())
}

/// `alone`: only if nobody else uses the folder.
pub fn hold(data: &Path, alone: bool) -> Result<Hold, String> {
    adopt_old_names(data)?;
    lock(data, LOCK, alone)
}

fn lock(data: &Path, name: &str, alone: bool) -> Result<Hold, String> {
    let path = data.join(name);
    let failed = |error: std::io::Error| explain(&path, &error);
    let file = match create_new(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            crate::catalog::open_regular(&path).map_err(failed)?.0
        }
        Err(error) => return Err(failed(error)),
    };
    #[cfg(unix)]
    {
        use rustix::fs::FlockOperation;
        let how = if alone {
            FlockOperation::NonBlockingLockExclusive
        } else {
            FlockOperation::NonBlockingLockShared
        };
        match rustix::fs::flock(&file, how) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) if alone => return Err(t!("database-in-use")),
            Err(rustix::io::Errno::WOULDBLOCK) => return Err(t!("database-moving")),
            Err(error) => return Err(failed(error.into())),
        }
    }
    let _ = alone;
    Ok(Hold(file))
}
