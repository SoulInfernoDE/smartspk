//! Learns about changes in the folder from the system (inotify), so that the
//! disk is left alone as long as nothing changes and drives can go to sleep.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::t;

/// How often the folder is read if the system cannot report changes.
const FALLBACK: Duration = Duration::from_mins(15);

#[cfg(target_os = "linux")]
pub use linux::{Watcher, is_network_drive};

#[cfg(not(target_os = "linux"))]
pub fn is_network_drive(_folder: &Path) -> bool {
    false
}

#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
pub struct Watcher;

#[cfg(not(target_os = "linux"))]
impl Watcher {
    pub fn new(_folder: &Path, _polling: bool) -> Self {
        Self
    }

    pub fn follow(&mut self, _folders: &[PathBuf]) -> bool {
        false
    }

    pub async fn changed(&mut self) {
        std::future::pending().await
    }

    pub fn fallback(&self) -> Option<Duration> {
        Some(FALLBACK)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{Duration, FALLBACK, Path, PathBuf, t};
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{PipeReader, PipeWriter};
    use std::mem::MaybeUninit;
    use std::os::fd::OwnedFd;
    use std::sync::{Arc, Mutex, PoisonError};

    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags};
    use tokio::sync::Notify;

    use crate::catalog::{is_hidden, is_spk};

    /// Copying a file causes several events; wait until it is quiet.
    const QUIET: Duration = Duration::from_millis(500);
    /// But not forever, if somebody writes all the time.
    const PATIENCE: Duration = Duration::from_secs(10);

    /// Observes the folder and the folders in it. A thread of its own sleeps
    /// until the kernel has something to report.
    #[derive(Debug)]
    pub struct Watcher {
        inotify: Option<Arc<OwnedFd>>,
        news: Arc<News>,
        watched: BTreeMap<i32, PathBuf>,
        failed: bool,
        /// Closing it ends the thread.
        _alive: Option<PipeWriter>,
    }

    #[derive(Debug, Default)]
    struct News {
        changed: Notify,
        /// Watches that ended because their folder is gone.
        lost: Mutex<Vec<i32>>,
    }

    impl Watcher {
        /// `polling` says that the folder is also read regularly, so that gaps
        /// do not matter.
        pub fn new(folder: &Path, polling: bool) -> Self {
            let news = Arc::new(News::default());
            let (inotify, alive) = match start(&news) {
                Ok((inotify, alive)) => (Some(inotify), Some(alive)),
                Err(error) => {
                    if !polling {
                        unavailable(&error);
                    }
                    (None, None)
                }
            };
            if inotify.is_some() && !polling {
                if is_network_drive(folder) {
                    let path = spk_format::printable_path(folder);
                    tracing::warn!("{}", t!("watch-network", path = path));
                } else {
                    tracing::info!("{}", t!("watch-active"));
                }
            }
            Self {
                failed: inotify.is_none(),
                inotify,
                news,
                watched: BTreeMap::new(),
                _alive: alive,
            }
        }

        /// Observes exactly these folders. True if some are new, so that their
        /// content may have changed before anybody looked.
        pub fn follow(&mut self, folders: &[PathBuf]) -> bool {
            let Some(inotify) = &self.inotify else {
                return false;
            };
            let wanted: BTreeSet<&PathBuf> = folders.iter().collect();
            let gone: Vec<i32> = self
                .watched
                .iter()
                .filter(|(_, path)| !wanted.contains(path))
                .map(|(watch, _)| *watch)
                .collect();
            for watch in gone {
                let _ = inotify::remove_watch(inotify, watch);
                self.watched.remove(&watch);
            }
            let known: BTreeSet<PathBuf> = self.watched.values().cloned().collect();
            let mut new = false;
            let mut failed = false;
            for folder in folders.iter().filter(|f| !known.contains(*f)) {
                let what = WatchFlags::CLOSE_WRITE
                    | WatchFlags::MOVED_TO
                    | WatchFlags::MOVED_FROM
                    | WatchFlags::CREATE
                    | WatchFlags::DELETE
                    | WatchFlags::ATTRIB
                    | WatchFlags::DELETE_SELF
                    | WatchFlags::MOVE_SELF
                    | WatchFlags::ONLYDIR
                    | WatchFlags::DONT_FOLLOW;
                match inotify::add_watch(inotify, folder, what) {
                    Ok(watch) => {
                        self.watched.insert(watch, folder.clone());
                        new = true;
                    }
                    Err(error) => {
                        if !self.failed && !failed {
                            unavailable(&error.into());
                        }
                        failed = true;
                    }
                }
            }
            self.failed = failed;
            new
        }

        /// Completes after a change that can matter, once it is quiet again.
        pub async fn changed(&mut self) {
            self.news.changed.notified().await;
            let patience = tokio::time::sleep(PATIENCE);
            tokio::pin!(patience);
            loop {
                tokio::select! {
                    () = self.news.changed.notified() => {}
                    () = tokio::time::sleep(QUIET) => break,
                    () = &mut patience => break,
                }
            }
            let mut lost = self
                .news
                .lost
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for watch in lost.drain(..) {
                self.watched.remove(&watch);
            }
        }

        /// After what time to read the folder anyway, because changes in it are
        /// not reported, or not all of them.
        pub fn fallback(&self) -> Option<Duration> {
            (self.failed || self.watched.is_empty()).then_some(FALLBACK)
        }
    }

    fn start(news: &Arc<News>) -> std::io::Result<(Arc<OwnedFd>, PipeWriter)> {
        let inotify = Arc::new(inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)?);
        let (ended, alive) = std::io::pipe()?;
        let (events, news) = (Arc::clone(&inotify), Arc::clone(news));
        std::thread::Builder::new()
            .name("watch".to_owned())
            .spawn(move || listen(&events, &ended, &news))?;
        Ok((inotify, alive))
    }

    /// Runs in the thread: sleeps until there are events or the watcher is gone.
    fn listen(inotify: &OwnedFd, ended: &PipeReader, news: &News) {
        loop {
            let mut sources = [
                PollFd::new(inotify, PollFlags::IN),
                PollFd::new(ended, PollFlags::IN),
            ];
            match poll(&mut sources, None) {
                Ok(_) | Err(rustix::io::Errno::INTR) => {}
                Err(_) => return,
            }
            let [_, ended] = &sources;
            if !ended.revents().is_empty() {
                return;
            }
            let mut relevant = false;
            let mut buffer = [MaybeUninit::uninit(); 4096];
            let mut reader = inotify::Reader::new(inotify, &mut buffer);
            // Until there are no more events.
            while let Ok(event) = reader.next() {
                let what = event.events();
                if what.intersects(ReadFlags::IGNORED | ReadFlags::UNMOUNT) {
                    let mut lost = news.lost.lock().unwrap_or_else(PoisonError::into_inner);
                    lost.push(event.wd());
                }
                relevant |= matters(what, event.file_name().map(std::ffi::CStr::to_bytes));
            }
            if relevant {
                news.changed.notify_one();
            }
        }
    }

    /// Whether an event can change what is offered. Files with other names, for
    /// example while they are still being copied, are no reason to read anything.
    fn matters(what: ReadFlags, name: Option<&[u8]>) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let own = ReadFlags::QUEUE_OVERFLOW
            | ReadFlags::UNMOUNT
            | ReadFlags::DELETE_SELF
            | ReadFlags::MOVE_SELF;
        if what.intersects(own) {
            return true;
        }
        let Some(name) = name.map(std::ffi::OsStr::from_bytes) else {
            // The folder itself: only its access rights are interesting.
            return what.contains(ReadFlags::ATTRIB);
        };
        if what.contains(ReadFlags::ISDIR) {
            return !is_hidden(name);
        }
        // The storage has something new.
        if name == crate::storage::REVISION {
            return what.contains(ReadFlags::MOVED_TO);
        }
        // A file that was only created is still empty; closing it is reported.
        is_spk(Path::new(name)) && what != ReadFlags::CREATE
    }

    fn unavailable(error: &std::io::Error) {
        let seconds = FALLBACK.as_secs();
        tracing::warn!(
            "{}",
            t!("watch-unavailable", error = error, seconds = seconds)
        );
    }

    /// Drives whose files other machines can change without this one noticing.
    pub fn is_network_drive(folder: &Path) -> bool {
        const NFS: i128 = 0x6969;
        const SMB: i128 = 0x517b;
        const CIFS: i128 = 0xff53_4d42;
        const SMB2: i128 = 0xfe53_4d42;
        const FUSE: i128 = 0x6573_5546;
        const V9FS: i128 = 0x0102_1997;
        const CEPH: i128 = 0x00c3_6400;
        rustix::fs::statfs(folder).is_ok_and(|info| {
            // The type of the field differs between architectures.
            let kind = i128::from(info.f_type) & 0xffff_ffff;
            [NFS, SMB, CIFS, SMB2, FUSE, V9FS, CEPH].contains(&kind)
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        async fn changed(watcher: &mut Watcher) -> bool {
            tokio::time::timeout(Duration::from_secs(3), watcher.changed())
                .await
                .is_ok()
        }

        #[tokio::test]
        async fn only_changes_that_matter_are_reported() {
            let dir = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(dir.path()).unwrap();
            let spk = root.join("a.spk");
            std::fs::write(&spk, "1").unwrap();
            let mut watcher = Watcher::new(&root, false);
            assert!(watcher.follow(std::slice::from_ref(&root)));
            assert!(!watcher.follow(std::slice::from_ref(&root)));
            assert_eq!(watcher.fallback(), None);
            // Reading and other files are no reason to do anything.
            std::fs::read(&spk).unwrap();
            std::fs::read_dir(&root).unwrap().count();
            std::fs::write(root.join("a.spk.part"), "x").unwrap();
            std::fs::create_dir(root.join("@eaDir")).unwrap();
            assert!(!changed(&mut watcher).await);
            // Everything that changes the offer is.
            std::fs::rename(root.join("a.spk.part"), root.join("b.spk")).unwrap();
            assert!(changed(&mut watcher).await);
            std::fs::write(&spk, "2").unwrap();
            assert!(changed(&mut watcher).await);
            std::fs::remove_file(&spk).unwrap();
            assert!(changed(&mut watcher).await);
            std::fs::create_dir(root.join("new")).unwrap();
            assert!(changed(&mut watcher).await);
            assert!(!changed(&mut watcher).await);
        }

        #[tokio::test]
        async fn new_folders_are_followed_and_old_ones_forgotten() {
            let dir = tempfile::tempdir().unwrap();
            let root = std::fs::canonicalize(dir.path()).unwrap();
            let sub = root.join("sub");
            std::fs::create_dir(&sub).unwrap();
            let mut watcher = Watcher::new(&root, false);
            assert!(watcher.follow(&[root.clone(), sub.clone()]));
            std::fs::write(sub.join("a.spk"), "1").unwrap();
            assert!(changed(&mut watcher).await);
            assert!(!watcher.follow(std::slice::from_ref(&root)));
            std::fs::write(sub.join("b.spk"), "1").unwrap();
            assert!(!changed(&mut watcher).await);
            // Without anything to observe the folder is looked at from time to time.
            std::fs::remove_dir_all(&root).unwrap();
            assert!(changed(&mut watcher).await);
            assert_eq!(watcher.fallback(), Some(FALLBACK));
        }
    }
}
