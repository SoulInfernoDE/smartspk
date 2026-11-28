//! Takes away rights the process does not need. Two independent layers, both
//! best effort, because kernels and containers differ:
//!
//! - Landlock confines the process to the folders it was given.
//! - A system call filter (seccomp) forbids writing, starting programs, new
//!   sockets and everything that changes the system.

use std::path::PathBuf;

/// How much of the file sandbox the kernel enforces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Files {
    Full,
    Partial,
    None,
}

/// What [`enter`] achieved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sandbox {
    pub files: Files,
    pub calls: bool,
}

impl Sandbox {
    /// Ids of the messages that describe the result.
    pub fn messages(self) -> [&'static str; 2] {
        [
            match self.files {
                Files::Full => "sandbox-full",
                Files::Partial => "sandbox-partial",
                Files::None => "sandbox-none",
            },
            if self.calls {
                "sandbox-calls-on"
            } else {
                "sandbox-calls-off"
            },
        ]
    }
}

/// From now on this thread and every thread it starts can read `folders` and
/// nothing else, can change nothing, start nothing and open no connection.
/// Sockets that are already open keep working.
pub fn enter(folders: &[PathBuf]) -> Sandbox {
    Sandbox {
        files: confine(folders),
        calls: filter(),
    }
}

#[cfg(target_os = "linux")]
fn confine(folders: &[PathBuf]) -> Files {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetError, RulesetStatus, Scope,
    };
    const VERSION: ABI = ABI::V6;
    let restrict = || -> Result<RulesetStatus, RulesetError> {
        let mut rules = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(VERSION))?
            .handle_access(AccessNet::from_all(VERSION))?
            .scope(Scope::from_all(VERSION))?
            .create()?;
        for folder in folders {
            if let Ok(fd) = PathFd::new(folder) {
                let access = AccessFs::ReadFile | AccessFs::ReadDir;
                rules = rules.add_rule(PathBeneath::new(fd, access))?;
            }
        }
        Ok(rules.restrict_self()?.ruleset)
    };
    match restrict() {
        Ok(RulesetStatus::FullyEnforced) => Files::Full,
        Ok(RulesetStatus::PartiallyEnforced) => Files::Partial,
        Ok(RulesetStatus::NotEnforced) | Err(_) => Files::None,
    }
}

#[cfg(not(target_os = "linux"))]
fn confine(_folders: &[PathBuf]) -> Files {
    Files::None
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn filter() -> bool {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule,
    };
    use std::collections::BTreeMap;

    let build = || -> Option<BpfProgram> {
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
            FORBIDDEN.iter().map(|call| (*call, Vec::new())).collect();
        // Opening files stays possible, but only for reading.
        for (call, flags) in OPENING {
            let mut variants = Vec::new();
            for (mask, value) in [
                (libc::O_ACCMODE, libc::O_WRONLY),
                (libc::O_ACCMODE, libc::O_RDWR),
                (libc::O_CREAT, libc::O_CREAT),
                (libc::O_TRUNC, libc::O_TRUNC),
            ] {
                let condition = SeccompCondition::new(
                    *flags,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::MaskedEq(u64::try_from(mask).ok()?),
                    u64::try_from(value).ok()?,
                )
                .ok()?;
                variants.push(SeccompRule::new(vec![condition]).ok()?);
            }
            rules.insert(*call, variants);
        }
        SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(u32::try_from(libc::EPERM).ok()?),
            std::env::consts::ARCH.try_into().ok()?,
        )
        .ok()?
        .try_into()
        .ok()
    };
    build().is_some_and(|program| seccompiler::apply_filter(&program).is_ok())
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn filter() -> bool {
    false
}

/// Calls that open files, with the position of their flags.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const OPENING: &[(i64, u8)] = &[(libc::SYS_openat, 2), (libc::SYS_open, 1)];
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const OPENING: &[(i64, u8)] = &[(libc::SYS_openat, 2)];

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const FORBIDDEN: &[i64] = &[
    // Programs, other processes and namespaces.
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_kill,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_chroot,
    libc::SYS_pivot_root,
    // Network.
    libc::SYS_socket,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    // Files: everything that writes, and ways around the rules for opening.
    libc::SYS_openat2,
    libc::SYS_open_by_handle_at,
    libc::SYS_unlinkat,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_mkdirat,
    libc::SYS_mknodat,
    libc::SYS_linkat,
    libc::SYS_symlinkat,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_fchown,
    libc::SYS_fchownat,
    libc::SYS_truncate,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_utimensat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_fsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    libc::SYS_fremovexattr,
    libc::SYS_memfd_create,
    // Can do all of the above behind the filter's back.
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    // The system.
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_sethostname,
    libc::SYS_personality,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_creat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_unlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rename,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_mkdir,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rmdir,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_mknod,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_link,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_symlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chmod,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chown,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lchown,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_fork,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_vfork,
];

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    /// On machines where a layer is known to exist (the project's CI), a test
    /// that skips itself would hide a broken sandbox.
    fn required(what: &str) -> bool {
        std::env::var("SMARTSPK_REQUIRE_SANDBOX")
            .is_ok_and(|list| list.split(',').any(|part| part == what))
    }

    /// Restrictions are per thread, so other tests are not affected.
    fn inside(work: impl FnOnce() + Send + 'static) {
        std::thread::spawn(work).join().unwrap();
    }

    #[test]
    fn the_file_sandbox_leaves_only_the_folder() {
        let allowed = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(allowed.path().join("a"), "a").unwrap();
        std::fs::write(other.path().join("b"), "b").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (inside_path, outside) = (allowed.path().to_owned(), other.path().to_owned());
        inside(move || {
            let level = confine(std::slice::from_ref(&inside_path));
            if level == Files::None {
                assert!(!required("landlock"), "Landlock is not available");
                eprintln!("skipped: Landlock is not available here");
                return;
            }
            assert_eq!(std::fs::read(inside_path.join("a")).unwrap(), b"a");
            assert_eq!(std::fs::read_dir(&inside_path).unwrap().count(), 1);
            assert!(std::fs::read(outside.join("b")).is_err());
            assert!(std::fs::read("/etc/passwd").is_err());
            assert!(std::fs::write(inside_path.join("c"), "c").is_err());
            assert!(std::fs::remove_file(inside_path.join("a")).is_err());
            assert!(std::fs::write(outside.join("d"), "d").is_err());
            if level == Files::Full {
                assert!(std::net::TcpStream::connect(address).is_err());
            }
        });
    }

    #[test]
    fn the_call_filter_forbids_writing_programs_and_connections() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        std::fs::write(path.join("a"), "a").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        inside(move || {
            use std::os::unix::fs::PermissionsExt;
            if !filter() {
                assert!(!required("seccomp"), "seccomp is not available");
                eprintln!("skipped: seccomp is not available here");
                return;
            }
            // Reading, threads and existing sockets keep working.
            assert_eq!(std::fs::read(path.join("a")).unwrap(), b"a");
            assert_eq!(std::fs::read_dir(&path).unwrap().count(), 1);
            assert_eq!(std::thread::spawn(|| 7).join().unwrap(), 7);
            assert!(listener.local_addr().is_ok());
            // Nothing can be changed.
            let open = std::fs::OpenOptions::new;
            assert!(std::fs::write(path.join("b"), "b").is_err());
            assert!(open().write(true).open(path.join("a")).is_err());
            assert!(open().append(true).open(path.join("a")).is_err());
            assert!(open().read(true).write(true).open(path.join("a")).is_err());
            assert!(std::fs::remove_file(path.join("a")).is_err());
            assert!(std::fs::rename(path.join("a"), path.join("b")).is_err());
            assert!(std::fs::create_dir(path.join("d")).is_err());
            assert!(std::fs::hard_link(path.join("a"), path.join("l")).is_err());
            assert!(std::os::unix::fs::symlink("a", path.join("s")).is_err());
            let mode = std::fs::Permissions::from_mode(0o777);
            assert!(std::fs::set_permissions(path.join("a"), mode).is_err());
            // No programs and no connections, also not in later threads.
            std::thread::spawn(move || {
                assert!(std::process::Command::new("/bin/true").status().is_err());
                assert!(std::net::TcpStream::connect(address).is_err());
                assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
                assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_err());
            })
            .join()
            .unwrap();
        });
    }
}
