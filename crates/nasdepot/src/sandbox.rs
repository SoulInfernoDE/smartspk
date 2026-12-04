//! Takes away rights a process does not need. Two independent layers, both
//! best effort, because kernels and containers differ:
//!
//! - Landlock confines the process to the folders it was given.
//! - A system call filter (seccomp) forbids what the role never does.
//!
//! There are four roles. The one that talks to the network can read packages
//! and change nothing ([`enter`]). The one that keeps the database can write in
//! the data folder and has no network ([`enter_keeper`]). The one that examines
//! a package can open nothing at all ([`enter_check`]). The one that asks other
//! servers may open connections and nothing else ([`enter_fetch`]). What a role cannot do,
//! no process started by it can do either.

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

/// Folders and what may be done in them.
#[derive(Debug, Default)]
struct Rights<'a> {
    read: &'a [PathBuf],
    write: &'a [PathBuf],
    run: &'a [PathBuf],
    /// Connections to anywhere.
    connect: bool,
}

/// What a role may do besides reading what is already open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Reader,
    Keeper,
    Check,
    Fetch,
}

/// From now on this thread and every thread it starts can read `folders` and
/// nothing else, can change nothing, start nothing and open no connection.
/// Sockets that are already open keep working.
pub fn enter(folders: &[PathBuf]) -> Sandbox {
    let rights = Rights {
        read: folders,
        ..Rights::default()
    };
    Sandbox {
        files: confine(&rights),
        calls: filter(Role::Reader),
    }
}

/// For the process that keeps the database: reads `read`, writes in `write`,
/// starts this program and nothing else, has no network.
pub fn enter_keeper(read: &[PathBuf], write: &[PathBuf]) -> Sandbox {
    let rights = Rights {
        read,
        write,
        run: &[
            crate::check::this_program(),
            // Only for builds that use the libraries of the system.
            "/lib".into(),
            "/lib64".into(),
            "/usr/lib".into(),
        ],
        connect: false,
    };
    Sandbox {
        files: confine(&rights),
        calls: filter(Role::Keeper),
    }
}

/// For the process that asks other servers: opens connections, looks up names.
pub fn enter_fetch() -> Sandbox {
    let rights = Rights {
        // What looking up names takes. Files there are replaced now and then, so
        // naming single ones would not last.
        read: &[
            "/etc".into(),
            "/run/systemd/resolve".into(),
            "/run/resolvconf".into(),
            "/run/NetworkManager".into(),
            // Only for builds that use the libraries of the system.
            "/lib".into(),
            "/lib64".into(),
            "/usr/lib".into(),
        ],
        connect: true,
        ..Rights::default()
    };
    Sandbox {
        files: confine(&rights),
        calls: filter(Role::Fetch),
    }
}

/// For the process that connects to a database server: like the one that asks other
/// servers. `host` may be the folder of a Unix socket.
pub fn enter_link(host: &str) -> Sandbox {
    let _ = host;
    enter_fetch()
}

/// For the process that examines a package: only what is already open.
pub fn enter_check() -> Sandbox {
    Sandbox {
        files: confine(&Rights::default()),
        calls: filter(Role::Check),
    }
}

#[cfg(target_os = "linux")]
fn confine(rights: &Rights<'_>) -> Files {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetError, RulesetStatus, Scope,
    };
    const VERSION: ABI = ABI::V6;
    let restrict = || -> Result<RulesetStatus, RulesetError> {
        let mut rules = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(VERSION))?
            .handle_access(if rights.connect {
                AccessNet::BindTcp.into()
            } else {
                AccessNet::from_all(VERSION)
            })?
            .scope(Scope::from_all(VERSION))?
            .create()?;
        let random = if rights.write.is_empty() {
            Vec::new()
        } else {
            vec![PathBuf::from("/dev/urandom")]
        };
        let read = AccessFs::ReadFile | AccessFs::ReadDir;
        let change = AccessFs::WriteFile
            | AccessFs::Truncate
            | AccessFs::MakeReg
            | AccessFs::MakeDir
            | AccessFs::RemoveFile
            | AccessFs::RemoveDir
            | AccessFs::Refer;
        for (paths, access) in [
            (rights.read, read),
            (rights.write, read | change),
            (rights.run, AccessFs::ReadFile | AccessFs::Execute),
            // SQLite wants random numbers.
            (&random[..], AccessFs::ReadFile.into()),
        ] {
            for path in paths {
                let Ok(fd) = PathFd::new(path) else {
                    continue;
                };
                // Rights of folders make no sense for files.
                let access = if path.is_dir() {
                    access
                } else {
                    access & AccessFs::from_file(VERSION)
                };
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
fn confine(_rights: &Rights<'_>) -> Files {
    Files::None
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn filter(role: Role) -> bool {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule,
    };
    use std::collections::BTreeMap;

    let build = || -> Option<BpfProgram> {
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> =
            ALWAYS.iter().map(|call| (*call, Vec::new())).collect();
        if role == Role::Fetch {
            // Looking up names needs a port for the answer.
            for call in [libc::SYS_socket, libc::SYS_connect, libc::SYS_bind] {
                rules.remove(&call);
            }
        }
        if role != Role::Keeper {
            rules.extend(CHANGING.iter().map(|call| (*call, Vec::new())));
        }
        for (call, flags) in OPENING {
            let mut variants = Vec::new();
            match role {
                Role::Keeper => continue,
                // No condition: not at all.
                Role::Check => {}
                // Opening files stays possible, but only for reading.
                Role::Reader | Role::Fetch => {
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
                }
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
fn filter(_role: Role) -> bool {
    false
}

/// Calls that open files, with the position of their flags.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const OPENING: &[(i64, u8)] = &[(libc::SYS_openat, 2), (libc::SYS_open, 1)];
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const OPENING: &[(i64, u8)] = &[(libc::SYS_openat, 2)];

/// What no role needs.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const ALWAYS: &[i64] = &[
    // Other processes and namespaces.
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_chroot,
    libc::SYS_pivot_root,
    // Network.
    libc::SYS_socket,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    // Files: special kinds, other owners, and ways around the rules for opening.
    libc::SYS_openat2,
    libc::SYS_open_by_handle_at,
    libc::SYS_mknodat,
    libc::SYS_linkat,
    libc::SYS_symlinkat,
    libc::SYS_fchown,
    libc::SYS_fchownat,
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
    libc::SYS_mknod,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_link,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_symlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chown,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_lchown,
];

/// Changing files and starting programs, which only the keeper does.
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const CHANGING: &[i64] = &[
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_kill,
    libc::SYS_unlinkat,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_mkdirat,
    libc::SYS_fchmod,
    libc::SYS_fchmodat,
    libc::SYS_truncate,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
    libc::SYS_utimensat,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_unlink,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rename,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_mkdir,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_rmdir,
    #[cfg(target_arch = "x86_64")]
    libc::SYS_chmod,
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
        std::env::var("NASDEPOT_REQUIRE").is_ok_and(|list| list.split(',').any(|part| part == what))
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
            let level = confine(&Rights {
                read: std::slice::from_ref(&inside_path),
                ..Rights::default()
            });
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
            if !filter(Role::Reader) {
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

    #[test]
    fn the_keeper_writes_only_in_the_data_folder() {
        let data = tempfile::tempdir().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        for dir in [&data, &folder, &other] {
            std::fs::write(dir.path().join("a"), "a").unwrap();
        }
        let [data, folder, other] = [&data, &folder, &other].map(|d| d.path().to_owned());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        inside(move || {
            let sandbox = enter_keeper(std::slice::from_ref(&folder), std::slice::from_ref(&data));
            assert!(sandbox.calls || !required("seccomp"));
            assert!(sandbox.files != Files::None || !required("landlock"));
            // What it is there for.
            std::fs::create_dir(data.join("d")).unwrap();
            std::fs::write(data.join("b"), "b").unwrap();
            std::fs::rename(data.join("b"), data.join("d/c")).unwrap();
            std::fs::remove_file(data.join("d/c")).unwrap();
            assert_eq!(std::fs::read(folder.join("a")).unwrap(), b"a");
            if sandbox.calls {
                assert!(std::net::TcpStream::connect(address).is_err());
                assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
                assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_err());
                assert!(std::os::unix::fs::symlink("/etc", data.join("l")).is_err());
                assert!(std::fs::hard_link(data.join("a"), data.join("l")).is_err());
            }
            if sandbox.files != Files::None {
                assert!(std::fs::write(folder.join("b"), "b").is_err());
                assert!(std::fs::remove_file(folder.join("a")).is_err());
                assert!(std::fs::read(other.join("a")).is_err());
                assert!(std::fs::write(other.join("a"), "b").is_err());
                assert!(std::process::Command::new("/bin/true").status().is_err());
            }
        });
    }

    #[test]
    fn the_fetcher_connects_and_does_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        std::fs::write(&path, "content").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        inside(move || {
            let sandbox = enter_fetch();
            assert!(sandbox.calls || !required("seccomp"));
            assert!(sandbox.files != Files::None || !required("landlock"));
            // What it is there for.
            assert!(std::net::TcpStream::connect(address).is_ok());
            assert!(std::fs::read("/etc/hosts").is_ok());
            assert!(std::net::ToSocketAddrs::to_socket_addrs(&("localhost", 1)).is_ok());
            if sandbox.calls {
                assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
                assert!(std::fs::write(&path, "x").is_err());
                assert!(std::fs::remove_file(&path).is_err());
                assert!(std::process::Command::new("/bin/true").status().is_err());
            }
            if sandbox.files != Files::None {
                assert!(std::fs::read(&path).is_err());
                assert!(std::fs::read("/proc/self/status").is_err());
                assert!(std::fs::write(&path, "x").is_err());
            }
        });
    }

    #[test]
    fn the_check_process_can_open_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        std::fs::write(&path, "content").unwrap();
        let mut file = std::fs::File::open(&path).unwrap();
        inside(move || {
            use std::io::Read as _;
            let sandbox = enter_check();
            assert!(sandbox.calls || !required("seccomp"));
            assert!(sandbox.files != Files::None || !required("landlock"));
            let mut content = String::new();
            file.read_to_string(&mut content).unwrap();
            assert_eq!(content, "content");
            if sandbox.calls || sandbox.files != Files::None {
                assert!(std::fs::read(&path).is_err());
                assert!(std::fs::read("/etc/passwd").is_err());
                assert!(std::fs::write(&path, "x").is_err());
                assert!(std::process::Command::new("/bin/true").status().is_err());
            }
            if sandbox.calls {
                assert!(std::fs::read_dir("/").is_err());
                assert!(std::fs::remove_file(&path).is_err());
                assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_err());
            }
        });
    }
}
