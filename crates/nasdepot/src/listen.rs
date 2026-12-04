//! Where nasdepot listens: TCP, a Unix socket, or sockets passed by systemd.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::config::canonical;
use crate::t;

/// The `listen` setting.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum Listen {
    Tcp(SocketAddr),
    Unix(PathBuf),
    /// Sockets a `.socket` unit of systemd opened for us.
    Systemd,
}

impl Default for Listen {
    fn default() -> Self {
        Self::Tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)))
    }
}

impl std::str::FromStr for Listen {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if text == "systemd" {
            return Ok(Self::Systemd);
        }
        if let Some(path) = text.strip_prefix("unix:") {
            let path = Path::new(path);
            let plain = path
                .components()
                .skip(1)
                .all(|c| matches!(c, std::path::Component::Normal(_)));
            // The name is limited by the system, and a temporary one is longer.
            if path.is_absolute()
                && plain
                && path.file_name().is_some()
                && path.as_os_str().len() <= 90
            {
                return Ok(Self::Unix(path.to_owned()));
            }
            return Err(t!("listen-bad-path"));
        }
        text.parse()
            .map(Self::Tcp)
            .map_err(|_| t!("listen-invalid", value = spk_format::printable(text)))
    }
}

impl TryFrom<String> for Listen {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.parse()
    }
}

impl std::fmt::Display for Listen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(address) => address.fmt(f),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
            Self::Systemd => f.write_str("systemd"),
        }
    }
}

/// Access rights of a Unix socket, written like `"0660"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct SocketMode(u32);

impl SocketMode {
    /// Only the user nasdepot runs as.
    pub const PRIVATE: Self = Self(0o600);

    /// Every user of the machine, where something else decides who may connect.
    pub const OPEN: Self = Self(0o666);

    pub fn bits(self) -> u32 {
        self.0
    }

    /// True if every user of the machine may connect.
    pub fn everyone(self) -> bool {
        self.0 & 0o002 != 0
    }
}

impl Default for SocketMode {
    fn default() -> Self {
        Self(0o660)
    }
}

impl TryFrom<String> for SocketMode {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        let digits = text.strip_prefix('0').unwrap_or(&text);
        match u32::from_str_radix(digits, 8) {
            // Connecting takes the right to write; anything else has no meaning.
            Ok(mode) if digits.len() == 3 && mode & !0o666 == 0 => Ok(Self(mode)),
            _ => Err(t!("listen-bad-mode")),
        }
    }
}

impl std::fmt::Display for SocketMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04o}", self.0)
    }
}

/// Where a socket actually is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(address) if canonical(address.ip()).is_unspecified() => address.fmt(f),
            Self::Tcp(address) => write!(f, "http://{address}/"),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

/// A bound socket, before the runtime exists.
#[derive(Debug)]
pub enum Bound {
    Tcp(std::net::TcpListener),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixListener),
}

impl Bound {
    pub fn address(&self) -> std::io::Result<Address> {
        Ok(match self {
            Self::Tcp(socket) => Address::Tcp(socket.local_addr()?),
            #[cfg(unix)]
            Self::Unix(socket) => Address::Unix(
                socket
                    .local_addr()?
                    .as_pathname()
                    .map_or_else(PathBuf::new, Path::to_owned),
            ),
        })
    }

    /// Hands the socket to the runtime.
    pub fn start(self) -> std::io::Result<Listener> {
        Ok(match self {
            Self::Tcp(socket) => {
                socket.set_nonblocking(true)?;
                Listener::Tcp(tokio::net::TcpListener::from_std(socket)?)
            }
            #[cfg(unix)]
            Self::Unix(socket) => {
                socket.set_nonblocking(true)?;
                Listener::Unix(tokio::net::UnixListener::from_std(socket)?)
            }
        })
    }
}

/// A socket that accepts connections.
#[derive(Debug)]
pub enum Listener {
    Tcp(tokio::net::TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

/// An accepted connection.
#[derive(Debug)]
pub enum Stream {
    Tcp(tokio::net::TcpStream, std::net::IpAddr),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl Listener {
    /// Waits for a connection. For Unix sockets the kernel also tells which
    /// user is connecting.
    pub async fn accept(&self) -> std::io::Result<(Stream, Option<u32>)> {
        match self {
            Self::Tcp(socket) => {
                let (stream, peer) = socket.accept().await?;
                Ok((Stream::Tcp(stream, peer.ip()), None))
            }
            #[cfg(unix)]
            Self::Unix(socket) => {
                let (stream, _) = socket.accept().await?;
                let user = stream.peer_cred().ok().map(|c| c.uid());
                Ok((Stream::Unix(stream), user))
            }
        }
    }
}

/// Opens what `listen` asks for.
pub fn bind(listen: &Listen, mode: SocketMode) -> Result<Vec<Bound>, String> {
    let failed = |error: std::io::Error| t!("server-bind-failed", address = listen, error = error);
    match listen {
        Listen::Tcp(address) => {
            let socket = std::net::TcpListener::bind(address).map_err(failed)?;
            Ok(vec![Bound::Tcp(socket)])
        }
        #[cfg(unix)]
        Listen::Unix(path) => Ok(vec![Bound::Unix(bind_unix(path, mode)?)]),
        #[cfg(unix)]
        Listen::Systemd => passed(),
        #[cfg(not(unix))]
        Listen::Unix(_) | Listen::Systemd => {
            let _ = mode;
            Err(failed(std::io::ErrorKind::Unsupported.into()))
        }
    }
}

/// Refuses lists of users that would admit strangers. Inside a user namespace
/// (containers, `PrivateUsers=yes` of systemd) the kernel reports everyone from
/// outside as one and the same user, usually 65534, so that number proves nothing.
pub fn check_users(users: &[u32]) -> Result<(), String> {
    let nobody = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(65534);
    if users.contains(&nobody) || users.contains(&65534) {
        return Err(t!("listen-nobody", user = nobody));
    }
    Ok(())
}

/// Refuses sockets in folders like `/tmp`: where everyone can create files,
/// everyone can also take the name of a socket.
#[cfg(unix)]
pub fn trusted_folder(socket: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let folder = socket
        .parent()
        .filter(|f| !f.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let meta = std::fs::metadata(folder).map_err(|e| crate::config::explain(folder, &e))?;
    if meta.mode() & 0o002 != 0 {
        return Err(t!("listen-open-folder", path = folder.display()));
    }
    Ok(())
}

/// Opens a Unix socket. It appears under its name only with the right access
/// rights, and nothing but our own abandoned socket is ever replaced.
#[cfg(unix)]
fn bind_unix(path: &Path, mode: SocketMode) -> Result<std::os::unix::net::UnixListener, String> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};

    let shown = spk_format::printable_path(path);
    let failed = |error: std::io::Error| {
        t!(
            "server-bind-failed",
            address = format!("unix:{shown}"),
            error = error
        )
    };
    let folder = path.parent().unwrap_or(Path::new("/"));
    trusted_folder(path)?;
    // A private folder, so that nobody can connect before the rights are set.
    let private = folder.join(format!(".nasdepot-{}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&private)
        .map_err(failed)?;
    let temporary = private.join("s");
    let opened = UnixListener::bind(&temporary).and_then(|socket| {
        let rights = std::fs::Permissions::from_mode(mode.bits());
        std::fs::set_permissions(&temporary, rights)?;
        Ok(socket)
    });
    let result = opened.map_err(failed).and_then(|socket| {
        if let Ok(old) = std::fs::symlink_metadata(path) {
            let mine = std::fs::metadata(&temporary).map(|m| m.uid()).ok();
            if !old.file_type().is_socket() || Some(old.uid()) != mine {
                return Err(t!("listen-foreign-file", path = shown));
            }
            if UnixStream::connect(path).is_ok() {
                return Err(t!("listen-in-use", path = shown));
            }
        }
        std::fs::rename(&temporary, path).map_err(failed)?;
        Ok(socket)
    });
    let _ = std::fs::remove_file(&temporary);
    let _ = std::fs::remove_dir(&private);
    result
}

/// The sockets systemd passed to this process.
#[cfg(unix)]
fn passed() -> Result<Vec<Bound>, String> {
    let mut passed = listenfd::ListenFd::from_env();
    let mut out = Vec::new();
    for index in 0..passed.len() {
        // The kind is not known in advance, and a wrong guess consumes nothing.
        if let Ok(Some(socket)) = passed.take_unix_listener(index) {
            out.push(Bound::Unix(socket));
        } else if let Ok(Some(socket)) = passed.take_tcp_listener(index) {
            out.push(Bound::Tcp(socket));
        } else {
            return Err(t!("listen-systemd-kind"));
        }
    }
    // A unit with Accept=yes passes connections, which cannot accept any.
    for socket in &out {
        let listening = match socket {
            Bound::Tcp(socket) => rustix::net::sockopt::socket_acceptconn(socket),
            Bound::Unix(socket) => rustix::net::sockopt::socket_acceptconn(socket),
        };
        if listening != Ok(true) {
            return Err(t!("listen-systemd-kind"));
        }
        // Passed sockets are inherited by every program that is started. The
        // keeper must not get a way to the network like that.
        let closed = match socket {
            Bound::Tcp(socket) => rustix::io::fcntl_setfd(socket, rustix::io::FdFlags::CLOEXEC),
            Bound::Unix(socket) => rustix::io::fcntl_setfd(socket, rustix::io::FdFlags::CLOEXEC),
        };
        closed.map_err(|error| error.to_string())?;
    }
    if out.is_empty() {
        return Err(t!("listen-systemd-none"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_every_kind_of_address() {
        let parse = |text: &str| text.parse::<Listen>();
        assert_eq!(parse("systemd"), Ok(Listen::Systemd));
        assert_eq!(
            parse("unix:/run/nasdepot/http.sock"),
            Ok(Listen::Unix("/run/nasdepot/http.sock".into()))
        );
        assert!(matches!(parse("[::1]:80"), Ok(Listen::Tcp(_))));
        for bad in [
            "",
            "unix:",
            "unix:/",
            "unix:relative.sock",
            "unix:/run/../etc/x",
            "unix:@abstract",
            "localhost:80",
            "/run/x.sock",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(parse(&format!("unix:/{}", "x".repeat(100))).is_err());
        for good in ["127.0.0.1:8080", "unix:/run/a.sock", "systemd"] {
            assert_eq!(parse(good).unwrap().to_string(), good);
        }
    }

    #[test]
    fn access_rights_are_read_strictly() {
        let mode = |text: &str| SocketMode::try_from(text.to_owned());
        assert_eq!(mode("0660").unwrap().bits(), 0o660);
        assert_eq!(mode("600").unwrap().to_string(), "0600");
        assert!(mode("0666").unwrap().everyone());
        assert!(!SocketMode::default().everyone());
        for bad in ["", "0", "0777", "04660", "660x", "+660", "0o660", "0888"] {
            assert!(mode(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_has_its_rights_from_the_start_and_leaves_nothing_behind() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        for mode in [SocketMode::PRIVATE, SocketMode::default()] {
            let socket = bind_unix(&path, mode).unwrap();
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, mode.bits());
            assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
            // While it is in use, nobody else takes it over.
            assert!(bind_unix(&path, mode).is_err());
            assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
            drop(socket);
            // The abandoned socket is replaced in the next round.
        }
    }

    #[test]
    fn the_user_that_stands_for_all_strangers_is_never_admitted() {
        assert!(check_users(&[]).is_ok());
        assert!(check_users(&[0, 33, 1000]).is_ok());
        assert!(check_users(&[65534]).is_err());
        assert!(check_users(&[1000, 65534]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn foreign_files_are_never_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("precious");
        std::fs::write(&file, "data").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        for path in [&file, &link, &folder] {
            assert!(bind_unix(path, SocketMode::default()).is_err());
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"data");
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(bind_unix(&dir.path().join("missing/s"), SocketMode::default()).is_err());
        // A link to a socket is not our socket either.
        let target = dir.path().join("real.sock");
        drop(bind_unix(&target, SocketMode::default()).unwrap());
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(bind_unix(&link, SocketMode::default()).is_err());
        // Where everyone can write, everyone could take the name.
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(bind_unix(&folder.join("s"), SocketMode::default()).is_err());
    }
}
