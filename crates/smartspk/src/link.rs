//! The process that connects to a database server. It has the network and nothing
//! else. For every connection it gets one end of a pair of sockets, and passes on
//! whatever comes between it and the server; the other end stays with the keeper,
//! which has no network.
//!
//! Over the network only with TLS and a certificate that was examined. Without TLS
//! only within this machine, and that is decided by the address that was found, not
//! by the name.

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::PathBuf;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio_rustls::TlsConnector;

use crate::config::{canonical, explain};
use crate::keeper::{receive, send};
use crate::{check, fetch, i18n, sandbox, t};

const CONNECT: Duration = Duration::from_secs(20);
/// Longer than anything the process waits for by itself.
const PATIENCE: Duration = Duration::from_secs(60);

/// Where the server is.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    /// A name or an address, or the folder of a Unix socket.
    pub host: String,
    pub port: u16,
    pub tls: bool,
    /// Certificate authority in PEM. Without it, the usual ones count.
    pub authority: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Hello {
    target: Target,
    language: String,
}

#[derive(Serialize, Deserialize)]
enum Reply {
    Ready { calls: bool },
    Connected,
    Failed(String),
}

/// The keeper's side.
#[derive(Debug)]
struct Process {
    stream: UnixStream,
    child: Child,
    lost: bool,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        let _ = self.child.wait();
    }
}

/// Makes connections. Can be used from several places.
#[derive(Clone, Debug)]
pub struct Link(Arc<Mutex<Process>>);

impl Link {
    /// Starts the process. Has to happen before the sandbox is entered.
    pub fn start(target: &Target) -> Result<Self, String> {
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
            .arg0("smartspk")
            .arg("link")
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|e| failed(&e))?;
        let mut process = Process {
            stream: ours,
            child,
            lost: false,
        };
        let hello = Hello {
            target: target.clone(),
            language: i18n::language().to_owned(),
        };
        let ready = send(&mut process.stream, &hello).and_then(|()| receive(&mut process.stream));
        match ready {
            Ok(Some(Reply::Ready { calls })) => {
                if !calls {
                    tracing::warn!("{}", t!("link-unconfined"));
                }
                Ok(Self(Arc::new(Mutex::new(process))))
            }
            Ok(Some(Reply::Failed(message))) => Err(message),
            _ => Err(t!("link-lost")),
        }
    }
}

impl Process {
    fn connect(&mut self) -> std::io::Result<UnixStream> {
        let lost = || std::io::Error::other(t!("link-lost"));
        if self.lost {
            return Err(lost());
        }
        let (ours, theirs) = UnixStream::pair()?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let passed = [theirs.as_fd()];
        control.push(SendAncillaryMessage::ScmRights(&passed));
        let one = [IoSlice::new(&[1])];
        rustix::net::sendmsg(&self.stream, &one, &mut control, SendFlags::empty())?;
        drop(theirs);
        match receive(&mut self.stream) {
            Ok(Some(Reply::Connected)) => Ok(ours),
            Ok(Some(Reply::Failed(message))) => Err(std::io::Error::other(message)),
            _ => {
                // Whatever comes now does not belong to what is asked for.
                self.lost = true;
                Err(lost())
            }
        }
    }
}

impl smartspk_db::postgres::Connector for Link {
    fn connect(&mut self) -> std::io::Result<UnixStream> {
        let mut process = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        process.connect()
    }
}

trait Wire: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Wire for T {}

async fn in_time<T>(work: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    match tokio::time::timeout(CONNECT, work).await {
        Ok(result) => result,
        Err(_) => Err(t!("fetch-timeout")),
    }
}

fn failed(target: &Target, error: impl std::fmt::Display) -> String {
    let host = spk_format::printable(&target.host);
    let error = spk_format::printable(&error.to_string());
    t!("fetch-failed", host = host, error = error)
}

async fn tcp(target: &Target) -> Result<tokio::net::TcpStream, String> {
    let host = target.host.trim_matches(['[', ']']);
    let found: Vec<SocketAddr> = tokio::net::lookup_host((host, target.port))
        .await
        .map_err(|error| failed(target, error))?
        .collect();
    let mut last = t!("link-no-tls", host = spk_format::printable(&target.host));
    for address in found {
        // Without TLS only within this machine, whatever the name promised.
        if !target.tls && !canonical(address.ip()).is_loopback() {
            continue;
        }
        match tokio::net::TcpStream::connect(address).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(error) => last = failed(target, error),
        }
    }
    Err(last)
}

/// Asks the server for TLS, the way PostgreSQL wants it. There is no way back to a
/// connection that can be read along.
async fn encrypted(
    target: &Target,
    mut stream: tokio::net::TcpStream,
) -> Result<Box<dyn Wire>, String> {
    const REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];
    stream
        .write_all(&REQUEST)
        .await
        .map_err(|error| failed(target, error))?;
    // Exactly one byte: what comes after it has to be encrypted already.
    let mut answer = [0u8; 1];
    stream
        .read_exact(&mut answer)
        .await
        .map_err(|error| failed(target, error))?;
    if answer != *b"S" {
        let host = spk_format::printable(&target.host);
        return Err(t!("link-refuses-tls", host = host));
    }
    let name = target.host.trim_matches(['[', ']']).to_owned();
    let name = ServerName::try_from(name).map_err(|error| failed(target, error))?;
    let config = fetch::tls(target.authority.as_deref())?;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|error| failed(target, error))?;
    Ok(Box::new(stream))
}

async fn connect(target: &Target) -> Result<Box<dyn Wire>, String> {
    if target.host.starts_with('/') {
        let path = PathBuf::from(&target.host).join(format!(".s.PGSQL.{}", target.port));
        let stream = tokio::net::UnixStream::connect(&path).await;
        return Ok(Box::new(stream.map_err(|error| failed(target, error))?));
    }
    let stream = tcp(target).await?;
    if target.tls {
        encrypted(target, stream).await
    } else {
        Ok(Box::new(stream))
    }
}

/// The next socket from the keeper, or nothing if the keeper is gone.
fn next(stream: &UnixStream) -> Option<UnixStream> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut byte = [0u8; 1];
    let got = rustix::net::recvmsg(
        stream,
        &mut [IoSliceMut::new(&mut byte)],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    );
    let got = got.ok()?;
    if got.bytes != 1 {
        return None;
    }
    let mut passed = None;
    for message in control.drain() {
        if let RecvAncillaryMessage::ScmRights(fds) = message {
            passed = fds.last();
        }
    }
    passed.map(UnixStream::from)
}

/// Runs in the process until the keeper is gone.
pub fn run() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    check::name_process(c"smartspk-link");
    let stdin = std::io::stdin().as_fd().try_clone_to_owned();
    let Ok(mut stream) = stdin.map(UnixStream::from) else {
        return ExitCode::FAILURE;
    };
    let Ok(Some(Hello { target, language })) = receive(&mut stream) else {
        return ExitCode::FAILURE;
    };
    i18n::set_language(&language);
    let sandbox = sandbox::enter_link(&target.host);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build();
    let Ok(runtime) = runtime else {
        return ExitCode::FAILURE;
    };
    let ready = Reply::Ready {
        calls: sandbox.calls,
    };
    if send(&mut stream, &ready).is_err() {
        return ExitCode::FAILURE;
    }
    while let Some(ours) = next(&stream) {
        let done = runtime.block_on(in_time(async {
            let there = connect(&target).await?;
            ours.set_nonblocking(true)
                .map_err(|error| error.to_string())?;
            let here = tokio::net::UnixStream::from_std(ours).map_err(|e| e.to_string())?;
            Ok((here, there))
        }));
        let reply = match done {
            Ok((mut here, mut there)) => {
                runtime.spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut here, &mut there).await;
                });
                Reply::Connected
            }
            Err(message) => Reply::Failed(message),
        };
        if send(&mut stream, &reply).is_err() {
            break;
        }
    }
    // Whatever is still on its way was given up by the keeper.
    runtime.shutdown_background();
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name can lead anywhere. What counts is the address that was found.
    #[test]
    fn without_tls_nothing_outside_is_connected_to() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let there = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = there.local_addr().unwrap().port();
        let at = |host: &str, tls: bool| Target {
            host: host.to_owned(),
            port,
            tls,
            authority: None,
        };
        for host in [
            "192.0.2.1",
            "198.51.100.7",
            "::ffff:192.0.2.1",
            "2001:db8::1",
        ] {
            let refused = runtime
                .block_on(in_time(tcp(&at(host, false))))
                .unwrap_err();
            assert_eq!(refused, t!("link-no-tls", host = host), "{host}");
        }
        for host in ["127.0.0.1", "::ffff:127.0.0.1", "localhost"] {
            let found = runtime.block_on(in_time(tcp(&at(host, false))));
            assert!(found.is_ok(), "{host}");
        }
    }
}
