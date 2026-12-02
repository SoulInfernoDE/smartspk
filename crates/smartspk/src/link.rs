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

/// How the server wants to be spoken to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Postgres,
    /// MariaDB and MySQL.
    Mysql,
}

/// Where the server is.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    pub protocol: Protocol,
    /// A name or an address, or a Unix socket: its folder with PostgreSQL, the socket
    /// itself with MariaDB and MySQL.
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

impl smartspk_db::remote::Connector for Link {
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

/// Larger greetings are none.
const MAX_GREETING: usize = 64 * 1024;

/// Asks for TLS the way MariaDB and MySQL want it: after the server's greeting, which
/// is passed on afterwards as it came. The request says exactly what the keeper will
/// say when it logs in.
async fn encrypted_mysql(
    target: &Target,
    mut stream: tokio::net::TcpStream,
) -> Result<(Box<dyn Wire>, Vec<u8>), String> {
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|error| failed(target, error))?;
    let [a, b, c, sequence] = head;
    let length = usize::from(a) | usize::from(b) << 8 | usize::from(c) << 16;
    let host = spk_format::printable(&target.host);
    if length > MAX_GREETING || sequence != 0 {
        return Err(t!("link-refuses-tls", host = host));
    }
    let mut body = vec![0u8; length];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|error| failed(target, error))?;
    let mut greeting = head.to_vec();
    greeting.extend_from_slice(&body);
    // An error says why nobody may log in, and nothing is sent.
    if body.first() == Some(&0xFF) {
        return Ok((Box::new(stream), greeting));
    }
    if !offers_tls(&body) {
        return Err(t!("link-refuses-tls", host = host));
    }
    let request = smartspk_db::mysql::tls_request();
    let size = u32::try_from(request.len()).map_err(|error| failed(target, error))?;
    let mut packet = size.to_le_bytes();
    packet[3] = 1;
    let mut packet = packet.to_vec();
    packet.extend_from_slice(&request);
    stream
        .write_all(&packet)
        .await
        .map_err(|error| failed(target, error))?;
    let name = target.host.trim_matches(['[', ']']).to_owned();
    let name = ServerName::try_from(name).map_err(|error| failed(target, error))?;
    let config = fetch::tls(target.authority.as_deref())?;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|error| failed(target, error))?;
    Ok((Box::new(stream), greeting))
}

/// Whether a greeting of MariaDB or MySQL offers TLS.
fn offers_tls(body: &[u8]) -> bool {
    const SSL: u16 = 0x0800;
    if body.first() != Some(&10) {
        return false;
    }
    let Some(end) = body.iter().skip(1).position(|byte| *byte == 0) else {
        return false;
    };
    // Version, its end, the number of the connection, eight bytes of the nonce and
    // one that is always zero.
    let at = end.saturating_add(1 + 1 + 4 + 8 + 1);
    match body.get(at..at.saturating_add(2)) {
        Some(&[low, high]) => u16::from_le_bytes([low, high]) & SSL != 0,
        _ => false,
    }
}

/// The connection, and what was read from it already and belongs to the keeper.
async fn connect(target: &Target) -> Result<(Box<dyn Wire>, Vec<u8>), String> {
    if target.host.starts_with('/') {
        let path = match target.protocol {
            Protocol::Postgres => {
                PathBuf::from(&target.host).join(format!(".s.PGSQL.{}", target.port))
            }
            Protocol::Mysql => PathBuf::from(&target.host),
        };
        let stream = tokio::net::UnixStream::connect(&path).await;
        return Ok((
            Box::new(stream.map_err(|error| failed(target, error))?),
            Vec::new(),
        ));
    }
    let stream = tcp(target).await?;
    match (target.tls, target.protocol) {
        (false, _) => Ok((Box::new(stream), Vec::new())),
        (true, Protocol::Postgres) => Ok((encrypted(target, stream).await?, Vec::new())),
        (true, Protocol::Mysql) => encrypted_mysql(target, stream).await,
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
            let (there, already) = connect(&target).await?;
            ours.set_nonblocking(true)
                .map_err(|error| error.to_string())?;
            let mut here = tokio::net::UnixStream::from_std(ours).map_err(|e| e.to_string())?;
            here.write_all(&already)
                .await
                .map_err(|error| error.to_string())?;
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
            protocol: Protocol::Postgres,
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

    /// A greeting of MariaDB or MySQL: version, number, nonce, and the capabilities.
    fn greeting(sequence: u8, tls: bool) -> Vec<u8> {
        let mut body = vec![10];
        body.extend_from_slice(b"8.4.3\0");
        body.extend_from_slice(&[1, 0, 0, 0]);
        body.extend_from_slice(b"abcdefgh\0");
        let flags: u16 = if tls { 0x0a00 } else { 0x0200 };
        body.extend_from_slice(&flags.to_le_bytes());
        body.extend_from_slice(&[45, 2, 0, 0x08, 0x81]);
        let mut packet = u32::try_from(body.len()).unwrap().to_le_bytes();
        packet[3] = sequence;
        [packet.to_vec(), body].concat()
    }

    /// What a server says before TLS is not believed beyond what it has to say.
    #[test]
    fn greetings_are_read_with_care() {
        assert!(offers_tls(&greeting(0, true)[4..]));
        assert!(!offers_tls(&greeting(0, false)[4..]));
        assert!(!offers_tls(&[9, b'x', 0]));
        assert!(!offers_tls(&[10, b'x']));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let huge = {
            let mut head = 0x00FF_FFFFu32.to_le_bytes().to_vec();
            head[3] = 0;
            head
        };
        for (what, sent) in [
            ("too long", huge),
            ("out of order", greeting(1, true)),
            ("without TLS", greeting(0, false)),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                use std::io::{Read as _, Write as _};
                let (mut stream, _) = listener.accept().unwrap();
                stream.write_all(&sent).unwrap();
                // Whatever the client sends now, it should not.
                let mut got = Vec::new();
                let _ = stream.read_to_end(&mut got);
                got
            });
            let target = Target {
                protocol: Protocol::Mysql,
                host: "127.0.0.1".to_owned(),
                port,
                tls: true,
                authority: None,
            };
            let refused = runtime.block_on(in_time(async {
                let stream = tcp(&target).await?;
                encrypted_mysql(&target, stream).await.map(|_| ())
            }));
            assert_eq!(
                refused.unwrap_err(),
                t!("link-refuses-tls", host = "127.0.0.1"),
                "{what}"
            );
            assert_eq!(server.join().unwrap(), Vec::<u8>::new(), "{what}");
        }
        // A server that refuses at once says why, and that reaches the keeper as it came.
        let refusal = b"\x17\0\0\0\xff\x10\x04Too many connections".to_vec();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let sent = refusal.clone();
        let server = std::thread::spawn(move || {
            use std::io::Write as _;
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(&sent).unwrap();
        });
        let target = Target {
            protocol: Protocol::Mysql,
            host: "127.0.0.1".to_owned(),
            port,
            tls: true,
            authority: None,
        };
        let passed = runtime.block_on(in_time(async {
            let stream = tcp(&target).await?;
            encrypted_mysql(&target, stream)
                .await
                .map(|(_, already)| already)
        }));
        assert_eq!(passed.unwrap(), refusal);
        server.join().unwrap();
    }
}
