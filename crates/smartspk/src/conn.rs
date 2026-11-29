//! Accepts connections and protects them against slow or greedy clients.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, Sleep, sleep};

use crate::listen::{Listener, Stream};

const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const DRAIN: Duration = Duration::from_secs(10);

/// Who is at the other end of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    Tcp(IpAddr),
    /// Somebody on this machine, whom the socket's access rights admitted.
    Unix,
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub connections: usize,
    /// Users who may connect to Unix sockets; empty means all.
    pub users: Vec<u32>,
}

/// Serves all listeners until `stop` completes, then lets running requests finish.
pub async fn serve(
    listeners: Vec<Listener>,
    router: Router,
    limits: Limits,
    stop: impl Future<Output = ()>,
) {
    let slots = Arc::new(Semaphore::new(limits.connections));
    let limits = Arc::new(limits);
    let (closing, closed) = watch::channel(false);
    let accepting: Vec<_> = listeners
        .into_iter()
        .map(|listener| {
            tokio::spawn(accept(
                listener,
                router.clone(),
                Arc::clone(&limits),
                Arc::clone(&slots),
                closed.clone(),
            ))
        })
        .collect();
    stop.await;
    let _ = closing.send(true);
    for task in accepting {
        let _ = task.await;
    }
    let all = u32::try_from(limits.connections).unwrap_or(u32::MAX);
    let _ = tokio::time::timeout(DRAIN, slots.acquire_many(all)).await;
}

async fn accept(
    listener: Listener,
    router: Router,
    limits: Arc<Limits>,
    slots: Arc<Semaphore>,
    closed: watch::Receiver<bool>,
) {
    let mut stop = closed.clone();
    let stop = async move {
        let _ = stop.wait_for(|stop| *stop).await;
    };
    tokio::pin!(stop);
    loop {
        let permit = tokio::select! {
            () = &mut stop => return,
            permit = Arc::clone(&slots).acquire_owned() => permit,
        };
        let Ok(permit) = permit else { return };
        let accepted = tokio::select! {
            () = &mut stop => return,
            accepted = listener.accept() => accepted,
        };
        let Ok((stream, user)) = accepted else {
            // Out of file descriptors or similar: wait instead of spinning.
            sleep(Duration::from_millis(100)).await;
            continue;
        };
        if !limits.users.is_empty()
            && matches!(stream, Stream::Unix(_))
            && !user.is_some_and(|user| limits.users.contains(&user))
        {
            tracing::warn!(
                "{}",
                crate::t!(
                    "socket-user-refused",
                    user = user.map_or_else(|| "?".to_owned(), |u| u.to_string())
                )
            );
            continue;
        }
        let router = router.clone();
        let closed = closed.clone();
        tokio::spawn(async move {
            match stream {
                Stream::Tcp(stream, ip) => {
                    let _ = stream.set_nodelay(true);
                    connection(stream, Peer::Tcp(ip), router, closed).await;
                }
                #[cfg(unix)]
                Stream::Unix(stream) => connection(stream, Peer::Unix, router, closed).await,
            }
            drop(permit);
        });
    }
}

async fn connection<S>(stream: S, peer: Peer, router: Router, mut closing: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = TowerToHyperService::new(router.layer(axum::Extension(peer)));
    let io = TokioIo::new(Patient::new(stream));
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(32 * 1024)
        .max_headers(64)
        .serve_connection(io, service);
    tokio::pin!(connection);
    tokio::select! {
        _ = connection.as_mut() => {}
        () = async { let _ = closing.wait_for(|stop| *stop).await; } => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
    }
}

/// Completes when the process is asked to stop.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// A stream that gives up when the peer stops reading.
#[derive(Debug)]
struct Patient<S> {
    inner: S,
    timer: Pin<Box<Sleep>>,
    waiting: bool,
    limit: Duration,
}

impl<S> Patient<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            timer: Box::pin(sleep(WRITE_TIMEOUT)),
            waiting: false,
            limit: WRITE_TIMEOUT,
        }
    }

    fn bounded<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>> {
        if result.is_ready() {
            self.waiting = false;
            return result;
        }
        if !self.waiting {
            self.waiting = true;
            let until = Instant::now()
                .checked_add(self.limit)
                .unwrap_or_else(Instant::now);
            self.timer.as_mut().reset(until);
        }
        ready!(self.timer.as_mut().poll(cx));
        Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Patient<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Patient<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        self.bounded(cx, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        self.bounded(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.bounded(cx, result)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    pub(crate) async fn get(address: SocketAddr, path: &str) -> String {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.unwrap();
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn a_peer_that_does_not_read_is_dropped() {
        let (ours, _theirs) = tokio::io::duplex(16);
        let mut patient = Patient::new(ours);
        patient.limit = Duration::from_millis(50);
        let result = patient.write_all(&[0; 1024]).await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn the_number_of_connections_is_limited_and_shutdown_is_clean() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let router = Router::new().route("/", axum::routing::get(|| async { "ok" }));
        let server = tokio::spawn(serve(
            vec![Listener::Tcp(listener)],
            router,
            Limits {
                connections: 1,
                users: Vec::new(),
            },
            async {
                let _ = stopped.await;
            },
        ));
        let mut idle = TcpStream::connect(address).await.unwrap();
        idle.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buffer = [0; 512];
        assert!(idle.read(&mut buffer).await.unwrap() > 0);
        // The only slot is taken, so a second client waits.
        let second = tokio::time::timeout(Duration::from_millis(200), get(address, "/")).await;
        assert!(second.is_err());
        drop(idle);
        assert!(get(address, "/").await.starts_with("HTTP/1.1 200"));
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
    }
}
