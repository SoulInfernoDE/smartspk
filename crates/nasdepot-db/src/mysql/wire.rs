//! The little of the protocol of MariaDB and MySQL that is needed here: logging in,
//! statements with parameters, and the rows they give back.
//!
//! Nothing is put into a statement: values travel apart from it. Several statements
//! in one, and files the server asks for, are not understood on purpose.

use std::io::{self, Read, Write};
use std::sync::Arc;

use mysql_common::Value;
use mysql_common::auth::plugins::{AuthProc, ChallengeResponsePlugin, Context, Response};
use mysql_common::constants::{CapabilityFlags, Command, StatusFlags};
use mysql_common::io::ParseBuf;
use mysql_common::packets::{
    AuthMoreData, AuthPlugin, AuthSwitchRequest, Column, ComStmtClose,
    ComStmtExecuteRequestBuilder, CommonOkPacket, ErrPacket, HandshakePacket, HandshakeResponse,
    OkPacketDeserializer, ResultSetTerminator, SslRequest, StmtPacket,
};
use mysql_common::proto::codec::error::PacketCodecError;
use mysql_common::proto::sync_framed::MySyncFramed;
use mysql_common::proto::{Binary, MyDeserialize, MySerialize, Text};
use mysql_common::row::RowDeserializer;
use mysql_common::value::ServerSide;

/// Larger answers are none.
const MAX_PACKET: usize = 64 * 1024 * 1024;
/// What the server is told it may send.
const MAX_ASKED: u32 = 16 * 1024 * 1024;
/// utf8mb4. Texts are bytes here anyway.
const CHARSET: u8 = 45;

/// What this client understands. Whoever asks for TLS on its behalf has to ask with
/// exactly these.
pub fn capabilities(tls: bool) -> CapabilityFlags {
    let mut flags = CapabilityFlags::CLIENT_PROTOCOL_41
        | CapabilityFlags::CLIENT_SECURE_CONNECTION
        | CapabilityFlags::CLIENT_PLUGIN_AUTH
        | CapabilityFlags::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CapabilityFlags::CLIENT_LONG_PASSWORD
        | CapabilityFlags::CLIENT_LONG_FLAG
        | CapabilityFlags::CLIENT_TRANSACTIONS
        | CapabilityFlags::CLIENT_DEPRECATE_EOF
        // Rows that were found count, also if nothing in them changed.
        | CapabilityFlags::CLIENT_FOUND_ROWS
        | CapabilityFlags::CLIENT_CONNECT_WITH_DB;
    if tls {
        flags |= CapabilityFlags::CLIENT_SSL;
    }
    flags
}

/// The request for TLS that is sent before the handshake is encrypted.
pub fn tls_request() -> Vec<u8> {
    let mut body = Vec::new();
    SslRequest::new(capabilities(true), MAX_ASKED, CHARSET).serialize(&mut body);
    body
}

/// What went wrong.
#[derive(Debug)]
pub(crate) enum WireError {
    /// The connection is broken, or never was: nobody knows what happened.
    Io(String),
    /// The server said no.
    Server {
        code: u16,
        state: [u8; 5],
        message: String,
    },
    /// The server said something that makes no sense. The connection is useless.
    Protocol(String),
}

impl From<io::Error> for WireError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<PacketCodecError> for WireError {
    fn from(error: PacketCodecError) -> Self {
        match error {
            PacketCodecError::Io(error) => Self::Io(error.to_string()),
            other => Self::Protocol(other.to_string()),
        }
    }
}

fn odd(what: impl std::fmt::Display) -> WireError {
    WireError::Protocol(what.to_string())
}

/// How the connection reached the server.
#[derive(Clone, Copy, Debug)]
pub struct Transport {
    /// Encrypted by whoever made the connection, who asked with [`tls_request`].
    pub tls: bool,
    /// A Unix socket of this machine.
    pub socket: bool,
}

struct Login<'a> {
    password: &'a [u8],
    nonce: Vec<u8>,
    transport: Transport,
}

impl Context for &Login<'_> {
    fn pass(&self) -> &[u8] {
        self.password
    }

    fn is_ipc_transport(&self) -> bool {
        self.transport.socket
    }

    fn is_tls_transport(&self) -> bool {
        self.transport.tls
    }

    fn scramble(&self) -> &[u8] {
        &self.nonce
    }

    fn server_key_pem(&self) -> Option<&[u8]> {
        None
    }
}

/// The result of a statement.
#[derive(Debug, Default)]
pub(crate) struct Answer {
    pub(crate) rows: Vec<Vec<Value>>,
    pub(crate) affected: u64,
    pub(crate) inserted: u64,
}

/// One connection.
pub(crate) struct Wire<S> {
    framed: MySyncFramed<S>,
    version: String,
    broken: bool,
}

impl<S> std::fmt::Debug for Wire<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Wire({})", self.version)
    }
}

/// Which way of logging in may be used. Passwords in plain text only where nobody
/// can read along.
fn allowed(plugin: &AuthPlugin<'_>, transport: Transport) -> bool {
    match plugin {
        AuthPlugin::MysqlNativePassword
        | AuthPlugin::CachingSha2Password
        | AuthPlugin::Sha256Password => true,
        AuthPlugin::MysqlClearPassword => transport.tls || transport.socket,
        _ => false,
    }
}

impl<S: Read + Write> Wire<S> {
    /// Logs in. The server's greeting is the first thing on the stream, also when
    /// somebody else asked for TLS before.
    pub(crate) fn open(
        stream: S,
        user: &str,
        password: &str,
        database: &str,
        transport: Transport,
    ) -> Result<Self, WireError> {
        let mut framed = MySyncFramed::new(stream);
        framed.codec_mut().max_allowed_packet = MAX_PACKET;
        let mut this = Self {
            framed,
            version: String::new(),
            broken: false,
        };
        let greeting = this.next()?;
        if greeting.first() == Some(&0xFF) {
            return Err(server_error(&greeting));
        }
        let hello = HandshakePacket::deserialize((), &mut ParseBuf(&greeting)).map_err(odd)?;
        let mut needed = capabilities(transport.tls);
        // MariaDB uses the first one for something else.
        needed.remove(CapabilityFlags::CLIENT_SSL | CapabilityFlags::CLIENT_LONG_PASSWORD);
        if !hello.capabilities().contains(needed) {
            return Err(odd("the server is too old"));
        }
        this.version = hello.server_version_str().into_owned();
        let flags = capabilities(transport.tls);
        if transport.tls {
            // Sent already by whoever made the connection, but it counts.
            let mut sent = bytes::BytesMut::new();
            let mut request = tls_request();
            this.framed
                .codec_mut()
                .encode(&mut &request[..], &mut sent)?;
            request.clear();
        }
        let plugin = hello
            .auth_plugin()
            .unwrap_or(AuthPlugin::MysqlNativePassword)
            .into_owned();
        let mut login = Login {
            password: password.as_bytes(),
            nonce: hello.nonce(),
            transport,
        };
        if !allowed(&plugin, transport) {
            return Err(odd("a way of logging in that is not allowed here"));
        }
        let mut proc = AuthProc::init(&plugin).map_err(odd)?;
        let first = proc.run(&login, &login.nonce.clone()).map_err(odd)?;
        let response = HandshakeResponse::new(
            first.data().map(<[u8]>::to_vec),
            hello.server_version_parsed().unwrap_or_default(),
            Some(user.as_bytes()),
            Some(database.as_bytes()),
            Some(plugin),
            flags,
            None,
            MAX_ASKED,
        );
        this.send(&response, false)?;
        loop {
            let packet = this.next()?;
            match packet.first() {
                Some(0x00) => return Ok(this),
                Some(0xFF) => return Err(server_error(&packet)),
                Some(0xFE) => {
                    let switch =
                        AuthSwitchRequest::deserialize((), &mut ParseBuf(&packet)).map_err(odd)?;
                    let plugin = switch.auth_plugin().into_owned();
                    if !allowed(&plugin, transport) {
                        return Err(odd("a way of logging in that is not allowed here"));
                    }
                    login.nonce = switch.plugin_data().to_vec();
                    proc = AuthProc::init(&plugin).map_err(odd)?;
                    let answer = proc.run(&login, &login.nonce.clone()).map_err(odd)?;
                    this.send_raw(answer.data().unwrap_or_default())?;
                }
                Some(0x01) => {
                    let more =
                        AuthMoreData::deserialize((), &mut ParseBuf(&packet)).map_err(odd)?;
                    match proc.run(&login, more.data()).map_err(odd)? {
                        Response::Next { packet } | Response::Last { packet } => {
                            if let Some(packet) = packet {
                                this.send_raw(&packet)?;
                            }
                        }
                    }
                }
                _ => return Err(odd("an unexpected answer while logging in")),
            }
        }
    }

    /// What the server calls itself in its greeting.
    pub(crate) fn version(&self) -> &str {
        &self.version
    }

    /// Whether the connection can be used for the next statement.
    pub(crate) fn usable(&self) -> bool {
        !self.broken
    }

    fn next(&mut self) -> Result<Vec<u8>, WireError> {
        let mut packet = Vec::new();
        match self.framed.next_packet(&mut packet) {
            Ok(true) => Ok(packet),
            Ok(false) => {
                self.broken = true;
                Err(WireError::Io("the server closed the connection".into()))
            }
            Err(error) => {
                self.broken = true;
                Err(error.into())
            }
        }
    }

    fn send(&mut self, item: &impl MySerialize, command: bool) -> Result<(), WireError> {
        let mut body = Vec::new();
        item.serialize(&mut body);
        if command {
            self.framed.codec_mut().reset_seq_id();
        }
        self.send_raw(&body)
    }

    fn send_raw(&mut self, body: &[u8]) -> Result<(), WireError> {
        let sent = self.framed.send(&mut &body[..]);
        if sent.is_err() {
            self.broken = true;
        }
        Ok(sent?)
    }

    fn command(&mut self, command: Command, body: &[u8]) -> Result<(), WireError> {
        let mut packet = vec![command as u8];
        packet.extend_from_slice(body);
        self.framed.codec_mut().reset_seq_id();
        self.send_raw(&packet)
    }

    /// A statement without parameters.
    pub(crate) fn query(&mut self, sql: &str) -> Result<Answer, WireError> {
        self.command(Command::COM_QUERY, sql.as_bytes())?;
        self.result(false)
    }

    /// A statement with parameters, which never become a part of it.
    pub(crate) fn execute(&mut self, sql: &str, params: &[Value]) -> Result<Answer, WireError> {
        self.command(Command::COM_STMT_PREPARE, sql.as_bytes())?;
        let first = self.next()?;
        if first.first() == Some(&0xFF) {
            return Err(server_error(&first));
        }
        let statement = StmtPacket::deserialize((), &mut ParseBuf(&first)).map_err(|e| {
            self.broken = true;
            odd(e)
        })?;
        let id = statement.statement_id();
        let described =
            u32::from(statement.num_params()).saturating_add(u32::from(statement.num_columns()));
        for _ in 0..described {
            self.next()?;
        }
        let result = if usize::from(statement.num_params()) == params.len() {
            let (request, long) = ComStmtExecuteRequestBuilder::new(id).build(params);
            if long {
                Err(odd("a value that is too large"))
            } else {
                self.send(&request, true).and_then(|()| self.result(true))
            }
        } else {
            Err(odd("the number of parameters"))
        };
        if self.usable() {
            self.send(&ComStmtClose::new(id), true)?;
        }
        result
    }

    /// Whether the server still answers.
    pub(crate) fn ping(&mut self) -> Result<(), WireError> {
        self.command(Command::COM_PING, &[])?;
        self.result(false).map(|_| ())
    }

    fn result(&mut self, binary: bool) -> Result<Answer, WireError> {
        let first = self.next()?;
        let answer = match first.first() {
            Some(0x00) => {
                let ok = ParseBuf(&first)
                    .parse::<OkPacketDeserializer<'_, CommonOkPacket>>(capabilities(false))
                    .map_err(odd)?
                    .into_inner();
                self.single(ok.status_flags())?;
                return Ok(Answer {
                    rows: Vec::new(),
                    affected: ok.affected_rows(),
                    inserted: ok.last_insert_id().unwrap_or_default(),
                });
            }
            Some(0xFF) => return Err(server_error(&first)),
            // A file of this machine, which nobody may ask for.
            Some(0xFB) => {
                self.broken = true;
                return Err(odd("the server asked for a file"));
            }
            _ => {
                let count = ParseBuf(&first)
                    .checked_eat_lenenc_int()
                    .ok_or_else(|| odd("no number of columns"))?;
                let count = usize::try_from(count).map_err(odd)?;
                if count > 1000 {
                    self.broken = true;
                    return Err(odd("too many columns"));
                }
                let mut columns = Vec::with_capacity(count);
                for _ in 0..count {
                    let packet = self.next()?;
                    columns.push(Column::deserialize((), &mut ParseBuf(&packet)).map_err(odd)?);
                }
                let columns: Arc<[Column]> = columns.into();
                let mut answer = Answer::default();
                loop {
                    let packet = self.next()?;
                    match packet.first() {
                        Some(0xFE) if packet.len() < 0x00FF_FFFF => {
                            let end = ParseBuf(&packet)
                                .parse::<OkPacketDeserializer<'_, ResultSetTerminator>>(
                                    capabilities(false),
                                )
                                .map_err(odd)?
                                .into_inner();
                            self.single(end.status_flags())?;
                            break;
                        }
                        Some(0xFF) => return Err(server_error(&packet)),
                        _ => {
                            let mut buf = ParseBuf(&packet);
                            let row = if binary {
                                RowDeserializer::<ServerSide, Binary>::deserialize(
                                    columns.clone(),
                                    &mut buf,
                                )
                                .map_err(odd)?
                                .into_inner()
                            } else {
                                RowDeserializer::<(), Text>::deserialize(columns.clone(), &mut buf)
                                    .map_err(odd)?
                                    .into_inner()
                            };
                            answer.rows.push(row.unwrap());
                        }
                    }
                }
                answer
            }
        };
        Ok(answer)
    }

    /// Only one result per statement is understood. Whatever came with more is not
    /// something this client asked for.
    fn single(&mut self, status: StatusFlags) -> Result<(), WireError> {
        if status.contains(StatusFlags::SERVER_MORE_RESULTS_EXISTS) {
            self.broken = true;
            return Err(odd("more than one result"));
        }
        Ok(())
    }
}

fn server_error(packet: &[u8]) -> WireError {
    let parsed = ParseBuf(packet).parse::<ErrPacket<'_>>(capabilities(false));
    match parsed {
        Ok(ErrPacket::Error(error)) => WireError::Server {
            code: error.error_code(),
            state: error
                .sql_state_ref()
                .map_or(*b"HY000", mysql_common::packets::SqlState::as_bytes),
            message: String::from_utf8_lossy(error.message_ref()).into_owned(),
        },
        _ => odd("an error that cannot be read"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use std::os::unix::net::UnixStream;

    /// A server that says what it is told to, one packet after the other, and keeps
    /// what it got.
    fn server(
        plugin: &'static str,
        answers: Vec<Vec<u8>>,
    ) -> (UnixStream, std::thread::JoinHandle<Vec<Vec<u8>>>) {
        server_with(
            capabilities(true) | CapabilityFlags::CLIENT_LOCAL_FILES,
            plugin,
            answers,
        )
    }

    fn server_with(
        flags: CapabilityFlags,
        plugin: &'static str,
        answers: Vec<Vec<u8>>,
    ) -> (UnixStream, std::thread::JoinHandle<Vec<Vec<u8>>>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        // A client that waits for more than it should fails, and does not hang.
        let time = Some(std::time::Duration::from_secs(5));
        ours.set_read_timeout(time).unwrap();
        theirs.set_read_timeout(time).unwrap();
        let handle = std::thread::spawn(move || {
            let mut framed = MySyncFramed::new(theirs);
            let hello = HandshakePacket::new(
                10,
                &b"8.4.3"[..],
                1,
                *b"abcdefgh",
                // Like the servers: with a zero at the end.
                Some(&b"ijklmnopqrst\0"[..]),
                flags,
                45,
                StatusFlags::empty(),
                Some(format!("{plugin}\0").into_bytes()),
            );
            let mut body = Vec::new();
            hello.serialize(&mut body);
            framed.send(&mut &body[..]).unwrap();
            let mut got = Vec::new();
            let mut packet = Vec::new();
            if !framed.next_packet(&mut packet).unwrap_or(false) {
                return got;
            }
            got.push(packet);
            for answer in answers {
                if answer.first() == Some(&0x03) {
                    // A command begins anew.
                    framed.codec_mut().reset_seq_id();
                    let mut packet = Vec::new();
                    if !framed.next_packet(&mut packet).unwrap_or(false) {
                        return got;
                    }
                    got.push(packet);
                    continue;
                }
                if framed.send(&mut &answer[..]).is_err() {
                    break;
                }
            }
            let mut rest = Vec::new();
            while framed.next_packet(&mut rest).unwrap_or(false) {
                got.push(std::mem::take(&mut rest));
            }
            got
        });
        (ours, handle)
    }

    const PLAIN: Transport = Transport {
        tls: false,
        socket: false,
    };

    const OK: [u8; 7] = [0, 0, 0, 2, 0, 0, 0];

    #[test]
    fn passwords_are_not_sent_readable() {
        let mut switch = vec![0xFE];
        switch.extend_from_slice(b"mysql_clear_password\0");
        let (stream, handle) = server("mysql_native_password", vec![switch]);
        let refused = Wire::open(stream, "me", "secret", "db", PLAIN);
        assert!(matches!(refused, Err(WireError::Protocol(_))));
        let got = handle.join().unwrap();
        assert!(
            got.iter()
                .all(|packet| !packet.windows(6).any(|w| w == b"secret"))
        );
        // Old ways of logging in neither.
        for plugin in ["mysql_old_password", "client_ed25519", "dialog"] {
            let (stream, handle) = server(plugin, vec![]);
            let refused = Wire::open(stream, "me", "secret", "db", PLAIN);
            assert!(matches!(refused, Err(WireError::Protocol(_))), "{plugin}");
            // Nothing at all was sent.
            assert_eq!(handle.join().unwrap(), Vec::<Vec<u8>>::new(), "{plugin}");
        }
    }

    #[test]
    fn servers_that_cannot_do_enough_get_nothing() {
        for missing in [
            CapabilityFlags::CLIENT_DEPRECATE_EOF,
            CapabilityFlags::CLIENT_PROTOCOL_41,
            CapabilityFlags::CLIENT_FOUND_ROWS,
        ] {
            let mut flags = capabilities(true);
            flags.remove(missing);
            let (stream, handle) = server_with(flags, "mysql_native_password", vec![]);
            let refused = Wire::open(stream, "me", "secret", "db", PLAIN);
            assert!(
                matches!(refused, Err(WireError::Protocol(_))),
                "{missing:?}"
            );
            assert_eq!(handle.join().unwrap(), Vec::<Vec<u8>>::new(), "{missing:?}");
        }
    }

    #[test]
    fn files_are_not_given_away() {
        let mut ask = vec![0xFB];
        ask.extend_from_slice(b"/etc/passwd");
        let answers = vec![OK.to_vec(), vec![3], ask];
        let (stream, handle) = server("mysql_native_password", answers);
        let mut wire = Wire::open(stream, "me", "secret", "db", PLAIN).unwrap();
        // Refused at once, not given up after waiting.
        let refused = wire.query("SELECT 1");
        assert!(
            matches!(refused, Err(WireError::Protocol(_))),
            "{refused:?}"
        );
        assert!(!wire.usable());
        drop(wire);
        let got = handle.join().unwrap();
        // The login and the statement, and nothing that came from a file.
        assert_eq!(got.len(), 2, "{got:?}");
        // Neither files nor several statements were asked for.
        let flags = u32::from_le_bytes(got[0][..4].try_into().unwrap());
        assert_eq!(flags & CapabilityFlags::CLIENT_LOCAL_FILES.bits(), 0);
        assert_eq!(flags & CapabilityFlags::CLIENT_MULTI_STATEMENTS.bits(), 0);
    }

    #[test]
    fn one_result_per_statement() {
        let more = [0, 0, 0, 0x08, 0, 0, 0];
        let answers = vec![OK.to_vec(), vec![3], more.to_vec()];
        let (stream, handle) = server("mysql_native_password", answers);
        let mut wire = Wire::open(stream, "me", "secret", "db", PLAIN).unwrap();
        let refused = wire.query("DO 1");
        assert!(
            matches!(refused, Err(WireError::Protocol(_))),
            "{refused:?}"
        );
        assert!(!wire.usable());
        drop(wire);
        drop(handle.join());
    }

    #[test]
    fn answers_without_end_are_not_waited_for() {
        // 5000 columns are announced.
        let answers = vec![OK.to_vec(), vec![3], vec![0xFC, 0x88, 0x13]];
        let (stream, handle) = server("mysql_native_password", answers);
        let mut wire = Wire::open(stream, "me", "secret", "db", PLAIN).unwrap();
        let refused = wire.query("SELECT 1");
        assert!(
            matches!(refused, Err(WireError::Protocol(_))),
            "{refused:?}"
        );
        assert!(!wire.usable());
        drop(wire);
        drop(handle.join());
    }

    #[test]
    fn the_request_for_tls_says_what_the_login_says() {
        let request = tls_request();
        assert_eq!(request.len(), 32);
        let flags = u32::from_le_bytes(request[..4].try_into().unwrap());
        assert_eq!(flags, capabilities(true).bits());
        assert_ne!(flags & CapabilityFlags::CLIENT_SSL.bits(), 0);
    }
}
