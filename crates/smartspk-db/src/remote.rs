//! What a database on a server needs from the program: a connection, and who it is.

use std::fmt;
use std::io;
use std::os::unix::net::UnixStream;

/// Makes connections to the server, encrypted if that is necessary.
pub trait Connector: fmt::Debug + Send {
    fn connect(&mut self) -> io::Result<UnixStream>;
}

/// Who we are for the server.
#[derive(Clone)]
pub struct Login {
    pub user: String,
    pub password: Option<String>,
    pub database: String,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Login({} {})", self.user, self.database)
    }
}
