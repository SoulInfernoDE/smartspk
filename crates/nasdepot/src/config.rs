//! Configuration file (TOML) and the safety rules that apply to it.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::listen::{Address, Listen, SocketMode};
use crate::t;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
#[allow(clippy::struct_excessive_bools)]
pub struct Config {
    /// Folder with SPK files.
    pub folder: PathBuf,
    /// Folder for the database and stored packages. Unset, nasdepot writes
    /// nothing at all.
    pub data: Option<PathBuf>,
    pub listen: Listen,
    /// Access rights of a Unix socket.
    pub socket_mode: SocketMode,
    /// Users who may connect to a Unix socket. Empty means everyone whom the
    /// access rights admit.
    pub socket_users: Vec<u32>,
    /// Believe the `X-Forwarded-For` of whoever connects to a Unix socket.
    pub trust_socket_proxy: bool,
    /// Address under which devices reach the server. Links use it.
    pub public_url: Option<String>,
    /// Required to listen on anything but a loopback address without `allow_from`.
    pub public: bool,
    /// Only these networks may use the feed. Empty means everyone who can connect.
    pub allow_from: Vec<IpNet>,
    /// Proxies whose `X-Forwarded-For` is trusted.
    pub trusted_proxies: Vec<IpNet>,
    pub beta: Beta,
    /// Offer what belongs to no private feed to everybody who can connect.
    pub main_feed: bool,
    /// Seconds between two looks at the folder, for drives that do not report
    /// changes. Unset, the folder is left alone until the system reports one.
    pub rescan_seconds: Option<u64>,
    pub limits: LimitsConfig,
    /// Packages sent over the network. Off unless it is switched on.
    pub uploads: UploadsConfig,
    /// Packages taken over from other servers. Off unless it is switched on.
    pub imports: ImportsConfig,
    /// Where everything is kept. A file in the data folder unless told otherwise.
    pub database: DatabaseConfig,
    /// Numbers of downloads. Off unless it is switched on.
    pub statistics: StatisticsConfig,
    /// Numbers about the server. Off unless it has an address.
    pub metrics: MetricsConfig,
    /// Pages for people who open an address in a browser.
    pub catalog: bool,
    /// Language of log messages (`en`, `de`).
    pub language: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            folder: PathBuf::new(),
            data: None,
            listen: Listen::default(),
            socket_mode: SocketMode::default(),
            socket_users: Vec::new(),
            trust_socket_proxy: false,
            public_url: None,
            public: false,
            allow_from: Vec::new(),
            trusted_proxies: Vec::new(),
            beta: Beta::Channel,
            main_feed: true,
            rescan_seconds: None,
            limits: LimitsConfig::default(),
            uploads: UploadsConfig::default(),
            imports: ImportsConfig::default(),
            database: DatabaseConfig::default(),
            statistics: StatisticsConfig::default(),
            metrics: MetricsConfig::default(),
            catalog: true,
            language: None,
        }
    }
}

/// Who gets packages with `beta="yes"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Beta {
    /// Devices with beta updates enabled.
    Channel,
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    pub requests_per_minute: u32,
    pub downloads_per_minute: u32,
    pub concurrent_downloads: usize,
    pub connections: usize,
    pub max_spk_bytes: u64,
    pub max_files: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            requests_per_minute: 120,
            downloads_per_minute: 20,
            concurrent_downloads: 16,
            connections: 256,
            max_spk_bytes: 2 * 1024 * 1024 * 1024,
            max_files: 5000,
        }
    }
}

/// Who may send packages, and how much of everything.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct UploadsConfig {
    pub enabled: bool,
    /// An address of its own. Without it, uploads arrive where the feed is.
    #[serde(skip_serializing)]
    pub listen: Option<Listen>,
    /// Only from these networks, in addition to what a token says.
    pub allow_from: Vec<IpNet>,
    /// Accept tokens although the address in `public_url` is not HTTPS.
    pub allow_http: bool,
    /// Accept workflows of a CI that show a statement instead of a token. Asks their
    /// servers for keys, which takes a connection to the outside.
    pub identities: bool,
    /// Uploads at the same time.
    pub concurrent: usize,
    /// Uploads within an hour with the same token.
    pub per_hour: usize,
    /// Packages of one token that nobody released yet.
    pub max_waiting: usize,
    /// Packages that nobody released are thrown away after so many days.
    pub waiting_days: u32,
    /// Everything in the data folder together.
    pub max_total_bytes: u64,
    /// So much has to stay free on the drive.
    pub min_free_bytes: u64,
}

impl Default for UploadsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: None,
            identities: false,
            allow_from: Vec::new(),
            allow_http: false,
            concurrent: 4,
            per_hour: 60,
            max_waiting: 20,
            waiting_days: 30,
            max_total_bytes: 50 * 1024 * 1024 * 1024,
            min_free_bytes: 1024 * 1024 * 1024,
        }
    }
}

/// Whether other servers are asked for releases, and how often.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct ImportsConfig {
    pub enabled: bool,
    /// Minutes between two looks. 0: only when a webhook asks for it.
    pub every_minutes: u32,
}

impl Default for ImportsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            every_minutes: 60,
        }
    }
}

impl ImportsConfig {
    pub fn every(&self) -> Option<std::time::Duration> {
        (self.every_minutes > 0)
            .then(|| std::time::Duration::from_secs(u64::from(self.every_minutes) * 60))
    }
}

/// What keeps everything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseKind {
    #[default]
    Sqlite,
    Postgres,
    Mariadb,
    Mysql,
}

impl DatabaseKind {
    /// How the server is spoken to. MariaDB and MySQL speak the same way.
    pub fn family(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            Self::Postgres => "postgres",
            Self::Mariadb | Self::Mysql => "mysql",
        }
    }
}

/// Where the database is. Passwords are in a file of their own.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct DatabaseConfig {
    pub kind: DatabaseKind,
    /// A name, an address, or a Unix socket: its folder with PostgreSQL, the socket
    /// itself with MariaDB and MySQL.
    pub host: String,
    /// The usual one of the kind if there is none.
    pub port: Option<u16>,
    pub name: String,
    pub user: String,
    pub password_file: Option<PathBuf>,
    /// Certificate authority, instead of the usual ones.
    pub ca_file: Option<PathBuf>,
    /// Over the network always, within this machine only if this is set.
    pub tls: Option<bool>,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            kind: DatabaseKind::Sqlite,
            host: "localhost".to_owned(),
            port: None,
            name: "nasdepot".to_owned(),
            user: "nasdepot".to_owned(),
            password_file: None,
            ca_file: None,
            tls: None,
        }
    }
}

impl DatabaseConfig {
    /// Whether the host is this machine, going by its name. The address that is found
    /// has to be one as well.
    fn local(&self) -> bool {
        let address = self
            .host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>();
        self.host.starts_with('/')
            || self.host == "localhost"
            || address.is_ok_and(|ip| canonical(ip).is_loopback())
    }

    pub fn tls(&self) -> bool {
        self.tls.unwrap_or(!self.local())
    }

    pub fn port(&self) -> u16 {
        self.port.unwrap_or(match self.kind {
            DatabaseKind::Mariadb | DatabaseKind::Mysql => 3306,
            _ => 5432,
        })
    }

    /// For commands, which do not need the rest of the configuration.
    pub fn check_for_use(&self) -> Result<(), String> {
        if self.kind == DatabaseKind::Sqlite {
            return Ok(());
        }
        self.check()
    }

    pub fn check(&self) -> Result<(), String> {
        let host = self.host.as_str();
        let sound = |text: &str, more: &str| {
            !text.is_empty()
                && text.len() <= 200
                && text
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || more.contains(c))
        };
        let folder = host.starts_with('/') && !host.contains("..") && sound(host, "/._-");
        if !folder && !sound(host, ".-:[]") {
            return Err(t!("database-bad-host"));
        }
        // A password that travels readable is a stolen password.
        if !self.tls() && !self.local() {
            return Err(t!("database-without-tls"));
        }
        if self.tls() && host.starts_with('/') {
            return Err(t!("database-tls-socket"));
        }
        if self.port() == 0 || !sound(&self.name, "_-.") || !sound(&self.user, "_-.") {
            return Err(t!("database-bad-name"));
        }
        Ok(())
    }
}

/// What is counted, and how long that is kept.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StatisticsConfig {
    pub enabled: bool,
    /// Show the numbers to everybody, in Package Center and on the pages.
    pub publish: bool,
    /// Minutes for which numbers are gathered before they are written.
    pub write_minutes: u32,
    pub keep_days: u32,
}

impl Default for StatisticsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            publish: false,
            write_minutes: 360,
            keep_days: 400,
        }
    }
}

/// Where numbers about the server can be asked for.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MetricsConfig {
    pub listen: Option<Listen>,
    /// Networks besides this machine.
    pub allow_from: Vec<IpNet>,
}

/// Reads a text file. The message names owner and mode, because unreadable
/// files are the most common mistake with containers.
pub fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|error| explain(path, &error))
}

/// An I/O error in words that help: who owns the file, its mode and who asks.
pub fn explain(path: &Path, error: &std::io::Error) -> String {
    let shown = spk_format::printable_path(path);
    #[cfg(unix)]
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        use std::os::unix::fs::MetadataExt;
        let me = uid().map_or_else(|| "?".to_owned(), |uid| uid.to_string());
        return match std::fs::metadata(path) {
            Ok(meta) => t!(
                "file-denied",
                path = shown,
                owner = meta.uid(),
                group = meta.gid(),
                mode = format!("{:04o}", meta.mode() & 0o7777),
                user = me
            ),
            Err(_) => t!("file-denied-parent", path = shown, user = me),
        };
    }
    t!("file-failed", path = shown, error = error)
}

/// The user this process runs as.
pub fn uid() -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").ok().map(|m| m.uid())
    }
    #[cfg(not(unix))]
    None
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = read_text(path)?;
        toml::from_str(&text).map_err(|error| {
            t!(
                "config-invalid",
                path = path.display(),
                error = error.to_string().trim()
            )
        })
    }

    /// Refuses settings that would expose the server by accident.
    pub fn check(&self) -> Result<(), String> {
        if self.folder.as_os_str().is_empty() && self.data.is_none() {
            return Err(t!("config-no-folder"));
        }
        if let Some(data) = &self.data
            && (data.as_os_str().is_empty()
                || (!self.folder.as_os_str().is_empty() && overlap(data, &self.folder)))
        {
            return Err(t!("config-data-in-folder"));
        }
        match &self.listen {
            Listen::Tcp(address) => self.check_address(&Address::Tcp(*address))?,
            Listen::Unix(path) => self.check_address(&Address::Unix(path.clone()))?,
            // What systemd passes is checked when it is known.
            Listen::Systemd => {
                if self.public_url.is_none() {
                    return Err(t!("config-no-public-url", address = self.listen));
                }
            }
        }
        if let Some(url) = &self.public_url
            && !valid_url(url)
        {
            return Err(t!("config-bad-url", url = spk_format::printable(url)));
        }
        if let Some(net) = self.trusted_proxies.iter().find(|n| n.prefix_len() == 0) {
            return Err(t!("config-proxy-everyone", net = net));
        }
        self.check_uploads()?;
        self.check_database()?;
        self.check_numbers()?;
        let limits = &self.limits;
        let uploads = &self.uploads;
        for (name, zero) in [
            ("rescan_seconds", self.rescan_seconds == Some(0)),
            ("requests_per_minute", limits.requests_per_minute == 0),
            ("downloads_per_minute", limits.downloads_per_minute == 0),
            ("concurrent_downloads", limits.concurrent_downloads == 0),
            ("connections", limits.connections == 0),
            ("max_spk_bytes", limits.max_spk_bytes == 0),
            ("max_files", limits.max_files == 0),
            ("uploads.concurrent", uploads.concurrent == 0),
            ("uploads.per_hour", uploads.per_hour == 0),
            ("uploads.max_waiting", uploads.max_waiting == 0),
            ("uploads.waiting_days", uploads.waiting_days == 0),
        ] {
            if zero {
                return Err(t!("config-zero", name = name));
            }
        }
        Ok(())
    }

    fn check_database(&self) -> Result<(), String> {
        let database = &self.database;
        if database.kind == DatabaseKind::Sqlite {
            let usual = DatabaseConfig::default();
            // Somebody who enters a host wants to use it.
            return if *database == usual {
                Ok(())
            } else {
                Err(t!("database-no-kind"))
            };
        }
        if self.data.is_none() {
            return Err(t!("database-needs-data"));
        }
        database.check()
    }

    fn check_uploads(&self) -> Result<(), String> {
        let uploads = &self.uploads;
        if !uploads.enabled && !self.imports.enabled {
            return Ok(());
        }
        if self.data.is_none() {
            return Err(t!("config-uploads-data"));
        }
        if (1..5).contains(&self.imports.every_minutes) {
            return Err(t!("config-imports-often"));
        }
        // A token that travels readable is a stolen token.
        if uploads.enabled
            && self
                .public_url
                .as_deref()
                .is_some_and(|url| !url.starts_with("https://"))
            && !uploads.allow_http
        {
            return Err(t!("config-uploads-http"));
        }
        // A statement is for one recipient, so this one needs a name.
        if uploads.identities && (!uploads.enabled || self.public_url.is_none()) {
            return Err(t!("config-identities-url"));
        }
        match &uploads.listen {
            Some(Listen::Systemd) => Err(t!("config-uploads-systemd")),
            Some(listen) if *listen == self.listen => {
                Err(t!("config-uploads-same", address = listen))
            }
            Some(Listen::Tcp(address)) => {
                let open = !canonical(address.ip()).is_loopback()
                    && !self.public
                    && self.allow_from.is_empty()
                    && uploads.allow_from.is_empty();
                if open {
                    return Err(t!("config-not-public", address = address));
                }
                Ok(())
            }
            Some(Listen::Unix(_)) => crate::listen::check_users(&self.socket_users),
            None => Ok(()),
        }
    }

    fn check_numbers(&self) -> Result<(), String> {
        let statistics = &self.statistics;
        if statistics.enabled {
            if self.data.is_none() {
                return Err(t!("config-statistics-data"));
            }
            if statistics.write_minutes < 10 || statistics.keep_days == 0 {
                return Err(t!("config-statistics-often"));
            }
        }
        let metrics = &self.metrics;
        let Some(listen) = &metrics.listen else {
            return Ok(());
        };
        if *listen == self.listen || Some(listen) == self.uploads.listen.as_ref() {
            return Err(t!("config-metrics-same", address = listen));
        }
        match listen {
            Listen::Systemd => Err(t!("config-metrics-systemd")),
            Listen::Tcp(address)
                if !canonical(address.ip()).is_loopback() && metrics.allow_from.is_empty() =>
            {
                Err(t!("config-metrics-open", address = address))
            }
            _ => Ok(()),
        }
    }

    /// The rules for one address, whether configured or passed by systemd.
    pub fn check_address(&self, address: &Address) -> Result<(), String> {
        match address {
            Address::Tcp(tcp) => {
                let loopback = canonical(tcp.ip()).is_loopback();
                if !loopback && !self.public && self.allow_from.is_empty() {
                    return Err(t!("config-not-public", address = address));
                }
                if !loopback && self.public_url.is_none() {
                    return Err(t!("config-no-public-url", address = address));
                }
            }
            Address::Unix(_) => {
                crate::listen::check_users(&self.socket_users)?;
                if self.public_url.is_none() {
                    return Err(t!("config-no-public-url", address = address));
                }
                // Everyone behind the socket would count as the same address.
                if !self.allow_from.is_empty() && !self.trust_socket_proxy {
                    return Err(t!("config-socket-networks"));
                }
            }
        }
        Ok(())
    }

    /// `public_url` without a trailing slash.
    pub fn base_url(&self) -> Option<&str> {
        self.public_url.as_deref().map(|u| u.trim_end_matches('/'))
    }
}

/// Whether one folder is inside the other or the same.
fn overlap(a: &Path, b: &Path) -> bool {
    let real = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let (a, b) = (real(a), real(b));
    a.starts_with(&b) || b.starts_with(&a)
}

/// An `http(s)` origin with an optional path, without credentials or query.
pub fn valid_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_~:[]/%+".contains(c))
}

/// IPv4 addresses in IPv6 notation are IPv4 addresses.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Config {
        toml::from_str(&format!("folder = \"/srv/spk\"\n{text}")).unwrap()
    }

    #[test]
    fn the_defaults_are_private() {
        let config = config("");
        assert_eq!(config.listen.to_string(), "127.0.0.1:8080");
        assert!(!config.public);
        assert!(config.check().is_ok());
    }

    #[test]
    fn exposing_the_server_takes_a_decision() {
        let open = "listen = \"0.0.0.0:8080\"\n";
        assert!(config(open).check().is_err());
        assert!(config(&format!("{open}public = true")).check().is_err());
        let url = "public_url = \"https://packages.example.com\"\n";
        assert!(config(&format!("{open}{url}")).check().is_err());
        assert!(config(&format!("{open}{url}public = true")).check().is_ok());
        assert!(
            config(&format!("{open}{url}allow_from = [\"192.0.2.0/24\"]"))
                .check()
                .is_ok()
        );
        assert!(config("listen = \"[::]:80\"").check().is_err());
        assert!(config("listen = \"[::ffff:127.0.0.1]:80\"").check().is_ok());
        assert!(config("trusted_proxies = [\"0.0.0.0/0\"]").check().is_err());
        assert!(config("trusted_proxies = [\"::/0\"]").check().is_err());
        assert!(config("rescan_seconds = 0").check().is_err());
        assert!(config("limits.connections = 0").check().is_err());
        assert!(Config::default().check().is_err());
        let socket = "listen = \"unix:/run/nasdepot/http.sock\"\n";
        assert!(config(socket).check().is_err());
        assert!(config(&format!("{socket}{url}")).check().is_ok());
        let nets = format!("{socket}{url}allow_from = [\"192.0.2.0/24\"]\n");
        assert!(config(&nets).check().is_err());
        assert!(
            config(&format!("{nets}trust_socket_proxy = true"))
                .check()
                .is_ok()
        );
        let nobody = format!("{socket}{url}socket_users = [65534]");
        assert!(config(&nobody).check().is_err());
        assert!(config("listen = \"systemd\"").check().is_err());
        assert!(
            config(&format!("listen = \"systemd\"\n{url}"))
                .check()
                .is_ok()
        );
    }

    #[test]
    fn urls_cannot_smuggle_anything() {
        for good in [
            "https://packages.example.com",
            "http://nas.example:8080/spk/",
            "https://[2001:db8::1]:8443",
        ] {
            assert!(valid_url(good), "{good}");
        }
        for bad in [
            "ftp://example.com",
            "https://",
            "https://user@example.com",
            "https://example.com/?a=b",
            "https://example.com/\"><script>",
            "javascript:alert(1)",
            "https://example.com/ x",
        ] {
            assert!(!valid_url(bad), "{bad}");
        }
    }

    #[test]
    fn unknown_settings_are_refused() {
        assert!(toml::from_str::<Config>("folder = \"x\"\npublik = true").is_err());
    }

    #[test]
    fn databases_are_not_reached_in_the_open() {
        let data = "data = \"/var/lib/nasdepot\"\n";
        let server = |more: &str| format!("{data}[database]\nkind = \"postgres\"\n{more}\n");
        assert!(config(data).check().is_ok());
        assert!(config(&server("")).check().is_ok());
        assert!(config("[database]\nkind = \"postgres\"\n").check().is_err());
        assert!(
            config(&format!("{data}[database]\nhost = \"x\"\n"))
                .check()
                .is_err()
        );
        for (host, encrypted) in [
            ("localhost", false),
            ("127.0.0.1", false),
            ("127.1.2.3", false),
            ("[::1]", false),
            ("/var/run/postgresql", false),
            ("db.example.com", true),
            ("localhost.example.com", true),
            ("192.0.2.1", true),
            ("[2001:db8::1]", true),
            ("::ffff:192.0.2.1", true),
        ] {
            let line = format!("host = \"{host}\"");
            let found = config(&server(&line));
            assert!(found.check().is_ok(), "{host}");
            assert_eq!(found.database.tls(), encrypted, "{host}");
            let open = config(&server(&format!("{line}\ntls = false")));
            assert_eq!(open.check().is_err(), encrypted, "{host}");
            let closed = config(&server(&format!("{line}\ntls = true")));
            assert_eq!(closed.check().is_ok(), !host.starts_with('/'), "{host}");
        }
        for bad in [
            "host = \"\"",
            "host = \"a b\"",
            "host = \"/run/../tmp\"",
            "host = \"x/y\"",
            "host = \"a@b\"",
            "port = 0",
            "name = \"\"",
            "name = \"a'b\"",
            "user = \"a b\"",
        ] {
            assert!(config(&server(bad)).check().is_err(), "{bad}");
        }
        // MariaDB and MySQL have a port of their own, and the same rules.
        for (kind, port) in [("postgres", 5432), ("mariadb", 3306), ("mysql", 3306)] {
            let found = config(&format!("{data}[database]\nkind = \"{kind}\"\n"));
            assert!(found.check().is_ok(), "{kind}");
            assert_eq!(found.database.port(), port, "{kind}");
            let open = format!("{data}[database]\nkind = \"{kind}\"\nhost = \"db.example.com\"\n");
            assert!(
                config(&format!("{open}tls = false")).check().is_err(),
                "{kind}"
            );
            let socket = format!(
                "{data}[database]\nkind = \"{kind}\"\nhost = \"/run/mysqld/mysqld.sock\"\n"
            );
            assert!(config(&socket).check().is_ok(), "{kind}");
            assert!(!config(&socket).database.tls(), "{kind}");
            let elsewhere = format!("{data}[database]\nkind = \"{kind}\"\nport = 3307\n");
            assert_eq!(config(&elsewhere).database.port(), 3307, "{kind}");
        }
        assert!(toml::from_str::<Config>("[database]\nkind = \"oracle\"\n").is_err());
        let text = format!("{}password = \"x\"\n", server(""));
        assert!(toml::from_str::<Config>(&text).is_err());
    }

    #[test]
    fn numbers_take_a_decision() {
        let data = "data = \"/var/lib/nasdepot\"\n";
        assert!(!config("").statistics.enabled && config("").metrics.listen.is_none());
        let on = "[statistics]\nenabled = true\n";
        assert!(config(on).check().is_err());
        assert!(config(&format!("{data}{on}")).check().is_ok());
        for bad in ["write_minutes = 9", "keep_days = 0"] {
            assert!(
                config(&format!("{data}{on}{bad}\n")).check().is_err(),
                "{bad}"
            );
        }
        let at = |listen: &str| format!("[metrics]\nlisten = \"{listen}\"\n");
        assert!(config(&at("127.0.0.1:9100")).check().is_ok());
        assert!(
            config(&at("unix:/run/nasdepot/metrics.sock"))
                .check()
                .is_ok()
        );
        for bad in ["127.0.0.1:8080", "0.0.0.0:9100", "[::]:9100", "systemd"] {
            assert!(config(&at(bad)).check().is_err(), "{bad}");
        }
        let named = format!("{}allow_from = [\"192.0.2.0/24\"]\n", at("0.0.0.0:9100"));
        assert!(config(&named).check().is_ok());
        let url = "public_url = \"https://packages.example.com\"\n";
        let uploads = "[uploads]\nenabled = true\nlisten = \"127.0.0.1:9100\"\n";
        let both = format!("{data}{url}{uploads}{}", at("127.0.0.1:9100"));
        assert!(config(&both).check().is_err());
    }

    #[test]
    fn uploads_take_a_decision() {
        let data = "data = \"/var/lib/nasdepot\"\n";
        let url = "public_url = \"https://packages.example.com\"\n";
        let on = "[uploads]\nenabled = true\n";
        assert!(!config("").uploads.enabled);
        assert!(config(on).check().is_err());
        assert!(config(&format!("{data}{on}")).check().is_ok());
        assert!(config(&format!("{data}{url}{on}")).check().is_ok());
        let http = "public_url = \"http://packages.example.com\"\n";
        assert!(config(&format!("{data}{http}{on}")).check().is_err());
        let despite = format!("{data}{http}{on}allow_http = true\n");
        assert!(config(&despite).check().is_ok());
        let at = |listen: &str| format!("{data}{url}{on}listen = \"{listen}\"\n");
        assert!(config(&at("127.0.0.1:8081")).check().is_ok());
        assert!(config(&at("127.0.0.1:8080")).check().is_err());
        assert!(config(&at("0.0.0.0:8081")).check().is_err());
        let network = format!("{}allow_from = [\"192.0.2.0/24\"]\n", at("0.0.0.0:8081"));
        assert!(config(&network).check().is_ok());
        assert!(config(&at("unix:/run/nasdepot/up.sock")).check().is_ok());
        // A statement is for somebody, and for uploading.
        let for_us = format!("{data}{url}{on}identities = true\n");
        assert!(config(&for_us).check().is_ok());
        let for_nobody = format!("{data}{on}identities = true\n");
        assert!(config(&for_nobody).check().is_err());
        let imports = "[imports]\nenabled = true\n[uploads]\nidentities = true\n";
        assert!(config(&format!("{data}{url}{imports}")).check().is_err());
        assert!(config(&at("systemd")).check().is_err());
        for zero in ["concurrent", "per_hour", "max_waiting", "waiting_days"] {
            assert!(config(&format!("{data}{on}{zero} = 0\n")).check().is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_file_is_explained_with_owner_and_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret");
        std::fs::write(&file, "x").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&file).is_ok() {
            return; // Running as root, nothing is unreadable.
        }
        let message = read_text(&file).unwrap_err();
        let owner = std::fs::metadata(&file).unwrap().uid().to_string();
        assert!(message.contains("0000"), "{message}");
        assert!(message.contains(&owner), "{message}");
        assert!(message.contains("secret"), "{message}");
    }
}
