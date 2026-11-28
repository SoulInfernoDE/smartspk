//! Configuration file (TOML) and the safety rules that apply to it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;

use crate::t;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Folder with SPK files.
    pub folder: PathBuf,
    pub listen: SocketAddr,
    /// Address under which devices reach the server. Links use it.
    pub public_url: Option<String>,
    /// Required to listen on anything but a loopback address without `allow_from`.
    pub public: bool,
    /// Only these networks may use the feed. Empty means everyone who can connect.
    pub allow_from: Vec<IpNet>,
    /// Proxies whose `X-Forwarded-For` is trusted.
    pub trusted_proxies: Vec<IpNet>,
    pub beta: Beta,
    /// Seconds between two looks at the folder.
    pub rescan_seconds: u64,
    pub limits: LimitsConfig,
    /// Language of log messages (`en`, `de`).
    pub language: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            folder: PathBuf::new(),
            listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)),
            public_url: None,
            public: false,
            allow_from: Vec::new(),
            trusted_proxies: Vec::new(),
            beta: Beta::Channel,
            rescan_seconds: 30,
            limits: LimitsConfig::default(),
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

#[derive(Clone, Copy, Debug, Deserialize)]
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

/// Reads a text file. The message names owner and mode, because unreadable
/// files are the most common mistake with containers.
pub fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|error| explain(path, &error))
}

/// An I/O error in words that help: who owns the file, its mode and who asks.
pub fn explain(path: &Path, error: &std::io::Error) -> String {
    let shown = spk_format::printable(&path.display().to_string());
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
        if self.folder.as_os_str().is_empty() {
            return Err(t!("config-no-folder"));
        }
        let loopback = canonical(self.listen.ip()).is_loopback();
        if !loopback && !self.public && self.allow_from.is_empty() {
            return Err(t!("config-not-public", address = self.listen));
        }
        if !loopback && self.public_url.is_none() {
            return Err(t!("config-no-public-url", address = self.listen));
        }
        if let Some(url) = &self.public_url
            && !valid_url(url)
        {
            return Err(t!("config-bad-url", url = spk_format::printable(url)));
        }
        if let Some(net) = self.trusted_proxies.iter().find(|n| n.prefix_len() == 0) {
            return Err(t!("config-proxy-everyone", net = net));
        }
        let limits = &self.limits;
        for (name, zero) in [
            ("rescan_seconds", self.rescan_seconds == 0),
            ("requests_per_minute", limits.requests_per_minute == 0),
            ("downloads_per_minute", limits.downloads_per_minute == 0),
            ("concurrent_downloads", limits.concurrent_downloads == 0),
            ("connections", limits.connections == 0),
            ("max_spk_bytes", limits.max_spk_bytes == 0),
            ("max_files", limits.max_files == 0),
        ] {
            if zero {
                return Err(t!("config-zero", name = name));
            }
        }
        Ok(())
    }

    /// `public_url` without a trailing slash.
    pub fn base_url(&self) -> Option<&str> {
        self.public_url.as_deref().map(|u| u.trim_end_matches('/'))
    }
}

/// An `http(s)` origin with an optional path, without credentials or query.
fn valid_url(url: &str) -> bool {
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
        assert!(config.listen.ip().is_loopback());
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
