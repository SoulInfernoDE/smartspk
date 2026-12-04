//! Secrets: tokens for uploading, releasing and withdrawing, and keys for private
//! feeds. Only a hash is stored, and neither is ever shown again after it was made.

use std::net::IpAddr;

use ipnet::IpNet;
use nasdepot_db::{Key, Token};
use sha2::{Digest as _, Sha256};

use crate::storage::{hex, now};
use crate::t;

/// Recognizable for people and for programs that search for leaked secrets.
const TOKEN: &str = "nasdepot_";
const KEY: &str = "nasdepotfeed_";
const MCP: &str = "nasdepotmcp_";
/// What they began with while the program was called smartspk. They stay valid.
const OLD_TOKEN: &str = "smartspk_";
const OLD_KEY: &str = "smartspkfeed_";
const OLD_MCP: &str = "smartspkmcp_";
/// 256 bits, five per character.
const BODY: usize = 52;
/// Recognizes typing errors without asking the database.
const CHECK: usize = 6;
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Begins the names of tokens that belong to a source. Nobody else gets such a name.
pub const SOURCE: &str = "source-";
/// The same for workflows of a CI.
pub const IDENTITY: &str = "identity-";

pub const UPLOAD: &str = "upload";
pub const RELEASE: &str = "release";
pub const YANK: &str = "yank";
pub const RIGHTS: [&str; 3] = [UPLOAD, RELEASE, YANK];

/// Stands for every package that exists already.
pub const EVERY: &str = "*";

pub const MAX_DAYS: u32 = 366;
pub const DAY: i64 = 24 * 60 * 60;

/// Names of Synology's own packages. Nobody gets a token for them by accident,
/// because a device could take the upload for an update of the original.
const RESERVED: &[&str] = &[
    "ActiveBackup",
    "ActiveBackup-GSuite",
    "ActiveBackup-Office365",
    "ActiveInsight",
    "AntiVirus",
    "AntiVirus-McAfee",
    "AudioStation",
    "C2IdentityEdgeServer",
    "Calendar",
    "CardDAVServer",
    "CentralizedManagementSystem",
    "Chat",
    "CloudStation",
    "CloudSync",
    "CodecPack",
    "Contacts",
    "ContainerManager",
    "DHCPServer",
    "DNSServer",
    "DirectoryServer",
    "DirectoryServerForWindowsDomain",
    "Docker",
    "DocumentViewer",
    "DownloadStation",
    "EmbyServer",
    "FileStation",
    "GlacierBackup",
    "HybridShare",
    "HyperBackup",
    "HyperBackupVault",
    "LogCenter",
    "MailClient",
    "MailPlus",
    "MailPlus-Server",
    "MailServer",
    "MailStation",
    "MariaDB10",
    "MediaServer",
    "NoteStation",
    "OAuthService",
    "Office",
    "PDFViewer",
    "PHP7.4",
    "PHP8.0",
    "PHP8.1",
    "PHP8.2",
    "Perl",
    "PetaSpace",
    "PhotoStation",
    "PrestoServer",
    "ProxyServer",
    "Python2",
    "QuickConnect",
    "RadiusServer",
    "ReplicationService",
    "SMBService",
    "SSOServer",
    "ScsiTarget",
    "SecureSignIn",
    "SecurityAdvisor",
    "SnapshotReplication",
    "Spreadsheet",
    "StorageAnalyzer",
    "StorageManager",
    "SupportService",
    "SurveillanceStation",
    "SynoFinder",
    "SynoOnlinePack",
    "SynologyApplicationService",
    "SynologyDrive",
    "SynologyDrive-Drive",
    "SynologyMoments",
    "SynologyPhotos",
    "TextEditor",
    "USBCopy",
    "UniversalViewer",
    "VPNCenter",
    "VideoStation",
    "Virtualization",
    "WebDAVServer",
    "WebStation",
    "exFAT-Free",
    "iTunesServer",
];

/// Something nobody should read. It has no output on purpose.
#[derive(Clone)]
pub struct Secret(String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret")
    }
}

impl Secret {
    /// A new token from the system's random numbers.
    pub fn generate() -> Result<Self, String> {
        Self::generate_as(TOKEN)
    }

    /// A new key for a private feed.
    pub fn generate_key() -> Result<Self, String> {
        Self::generate_as(KEY)
    }

    /// A new token for MCP over the network. It opens nothing else.
    pub fn generate_mcp() -> Result<Self, String> {
        Self::generate_as(MCP)
    }

    /// Accepts only what can be a token for MCP.
    pub fn parse_mcp(text: &str) -> Option<Self> {
        Self::parse_as(MCP, text).or_else(|| Self::parse_as(OLD_MCP, text))
    }

    fn generate_as(prefix: &str) -> Result<Self, String> {
        let random = random()?;
        let mut text = prefix.to_owned();
        text.push_str(&base32(&random, BODY));
        let check = checksum(&text);
        text.push_str(&check);
        Ok(Self(text))
    }

    /// Accepts only what can be a token.
    pub fn parse(text: &str) -> Option<Self> {
        Self::parse_as(TOKEN, text).or_else(|| Self::parse_as(OLD_TOKEN, text))
    }

    /// Accepts only what can be a key for a private feed.
    pub fn parse_key(text: &str) -> Option<Self> {
        Self::parse_as(KEY, text).or_else(|| Self::parse_as(OLD_KEY, text))
    }

    fn parse_as(prefix: &str, text: &str) -> Option<Self> {
        let length = prefix.len().checked_add(BODY)?;
        let (start, check) = text.split_at_checked(length)?;
        let body = start.strip_prefix(prefix)?;
        let sound = body.bytes().all(|b| ALPHABET.contains(&b));
        (sound && check == checksum(start)).then(|| Self(text.to_owned()))
    }

    /// What is stored instead of the token.
    pub fn hash(&self) -> String {
        let mut hash = Sha256::new();
        // Named when the program was called smartspk. Every stored hash depends on
        // it, so it never changes.
        hash.update(b"smartspk-token-1\0");
        hash.update(self.0.as_bytes());
        hex(&hash.finalize())
    }

    /// The text itself, for the one moment it is needed.
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

/// 256 bits nobody can predict.
pub(crate) fn random() -> Result<[u8; 32], String> {
    let mut random = [0u8; 32];
    fill(&mut random).map_err(|error| t!("token-random", error = error))?;
    Ok(random)
}

#[cfg(unix)]
fn fill(buffer: &mut [u8]) -> std::io::Result<()> {
    let mut filled = 0usize;
    while let Some(rest) = buffer.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        let count = rustix::rand::getrandom(rest, rustix::rand::GetRandomFlags::empty())?;
        filled = filled.saturating_add(count);
    }
    Ok(())
}

#[cfg(not(unix))]
fn fill(_buffer: &mut [u8]) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

fn base32(bytes: &[u8], characters: usize) -> String {
    let mut out = String::new();
    let (mut value, mut bits) = (0u32, 0u32);
    let mut bytes = bytes.iter();
    while out.len() < characters {
        if bits < 5 {
            value = (value << 8) | u32::from(bytes.next().copied().unwrap_or(0));
            bits = bits.saturating_add(8);
        }
        bits = bits.saturating_sub(5);
        let index = usize::try_from((value >> bits) & 31).unwrap_or(0);
        out.push(char::from(ALPHABET.get(index).copied().unwrap_or(b'0')));
        value &= (1u32 << bits).wrapping_sub(1);
    }
    out
}

fn checksum(text: &str) -> String {
    base32(&Sha256::digest(text.as_bytes()), CHECK)
}

/// What a token is supposed to be allowed to do, as asked for.
#[derive(Clone, Debug, Default)]
pub struct Wish {
    pub name: String,
    pub rights: Vec<String>,
    pub packages: Vec<String>,
    pub networks: Vec<String>,
    pub days: u32,
    pub reserved: bool,
}

/// Names that cannot be mistaken for anything else.
pub fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c))
}

/// Whether a name belongs to Synology.
pub fn reserved(package: &str) -> bool {
    RESERVED
        .iter()
        .any(|name| name.eq_ignore_ascii_case(package))
}

impl Wish {
    /// The token, if it makes sense to have one like this.
    pub fn grant(&self, secret: &Secret) -> Result<Token, String> {
        if !plain(&self.name) {
            return Err(t!("token-bad-name"));
        }
        let mut rights = self.rights.clone();
        rights.sort();
        rights.dedup();
        if rights.is_empty() || rights.iter().any(|r| !RIGHTS.contains(&r.as_str())) {
            return Err(t!("token-bad-right"));
        }
        // Whoever uploads must not be the one who releases.
        let has = |right: &str| rights.iter().any(|r| r == right);
        if has(UPLOAD) && has(RELEASE) {
            return Err(t!("token-both-rights"));
        }
        if self.days == 0 || self.days > MAX_DAYS {
            return Err(t!("token-bad-days", max = MAX_DAYS));
        }
        let mut packages = self.packages.clone();
        packages.sort();
        packages.dedup();
        if packages.is_empty() {
            return Err(t!("token-no-package"));
        }
        for package in &packages {
            if package == EVERY {
                continue;
            }
            if !plain(package) {
                let package = spk_format::printable(package);
                return Err(t!("token-bad-package", package = package));
            }
            if reserved(package) && !self.reserved {
                return Err(t!("token-reserved", package = package));
            }
        }
        let networks = networks(&self.networks)?;
        let created = now();
        Ok(Token {
            name: self.name.clone(),
            hash: secret.hash(),
            rights,
            packages,
            networks,
            created,
            expires: created.saturating_add(i64::from(self.days).saturating_mul(DAY)),
            revoked: false,
        })
    }
}

pub fn networks(texts: &[String]) -> Result<Vec<String>, String> {
    let mut networks = Vec::new();
    for text in texts {
        let net = text
            .parse::<IpNet>()
            .or_else(|_| text.parse::<IpAddr>().map(IpNet::from));
        let Ok(net) = net else {
            let network = spk_format::printable(text);
            return Err(t!("token-bad-network", network = network));
        };
        networks.push(net.to_string());
    }
    Ok(networks)
}

fn inside(nets: &[String], ip: IpAddr) -> bool {
    // What cannot be read admits nobody.
    let from = |text: &String| text.parse::<IpNet>().is_ok_and(|net| net.contains(&ip));
    nets.is_empty() || nets.iter().any(from)
}

/// A key for a private feed, if it makes sense to have one like this.
pub fn key(
    secret: &Secret,
    feed: &str,
    name: &str,
    from: &[String],
    days: Option<u32>,
) -> Result<Key, String> {
    if !plain(name) {
        return Err(t!("token-bad-name"));
    }
    if days == Some(0) {
        return Err(t!("feed-bad-days"));
    }
    let created = now();
    Ok(Key {
        feed: feed.to_owned(),
        name: name.to_owned(),
        hash: secret.hash(),
        networks: networks(from)?,
        created,
        expires: days.map(|days| created.saturating_add(i64::from(days).saturating_mul(DAY))),
        revoked: false,
    })
}

/// Whether a key opens its feed from this address at this time.
pub fn opens(key: &Key, ip: IpAddr, now: i64) -> bool {
    !key.revoked && key.expires.is_none_or(|end| now < end) && inside(&key.networks, ip)
}

/// Whether a token is good for anything from this address at this time.
pub fn valid(token: &Token, ip: IpAddr, now: i64) -> bool {
    !token.revoked && now < token.expires && inside(&token.networks, ip)
}

pub fn may(token: &Token, right: &str) -> bool {
    token.rights.iter().any(|r| r == right)
}

/// Whether a token covers a package. `known` says whether the package exists.
pub fn covers(token: &Token, package: &str, known: bool) -> bool {
    token
        .packages
        .iter()
        .any(|name| name == package || (name == EVERY && known))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn wish() -> Wish {
        Wish {
            name: "ci".into(),
            rights: vec![UPLOAD.into()],
            packages: vec!["demo".into()],
            days: 30,
            ..Wish::default()
        }
    }

    #[test]
    fn tokens_are_random_recognizable_and_have_no_output() {
        let (a, b) = (Secret::generate().unwrap(), Secret::generate().unwrap());
        assert_ne!(a.reveal(), b.reveal());
        assert_ne!(a.hash(), b.hash());
        assert!(a.reveal().starts_with("nasdepot_"));
        assert_eq!(a.reveal().len(), TOKEN.len() + BODY + CHECK);
        assert_eq!(format!("{a:?}"), "Secret");
        assert!(!a.hash().contains(a.reveal()));
        assert_eq!(Secret::parse(a.reveal()).unwrap().hash(), a.hash());
        // Every character counts, so that a mistake never reaches the database.
        for place in 0..a.reveal().len() {
            let mut text = a.reveal().to_owned().into_bytes();
            text[place] = if text[place] == b'7' { b'8' } else { b'7' };
            let text = String::from_utf8(text).unwrap();
            assert!(Secret::parse(&text).is_none(), "{place}");
        }
        for bad in [
            "",
            "nasdepot_",
            "ä",
            &a.reveal()[1..],
            &format!("{}0", a.reveal()),
        ] {
            assert!(Secret::parse(bad).is_none(), "{bad}");
        }
        // All bits of the random numbers are used.
        assert_eq!(base32(&[0xff; 32], BODY), format!("{}g", "z".repeat(51)));
        let mut last = [0u8; 32];
        last[31] = 1;
        assert_eq!(base32(&last, BODY), format!("{}g", "0".repeat(51)));
    }

    #[test]
    fn a_token_is_only_made_if_it_makes_sense() {
        let secret = Secret::generate().unwrap();
        let token = wish().grant(&secret).unwrap();
        assert_eq!(token.expires - token.created, 30 * DAY);
        assert_eq!(token.hash, secret.hash());
        let refused: [&dyn Fn(&mut Wish); 13] = [
            &|w| w.name = String::new(),
            &|w| w.name = "a b".into(),
            &|w| w.rights.clear(),
            &|w| w.rights = vec!["admin".into()],
            &|w| w.rights = vec![UPLOAD.into(), RELEASE.into()],
            &|w| w.packages.clear(),
            &|w| w.packages = vec!["a b".into()],
            &|w| w.packages = vec!["../x".into()],
            &|w| w.packages = vec!["filestation".into()],
            &|w| w.days = 0,
            &|w| w.days = MAX_DAYS + 1,
            &|w| w.networks = vec!["everywhere".into()],
            &|w| w.networks = vec!["192.0.2.0/33".into()],
        ];
        for (number, change) in refused.iter().enumerate() {
            let mut wish = wish();
            change(&mut wish);
            assert!(wish.grant(&secret).is_err(), "{number}");
        }
        let mut reserved = wish();
        reserved.packages = vec!["FileStation".into()];
        assert!(reserved.grant(&secret).is_err());
        reserved.reserved = true;
        assert!(reserved.grant(&secret).is_ok());
    }

    #[test]
    fn a_token_is_good_only_where_when_and_for_what_it_was_made() {
        let mut wish = wish();
        wish.networks = vec!["192.0.2.0/24".into(), "2001:db8::7".into()];
        let token = wish.grant(&Secret::generate().unwrap()).unwrap();
        let good = |ip: &str, at: i64| valid(&token, ip.parse().unwrap(), at);
        assert!(good("192.0.2.9", token.created));
        assert!(good("2001:db8::7", token.created));
        assert!(!good("198.51.100.1", token.created));
        assert!(!good("2001:db8::8", token.created));
        assert!(good("192.0.2.9", token.expires - 1));
        assert!(!good("192.0.2.9", token.expires));
        let revoked = Token {
            revoked: true,
            ..token.clone()
        };
        assert!(!valid(
            &revoked,
            "192.0.2.9".parse().unwrap(),
            token.created
        ));
        let unreadable = Token {
            networks: vec!["?".into()],
            ..token.clone()
        };
        assert!(!valid(
            &unreadable,
            "192.0.2.9".parse().unwrap(),
            token.created
        ));
        assert!(may(&token, UPLOAD) && !may(&token, RELEASE) && !may(&token, YANK));
        assert!(covers(&token, "demo", false) && !covers(&token, "Demo", true));
        assert!(!covers(&token, "other", true));
        let every = Token {
            packages: vec![EVERY.into()],
            ..token
        };
        assert!(covers(&every, "other", true) && !covers(&every, "other", false));
    }

    #[test]
    fn what_was_handed_out_under_the_old_name_stays_valid() {
        for (old, parse) in [
            (OLD_TOKEN, Secret::parse as fn(&str) -> Option<Secret>),
            (OLD_KEY, Secret::parse_key),
            (OLD_MCP, Secret::parse_mcp),
        ] {
            let given = Secret::generate_as(old).unwrap();
            let found = parse(given.reveal()).unwrap();
            assert_eq!(found.hash(), given.hash());
        }
        // Still only for what it was made for.
        let token = Secret::generate_as(OLD_TOKEN).unwrap();
        assert!(Secret::parse_key(token.reveal()).is_none());
        assert!(Secret::parse_mcp(token.reveal()).is_none());
        let key = Secret::generate_as(OLD_KEY).unwrap();
        assert!(Secret::parse(key.reveal()).is_none());
        // The hash is made as before (worked out with Python independently).
        let known =
            Secret("smartspk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into());
        assert_eq!(&known.hash()[..16], "6bdb6cef7666f9bf");
        // New ones carry the new name.
        assert!(
            Secret::generate()
                .unwrap()
                .reveal()
                .starts_with("nasdepot_")
        );
    }

    #[test]
    fn keys_and_tokens_are_not_interchangeable() {
        let (token, key) = (Secret::generate().unwrap(), Secret::generate_key().unwrap());
        assert!(Secret::parse(key.reveal()).is_none());
        assert!(Secret::parse_key(token.reveal()).is_none());
        assert_eq!(Secret::parse_key(key.reveal()).unwrap().hash(), key.hash());
        for (name, days, from) in [
            ("", None, ""),
            ("a b", None, ""),
            ("a", Some(0), ""),
            ("a", None, "x"),
        ] {
            let from: Vec<String> = [from]
                .iter()
                .filter(|f| !f.is_empty())
                .map(|f| (*f).to_owned())
                .collect();
            assert!(
                super::key(&key, "team", name, &from, days).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn a_key_opens_only_where_and_as_long_as_it_should() {
        let secret = Secret::generate_key().unwrap();
        let from = ["192.0.2.0/24".to_owned()];
        let key = super::key(&secret, "team", "nas", &from, Some(2)).unwrap();
        let (here, there) = (
            "192.0.2.9".parse().unwrap(),
            "198.51.100.1".parse().unwrap(),
        );
        assert!(opens(&key, here, key.created));
        assert!(!opens(&key, there, key.created));
        assert!(opens(&key, here, key.created + 2 * DAY - 1));
        assert!(!opens(&key, here, key.created + 2 * DAY));
        let forever = Key {
            expires: None,
            networks: Vec::new(),
            ..key.clone()
        };
        assert!(opens(&forever, there, i64::MAX));
        let revoked = Key {
            revoked: true,
            ..forever
        };
        assert!(!opens(&revoked, there, 0));
    }
}
