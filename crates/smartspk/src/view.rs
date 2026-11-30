//! Who sees what: channels, private feeds, and links that only work for those
//! they were made for.

use std::collections::HashMap;
use std::net::IpAddr;

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use smartspk_db::{Channel, Feed, Key};

use crate::storage::{hex, now};
use crate::token;

/// Links to private packages work at least this long.
const LINK: i64 = 24 * 60 * 60;
/// Their end is rounded up to this, so that prepared answers stay usable.
const ROUND: i64 = 60 * 60;

/// Private feeds and their keys.
#[derive(Debug, Default)]
pub struct Feeds {
    feeds: Vec<Feed>,
    keys: HashMap<String, Key>,
}

/// What a request may see. It is part of everything that is remembered about
/// the answer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct View {
    /// The private feed; without one, what everybody may see.
    pub feed: Option<String>,
    pub channel: Channel,
}

impl View {
    pub fn public(channel: Channel) -> Self {
        Self {
            feed: None,
            channel,
        }
    }
}

/// Names that differ only in case are the same package here: rather one too
/// many that is private than one too few.
fn contains(feed: &Feed, package: &str) -> bool {
    let mut names = feed.packages.iter();
    names.any(|name| name.eq_ignore_ascii_case(package))
}

impl Feeds {
    pub fn new(feeds: Vec<Feed>, keys: Vec<Key>) -> Self {
        let keys = keys
            .into_iter()
            .map(|key| (key.hash.clone(), key))
            .collect();
        Self { feeds, keys }
    }

    /// Whether a package belongs to what a request may see.
    pub fn shows(&self, view: &View, package: &str) -> bool {
        match &view.feed {
            Some(name) => {
                let feed = self.feeds.iter().find(|feed| feed.name == *name);
                feed.is_some_and(|feed| contains(feed, package))
            }
            None => !self.feeds.iter().any(|feed| contains(feed, package)),
        }
    }

    /// The key behind a secret, if it opens its feed now and from there.
    pub fn open(&self, secret: &token::Secret, ip: IpAddr) -> Option<&Key> {
        let key = self.keys.get(&secret.hash())?;
        token::opens(key, ip, now()).then_some(key)
    }

    /// The key with this short name.
    fn by_id(&self, id: &str, ip: IpAddr) -> Option<&Key> {
        let mut keys = self.keys.values();
        let key = keys.find(|key| short(key) == id)?;
        token::opens(key, ip, now()).then_some(key)
    }
}

/// Names a key in links, without giving it away.
fn short(key: &Key) -> &str {
    key.hash.get(..16).unwrap_or(&key.hash)
}

/// Signs links. The secret exists only in this process and only as long as it
/// runs; devices fetch a new list anyway.
#[derive(Clone)]
pub struct Signer([u8; 32]);

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer")
    }
}

impl Signer {
    pub fn new() -> Result<Self, String> {
        token::random().map(Self)
    }

    fn mac(&self, key: &str, sha256: &str, end: i64) -> Option<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).ok()?;
        mac.update(format!("smartspk-link-1\n{key}\n{sha256}\n{end}").as_bytes());
        Some(mac)
    }

    /// When links that are made now stop working.
    pub fn end(now: i64) -> i64 {
        let end = now.saturating_add(LINK).saturating_add(ROUND);
        end.saturating_sub(end.rem_euclid(ROUND))
    }

    /// What has to be appended to a link to a private package.
    pub fn sign(&self, key: &Key, sha256: &str, end: i64) -> String {
        let id = short(key);
        let mac = self.mac(id, sha256, end);
        let signature = mac.map(|mac| hex(&mac.finalize().into_bytes()));
        format!("?k={id}&e={end}&s={}", signature.unwrap_or_default())
    }

    /// The feed a link was made for, if it still works.
    pub fn check<'a>(
        &self,
        feeds: &'a Feeds,
        link: &Link,
        sha256: &str,
        ip: IpAddr,
    ) -> Option<&'a Key> {
        let (id, end, signature) = (link.k.as_deref()?, link.e?, link.s.as_deref()?);
        let given = unhex(signature)?;
        // Compares in constant time.
        self.mac(id, sha256, end)?.verify_slice(&given).ok()?;
        if now() >= end {
            return None;
        }
        // A key that was revoked since takes its links with it.
        feeds.by_id(id, ip)
    }
}

/// The part of a link that proves something. DSM appends more to it.
#[derive(Debug, Default, serde::Deserialize)]
pub struct Link {
    k: Option<String>,
    e: Option<i64>,
    s: Option<String>,
}

/// Whether a signature (HMAC-SHA256 as hexadecimal text) belongs to a message.
pub(crate) fn signed(secret: &[u8], message: &[u8], signature: &str) -> bool {
    let (Some(given), Ok(mut mac)) = (unhex(signature), Hmac::<Sha256>::new_from_slice(secret))
    else {
        return false;
    };
    mac.update(message);
    // Compares in constant time.
    mac.verify_slice(&given).is_ok()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    let mut rest = text;
    while let Some((pair, tail)) = rest.split_at_checked(2) {
        if pair.contains('+') {
            return None;
        }
        out.push(u8::from_str_radix(pair, 16).ok()?);
        rest = tail;
    }
    Some(out)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::token::Secret;

    fn feeds() -> (Feeds, Secret, Key) {
        let secret = Secret::generate_key().unwrap();
        let key = token::key(&secret, "team", "nas", &[], None).unwrap();
        let feed = Feed {
            name: "team".into(),
            packages: vec!["Secret".into()],
        };
        (Feeds::new(vec![feed], vec![key.clone()]), secret, key)
    }

    #[test]
    fn a_private_package_is_in_no_other_list() {
        let (feeds, secret, _) = feeds();
        let view = |feed: Option<&str>| View {
            feed: feed.map(str::to_owned),
            channel: Channel::Canary,
        };
        for name in ["Secret", "secret", "SECRET"] {
            assert!(feeds.shows(&view(Some("team")), name));
            assert!(!feeds.shows(&view(None), name));
            assert!(!feeds.shows(&view(Some("other")), name));
        }
        assert!(feeds.shows(&view(None), "demo"));
        assert!(!feeds.shows(&view(Some("team")), "demo"));
        let ip = "192.0.2.1".parse().unwrap();
        assert!(feeds.open(&secret, ip).is_some());
        assert!(feeds.open(&Secret::generate_key().unwrap(), ip).is_none());
    }

    #[test]
    fn a_link_works_only_for_its_package_its_key_and_its_time() {
        let (feeds, _, key) = feeds();
        let (signer, other) = (Signer::new().unwrap(), Signer::new().unwrap());
        assert_eq!(format!("{signer:?}"), "Signer");
        let ip = "192.0.2.1".parse().unwrap();
        let sha = "ab".repeat(32);
        let end = Signer::end(now());
        assert!(end - now() >= LINK && end - now() <= LINK + ROUND);
        assert_eq!(end % ROUND, 0);
        let parse = |text: &str| -> Link {
            serde_urlencoded::from_str(text.trim_start_matches('?')).unwrap()
        };
        let text = signer.sign(&key, &sha, end);
        assert!(!text.contains(&key.hash));
        let good = |feeds: &Feeds, signer: &Signer, text: &str, sha: &str| {
            signer.check(feeds, &parse(text), sha, ip).is_some()
        };
        assert!(good(&feeds, &signer, &text, &sha));
        // DSM appends parameters.
        assert!(good(
            &feeds,
            &signer,
            &format!("{text}&unique=x&build=1"),
            &sha
        ));
        assert!(!good(&feeds, &other, &text, &sha));
        assert!(!good(&feeds, &signer, &text, &"cd".repeat(32)));
        let later = text.replace(&end.to_string(), &(end + ROUND).to_string());
        assert!(!good(&feeds, &signer, &later, &sha));
        let past = signer.sign(&key, &sha, now());
        assert!(!good(&feeds, &signer, &past, &sha));
        for bad in [
            "",
            "k=x",
            "?k=&e=1&s=",
            &text[..text.len() - 2],
            &text.replace("s=", "s=00"),
        ] {
            assert!(!good(&feeds, &signer, bad, &sha), "{bad}");
        }
        let id = short(&key).to_owned();
        assert!(!good(
            &feeds,
            &signer,
            &text.replace(&id, "0123456789abcdef"),
            &sha
        ));
        // Another key that is valid as well does not make it valid.
        let second = token::key(&Secret::generate_key().unwrap(), "team", "b", &[], None).unwrap();
        let both = Feeds::new(Vec::new(), vec![key.clone(), second.clone()]);
        assert!(good(&both, &signer, &text, &sha));
        let swapped = text.replace(&id, short(&second));
        assert!(!good(&both, &signer, &swapped, &sha));
        // Revoked keys, other networks and keys that are gone end them at once.
        let with = |key: Key| Feeds::new(Vec::new(), vec![key]);
        let revoked = Key {
            revoked: true,
            ..key.clone()
        };
        assert!(!good(&with(revoked), &signer, &text, &sha));
        let away = Key {
            networks: vec!["198.51.100.0/24".into()],
            ..key
        };
        assert!(!good(&with(away), &signer, &text, &sha));
        assert!(!good(&Feeds::default(), &signer, &text, &sha));
        assert!(unhex(&"+1".repeat(32)).is_none());
        assert!(unhex(&"ä".repeat(32)).is_none());
    }

    /// Vector 2 of RFC 4231, so that the building block is the right one.
    #[test]
    fn the_signature_is_hmac_sha256() {
        let mut mac = Hmac::<Sha256>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        let sum = hex(&mac.finalize().into_bytes());
        assert!(sum.starts_with("5bdcc146bf60754e6a042426089575c7"), "{sum}");
        let message = b"what do ya want for nothing?";
        assert!(signed(b"Jefe", message, &sum));
        assert!(signed(b"Jefe", message, &sum.to_uppercase()));
        assert!(!signed(b"jefe", message, &sum));
        assert!(!signed(b"Jefe", b"what", &sum));
        assert!(!signed(b"Jefe", message, &sum[..62]) && !signed(b"Jefe", message, ""));
    }
}
