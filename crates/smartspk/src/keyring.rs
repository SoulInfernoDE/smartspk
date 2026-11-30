//! Public keys of the servers that vouch for workflows. They are only asked for
//! when somebody uploads with such a statement, and are kept in memory for a while.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde_json::Value;
use smartspk_db::Identity;

use crate::fetch::Target;
use crate::identity::{Keys, Statement};
use crate::import::Fetcher;
use crate::storage::{Storage, now};
use crate::t;

/// A key that its server withdrew is not accepted for longer than this.
const FRESH: Duration = Duration::from_hours(1);
/// However many statements with unknown keys arrive: a server is asked this rarely.
const PAUSE: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub struct Keyring {
    fetcher: Fetcher,
    /// For whom statements have to be made.
    audience: String,
    known: HashMap<String, (Keys, Instant)>,
    tried: HashMap<String, Instant>,
}

/// Name of the secret with the authority of a server.
pub fn secret_name(identity: &str) -> String {
    crate::identity::token_name(identity)
}

impl Keyring {
    pub fn new(fetcher: Fetcher, audience: String) -> Self {
        Self {
            fetcher,
            audience,
            known: HashMap::new(),
            tried: HashMap::new(),
        }
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// The keys of the issuer of these identities, if they can be had.
    pub fn keys(
        &mut self,
        storage: &Storage,
        identities: &[Identity],
        statement: &Statement<'_>,
    ) -> Option<&Keys> {
        let issuer = identities.first()?.issuer.clone();
        let usable = |(keys, at): &(Keys, Instant)| at.elapsed() < FRESH && statement.known(keys);
        if !self.known.get(&issuer).is_some_and(usable) {
            let recently = |at: &Instant| at.elapsed() < PAUSE;
            if !self.tried.get(&issuer).is_some_and(recently) {
                self.tried.insert(issuer.clone(), Instant::now());
                match self.ask(storage, identities, &issuer) {
                    Ok(keys) => {
                        self.known.insert(issuer.clone(), (keys, Instant::now()));
                    }
                    Err(error) => tracing::warn!("{}", t!("identity-no-keys", error = error)),
                }
            }
        }
        let (keys, at) = self.known.get(&issuer)?;
        (at.elapsed() < FRESH).then_some(keys)
    }

    fn ask(
        &mut self,
        storage: &Storage,
        identities: &[Identity],
        issuer: &str,
    ) -> Result<Keys, String> {
        let mut authority = None;
        for identity in identities {
            if authority.is_none() {
                authority = storage.secret(&secret_name(&identity.name), "ca")?;
            }
        }
        let networks = identities.iter().flat_map(|i| i.networks.clone());
        let target = Target {
            kind: "keys".to_owned(),
            base: issuer.to_owned(),
            repository: String::new(),
            token: None,
            authority,
            networks: networks.collect(),
        };
        let about = format!("{issuer}/.well-known/openid-configuration");
        let (text, date) = self.fetcher.document(&target, &about)?;
        if let Some(seconds) = strange(date, now()) {
            tracing::warn!("{}", t!("clock-differs", seconds = seconds));
        }
        let about: Value = serde_json::from_str(&text).map_err(|_| t!("identity-unreadable"))?;
        let place = about.get("jwks_uri").and_then(Value::as_str);
        let place = place.unwrap_or_default();
        // Keys come from the server that was named, not from where it points to.
        if about.get("issuer").and_then(Value::as_str) != Some(issuer)
            || !crate::fetch::same_server(issuer, place)
        {
            return Err(t!("identity-strange-issuer"));
        }
        let (text, _) = self.fetcher.document(&target, place)?;
        Keys::parse(text.as_bytes()).ok_or_else(|| t!("identity-unreadable"))
    }
}

/// By how much the clock differs from that of another server, if it is too much.
pub fn strange(date: Option<i64>, now: i64) -> Option<i64> {
    let difference = now.saturating_sub(date?);
    (difference.saturating_abs() > 30).then_some(difference)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_clocks_that_differ_too_much_are_worth_a_word() {
        assert_eq!(strange(None, 100), None);
        for (there, here, found) in [
            (100, 100, None),
            (100, 130, None),
            (130, 100, None),
            (100, 131, Some(31)),
            (131, 100, Some(-31)),
            (i64::MIN, i64::MAX, Some(i64::MAX)),
        ] {
            assert_eq!(strange(Some(there), here), found);
        }
    }
}
