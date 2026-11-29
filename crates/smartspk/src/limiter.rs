//! Requests per minute and client address, in bounded memory.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

const MAX_CLIENTS: usize = 20_000;
const WINDOW: Duration = Duration::from_secs(60);

/// A token bucket per client that refills evenly within a minute.
#[derive(Debug)]
pub struct Limiter {
    per_minute: f64,
    clients: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl Limiter {
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute: f64::from(per_minute),
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Whether the next request would be refused. Counts nothing.
    pub fn exhausted(&self, ip: IpAddr) -> bool {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let Some((tokens, seen)) = clients.get_mut(&key(ip)) else {
            return false;
        };
        let now = Instant::now();
        let passed = now.saturating_duration_since(*seen).as_secs_f64();
        *tokens = (*tokens + passed * self.per_minute / WINDOW.as_secs_f64()).min(self.per_minute);
        *seen = now;
        *tokens < 1.0
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut clients = self.clients.lock().unwrap_or_else(PoisonError::into_inner);
        let key = key(ip);
        if clients.len() >= MAX_CLIENTS && !clients.contains_key(&key) {
            clients.retain(|_, (_, seen)| now.saturating_duration_since(*seen) < WINDOW);
            if clients.len() >= MAX_CLIENTS {
                // Under a flood from very many addresses new ones have to wait.
                return false;
            }
        }
        let (tokens, seen) = clients.entry(key).or_insert((self.per_minute, now));
        let passed = now.saturating_duration_since(*seen).as_secs_f64();
        *tokens = (*tokens + passed * self.per_minute / WINDOW.as_secs_f64()).min(self.per_minute);
        *seen = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// IPv6 clients are limited per /64, since one host usually owns all of it.
fn key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        IpAddr::V4(_) => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refills_over_time_and_counts_every_client_alone() {
        let limiter = Limiter::new(2);
        let start = Instant::now();
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        assert!(limiter.allow_at(a, start) && limiter.allow_at(a, start));
        assert!(!limiter.allow_at(a, start));
        assert!(limiter.allow_at(b, start));
        assert!(limiter.allow_at(a, start + Duration::from_secs(31)));
        assert!(!limiter.allow_at(a, start + Duration::from_secs(32)));
    }

    #[test]
    fn asking_counts_nothing() {
        let limiter = Limiter::new(2);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..10 {
            assert!(!limiter.exhausted(a));
        }
        assert!(limiter.allow(a) && limiter.allow(a));
        assert!(limiter.exhausted(a));
        assert!(!limiter.exhausted("192.0.2.2".parse().unwrap()));
    }

    #[test]
    fn ipv6_clients_share_the_limit_of_their_network() {
        let limiter = Limiter::new(1);
        let now = Instant::now();
        assert!(limiter.allow_at("2001:db8:1:2:aaaa::1".parse().unwrap(), now));
        assert!(!limiter.allow_at("2001:db8:1:2:bbbb::2".parse().unwrap(), now));
        assert!(limiter.allow_at("2001:db8:1:3::1".parse().unwrap(), now));
    }

    #[test]
    fn memory_is_bounded_under_a_flood() {
        let limiter = Limiter::new(10);
        let now = Instant::now();
        for i in 0..u32::try_from(MAX_CLIENTS + 500).unwrap() {
            limiter.allow_at(IpAddr::from(i.to_be_bytes()), now);
        }
        assert!(limiter.clients.lock().unwrap().len() <= MAX_CLIENTS);
        // A minute later everyone is welcome again.
        assert!(limiter.allow_at("198.51.100.1".parse().unwrap(), now + WINDOW));
    }
}
