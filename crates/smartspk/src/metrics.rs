//! Numbers about the server for Prometheus, on an address of their own. They are
//! only in memory and name neither packages nor clients.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

/// What requests are for.
pub const KINDS: [&str; 6] = ["feed", "page", "download", "icon", "api", "other"];
/// How they ended.
pub const RESULTS: [&str; 5] = ["ok", "refused", "limited", "missing", "failed"];

#[derive(Debug, Default)]
pub struct Metrics {
    requests: [[AtomicU64; 5]; 6],
    bytes: AtomicU64,
    downloads: AtomicU64,
    wrong: AtomicU64,
    refreshes: AtomicU64,
    failed_refreshes: AtomicU64,
}

/// What is known at the moment of asking.
#[derive(Clone, Copy, Debug, Default)]
pub struct Now {
    pub offered: usize,
    /// Whether the database can be reached.
    pub current: bool,
    pub refused: usize,
    pub ready: bool,
    pub keeper: bool,
    pub seconds: u64,
}

fn add(to: &AtomicU64, count: u64) {
    to.fetch_add(count, Ordering::Relaxed);
}

/// What a request is for, from its path alone.
fn kind(path: &str) -> &'static str {
    let mut parts = path.split('/').skip(1).filter(|part| !part.is_empty());
    match parts.next() {
        Some("dl") => "download",
        Some("icon") => "icon",
        Some("api") => "api",
        None | Some("stable" | "beta" | "canary" | "f") => "feed",
        _ => "other",
    }
}

fn result(status: u16) -> &'static str {
    match status {
        429 | 503 => "limited",
        404 => "missing",
        400..=499 => "refused",
        500..=599 => "failed",
        _ => "ok",
    }
}

impl Metrics {
    /// Counts a request that was answered. `html` says whether it was a page.
    pub fn request(&self, path: &str, status: u16, html: bool) {
        let kind = if html { "page" } else { kind(path) };
        let place = KINDS.iter().position(|name| *name == kind);
        let end = RESULTS.iter().position(|name| *name == result(status));
        if let (Some(place), Some(end)) = (place, end)
            && let Some(count) = self.requests.get(place).and_then(|row| row.get(end))
        {
            add(count, 1);
        }
    }

    pub fn sent(&self, bytes: u64) {
        add(&self.bytes, bytes);
    }

    pub fn delivered(&self) {
        add(&self.downloads, 1);
    }

    /// Somebody used a wrong token, key or signature.
    pub fn wrong(&self) {
        add(&self.wrong, 1);
    }

    pub fn refreshed(&self, worked: bool) {
        add(
            if worked {
                &self.refreshes
            } else {
                &self.failed_refreshes
            },
            1,
        );
    }

    /// Everything in the text format of Prometheus.
    pub fn render(&self, now: Now) -> String {
        let mut out = String::new();
        let head = |out: &mut String, name: &str, kind: &str, help: &str| {
            let _ = writeln!(
                out,
                "# HELP smartspk_{name} {help}\n# TYPE smartspk_{name} {kind}"
            );
        };
        head(&mut out, "info", "gauge", "Version of smartspk.");
        let version = env!("CARGO_PKG_VERSION");
        let _ = writeln!(out, "smartspk_info{{version=\"{version}\"}} 1");
        head(
            &mut out,
            "requests_total",
            "counter",
            "Requests by purpose and result.",
        );
        for (kind, row) in KINDS.iter().zip(&self.requests) {
            for (result, count) in RESULTS.iter().zip(row) {
                let count = count.load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "smartspk_requests_total{{kind=\"{kind}\",result=\"{result}\"}} {count}"
                );
            }
        }
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        let flag = u64::from;
        let size = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
        for (name, kind, help, value) in [
            (
                "sent_bytes_total",
                "counter",
                "Bytes of packages sent.",
                load(&self.bytes),
            ),
            (
                "downloads_total",
                "counter",
                "Packages delivered completely.",
                load(&self.downloads),
            ),
            (
                "wrong_secrets_total",
                "counter",
                "Wrong tokens, keys and signatures.",
                load(&self.wrong),
            ),
            (
                "refreshes_total",
                "counter",
                "Times the packages were read.",
                load(&self.refreshes),
            ),
            (
                "failed_refreshes_total",
                "counter",
                "Times reading the packages failed.",
                load(&self.failed_refreshes),
            ),
            (
                "packages_offered",
                "gauge",
                "Packages that can be offered.",
                size(now.offered),
            ),
            (
                "packages_refused",
                "gauge",
                "Files that are refused.",
                size(now.refused),
            ),
            (
                "ready",
                "gauge",
                "1 if packages can be delivered.",
                flag(now.ready),
            ),
            (
                "keeper_up",
                "gauge",
                "1 if the process that notices changes runs.",
                flag(now.keeper),
            ),
            (
                "database_up",
                "gauge",
                "1 if the database can be reached.",
                flag(now.current),
            ),
            (
                "uptime_seconds",
                "gauge",
                "Seconds since the start.",
                now.seconds,
            ),
        ] {
            head(&mut out, name, kind, help);
            let _ = writeln!(out, "smartspk_{name} {value}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_counted_by_purpose_and_result() {
        let metrics = Metrics::default();
        for (path, status, html, expected) in [
            ("/", 200, false, ("feed", "ok")),
            ("/beta/", 400, false, ("feed", "refused")),
            ("/f/secret/", 404, false, ("feed", "missing")),
            ("/", 200, true, ("page", "ok")),
            ("/p/demo", 200, true, ("page", "ok")),
            ("/dl/ab/x.spk", 503, false, ("download", "limited")),
            ("/icon/ab/64.png", 200, false, ("icon", "ok")),
            ("/api/packages", 401, false, ("api", "refused")),
            ("/x", 500, false, ("other", "failed")),
            ("/api/waiting", 429, false, ("api", "limited")),
        ] {
            let name = format!(
                "smartspk_requests_total{{kind=\"{}\",result=\"{}\"}}",
                expected.0, expected.1
            );
            let count = |text: &str| -> u64 {
                let line = text.lines().find(|line| line.starts_with(&name)).unwrap();
                line.rsplit(' ').next().unwrap().parse().unwrap()
            };
            let before = count(&metrics.render(Now::default()));
            metrics.request(path, status, html);
            assert_eq!(count(&metrics.render(Now::default())), before + 1, "{path}");
        }
        metrics.wrong();
        metrics.sent(7);
        metrics.delivered();
        metrics.refreshed(false);
        let now = Now {
            offered: 3,
            ready: true,
            ..Now::default()
        };
        let text = metrics.render(now);
        for line in [
            "smartspk_wrong_secrets_total 1",
            "smartspk_sent_bytes_total 7",
            "smartspk_downloads_total 1",
            "smartspk_refreshes_total 0",
            "smartspk_failed_refreshes_total 1",
            "smartspk_packages_offered 3",
            "smartspk_ready 1",
            "smartspk_keeper_up 0",
        ] {
            assert!(text.lines().any(|found| found == line), "{line}");
        }
        assert!(!text.contains("secret/") && !text.contains("demo"));
    }
}
