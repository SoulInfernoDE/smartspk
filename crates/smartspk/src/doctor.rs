//! Explains a configuration: what is exposed, what is missing, what to change.

use std::path::Path;

use spk_format::printable;

use crate::catalog::Catalog;
use crate::config::{Config, canonical, uid};
use crate::listen::Listen;
use crate::{i18n, t};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Good,
    Note,
    Bad,
}

/// Every check with its result.
pub fn examine(config: &Config) -> Vec<(Mark, String)> {
    let mut out = Vec::new();
    match config.check() {
        Ok(()) => out.push((Mark::Good, t!("doctor-config"))),
        Err(error) => out.push((Mark::Bad, error)),
    }
    exposure(config, &mut out);
    match uid() {
        Some(0) => out.push((Mark::Bad, t!("doctor-root"))),
        Some(_) => out.push((Mark::Good, t!("doctor-user"))),
        None => {}
    }
    if !config.folder.as_os_str().is_empty() {
        folder(config, &mut out);
    }
    out
}

fn exposure(config: &Config, out: &mut Vec<(Mark, String)>) {
    let local = match &config.listen {
        Listen::Tcp(address) => canonical(address.ip()).is_loopback(),
        Listen::Unix(_) | Listen::Systemd => false,
    };
    if matches!(config.listen, Listen::Unix(_)) && config.allow_from.is_empty() {
        let mode = config.socket_mode;
        out.push((Mark::Good, t!("doctor-socket", mode = mode)));
        if config.socket_mode.everyone() && config.socket_users.is_empty() {
            out.push((Mark::Note, t!("doctor-socket-everyone")));
        }
    } else if local && config.allow_from.is_empty() {
        out.push((Mark::Good, t!("doctor-loopback")));
    } else if config.allow_from.is_empty() {
        out.push((Mark::Note, t!("doctor-public")));
    } else {
        let nets = config
            .allow_from
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        out.push((Mark::Good, t!("doctor-allow-from", nets = nets)));
    }
    match config.base_url() {
        Some(url) if url.starts_with("https://") => {
            out.push((Mark::Good, t!("doctor-https")));
            if config.trusted_proxies.is_empty() && !config.trust_socket_proxy {
                out.push((Mark::Note, t!("doctor-no-proxy")));
            }
        }
        Some(_) => out.push((Mark::Note, t!("doctor-http"))),
        None => {}
    }
}

fn folder(config: &Config, out: &mut Vec<(Mark, String)>) {
    if world_writable(&config.folder) {
        let path = printable(&config.folder.display().to_string());
        out.push((Mark::Bad, t!("doctor-writable", path = path)));
    }
    match Catalog::scan(&config.folder, &config.limits, &Catalog::default()) {
        Ok(catalog) => {
            if catalog.packages.is_empty() {
                out.push((Mark::Note, t!("doctor-empty")));
            } else {
                let count = catalog.packages.len();
                out.push((Mark::Good, t!("doctor-packages", count = count)));
            }
            for rejected in catalog.rejected.iter().take(50) {
                out.push((
                    Mark::Note,
                    t!(
                        "doctor-rejected",
                        file = printable(&rejected.path.display().to_string()),
                        reason = rejected.describe(i18n::language())
                    ),
                ));
            }
        }
        Err(error) => out.push((Mark::Bad, error)),
    }
}

fn world_writable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).is_ok_and(|m| m.mode() & 0o002 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::tests::{info, write};

    #[test]
    fn names_what_is_wrong() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a.spk", &info("demo", "1.0-1", ""));
        std::fs::write(dir.path().join("b.spk"), "x").unwrap();
        let good = Config {
            folder: dir.path().into(),
            ..Config::default()
        };
        let marks: Vec<_> = examine(&good).into_iter().map(|(m, _)| m).collect();
        assert!(marks.contains(&Mark::Good) && marks.contains(&Mark::Note));
        let open = Config {
            listen: "0.0.0.0:80".parse().unwrap(),
            ..good
        };
        assert!(examine(&open).iter().any(|(m, _)| *m == Mark::Bad));
        let missing = Config {
            folder: dir.path().join("missing"),
            ..Config::default()
        };
        assert!(examine(&missing).iter().any(|(m, _)| *m == Mark::Bad));
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_everybody_can_change_is_a_problem() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let config = Config {
            folder: dir.path().into(),
            ..Config::default()
        };
        let bad = examine(&config)
            .into_iter()
            .filter(|(m, _)| *m == Mark::Bad)
            .count();
        assert!(bad >= 1);
    }
}
