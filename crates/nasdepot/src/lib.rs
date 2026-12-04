//! nasdepot: a package registry for Synology Package Center.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects, clippy::unwrap_used))]

#[cfg(unix)]
pub mod api;
pub mod backup;
pub mod catalog;
pub mod check;
pub mod config;
pub mod conn;
pub mod database;
pub mod doctor;
pub mod feed;
#[cfg(unix)]
pub mod fetch;
pub mod i18n;
#[cfg(unix)]
pub mod identity;
#[cfg(unix)]
pub mod import;
#[cfg(unix)]
pub mod intake;
#[cfg(unix)]
pub mod keeper;
#[cfg(unix)]
pub mod keyring;
pub mod limiter;
#[cfg(unix)]
pub mod link;
pub mod listen;
#[cfg(feature = "mcp")]
pub mod mcp;
#[cfg(all(feature = "mcp", unix))]
pub mod mcp_http;
pub mod metrics;
pub mod preview;
pub mod record;
pub mod report;
pub mod sandbox;
#[cfg(unix)]
mod saved;
pub mod server;
pub mod statistics;
pub mod storage;
pub mod token;
pub mod view;
#[cfg(unix)]
pub mod vouch;
pub mod watch;
pub mod web;

/// A setting from the environment: `NASDEPOT_<name>`, or else what it was called
/// while the program was smartspk.
pub fn setting(name: &str) -> Option<std::ffi::OsString> {
    std::env::var_os(format!("NASDEPOT_{name}"))
        .or_else(|| std::env::var_os(format!("SMARTSPK_{name}")))
}
