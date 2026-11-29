//! smartspk: a package registry for Synology Package Center.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects, clippy::unwrap_used))]

pub mod catalog;
pub mod config;
pub mod conn;
pub mod doctor;
pub mod feed;
pub mod i18n;
pub mod limiter;
pub mod listen;
#[cfg(feature = "mcp")]
pub mod mcp;
pub mod preview;
pub mod report;
pub mod sandbox;
pub mod server;
pub mod watch;
