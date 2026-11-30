//! Reader, device filter and linter for Synology SPK packages.
//!
//! The reader is deliberately strict. An SPK that two programs could read in
//! two different ways (a second `INFO`, a duplicate key, data behind the end of
//! the archive, ...) gets a finding, because a server that understands a
//! package differently than DSM could offer something nobody checked.
//!
//! Nothing is unpacked or executed and nothing is written to disk. All sizes
//! are bounded by [`Limits`]. The crate contains no `unsafe` code and no texts:
//! findings carry a code and arguments, so every program can translate them.

mod arch;
mod archive;
mod device;
mod finding;
mod info;
mod lint;
mod png;
mod spk;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
mod version;

pub use arch::{Family, compatible, family_of, is_known, is_noarch, platforms};
pub use archive::{ArchiveError, Entry, EntryKind};
pub use device::{Device, DeviceError, DeviceQuery, Mismatch, check, newer, suits};
pub use finding::{Finding, Severity, printable, printable_path, printable_to};
pub use info::Info;
pub use lint::{CODES, lint};
pub use png::PngError;
pub use spk::{Icon, Limits, Spk, read};
pub use version::{Firmware, cmp_versions, is_valid_version};
