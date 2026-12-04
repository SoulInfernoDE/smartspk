//! The audit log. Every entry contains the hash of the one before, so a changed
//! or missing entry in between is noticed. Somebody who can write the database
//! could calculate all hashes again; a backup kept elsewhere reveals that.

use sha2::{Digest as _, Sha256};

/// An entry that is not in the log yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draft {
    /// Seconds since 1970.
    pub time: i64,
    pub actor: String,
    pub action: String,
    pub subject: String,
    pub detail: String,
}

/// An entry of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub seq: i64,
    pub draft: Draft,
    pub hash: String,
}

/// What the first entry refers to.
pub fn first_hash() -> String {
    "0".repeat(64)
}

/// The hash of an entry. Every field is preceded by its length, so text cannot
/// wander from one field into the next.
pub fn hash_of(previous: &str, seq: i64, draft: &Draft) -> String {
    use std::fmt::Write as _;
    let mut hash = Sha256::new();
    let (seq, time) = (seq.to_string(), draft.time.to_string());
    for field in [
        // Named when the program was called smartspk. Every entry of every log
        // depends on it, so it never changes.
        "smartspk-audit-1",
        previous,
        &seq,
        &time,
        &draft.actor,
        &draft.action,
        &draft.subject,
        &draft.detail,
    ] {
        hash.update(u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(field.as_bytes());
    }
    hash.finalize().iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

impl Event {
    /// The entry that follows `previous` (sequence number and hash).
    pub fn following(previous: Option<(i64, &str)>, draft: Draft) -> Self {
        let first = first_hash();
        let (seq, before) = previous.unwrap_or((0, &first));
        let seq = seq.saturating_add(1);
        Self {
            seq,
            hash: hash_of(before, seq, &draft),
            draft,
        }
    }

    /// True if this is exactly what has to follow `previous`.
    pub fn follows(&self, previous: Option<(i64, &str)>) -> bool {
        *self == Self::following(previous, self.draft.clone())
    }
}
