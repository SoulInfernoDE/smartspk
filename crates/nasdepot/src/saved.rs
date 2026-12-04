//! What is offered, as it was last known. With a database on a server, packages are
//! still offered while it cannot be reached, also after a restart.
//!
//! The file is only written when something changed. It contains nothing that could
//! be used to change anything: no tokens, no secrets, only hashes of feed keys.

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::catalog::Proof;
use crate::keeper::{FeedRecord, KeyRecord, ReleaseRecord};
use crate::storage::{create_new, hex, sync_folder};

pub(crate) use crate::database::CATALOG as FILE;
const FORMAT: &str = "nasdepot-catalog-1";
/// The same, written while the program was called smartspk.
const OLD_FORMAT: &str = "smartspk-catalog-1";
/// Larger ones are none.
const MAX: u64 = 512 * 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Saved {
    /// Of which database it is. Another one's packages are nobody's business here.
    pub(crate) id: String,
    pub(crate) releases: Vec<ReleaseRecord>,
    pub(crate) feeds: Vec<FeedRecord>,
    pub(crate) keys: Vec<KeyRecord>,
    pub(crate) proofs: HashMap<String, Proof>,
    /// The details of every release, in base64.
    pub(crate) records: BTreeMap<String, String>,
}

impl Saved {
    /// The content of the file: what it is, its checksum, and everything in one line.
    fn render(&self) -> Option<Vec<u8>> {
        // Maps have no order of their own, and the same content is to stay the same.
        let value = serde_json::to_value(self).ok()?;
        let text = value.to_string();
        let sum = hex(&Sha256::digest(text.as_bytes()));
        Some(format!("{FORMAT} {sum}\n{text}\n").into_bytes())
    }

    /// Writes it unless it is there already. `last` is what was written before.
    pub(crate) fn write(&self, data: &Path, last: &mut Option<String>) -> std::io::Result<()> {
        let content = self.render().ok_or(std::io::ErrorKind::InvalidData)?;
        let sum = hex(&Sha256::digest(&content));
        if last.as_ref() == Some(&sum) {
            return Ok(());
        }
        let path = data.join(FILE);
        if std::fs::read(&path).is_ok_and(|there| there == content) {
            *last = Some(sum);
            return Ok(());
        }
        let part = data.join(format!("{FILE}.part"));
        let _ = std::fs::remove_file(&part);
        let mut file = create_new(&part)?;
        file.write_all(&content)?;
        file.sync_all()?;
        std::fs::rename(&part, &path)?;
        sync_folder(data)?;
        *last = Some(sum);
        Ok(())
    }

    /// What was written, if it is complete and unharmed and of this database.
    pub(crate) fn read(data: &Path, id: &str) -> Option<Self> {
        use std::io::Read as _;
        let (file, stamp) = crate::catalog::open_regular(&data.join(FILE)).ok()?;
        if stamp.size > MAX {
            return None;
        }
        let mut text = String::new();
        file.take(MAX).read_to_string(&mut text).ok()?;
        let (head, body) = text.split_once('\n')?;
        let body = body.strip_suffix('\n')?;
        let sum = head
            .strip_prefix(FORMAT)
            .or_else(|| head.strip_prefix(OLD_FORMAT))?
            .trim_start();
        if sum != hex(&Sha256::digest(body.as_bytes())) {
            return None;
        }
        let saved: Self = serde_json::from_str(body).ok()?;
        (!id.is_empty() && saved.id == id).then_some(saved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_written_under_the_old_name_is_read() {
        let folder = tempfile::tempdir().unwrap();
        let saved = Saved {
            id: "a".to_owned(),
            ..Saved::default()
        };
        saved.write(folder.path(), &mut None).unwrap();
        let path = folder.path().join(FILE);
        let text = std::fs::read_to_string(&path).unwrap();
        let old = text.replacen(FORMAT, OLD_FORMAT, 1);
        assert_ne!(old, text);
        std::fs::write(&path, old).unwrap();
        assert_eq!(Saved::read(folder.path(), "a").unwrap().id, "a");
        std::fs::write(&path, text.replacen(FORMAT, "other-catalog-1", 1)).unwrap();
        assert!(Saved::read(folder.path(), "a").is_none());
    }

    #[test]
    fn what_has_not_changed_is_neither_read_nor_written() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join(FILE);
        let mut saved = Saved {
            id: "a".to_owned(),
            ..Saved::default()
        };
        let mut last = None;
        saved.write(folder.path(), &mut last).unwrap();
        assert_eq!(Saved::read(folder.path(), "a").unwrap().id, "a");
        // Nothing is looked for, so nobody notices that it is gone.
        std::fs::remove_file(&path).unwrap();
        saved.write(folder.path(), &mut last).unwrap();
        assert!(!path.exists());
        saved.id = "b".to_owned();
        saved.write(folder.path(), &mut last).unwrap();
        assert!(path.exists());
        // After a restart what is there is recognised.
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        saved.write(folder.path(), &mut None).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );
        let empty = Saved::default();
        empty.write(folder.path(), &mut last).unwrap();
        assert!(Saved::read(folder.path(), "").is_none());
    }
}
