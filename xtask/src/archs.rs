//! Compares the platform table with spksrc's `mk/spksrc.common/archs.mk`.

use std::collections::BTreeSet;
use std::path::Path;

/// Platforms that Synology's developer guide lists and spksrc does not.
const ONLY_SYNOLOGY: &[&str] = &[
    "628x",
    "88f6282",
    "broadwellntb",
    "coffeelake",
    "rtd1619",
    "skylaked",
];

pub(crate) fn compare(file: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut theirs = BTreeSet::new();
    for line in text.lines() {
        let Some((name, values)) = line.split_once('=') else {
            continue;
        };
        let name = name.trim().trim_end_matches(['+', ':', '?']).trim();
        if !name.ends_with("_ARCHS") || name.starts_with("OLD_") || name.starts_with("DEPRECATED") {
            continue;
        }
        theirs.extend(
            values
                .split_whitespace()
                .filter(|v| v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                .map(str::to_owned),
        );
    }
    if theirs.len() < 30 {
        return Err("This does not look like spksrc's archs.mk.".to_owned());
    }
    let missing: Vec<_> = theirs
        .iter()
        .filter(|name| !spk_format::is_known(name))
        .cloned()
        .collect();
    let extra: Vec<_> = spk_format::platforms()
        .filter(|name| !theirs.contains(*name) && !ONLY_SYNOLOGY.contains(name))
        .collect();
    if missing.is_empty() && extra.is_empty() {
        Ok(format!("{} names match.", theirs.len()))
    } else {
        Err(format!("Missing here: {missing:?}. Only here: {extra:?}."))
    }
}
