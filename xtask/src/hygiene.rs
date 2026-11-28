//! Checks that concern the whole repository.

use std::path::{Path, PathBuf};

fn files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let listed = std::process::Command::new("git")
        .args([
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    let names = String::from_utf8_lossy(&listed.stdout).into_owned();
    let files: Vec<PathBuf> = names
        .split('\0')
        .filter(|n| !n.is_empty())
        .map(PathBuf::from)
        .filter(|p| root.join(p).is_file())
        .collect();
    if files.is_empty() {
        return Err("git lists no files".to_owned());
    }
    Ok(files)
}

/// Every English document needs its German version and the other way round.
pub(crate) fn languages(root: &Path) -> Result<String, String> {
    let files = files(root)?;
    let mut problems = Vec::new();
    let mut pairs = 0usize;
    for file in &files {
        let name = file.display().to_string();
        if file.extension() != Some("md".as_ref())
            || name.starts_with(".github/")
            || name.starts_with("docs/releases/")
        {
            continue;
        }
        let other = if let Some(rest) = name.strip_prefix("docs/en/") {
            format!("docs/de/{rest}")
        } else if let Some(rest) = name.strip_prefix("docs/de/") {
            format!("docs/en/{rest}")
        } else if let Some(stem) = name.strip_suffix(".de.md") {
            format!("{stem}.md")
        } else {
            format!("{}.de.md", name.trim_end_matches(".md"))
        };
        pairs = pairs.saturating_add(1);
        if !files.contains(&PathBuf::from(&other)) {
            problems.push(format!("{name}: {other} is missing"));
        }
        // Both versions have to have the same headings and code blocks.
        let shape = |name: &str| -> Vec<usize> {
            let text = std::fs::read_to_string(root.join(name)).unwrap_or_default();
            let mut code = false;
            let mut shape = Vec::new();
            for line in text.lines() {
                if line.starts_with("```") {
                    code = !code;
                    shape.push(10);
                } else if !code && line.starts_with('#') {
                    shape.push(line.chars().take_while(|c| *c == '#').count());
                }
            }
            shape
        };
        if name < other && shape(&name) != shape(&other) {
            problems.push(format!("{name} and {other} have a different structure"));
        }
    }
    for file in files.iter().filter(|f| f.starts_with("docs/releases")) {
        let text = std::fs::read_to_string(root.join(file)).unwrap_or_default();
        if !text.contains("\n## Deutsch\n") {
            problems.push(format!("{}: no section \"Deutsch\"", file.display()));
        }
    }
    if problems.is_empty() {
        Ok(format!(
            "Languages: {pairs} documents, all in both languages."
        ))
    } else {
        Err(problems.join("\n"))
    }
}

/// Looks for things that usually come from a private environment. It names no
/// private data itself; the maintainer checks for those before every push.
pub(crate) fn private(root: &Path) -> Result<String, String> {
    let mut problems = Vec::new();
    let mut count = 0usize;
    for file in files(root)? {
        let Ok(text) = std::fs::read_to_string(root.join(&file)) else {
            continue;
        };
        count = count.saturating_add(1);
        for (index, line) in text.lines().enumerate() {
            let lower = line.to_lowercase();
            let hit = suspicious(&lower);
            if let Some(what) = hit {
                problems.push(format!(
                    "{}:{}: {what}",
                    file.display(),
                    index.saturating_add(1)
                ));
            }
        }
    }
    if problems.is_empty() {
        Ok(format!("No private data found in {count} files."))
    } else {
        Err(problems.join("\n"))
    }
}

fn suspicious(line: &str) -> Option<&'static str> {
    // Assembled, so that this file does not find itself.
    let join = |parts: [&str; 2]| parts.concat();
    for (marker, what) in [
        (join(["/ho", "me/"]), "path in a home folder"),
        (join(["/use", "rs/"]), "path in a home folder"),
        (join(["192.1", "68."]), "private address"),
        (join([".fritz", ".box"]), "name in a private network"),
        (join(["-----begin ", "private key"]), "private key"),
        (join(["ghp", "_"]), "access token"),
        (join(["github_", "pat_"]), "access token"),
    ] {
        if line.contains(&marker) {
            return Some(what);
        }
    }
    let words = line.split(|c: char| !(c.is_ascii_alphanumeric() || "@.+-_".contains(c)));
    for word in words {
        if let Some((user, host)) = word.split_once('@')
            && !user.is_empty()
            && host.contains('.')
            && host
                .split('.')
                .next_back()
                .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
            && !host.ends_with("users.noreply.github.com")
            && !host.ends_with("example.com")
        {
            return Some("e-mail address");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bait_is_found() {
        for bait in [
            ["see 192.1", "68.2.3"],
            ["/ho", "me/someone/x"],
            ["nas.fritz", ".box"],
            ["mail some.one@", "example.org"],
            ["token ghp", "_abc"],
        ] {
            assert!(suspicious(&bait.concat()).is_some(), "{bait:?}");
        }
        for fine in [
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            "1+me@users.noreply.github.com",
            "packages.example.com 192.0.2.1",
            "a@example.com",
        ] {
            assert!(suspicious(fine).is_none(), "{fine}");
        }
    }
}
