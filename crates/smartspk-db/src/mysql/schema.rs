//! The tables of MariaDB and MySQL, with the same rules as those of SQLite and
//! PostgreSQL.
//!
//! Texts are kept as bytes. That way they are compared byte by byte, whatever the
//! server or the database prefer, and nothing is lost to a character set.
//!
//! Changes of tables cannot be undone on these servers. Every statement of a step can
//! therefore be repeated, and a step that was interrupted is finished the next time.

/// `lower_ascii(x)` in the steps: capital letters of ASCII become small ones, and
/// nothing else changes. Bytes of other letters never look like them in UTF-8.
fn lower_ascii(argument: &str) -> String {
    let mut text = argument.to_owned();
    for letter in b'A'..=b'Z' {
        let small = char::from(letter.to_ascii_lowercase());
        text = format!("REPLACE({text}, '{}', '{small}')", char::from(letter));
    }
    text
}

/// Replaces every `lower_ascii(...)`. Its argument contains no parentheses.
fn expand(sql: &str) -> String {
    const CALL: &str = "lower_ascii(";
    let mut out = String::with_capacity(sql.len());
    let mut rest = sql;
    while let Some(start) = rest.find(CALL) {
        let (before, after) = rest.split_at(start);
        out.push_str(before);
        let inner = after.get(CALL.len()..).unwrap_or_default();
        let Some(end) = inner.find(')') else {
            out.push_str(after);
            return out;
        };
        out.push_str(&lower_ascii(inner.get(..end).unwrap_or_default()));
        rest = inner.get(end.saturating_add(1)..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// The statements of every step, ready to be sent.
pub(crate) fn steps(raw: &[&str]) -> Vec<Vec<String>> {
    raw.iter()
        .map(|step| {
            step.split("\n;;\n")
                .map(str::trim)
                .filter(|statement| !statement.is_empty())
                .map(expand)
                .collect()
        })
        .collect()
}

/// Every step leads from one version of the schema to the next. Steps are never
/// changed once they were published.
pub(crate) const STEPS: &[&str] = &[r#"
CREATE TABLE IF NOT EXISTS seen (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    path LONGBLOB NOT NULL,
    path_key BINARY(32) AS (UNHEX(SHA2(path, 256))) STORED INVISIBLE,
    size BIGINT NOT NULL,
    modified BIGINT NOT NULL,
    changed BIGINT NOT NULL,
    device BIGINT NOT NULL,
    inode BIGINT NOT NULL,
    rules LONGBLOB NOT NULL,
    record LONGBLOB NOT NULL,
    UNIQUE KEY seen_path (path_key)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS "release" (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    package VARBINARY(255) NOT NULL CHECK (package <> ''),
    version VARBINARY(255) NOT NULL CHECK (version <> ''),
    sha256 VARBINARY(64) NOT NULL UNIQUE CHECK (LENGTH(sha256) = 64),
    size BIGINT NOT NULL CHECK (size >= 0),
    withdrawn BOOLEAN NOT NULL CHECK (withdrawn IN (0, 1)),
    added BIGINT NOT NULL,
    record LONGBLOB NOT NULL,
    channel VARBINARY(16) NOT NULL CHECK (channel IN ('stable', 'beta', 'canary')),
    reason LONGBLOB NOT NULL,
    origin VARBINARY(16) NOT NULL CHECK (origin IN ('', 'local', 'upload', 'source')),
    UNIQUE KEY release_identity (id, package, version)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS release_arch (
    "release" BIGINT NOT NULL,
    package VARBINARY(255) NOT NULL,
    version VARBINARY(255) NOT NULL,
    arch VARBINARY(255) NOT NULL CHECK (arch <> ''),
    PRIMARY KEY (package, version, arch),
    KEY release_arch_release ("release", package, version),
    FOREIGN KEY ("release", package, version) REFERENCES "release" (id, package, version)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS event (
    seq BIGINT NOT NULL PRIMARY KEY,
    time BIGINT NOT NULL,
    actor LONGBLOB NOT NULL,
    action LONGBLOB NOT NULL,
    subject LONGBLOB NOT NULL,
    detail LONGBLOB NOT NULL,
    hash VARBINARY(64) NOT NULL CHECK (LENGTH(hash) = 64)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS token (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name VARBINARY(255) NOT NULL UNIQUE CHECK (name <> ''),
    hash VARBINARY(64) NOT NULL UNIQUE CHECK (LENGTH(hash) = 64),
    rights LONGBLOB NOT NULL CHECK (rights <> ''),
    packages LONGBLOB NOT NULL CHECK (packages <> ''),
    networks LONGBLOB NOT NULL,
    created BIGINT NOT NULL,
    expires BIGINT NOT NULL,
    revoked BOOLEAN NOT NULL CHECK (revoked IN (0, 1)),
    CHECK (expires > created)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS waiting (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    package VARBINARY(255) NOT NULL CHECK (package <> ''),
    version VARBINARY(255) NOT NULL CHECK (version <> ''),
    sha256 VARBINARY(64) NOT NULL UNIQUE CHECK (LENGTH(sha256) = 64),
    size BIGINT NOT NULL CHECK (size >= 0),
    uploaded BIGINT NOT NULL,
    token VARBINARY(255) NOT NULL,
    record LONGBLOB NOT NULL,
    channel VARBINARY(16) NOT NULL CHECK (channel IN ('stable', 'beta', 'canary')),
    UNIQUE KEY waiting_identity (id, package, version),
    FOREIGN KEY (token) REFERENCES token (name)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS waiting_arch (
    waiting BIGINT NOT NULL,
    package VARBINARY(255) NOT NULL,
    version VARBINARY(255) NOT NULL,
    arch VARBINARY(255) NOT NULL CHECK (arch <> ''),
    PRIMARY KEY (package, version, arch),
    KEY waiting_arch_waiting (waiting, package, version),
    FOREIGN KEY (waiting, package, version) REFERENCES waiting (id, package, version)
        ON DELETE CASCADE
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS feed (
    name VARBINARY(255) NOT NULL PRIMARY KEY CHECK (name <> '')
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS feed_package (
    feed VARBINARY(255) NOT NULL,
    package VARBINARY(255) NOT NULL CHECK (package <> ''),
    PRIMARY KEY (feed, package),
    FOREIGN KEY (feed) REFERENCES feed (name)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS feed_key (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    feed VARBINARY(255) NOT NULL,
    name VARBINARY(255) NOT NULL CHECK (name <> ''),
    hash VARBINARY(64) NOT NULL UNIQUE CHECK (LENGTH(hash) = 64),
    networks LONGBLOB NOT NULL,
    created BIGINT NOT NULL,
    expires BIGINT,
    revoked BOOLEAN NOT NULL CHECK (revoked IN (0, 1)),
    UNIQUE KEY feed_key_name (feed, name),
    CHECK (expires > created),
    FOREIGN KEY (feed) REFERENCES feed (name)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS source (
    name VARBINARY(255) NOT NULL PRIMARY KEY CHECK (name <> ''),
    kind VARBINARY(16) NOT NULL CHECK (kind IN ('github', 'forgejo', 'gitea')),
    base LONGBLOB NOT NULL CHECK (base LIKE 'https://%'),
    repository LONGBLOB NOT NULL CHECK (repository <> ''),
    pattern LONGBLOB NOT NULL,
    prereleases VARBINARY(16) NOT NULL
        CHECK (prereleases IN ('skip', 'stable', 'beta', 'canary')),
    newest BIGINT NOT NULL CHECK (newest > 0),
    networks LONGBLOB NOT NULL,
    removed BOOLEAN NOT NULL CHECK (removed IN (0, 1))
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS imported (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    source VARBINARY(255) NOT NULL,
    asset VARBINARY(1024) NOT NULL CHECK (asset <> ''),
    name LONGBLOB NOT NULL,
    outcome LONGBLOB NOT NULL,
    time BIGINT NOT NULL,
    UNIQUE KEY imported_asset (source, asset),
    FOREIGN KEY (source) REFERENCES source (name)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS download (
    day BIGINT NOT NULL,
    package VARBINARY(255) NOT NULL CHECK (package <> ''),
    version VARBINARY(255) NOT NULL CHECK (version <> ''),
    platform VARBINARY(255) NOT NULL CHECK (platform <> ''),
    dsm VARBINARY(255) NOT NULL CHECK (dsm <> ''),
    kind VARBINARY(16) NOT NULL CHECK (kind IN ('install', 'upgrade', 'other')),
    count BIGINT NOT NULL CHECK (count > 0),
    PRIMARY KEY (day, package, version, platform, dsm, kind)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS identity (
    name VARBINARY(255) NOT NULL PRIMARY KEY CHECK (name <> ''),
    kind VARBINARY(16) NOT NULL CHECK (kind IN ('github', 'forgejo')),
    issuer LONGBLOB NOT NULL CHECK (issuer LIKE 'https://%'),
    repository LONGBLOB NOT NULL CHECK (repository <> ''),
    repository_id LONGBLOB NOT NULL CHECK (repository_id <> ''),
    owner_id LONGBLOB NOT NULL CHECK (owner_id <> ''),
    workflow LONGBLOB NOT NULL CHECK (workflow <> ''),
    reference LONGBLOB NOT NULL CHECK (reference LIKE 'refs/%'),
    environment LONGBLOB NOT NULL,
    self_hosted BOOLEAN NOT NULL CHECK (self_hosted IN (0, 1)),
    public BOOLEAN NOT NULL CHECK (public IN (0, 1)),
    networks LONGBLOB NOT NULL,
    removed BOOLEAN NOT NULL CHECK (removed IN (0, 1))
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS demand (
    package VARBINARY(255) NOT NULL PRIMARY KEY CHECK (package <> ''),
    identity VARBINARY(255) NOT NULL,
    package_key VARBINARY(255) AS (lower_ascii(package)) STORED INVISIBLE,
    UNIQUE KEY demand_package (package_key),
    FOREIGN KEY (identity) REFERENCES identity (name)
) ENGINE = InnoDB
;;
CREATE TABLE IF NOT EXISTS attestation (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    sha256 VARBINARY(64) NOT NULL CHECK (LENGTH(sha256) = 64),
    identity VARBINARY(255) NOT NULL,
    repository LONGBLOB NOT NULL,
    commit_id LONGBLOB NOT NULL,
    reference LONGBLOB NOT NULL,
    run LONGBLOB NOT NULL,
    bundle LONGBLOB NOT NULL CHECK (bundle <> ''),
    time BIGINT NOT NULL,
    UNIQUE KEY attestation_once (sha256, identity),
    FOREIGN KEY (identity) REFERENCES identity (name)
) ENGINE = InnoDB
;;
CREATE TRIGGER IF NOT EXISTS release_is_fixed BEFORE UPDATE ON "release" FOR EACH ROW
BEGIN
    IF NOT (OLD.id <=> NEW.id AND OLD.package <=> NEW.package
        AND OLD.version <=> NEW.version AND OLD.sha256 <=> NEW.sha256
        AND OLD.size <=> NEW.size AND OLD.added <=> NEW.added
        AND OLD.record <=> NEW.record AND OLD.origin <=> NEW.origin)
    THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'release is never changed like this';
    END IF;
END
;;
CREATE TRIGGER IF NOT EXISTS release_stays BEFORE DELETE ON "release" FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'release is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS release_needs_attestation BEFORE INSERT ON "release" FOR EACH ROW
BEGIN
    IF EXISTS (SELECT 1 FROM demand WHERE package_key = lower_ascii(NEW.package))
        AND NOT EXISTS (
            SELECT 1 FROM demand
            JOIN identity ON identity.name = demand.identity AND NOT identity.removed
            JOIN attestation ON attestation.identity = identity.name
            WHERE demand.package_key = lower_ascii(NEW.package)
                AND attestation.sha256 = NEW.sha256
        )
    THEN
        SIGNAL SQLSTATE 'SP001' SET MESSAGE_TEXT = 'the attestation is missing';
    END IF;
END
;;
CREATE TRIGGER IF NOT EXISTS release_arch_is_fixed BEFORE UPDATE ON release_arch FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'release_arch is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS release_arch_stays BEFORE DELETE ON release_arch FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'release_arch is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS event_is_fixed BEFORE UPDATE ON event FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'event is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS event_stays BEFORE DELETE ON event FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'event is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS token_is_fixed BEFORE UPDATE ON token FOR EACH ROW
BEGIN
    IF NOT (OLD.id <=> NEW.id AND OLD.name <=> NEW.name AND OLD.hash <=> NEW.hash
        AND OLD.rights <=> NEW.rights AND OLD.packages <=> NEW.packages
        AND OLD.networks <=> NEW.networks AND OLD.created <=> NEW.created
        AND OLD.expires <=> NEW.expires)
    THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'token is never changed like this';
    END IF;
    IF OLD.revoked AND NOT NEW.revoked THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'what was revoked stays revoked';
    END IF;
END
;;
CREATE TRIGGER IF NOT EXISTS token_stays BEFORE DELETE ON token FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'token is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS waiting_is_fixed BEFORE UPDATE ON waiting FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'waiting is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS waiting_arch_is_fixed BEFORE UPDATE ON waiting_arch FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'waiting_arch is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS feed_is_fixed BEFORE UPDATE ON feed FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'feed is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS feed_stays BEFORE DELETE ON feed FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'feed is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS feed_key_is_fixed BEFORE UPDATE ON feed_key FOR EACH ROW
BEGIN
    IF NOT (OLD.id <=> NEW.id AND OLD.feed <=> NEW.feed AND OLD.name <=> NEW.name
        AND OLD.hash <=> NEW.hash AND OLD.networks <=> NEW.networks
        AND OLD.created <=> NEW.created AND OLD.expires <=> NEW.expires)
    THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'feed_key is never changed like this';
    END IF;
    IF OLD.revoked AND NOT NEW.revoked THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'what was revoked stays revoked';
    END IF;
END
;;
CREATE TRIGGER IF NOT EXISTS feed_key_stays BEFORE DELETE ON feed_key FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'feed_key is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS source_is_fixed BEFORE UPDATE ON source FOR EACH ROW
BEGIN
    IF NOT (OLD.name <=> NEW.name AND OLD.kind <=> NEW.kind AND OLD.base <=> NEW.base
        AND OLD.repository <=> NEW.repository AND OLD.pattern <=> NEW.pattern
        AND OLD.prereleases <=> NEW.prereleases AND OLD.newest <=> NEW.newest
        AND OLD.networks <=> NEW.networks)
    THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'source is never changed like this';
    END IF;
    IF OLD.removed AND NOT NEW.removed THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'what was removed stays removed';
    END IF;
END
;;
CREATE TRIGGER IF NOT EXISTS source_stays BEFORE DELETE ON source FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'source is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS identity_is_fixed BEFORE UPDATE ON identity FOR EACH ROW
BEGIN
    IF NOT (OLD.name <=> NEW.name AND OLD.kind <=> NEW.kind AND OLD.issuer <=> NEW.issuer
        AND OLD.repository <=> NEW.repository AND OLD.repository_id <=> NEW.repository_id
        AND OLD.owner_id <=> NEW.owner_id AND OLD.workflow <=> NEW.workflow
        AND OLD.reference <=> NEW.reference AND OLD.environment <=> NEW.environment
        AND OLD.self_hosted <=> NEW.self_hosted AND OLD.public <=> NEW.public
        AND OLD.networks <=> NEW.networks)
    THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity is never changed like this';
    END IF;
    IF OLD.removed AND NOT NEW.removed THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'what was removed stays removed';
    END IF;
END
;;
CREATE TRIGGER IF NOT EXISTS identity_stays BEFORE DELETE ON identity FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'identity is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS attestation_is_fixed BEFORE UPDATE ON attestation FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'attestation is never changed like this'
;;
CREATE TRIGGER IF NOT EXISTS attestation_stays BEFORE DELETE ON attestation FOR EACH ROW
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'attestation is never changed like this'
"#];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_capital_letters_of_ascii_become_small() {
        let one = expand("x = lower_ascii(NEW.package) AND y");
        assert!(one.starts_with("x = REPLACE(REPLACE("));
        assert!(one.ends_with(", 'Z', 'z') AND y"));
        assert_eq!(one.matches("REPLACE(").count(), 26);
        assert!(one.contains("NEW.package, 'A', 'a')"));
        assert_eq!(expand("no call here"), "no call here");
    }

    #[test]
    fn steps_are_statements() {
        let all = steps(STEPS);
        assert_eq!(all.len(), 1);
        assert!(all.iter().flatten().all(|s| !s.contains(";;")));
        assert!(all.iter().flatten().all(|s| s.contains("IF NOT EXISTS")));
        assert!(all.iter().flatten().all(|s| !s.contains("lower_ascii")));
    }
}
