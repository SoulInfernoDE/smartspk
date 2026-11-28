//! Checks an SPK against Synology's developer guide for DSM 7.
//!
//! Errors are rules the guide states or anything ambiguous. Warnings are
//! recommendations and things that are probably mistakes.

use serde_json::Value;

use crate::arch;
use crate::finding::Finding;
use crate::spk::Spk;
use crate::version::{Firmware, is_valid_version};

/// Every code [`lint`] and the reader can produce, for translation catalogs.
pub const CODES: &[&str] = &[
    "arch-noarch-mixed",
    "arch-unknown",
    "beta-package",
    "broken-wizard",
    "checksum-mismatch",
    "checksum-missing",
    "deprecated-field",
    "duplicate-entry",
    "duplicate-key",
    "file-too-large",
    "flag-value",
    "icon-missing",
    "icon-not-png",
    "icon-size",
    "info-control-char",
    "info-encoding",
    "info-escape",
    "info-line",
    "info-line-ending",
    "info-quoting",
    "info-shell-char",
    "info-unquoted",
    "license-too-large",
    "missing-conf",
    "missing-field",
    "missing-info",
    "missing-payload",
    "missing-privilege",
    "missing-script",
    "os-max-below-min",
    "os-version-format",
    "os-version-too-low",
    "package-name",
    "pax-record",
    "payload-compression",
    "privilege-invalid",
    "privilege-root",
    "privilege-run-as",
    "special-entry",
    "trailing-data",
    "unsafe-path",
    "url-scheme",
    "version-format",
];

const SCRIPTS: &[&str] = &[
    "postinst",
    "postuninst",
    "postupgrade",
    "preinst",
    "preuninst",
    "preupgrade",
    "start-stop-status",
];

/// All findings for a package: those from reading it, then the rules.
pub fn lint(spk: &Spk) -> Vec<Finding> {
    let mut out = spk.findings.clone();
    if !spk.has("INFO") {
        out.push(Finding::error("missing-info", &[]));
        return out;
    }
    fields(spk, &mut out);
    payload(spk, &mut out);
    icons(spk, &mut out);
    privilege(spk, &mut out);
    for path in &spk.broken_wizards {
        out.push(Finding::warning("broken-wizard", &[("path", path)]));
    }
    out
}

fn fields(spk: &Spk, out: &mut Vec<Finding>) {
    let info = &spk.info;
    for key in [
        "package",
        "version",
        "os_min_ver",
        "description",
        "arch",
        "maintainer",
    ] {
        if info.get(key).is_none() {
            out.push(Finding::error("missing-field", &[("key", key)]));
        }
    }
    if let Some(package) = info.get("package") {
        // The guide forbids `: / > < | =`. The rest could leave the package
        // directory or split lists, so it is refused as well.
        let bad = package
            .chars()
            .any(|c| ":/><|=\\\"'`$;&".contains(c) || c.is_whitespace() || c.is_control());
        if bad || package.starts_with(['.', '-']) || package.len() > 128 {
            out.push(Finding::error("package-name", &[("value", package)]));
        }
    }
    if let Some(version) = info.get("version")
        && !is_valid_version(version)
    {
        out.push(Finding::error("version-format", &[("value", version)]));
    }
    for key in ["os_min_ver", "os_max_ver"] {
        if let Some(value) = info.get(key)
            && Firmware::parse(value).is_none_or(|f| f.build == 0)
        {
            out.push(Finding::error(
                "os-version-format",
                &[("key", key), ("value", value)],
            ));
        }
    }
    if let Some(min) = spk.os_min() {
        if min.compare(&Firmware::DSM7).is_lt() {
            out.push(Finding::error(
                "os-version-too-low",
                &[("value", info.get("os_min_ver").unwrap_or_default())],
            ));
        }
        if spk.os_max().is_some_and(|max| max.compare(&min).is_lt()) {
            out.push(Finding::error("os-max-below-min", &[]));
        }
    }
    for key in ["arch", "exclude_arch"] {
        for word in info.words(key) {
            if !arch::is_known(word) {
                out.push(Finding::warning(
                    "arch-unknown",
                    &[("key", key), ("value", word)],
                ));
            }
        }
    }
    let archs = info.words("arch");
    if archs.len() > 1 && archs.contains(&"noarch") {
        out.push(Finding::warning("arch-noarch-mixed", &[]));
    }
    for key in ["startable", "support_conf_folder", "firmware"] {
        if info.get(key).is_some() {
            out.push(Finding::info("deprecated-field", &[("key", key)]));
        }
    }
    for key in [
        "beta",
        "ctl_stop",
        "startable",
        "silent_install",
        "silent_upgrade",
        "silent_uninstall",
        "support_move",
        "precheckstartstop",
    ] {
        if let Some(value) = info.get(key)
            && !matches!(value, "yes" | "no")
        {
            out.push(Finding::warning(
                "flag-value",
                &[("key", key), ("value", value)],
            ));
        }
    }
    for key in [
        "maintainer_url",
        "distributor_url",
        "support_url",
        "report_url",
        "helpurl",
    ] {
        if let Some(value) = info.get(key)
            && !(value.starts_with("https://") || value.starts_with("http://"))
        {
            out.push(Finding::warning(
                "url-scheme",
                &[("key", key), ("value", value)],
            ));
        }
    }
    if info.flag("beta") == Some(true) {
        out.push(Finding::info("beta-package", &[]));
    }
}

fn payload(spk: &Spk, out: &mut Vec<Finding>) {
    let Some(actual) = &spk.payload_md5 else {
        out.push(Finding::error("missing-payload", &[]));
        return;
    };
    match spk.info.get("checksum") {
        Some(stated) if !stated.eq_ignore_ascii_case(actual) => out.push(Finding::error(
            "checksum-mismatch",
            &[("stated", stated), ("actual", actual)],
        )),
        Some(_) => {}
        None => out.push(Finding::warning("checksum-missing", &[])),
    }
    let known = [&b"\x1f\x8b"[..], b"\xfd7zXZ\0", b"\x28\xb5\x2f\xfd"]
        .iter()
        .any(|magic| spk.payload_magic.starts_with(magic));
    if !known {
        out.push(Finding::warning("payload-compression", &[]));
    }
    for script in SCRIPTS {
        if !spk.has(&format!("scripts/{script}")) {
            out.push(Finding::warning("missing-script", &[("path", script)]));
        }
    }
    if let Some(license) = spk.entries.iter().find(|e| e.path == "LICENSE")
        && license.size >= 1024 * 1024
    {
        out.push(Finding::error("license-too-large", &[]));
    }
}

fn icons(spk: &Spk, out: &mut Vec<Finding>) {
    for (path, icon, expected) in [
        ("PACKAGE_ICON.PNG", &spk.icon, 64),
        ("PACKAGE_ICON_256.PNG", &spk.icon_256, 256),
    ] {
        match icon {
            Some(icon) if (icon.width, icon.height) != (expected, expected) => {
                out.push(Finding::warning(
                    "icon-size",
                    &[
                        ("path", path),
                        ("expected", &expected.to_string()),
                        ("actual", &format!("{}×{}", icon.width, icon.height)),
                    ],
                ));
            }
            Some(_) => {}
            None if spk.has(path) => {}
            None => out.push(Finding::warning("icon-missing", &[("path", path)])),
        }
    }
}

fn privilege(spk: &Spk, out: &mut Vec<Finding>) {
    if !spk.entries.iter().any(|e| e.path.starts_with("conf/")) {
        out.push(Finding::error("missing-conf", &[]));
    }
    let Some(bytes) = &spk.privilege else {
        if !spk.has("conf/privilege") {
            out.push(Finding::error("missing-privilege", &[]));
        }
        return;
    };
    let parsed = serde_json::from_slice::<Value>(bytes);
    let Some(default) = parsed
        .as_ref()
        .ok()
        .and_then(|v| v.get("defaults"))
        .and_then(|d| d.get("run-as"))
        .and_then(Value::as_str)
    else {
        out.push(Finding::error("privilege-invalid", &[]));
        return;
    };
    let mut users = vec![default.to_owned()];
    if let Ok(value) = &parsed {
        for list in ["ctrl-script", "executable"] {
            for entry in value
                .get(list)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(user) = entry.get("run-as").and_then(Value::as_str) {
                    users.push(user.to_owned());
                }
            }
        }
    }
    users.sort_unstable();
    users.dedup();
    for user in users {
        match user.as_str() {
            "package" => {}
            // The guide lists root, but says packages should run as `package`.
            "root" => out.push(Finding::warning("privilege-root", &[])),
            other => out.push(Finding::error("privilege-run-as", &[("value", other)])),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_sorted_and_unique() {
        assert!(CODES.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn without_info_there_is_nothing_else_to_say() {
        let codes: Vec<_> = lint(&Spk::default()).iter().map(|f| f.code).collect();
        assert_eq!(codes, ["missing-info"]);
    }
}
