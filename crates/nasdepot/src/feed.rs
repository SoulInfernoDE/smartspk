//! Renders packages in the format Package Center expects, see `docs/en/protocol.md`.

use serde_json::{Map, Value, json};
use spk_format::{Device, Spk};

use crate::catalog::Package;

/// One package as Package Center reads it. `base` is the public address.
/// `proof` is appended to every link.
///
/// `counts` are all downloads and those of the last time; zero if they are not shown.
pub fn render(
    package: &Package,
    device: &Device,
    base: &str,
    proof: &str,
    counts: (u64, u64),
) -> Value {
    let spk = &package.spk;
    let info = &spk.info;
    let startable = info.flag("ctl_stop").or_else(|| info.flag("startable"));
    let license = spk.has("LICENSE");
    let quick_install = !license && !spk.has_wizard("install");
    let quick_upgrade = !license && !spk.has_wizard("upgrade");
    let icon = |size: &str| format!("{base}/icon/{}/{size}.png{proof}", spk.sha256);
    let icons: Vec<String> = [(&spk.icon, "64"), (&spk.icon_256, "256")]
        .into_iter()
        .filter(|(present, _)| present.is_some())
        .map(|(_, size)| icon(size))
        .collect();
    let mut out = Map::new();
    let mut set = |key: &str, value: Value| {
        out.insert(key.to_owned(), value);
    };
    set("package", json!(spk.package()));
    set("version", json!(spk.version()));
    set(
        "dname",
        json!(
            info.localized("displayname", &device.language)
                .unwrap_or_else(|| spk.package())
        ),
    );
    set(
        "desc",
        json!(
            info.localized("description", &device.language)
                .unwrap_or_default()
        ),
    );
    set("price", json!(0));
    set("download_count", json!(counts.0));
    set("recent_download_count", json!(counts.1));
    set("link", json!(download_link(package, base, proof)));
    set("size", json!(spk.size));
    set("md5", json!(spk.md5));
    set("thumbnail", json!(icons));
    if spk.icon_256.is_some() {
        set("thumbnail_retina", json!([icon("256"), icon("256")]));
    }
    set("snapshot", json!([]));
    set("qinst", json!(quick_install));
    set("qupgrade", json!(quick_upgrade));
    set("qstart", json!(quick_install && startable != Some(false)));
    set("deppkgs", json!(info.get("install_dep_packages")));
    set("conflictpkgs", json!(info.get("install_conflict_packages")));
    set("depsers", json!(info.get("install_dep_services")));
    for key in ["maintainer", "distributor"] {
        if let Some(value) = info.get(key) {
            set(key, json!(value));
        }
    }
    for key in [
        "maintainer_url",
        "distributor_url",
        "support_url",
        "report_url",
        "helpurl",
    ] {
        // Links with another scheme could run code in the DSM desktop.
        if let Some(value) = info.get(key)
            && (value.starts_with("https://") || value.starts_with("http://"))
        {
            set(key, json!(value));
        }
    }
    if let Some(changelog) = info.localized("changelog", &device.language) {
        set("changelog", json!(changelog));
    }
    if let Some(startable) = startable {
        set("startable", json!(if startable { "yes" } else { "no" }));
    }
    for key in [
        "silent_install",
        "silent_upgrade",
        "silent_uninstall",
        "auto_upgrade_from",
    ] {
        if let Some(value) = info.get(key) {
            set(key, json!(value));
        }
    }
    // No "beta": DSM 7.4 files such entries of other sources under beta_packages,
    // where Package Center never looks, so updates could not be installed. Which
    // devices get beta versions is decided when the list is made.
    Value::Object(out)
}

fn download_link(package: &Package, base: &str, proof: &str) -> String {
    format!(
        "{base}/dl/{}/{}{proof}",
        package.spk.sha256,
        safe_name(&package.spk)
    )
}

/// A file name made from checked parts, so nothing has to be encoded.
pub fn safe_name(spk: &Spk) -> String {
    let clean = |text: &str| -> String {
        text.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "._-+".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .take(100)
            .collect()
    };
    format!(
        "{}_{}_{}.spk",
        clean(spk.package()),
        clean(spk.version()),
        clean(&spk.archs().join("-"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::read_package;
    use crate::catalog::tests::{info, write};
    use crate::config::LimitsConfig;

    #[test]
    fn renders_what_package_center_reads() {
        let dir = tempfile::tempdir().unwrap();
        let extra = "displayname=\"Demo\"\ndisplayname_ger=\"Vorführung\"\nctl_stop=\"no\"\n\
                     helpurl=\"javascript:alert(1)\"\nmaintainer_url=\"https://example.com\"\n\
                     install_dep_packages=\"a>1.0:b\"\nbeta=\"yes\"\n";
        let path = write(dir.path(), "a b&c.spk", &info("demo", "1.2-3", extra));
        let package = read_package(&path, &LimitsConfig::default()).unwrap();
        let device = Device {
            platform: "r1000".into(),
            major: 7,
            minor: 4,
            build: 90080,
            language: "ger".into(),
            unique: None,
            beta: true,
        };
        let value = render(&package, &device, "https://p.example.com", "", (7, 2));
        assert_eq!(value["download_count"], 7);
        assert_eq!(value["recent_download_count"], 2);
        assert_eq!(value["dname"], "Vorführung");
        assert_eq!(value["desc"], "Demonstration package");
        assert!(value.get("beta").is_none());
        assert_eq!(value["qinst"], true);
        assert_eq!(value["qstart"], false);
        assert_eq!(value["deppkgs"], "a>1.0:b");
        assert_eq!(value["maintainer_url"], "https://example.com");
        assert!(value.get("helpurl").is_none());
        let link = value["link"].as_str().unwrap();
        assert_eq!(
            link,
            format!(
                "https://p.example.com/dl/{}/demo_1.2-3_noarch.spk",
                package.spk.sha256
            )
        );
        assert_eq!(value["thumbnail"].as_array().unwrap().len(), 2);
        assert_eq!(value["md5"].as_str().unwrap().len(), 32);
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(value["size"], bytes.len());
    }
}
