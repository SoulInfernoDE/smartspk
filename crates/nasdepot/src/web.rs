//! Pages for people: what there is, in which versions, and how to get it. Made by
//! the server, without scripts. Every text from a package is made harmless.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use spk_format::{Severity, cmp_versions, printable, printable_to};

use crate::catalog::{Catalog, Package};
use crate::view::{self, View};
use crate::{backup, feed, i18n};
use nasdepot_db::{Channel, Key};

/// Packages on one page.
const PAGE: usize = 50;
const MAX_QUERY: usize = 100;
/// Descriptions and lists of changes. Longer ones are no pleasure to read.
const MAX_TEXT: usize = 4000;

pub(crate) const STYLE: &str = "\
:root{color-scheme:light dark;--fg:#1d2329;--dim:#5b6670;--bg:#fff;--card:#f4f6f8;--line:#d9dee3;--link:#0b6670}\
@media(prefers-color-scheme:dark){:root{--fg:#e3e7ea;--dim:#9aa5ae;--bg:#14181b;--card:#1d2327;--line:#323a40;--link:#5cc8d0}}\
*{box-sizing:border-box}\
body{font:1rem/1.5 system-ui,sans-serif;color:var(--fg);background:var(--bg);max-width:60rem;margin:0 auto;padding:1.5rem 1rem 3rem;overflow-wrap:anywhere}\
a{color:var(--link)}h1{font-size:1.6rem;margin:.2rem 0 .6rem}h2{font-size:1.15rem;margin:2rem 0 .6rem}\
nav{display:flex;gap:1rem;flex-wrap:wrap;font-size:.95rem}nav b{font-weight:600}nav .end{margin-left:auto}\
code{background:var(--card);border-radius:.25rem;padding:.1rem .35rem}\
.dim{color:var(--dim);font-size:.9rem}\
.note{background:var(--card);border-left:.25rem solid var(--link);border-radius:.25rem;padding:.6rem .9rem;margin:1rem 0}\
form{display:flex;gap:.5rem;margin:1rem 0}input,button{font:inherit;padding:.45rem .7rem;border:1px solid var(--line);border-radius:.4rem;background:var(--bg);color:inherit}input{flex:1;min-width:0}\
ul.list{list-style:none;margin:0;padding:0;display:grid;gap:.6rem}\
ul.list>li{display:flex;gap:1rem;background:var(--card);border-radius:.6rem;padding:.9rem 1rem}\
.icon{width:48px;height:48px;flex:none;object-fit:contain}.head{display:flex;gap:1rem;align-items:center}.head .icon{width:64px;height:64px}\
ul.list p{margin:.15rem 0 0}.tag{border:1px solid var(--line);border-radius:1rem;padding:0 .55rem;font-size:.8rem;white-space:nowrap}\
.release{border:1px solid var(--line);border-radius:.6rem;padding:.9rem 1rem;margin:.6rem 0}.release h3{margin:0 0 .4rem;font-size:1rem}\
dl{display:grid;grid-template-columns:max-content 1fr;gap:.15rem 1rem;margin:.4rem 0}dt{color:var(--dim)}dd{margin:0}\
@media(max-width:34rem){dl{grid-template-columns:1fr}dd{margin-bottom:.3rem}}";

/// What a page is made for.
#[derive(Clone, Debug)]
pub(crate) struct Place<'a> {
    pub(crate) view: &'a View,
    /// What people enter in Package Center.
    pub(crate) address: &'a str,
    pub(crate) key: Option<&'a Key>,
    pub(crate) end: i64,
    pub(crate) lang: &'static str,
    /// Whether the visitor chose the language, so that links keep it.
    pub(crate) chosen: bool,
    pub(crate) totals: &'a HashMap<String, (u64, u64)>,
    pub(crate) counted: bool,
}

/// The part of an address after the host.
fn path_of(address: &str) -> &str {
    let rest = address.split_once("://").map_or(address, |(_, rest)| rest);
    rest.find('/').and_then(|at| rest.get(at..)).unwrap_or("/")
}

pub(crate) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A text from a package. Line breaks are the only markup that survives.
fn shown(text: &str) -> String {
    let mut out = escape(&printable_to(text, MAX_TEXT));
    for tag in ["br", "br/", "br /", "BR"] {
        out = out.replace(&format!("&lt;{tag}&gt;"), "<br>");
    }
    out
}

/// The beginning of a text, in one line.
fn short(text: &str, most: usize) -> String {
    let text = text.split("<br").next().unwrap_or_default();
    escape(&printable_to(text, most))
}

/// A name as part of an address.
fn encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"._-".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Numbers people can read.
fn size(bytes: u64) -> String {
    let mut rest = bytes;
    let mut unit = "B";
    for next in ["KiB", "MiB", "GiB"] {
        if rest < 10 * 1024 {
            break;
        }
        rest = rest.div_euclid(1024);
        unit = next;
    }
    format!("{rest} {unit}")
}

impl Place<'_> {
    fn tr(&self, id: &str) -> String {
        escape(&i18n::tr_in(self.lang, id, &[]))
    }

    fn tr_with(&self, id: &str, args: &[(&str, String)]) -> String {
        escape(&i18n::tr_in(self.lang, id, args))
    }

    /// The codes DSM uses in `INFO`.
    fn dsm_language(&self) -> &'static str {
        if self.lang == "de" { "ger" } else { "enu" }
    }

    /// The path of the list, with a slash at the end.
    fn root(&self) -> &str {
        path_of(self.address)
    }

    /// The path below which packages and icons are.
    fn base(&self) -> &str {
        let root = self.root();
        let end = match (self.key, self.view.channel) {
            (Some(_), _) => root.find("/f/"),
            (None, Channel::Stable) => root.len().checked_sub(1),
            (None, other) => root.rfind(&format!("/{}/", other.name())),
        };
        end.and_then(|end| root.get(..end)).unwrap_or_default()
    }

    /// The list of another channel.
    fn other(&self, channel: Channel) -> String {
        let root = self.root();
        let plain = match self.view.channel {
            Channel::Stable => root,
            now => root
                .strip_suffix(&format!("{}/", now.name()))
                .unwrap_or(root),
        };
        match channel {
            Channel::Stable => plain.to_owned(),
            other => format!("{plain}{}/", other.name()),
        }
    }

    fn proof(&self, package: &Package) -> String {
        let key = self.key;
        let proof = key.map(|key| view::sign(key, &package.spk.sha256, self.end));
        escape(&proof.unwrap_or_default())
    }

    /// Keeps the language a visitor chose.
    fn language(&self, first: char) -> String {
        if self.chosen {
            format!("{first}lang={}", self.lang)
        } else {
            String::new()
        }
    }

    fn name<'p>(&self, package: &'p Package) -> &'p str {
        let info = &package.spk.info;
        let name = info.localized("displayname", self.dsm_language());
        name.unwrap_or_else(|| package.spk.package())
    }

    fn icon(&self, package: &Package) -> String {
        // The same bounds as for delivering it.
        let Some(icon) = &package.spk.icon else {
            return "<span class=\"icon\"></span>".to_owned();
        };
        format!(
            "<img class=\"icon\" src=\"{}/icon/{}/64.png{}\" width=\"{}\" height=\"{}\" alt=\"\" loading=\"lazy\">",
            self.base(),
            package.spk.sha256,
            self.proof(package),
            icon.width.min(64),
            icon.height.min(64),
        )
    }

    fn frame(&self, title: &str, body: &str) -> String {
        let (lang, other) = match self.lang {
            "de" => ("de", ("en", "English")),
            _ => ("en", ("de", "Deutsch")),
        };
        let mut nav = String::new();
        for channel in Channel::ALL {
            let name = self.tr(&format!("web-channel-{}", channel.name()));
            if channel == self.view.channel {
                let _ = write!(nav, "<b>{name}</b>");
            } else {
                let (path, language) = (self.other(channel), self.language('?'));
                let _ = write!(nav, "<a href=\"{path}{language}\">{name}</a>");
            }
        }
        let _ = write!(
            nav,
            "<a class=\"end\" href=\"?lang={}\" hreflang=\"{}\" lang=\"{}\">{}</a>",
            other.0, other.0, other.0, other.1
        );
        format!(
            "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><meta name=\"robots\" content=\"noindex\"><title>{title}</title><style>{STYLE}</style></head><body><nav>{nav}</nav>{body}<p class=\"dim\">{note}</p></body></html>",
            note = self.tr("page-note"),
        )
    }

    /// How to enter the address.
    fn how(&self) -> String {
        format!(
            "<p>{}</p><p><code>{}</code></p><p class=\"dim\">{}</p>",
            self.tr("page-intro"),
            escape(self.address),
            self.tr("page-steps"),
        )
    }
}

/// The packages of a view by name, each with the newest version first.
fn groups<'a>(catalog: &'a Catalog, view: &View) -> BTreeMap<&'a str, Vec<&'a Arc<Package>>> {
    let mut all: BTreeMap<&str, Vec<&Arc<Package>>> = BTreeMap::new();
    for package in &catalog.packages {
        if catalog.shows(package, view) {
            all.entry(package.spk.package()).or_default().push(package);
        }
    }
    for releases in all.values_mut() {
        releases.sort_by(|a, b| {
            let version = cmp_versions(b.spk.version(), a.spk.version());
            match version {
                Ordering::Equal => a.spk.archs().cmp(&b.spk.archs()),
                other => other,
            }
        });
    }
    all
}

/// The architectures of the newest version.
fn archs(releases: &[&Arc<Package>]) -> String {
    let newest = releases.first().map(|package| package.spk.version());
    let mut all: Vec<String> = releases
        .iter()
        .filter(|package| Some(package.spk.version()) == newest)
        .flat_map(|package| package.spk.archs())
        .collect();
    all.sort();
    all.dedup();
    all.join(" ")
}

/// The list. `query` is what somebody searches for, `page` begins with 0.
pub(crate) fn index(place: &Place<'_>, catalog: &Catalog, query: &str, page: usize) -> String {
    let query: String = query.trim().chars().take(MAX_QUERY).collect();
    let wanted = query.to_lowercase();
    let all = groups(catalog, place.view);
    let found: Vec<_> = all
        .values()
        .filter(|releases| {
            releases.first().is_some_and(|package| {
                let info = &package.spk.info;
                let description = info.localized("description", place.dsm_language());
                [
                    package.spk.package(),
                    place.name(package),
                    description.unwrap_or_default(),
                ]
                .iter()
                .any(|text| text.to_lowercase().contains(&wanted))
            })
        })
        .collect();
    let title = place.tr("page-title");
    let mut body = format!("<h1>{title}</h1>{}", place.how());
    let hidden = if place.chosen {
        format!(
            "<input type=\"hidden\" name=\"lang\" value=\"{}\">",
            place.lang
        )
    } else {
        String::new()
    };
    let _ = write!(
        body,
        "<form method=\"get\" action=\"{}\">{hidden}<input type=\"search\" name=\"q\" value=\"{}\" aria-label=\"{}\" maxlength=\"{MAX_QUERY}\"><button>{}</button></form>",
        place.root(),
        escape(&printable(&query)),
        place.tr("web-search"),
        place.tr("web-search"),
    );
    let count = found.len().to_string();
    let _ = write!(
        body,
        "<p class=\"dim\">{}</p><ul class=\"list\">",
        place.tr_with("web-count", &[("count", count)])
    );
    let start = page.saturating_mul(PAGE);
    for releases in found.iter().skip(start).take(PAGE) {
        let Some(package) = releases.first() else {
            continue;
        };
        let info = &package.spk.info;
        let text = info.localized("description", place.dsm_language());
        let _ = write!(
            body,
            "<li>{}<div><a href=\"{}p/{}{}\"><b>{}</b></a> <span class=\"tag\">{}</span>{}<p>{}</p><p class=\"dim\">{}</p></div></li>",
            place.icon(package),
            place.root(),
            encode(package.spk.package()),
            place.language('?'),
            short(place.name(package), 100),
            shown(package.spk.version()),
            if package.beta {
                " <span class=\"tag\">β</span>"
            } else {
                ""
            },
            short(text.unwrap_or_default(), 220),
            shown(&archs(releases)),
        );
    }
    body.push_str("</ul>");
    let pages = found.len().div_ceil(PAGE);
    if pages > 1 {
        body.push_str("<nav>");
        for number in 0..pages {
            let shown_number = number.saturating_add(1);
            if number == page {
                let _ = write!(body, "<b>{shown_number}</b>");
            } else {
                let _ = write!(
                    body,
                    "<a href=\"?page={shown_number}&amp;q={}{}\">{shown_number}</a>",
                    encode(&query),
                    if place.chosen {
                        format!("&amp;lang={}", place.lang)
                    } else {
                        String::new()
                    },
                );
            }
        }
        body.push_str("</nav>");
    }
    place.frame(&title, &body)
}

fn row(out: &mut String, name: &str, value: &str) {
    if !value.is_empty() {
        let _ = write!(out, "<dt>{name}</dt><dd>{value}</dd>");
    }
}

/// A link to somewhere else, if it is one.
fn outside(url: Option<&str>, text: &str) -> String {
    match url.filter(|url| url.starts_with("https://") || url.starts_with("http://")) {
        Some(url) => format!(
            "<a href=\"{}\" rel=\"noopener noreferrer nofollow\">{}</a>",
            escape(&printable(url)),
            shown(text)
        ),
        None => shown(text),
    }
}

/// Everything about one package, or nothing if there is none in this view.
pub(crate) fn package(place: &Place<'_>, catalog: &Catalog, name: &str) -> Option<String> {
    let mut all = groups(catalog, place.view);
    let releases = all.remove(name)?;
    let newest = releases.first()?;
    let info = &newest.spk.info;
    let title = short(place.name(newest), 100);
    let mut body = format!(
        "<p><a href=\"{}{}\">← {}</a></p><div class=\"head\">{}<h1>{title}</h1></div>",
        place.root(),
        place.language('?'),
        place.tr("page-packages"),
        place.icon(newest),
    );
    let text = info.localized("description", place.dsm_language());
    let _ = write!(body, "<p>{}</p>", shown(text.unwrap_or_default()));
    let mut facts = String::new();
    row(
        &mut facts,
        &place.tr("web-package"),
        &shown(newest.spk.package()),
    );
    for (key, label) in [
        ("maintainer", "web-maintainer"),
        ("distributor", "web-distributor"),
    ] {
        let who = info.get(key).unwrap_or_default();
        let url = info.get(&format!("{key}_url"));
        row(&mut facts, &place.tr(label), &outside(url, who));
    }
    for (key, label) in [
        ("support_url", "web-support"),
        ("report_url", "web-report"),
        ("helpurl", "web-help"),
    ] {
        if let Some(url) = info.get(key) {
            row(&mut facts, &place.tr(label), &outside(Some(url), url));
        }
    }
    row(
        &mut facts,
        &place.tr("web-depends"),
        &shown(
            &info
                .get("install_dep_packages")
                .unwrap_or_default()
                .replace(':', ", "),
        ),
    );
    if place.counted {
        let (total, recent) = place.totals.get(name).copied().unwrap_or_default();
        let text = place.tr_with(
            "web-downloads-count",
            &[("total", total.to_string()), ("recent", recent.to_string())],
        );
        row(&mut facts, &place.tr("web-downloads"), &text);
    }
    let _ = write!(
        body,
        "<dl>{facts}</dl><p class=\"note\">{}</p><h2>{}</h2>",
        place.tr("web-warning"),
        place.tr("web-versions"),
    );
    for package in releases {
        release(&mut body, place, catalog, package);
    }
    let _ = write!(body, "<h2>{}</h2>{}", place.tr("web-install"), place.how());
    Some(place.frame(&title, &body))
}

/// Only the kind is shown: not from whom, and not from where.
fn origin_id(origin: &str) -> &'static str {
    match origin {
        "upload" => "web-origin-upload",
        "source" => "web-origin-source",
        "local" => "web-origin-local",
        _ => "web-origin-unknown",
    }
}

fn release(body: &mut String, place: &Place<'_>, catalog: &Catalog, package: &Package) {
    let spk = &package.spk;
    let channel = catalog.channel(package);
    let mut tags = String::new();
    if channel != Channel::Stable {
        let name = place.tr(&format!("web-channel-{}", channel.name()));
        let _ = write!(tags, " <span class=\"tag\">{name}</span>");
    }
    if package.beta {
        tags.push_str(" <span class=\"tag\">β</span>");
    }
    let mut facts = String::new();
    row(
        &mut facts,
        &place.tr("page-arch"),
        &shown(&spk.archs().join(" ")),
    );
    let dsm = [spk.info.get("os_min_ver"), spk.info.get("os_max_ver")];
    let dsm = match dsm {
        [Some(least), Some(most)] => format!("{least} – {most}"),
        [Some(least), None] => format!("≥ {least}"),
        [None, Some(most)] => format!("≤ {most}"),
        [None, None] => String::new(),
    };
    row(&mut facts, "DSM", &shown(&dsm));
    row(&mut facts, &place.tr("web-size"), &size(spk.size));
    let origin = match catalog.note(package) {
        Some((added, origin)) => {
            let date = backup::readable_time(added);
            let date = date.split(' ').next().unwrap_or_default();
            row(&mut facts, &place.tr("web-released"), date);
            origin_id(origin)
        }
        None => "web-origin-folder",
    };
    row(&mut facts, &place.tr("web-origin"), &place.tr(origin));
    if let Some(proof) = catalog.proof(package) {
        let mut text = place.tr("web-attested");
        if proof.public {
            let commit: String = proof.commit.chars().take(12).collect();
            let _ = write!(
                text,
                "<br>{} {}",
                outside(Some(&proof.repository), &proof.repository),
                outside(Some(&proof.run), &commit)
            );
        }
        row(&mut facts, &place.tr("web-provenance"), &text);
    }
    row(
        &mut facts,
        "SHA-256",
        &format!("<code>{}</code>", spk.sha256),
    );
    let warnings = package
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Warning);
    let warnings: Vec<String> = warnings
        .take(10)
        .map(|finding| escape(&i18n::finding(place.lang, finding)))
        .collect();
    row(
        &mut facts,
        &place.tr("web-findings"),
        &warnings.join("<br>"),
    );
    let changes = spk.info.localized("changelog", place.dsm_language());
    row(
        &mut facts,
        &place.tr("web-changes"),
        &shown(changes.unwrap_or_default()),
    );
    let _ = write!(
        body,
        "<section class=\"release\"><h3>{}{tags}</h3><dl>{facts}</dl><a href=\"{}/dl/{}/{}{}\" download>{}</a></section>",
        shown(spk.version()),
        place.base(),
        spk.sha256,
        feed::safe_name(spk),
        place.proof(package),
        place.tr("web-download"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place<'a>(
        view: &'a View,
        address: &'a str,
        key: Option<&'a Key>,
        totals: &'a HashMap<String, (u64, u64)>,
    ) -> Place<'a> {
        Place {
            view,
            address,
            key,
            end: 1,
            lang: "en",
            chosen: false,
            totals,
            counted: false,
        }
    }

    #[test]
    fn texts_cannot_become_markup() {
        assert_eq!(
            escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert_eq!(shown("a<br>b<BR>c<br/>d"), "a<br>b<br>c<br>d");
        assert_eq!(shown("<br onload=x>"), "&lt;br onload=x&gt;");
        assert_eq!(shown("<script>"), "&lt;script&gt;");
        assert!(!shown("a\u{202e}b\u{1b}c").contains(['\u{202e}', '\u{1b}']));
        let long = "word ".repeat(700);
        assert_eq!(shown(&long), long);
        assert!(shown(&"x".repeat(5000)).chars().count() <= MAX_TEXT + 1);
        assert_eq!(short(&long, 220).chars().count(), 221);
        assert_eq!(short("abc<br>def", 10), "abc");
        assert_eq!(short("<b>abc", 4), "&lt;b&gt;a…");
        assert_eq!(encode("a b/ä&\"<"), "a%20b%2F%C3%A4%26%22%3C");
        for bad in [
            "javascript:alert(1)",
            "data:text/html,x",
            "//x",
            "JAVASCRIPT:x",
        ] {
            assert!(!outside(Some(bad), "text").contains("href"), "{bad}");
        }
        let good = outside(Some("https://example.com/\"><script>"), "x");
        assert!(good.starts_with("<a href=\"https://example.com/&quot;&gt;&lt;script&gt;\""));
        assert!(good.contains("noreferrer"));
    }

    #[test]
    fn addresses_lead_where_they_should() {
        let totals = HashMap::new();
        let key = crate::token::key(
            &crate::token::Secret::generate_key().unwrap(),
            "team",
            "nas",
            &[],
            None,
        )
        .unwrap();
        for (address, channel, key, root, base) in [
            ("https://e.com/", Channel::Stable, None, "/", ""),
            ("https://e.com/beta/", Channel::Beta, None, "/beta/", ""),
            ("https://e.com/spk/", Channel::Stable, None, "/spk/", "/spk"),
            (
                "https://e.com/spk/canary/",
                Channel::Canary,
                None,
                "/spk/canary/",
                "/spk",
            ),
            (
                "https://e.com/f/K/",
                Channel::Stable,
                Some(&key),
                "/f/K/",
                "",
            ),
            (
                "https://e.com/x/f/K/beta/",
                Channel::Beta,
                Some(&key),
                "/x/f/K/beta/",
                "/x",
            ),
        ] {
            let view = View {
                feed: None,
                channel,
            };
            let place = place(&view, address, key, &totals);
            assert_eq!((place.root(), place.base()), (root, base), "{address}");
            let stable = place.other(Channel::Stable);
            assert!(
                !stable.contains("beta") && !stable.contains("canary"),
                "{stable}"
            );
            let beta = place.other(Channel::Beta);
            assert_eq!(beta, format!("{stable}beta/"));
        }
    }

    #[test]
    fn origins_are_told_apart() {
        for kind in ["upload", "source", "local"] {
            assert_eq!(origin_id(kind), format!("web-origin-{kind}"));
        }
        assert_eq!(origin_id(""), "web-origin-unknown");
        assert_eq!(origin_id("source-x"), "web-origin-unknown");
    }

    #[test]
    fn sizes_are_readable() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(20 * 1024), "20 KiB");
        assert_eq!(size(300 * 1024 * 1024), "300 MiB");
        assert_eq!(size(u64::MAX), "17179869183 GiB");
    }
}
