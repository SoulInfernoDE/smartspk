//! What people and machines see besides Package Center: pages, numbers of
//! downloads, metrics. And what none of them may show.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Output;
use std::time::{Duration, Instant};

use serde_json::Value;

struct Place {
    dir: tempfile::TempDir,
}

const DEVICE_NOTE: &str = "unique=synology_geminilake_220+&build=72806&major=7&micro=0&pkg_version=&minor=2&mode=install&nano=0";

impl Place {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["in", "folder"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut command = program(args);
        command.env("NASDEPOT_DATA", self.path("data"));
        command.output().unwrap()
    }

    fn good(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        out(&output)
    }

    fn add(&self, package: &str, version: &str, extra: &str, more: &[&str]) {
        let file = spk(&self.path("in"), "x.spk", package, version, extra);
        let mut args = vec!["add", file.to_str().unwrap()];
        args.extend(more);
        self.good(&args);
    }

    fn key(&self, feed: &str) -> String {
        self.good(&["feed", "create", feed]);
        let line = self.good(&["feed", "key", feed, "nas"]);
        line.trim().strip_suffix('/').unwrap().to_owned()
    }

    fn stats(&self) -> Vec<Value> {
        self.good(&["stats", "--format", "json"])
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn serve(&self, config: &str) -> Server {
        let data = self.path("data");
        let config = format!("data = \"{}\"\n{config}\n", data.display());
        Server::start(&self.path("folder"), &config)
    }
}

/// Head and text of a page.
fn page(server: &Server, path: &str, language: &str) -> (String, String) {
    let headers = format!("Accept: text/html\r\nAccept-Language: {language}\r\n");
    let (head, body) = get(server.address, path, &headers);
    (head, String::from_utf8(body).unwrap())
}

fn html(server: &Server, path: &str) -> String {
    let (head, body) = page(server, path, "en");
    assert!(head.starts_with("HTTP/1.1 200"), "{path}: {head}");
    body
}

fn status(server: &Server, path: &str) -> u16 {
    let (head, _) = get(server.address, path, "Accept: text/html\r\n");
    head.split(' ').nth(1).unwrap().parse().unwrap()
}

/// What a proxy in front adds to a request.
const PROXY: &str = "Accept: text/html\r\nX-Forwarded-For: 192.0.2.1\r\n";

/// A page asked for through a proxy.
fn proxied(server: &Server, path: &str) -> String {
    let (head, body) = get(server.address, path, PROXY);
    assert!(head.starts_with("HTTP/1.1 200"), "{path}: {head}");
    String::from_utf8(body).unwrap()
}

fn proxied_status(server: &Server, path: &str) -> u16 {
    let (head, _) = get(server.address, path, PROXY);
    head.split(' ').nth(1).unwrap().parse().unwrap()
}

/// Values of an attribute.
fn all(html: &str, attribute: &str) -> Vec<String> {
    let start = format!("{attribute}=\"");
    html.split(&start)
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap().replace("&amp;", "&"))
        .collect()
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Ends it in order, and returns what it said at the end.
fn stop(mut server: Server) -> String {
    let pid = server.child.id().to_string();
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status();
    assert!(status.unwrap().success());
    assert!(server.child.wait().unwrap().success());
    let mut text = String::new();
    let mut said = server.child.stderr.take().unwrap();
    said.read_to_string(&mut text).unwrap();
    text
}

#[test]
fn pages_show_what_there_is() {
    let place = Place::new();
    let extra = "displayname=\"My Demo\"\ndisplayname_ger=\"Meine Vorführung\"\ndescription_ger=\"Beschreibung\"\nmaintainer_url=\"https://example.com/me\"\nchangelog=\"First<br>Second\"\nos_max_ver=\"7.9-99999\"\n";
    place.add("demo", "1.0-1", extra, &[]);
    place.add("demo", "2.0-1", extra, &[]);
    place.add("demo", "3.0-1", extra, &["--channel", "beta"]);
    place.add("other", "1.0-1", "", &[]);
    spk(&place.path("folder"), "f.spk", "folder", "1.0-1", "");
    let server = place.serve("");
    let list = html(&server, "/");
    assert!(list.contains("My Demo") && list.contains(">2.0-1<"));
    assert!(!list.contains("3.0-1"));
    assert!(list.contains("Packages: 3"));
    let (head, german) = page(&server, "/", "de-DE,de;q=0.9");
    assert!(german.contains("Meine Vorführung") && german.contains("Beschreibung"));
    assert!(german.starts_with("<!doctype html><html lang=\"de\">"));
    assert!(
        head.to_lowercase()
            .contains("vary: accept, accept-language")
    );
    // Whoever chooses a language keeps it on the way.
    let chosen = html(&server, "/?lang=de");
    assert!(chosen.contains("Meine Vorführung"));
    assert!(all(&chosen, "href").contains(&"/p/demo?lang=de".to_owned()));
    let detail = html(&server, "/p/demo");
    for text in [
        "My Demo",
        "2.0-1",
        "1.0-1",
        "First<br>Second",
        "https://example.com/me",
        "added by the operator of this server",
        "7.9-99999",
        "noarch",
        "SHA-256",
    ] {
        assert!(detail.contains(text), "{text}");
    }
    assert!(!detail.contains("3.0-1"));
    // The newest version comes first.
    assert!(detail.find("<h3>2.0-1").unwrap() < detail.find("<h3>1.0-1").unwrap());
    assert!(html(&server, "/beta/p/demo").contains("3.0-1"));
    let folder = html(&server, "/p/folder");
    assert!(folder.contains("as a file in a folder of this server"));
    for missing in [
        "/p/none",
        "/p/",
        "/nightly/p/demo",
        "/p/demo/x",
        "/p/%2e%2e",
    ] {
        assert_eq!(status(&server, missing), 404, "{missing}");
    }
    // Searching.
    assert!(html(&server, "/?q=MY+demo").contains("Packages: 1"));
    assert!(html(&server, "/?q=other").contains("Packages: 1"));
    assert!(html(&server, "/?q=nothing").contains("Packages: 0"));
    assert!(html(&server, "/?page=99999999999").contains("Packages: 3"));
    // Package Center still gets what it needs, and other programs a reason.
    assert_eq!(server.packages(DEVICE).len(), 3);
    assert!(server.get("/").0.starts_with("HTTP/1.1 400"));
    drop(server);
    let server = place.serve("catalog = false");
    for path in ["/", "/p/demo", "/beta/"] {
        assert_eq!(status(&server, path), 404, "{path}");
    }
    assert_eq!(server.packages(DEVICE).len(), 3);
}

/// Everything a page links to leads to something, wherever the server is mounted.
#[test]
fn every_link_on_every_page_works() {
    let place = Place::new();
    place.add("demo", "1.0-1", "displayname=\"Demo\"\n", &[]);
    place.add("demo", "2.0-1", "", &["--channel", "beta"]);
    place.add("secret", "1.0-1", "", &[]);
    place.add("secret", "2.0-1", "", &["--channel", "canary"]);
    let key = place.key("team");
    place.good(&["feed", "add", "team", "secret"]);
    let config = "[limits]\nrequests_per_minute = 5000\ndownloads_per_minute = 5000\n";
    for prefix in ["", "/spk"] {
        let server = place.serve(&format!(
            "public_url = \"http://example.com{prefix}\"\n{config}"
        ));
        // What the proxy in front would take away.
        let inner = |path: &str| path.strip_prefix(prefix).unwrap().to_owned();
        let mut open = vec!["/".to_owned(), format!("{key}/")];
        let mut seen = std::collections::BTreeSet::new();
        while let Some(path) = open.pop() {
            if !seen.insert(path.clone()) {
                continue;
            }
            let text = proxied(&server, &path);
            for link in all(&text, "href").into_iter().chain(all(&text, "src")) {
                if link.starts_with("http") {
                    continue;
                }
                if link.starts_with('?') {
                    let to = format!("{}{link}", path.split('?').next().unwrap());
                    assert_eq!(proxied_status(&server, &to), 200, "{to}");
                    continue;
                }
                assert!(link.starts_with(&format!("{prefix}/")), "{path}: {link}");
                let link = inner(&link);
                if link.starts_with("/dl/") || link.starts_with("/icon/") {
                    assert_eq!(proxied_status(&server, &link), 200, "{path}: {link}");
                } else {
                    open.push(link);
                }
            }
        }
        // Three channels with their packages, public and private.
        assert!(seen.len() >= 12, "{seen:?}");
        assert!(seen.iter().any(|path| path.ends_with("/canary/p/secret")));
    }
}

#[test]
fn pages_of_private_packages_take_the_key() {
    let place = Place::new();
    place.add("demo", "1.0-1", "", &[]);
    place.add(
        "secret",
        "1.0-1",
        "displayname=\"Top\"\nbeta=\"yes\"\n",
        &["--channel", "stable"],
    );
    let key = place.key("team");
    let other = place.key("family");
    place.good(&["feed", "add", "team", "secret"]);
    let server = place.serve("[statistics]\nenabled = true\npublish = true\n");
    for path in ["/", "/canary/", "/p/demo", "/?q=secret", "/?q=Top"] {
        let text = html(&server, path);
        assert!(!text.contains("secret") || path == "/?q=secret", "{path}");
        assert!(!text.contains("Top") || path == "/?q=Top", "{path}");
        assert!(
            !text.contains("/f/") && !text.contains("Packages: 2"),
            "{path}"
        );
    }
    assert!(html(&server, "/?q=secret").contains("Packages: 0"));
    for path in [
        "/p/secret",
        "/canary/p/secret",
        &format!("{other}/p/secret"),
        &format!("{key}/p/demo"),
    ] {
        assert_eq!(status(&server, path), 404, "{path}");
    }
    let wrong = format!("{key}x/p/secret");
    assert_eq!(status(&server, &wrong), 404);
    let detail = html(&server, &format!("{key}/p/secret"));
    assert!(detail.contains("Top"));
    // Downloads and icons carry a proof and not the key.
    for link in all(&detail, "href").into_iter().chain(all(&detail, "src")) {
        if link.starts_with("/dl/") || link.starts_with("/icon/") {
            assert!(
                link.contains("&s=") && !link.contains("nasdepotfeed"),
                "{link}"
            );
        }
    }
    let (head, _) = page(&server, &format!("{key}/p/secret"), "en");
    let head = head.to_lowercase();
    // Where somebody came from stays here, and nothing is kept by others.
    assert!(
        head.contains("referrer-policy: no-referrer") && head.contains("cache-control: no-store")
    );
    drop(server);
    let server = place.serve("main_feed = false");
    for path in ["/p/demo", "/beta/p/demo", "/"] {
        assert_eq!(status(&server, path), 404, "{path}");
    }
    assert_eq!(status(&server, &format!("{key}/p/secret")), 200);
}

#[test]
fn texts_from_packages_stay_texts() {
    let place = Place::new();
    let evil = "<script>alert(1)</script><img src=x onerror=alert(2)>";
    let quote = "' onmouseover='x";
    let extra = format!(
        "startable=\"{evil}\"\ndisplayname=\"{evil}\"\ndescription_enu=\"{evil}\"\nchangelog=\"a<br>{evil}<br onload=x>\"\nmaintainer_url=\"javascript:alert(3)\"\nsupport_url=\"https://example.com/{quote}\"\ndistributor=\"{evil}\"\ninstall_dep_packages=\"{evil}\"\n"
    );
    place.add("demo", "1.0-1", &extra, &[]);
    let server = place.serve("");
    for path in [
        "/",
        "/p/demo",
        "/?q=%3Cscript%3Ealert(4)%3C/script%3E",
        "/?q=%22%3E%3Cimg%20src=x%3E&page=1&lang=%22%3E%3Cb%3E",
        "/p/demo?lang=%22%3E%3Cb%3E",
    ] {
        let (head, text) = page(&server, path, "en\"><script>");
        assert!(head.starts_with("HTTP/1.1 200"), "{path}");
        for bad in [
            "<script",
            "<img src=x",
            "onerror=alert(2)>",
            "<br onload",
            "=\"javascript:",
            "\"\"><",
            "lang=\"\">",
        ] {
            assert!(!text.contains(bad), "{path}: {bad}");
        }
        assert!(text.starts_with("<!doctype html><html lang=\"en\"><head>"));
        assert!(!text.contains("' onmouseover"), "{path}");
        let head = head.to_lowercase();
        let policy = head
            .lines()
            .find(|l| l.starts_with("content-security-policy"))
            .unwrap();
        for rule in [
            "default-src 'none'",
            "img-src 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
            "sandbox allow-forms allow-downloads",
        ] {
            assert!(policy.contains(rule), "{rule}");
        }
        assert!(
            !policy.contains("script")
                && !policy.contains("unsafe")
                && !policy.contains("allow-scripts")
        );
    }
    // Everything that is not a page has the strictest rules.
    for path in [DEVICE, "/p/none", "/healthz"] {
        let head = server.get(path).0.to_lowercase();
        let policy = head
            .lines()
            .find(|l| l.starts_with("content-security-policy"))
            .unwrap();
        assert!(
            policy.ends_with("form-action 'none'; sandbox"),
            "{path}: {policy}"
        );
    }
}

/// People must not take a package without findings for a harmless one.
#[test]
fn every_package_page_says_what_the_check_is_not() {
    let place = Place::new();
    place.add("demo", "1.0-1", "", &[]);
    let key = place.key("team");
    place.add("secret", "1.0-1", "", &[]);
    place.good(&["feed", "add", "team", "secret"]);
    let server = place.serve("");
    for path in ["/p/demo", &format!("{key}/p/secret")] {
        for (language, text) in [
            (
                "en",
                "It is no virus scanner: a package without findings can still do harm.",
            ),
            (
                "de",
                "Es ist kein Virenscanner: Auch ein Paket ohne Befunde kann Schaden anrichten.",
            ),
        ] {
            let (_, page) = page(&server, path, language);
            assert!(page.contains(text), "{path} {language}");
            let origin = ["Came here", "Hierher gekommen"]
                .iter()
                .any(|t| page.contains(t));
            assert!(origin, "{path} {language}");
        }
        for word in [
            "virus-free",
            "harmless package",
            "is safe",
            "secure package",
        ] {
            assert!(!html(&server, path).contains(word), "{word}");
        }
    }
}

/// How a package got here is shown, and from whom or where is not.
#[test]
fn the_origin_is_kept_without_names() {
    let place = Place::new();
    let secret = place.good(&[
        "token",
        "create",
        "anna-laptop",
        "--right",
        "upload",
        "--package",
        "demo",
    ]);
    let refused = place.run(&[
        "token",
        "create",
        "source-x",
        "--right",
        "upload",
        "--package",
        "demo",
    ]);
    assert_eq!(refused.status.code(), Some(2));
    place.add("local", "1.0-1", "", &[]);
    let server = place.serve("[uploads]\nenabled = true\n");
    let body = std::fs::read(spk(&place.path("in"), "u.spk", "demo", "1.0-1", "")).unwrap();
    let mut request = format!(
        "POST /api/packages HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n",
        secret.trim(),
        body.len()
    )
    .into_bytes();
    request.extend(&body);
    let mut stream = TcpStream::connect(server.address).unwrap();
    stream.write_all(&request).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    place.good(&["approve", "demo", "1.0-1"]);
    wait_for("released", || status(&server, "/p/demo") == 200);
    let text = html(&server, "/p/demo");
    assert!(text.contains("uploaded, and released by somebody else"));
    assert!(!text.contains("anna"));
    let today = nasdepot::backup::readable_time(nasdepot::storage::now());
    assert!(text.contains(today.split(' ').next().unwrap()));
    assert!(!text.contains(today.split(' ').nth(1).unwrap().get(..5).unwrap()));
    drop(server);
    // Also after a backup.
    let backup = place.path("backup");
    place.good(&["backup", backup.to_str().unwrap()]);
    std::fs::rename(place.path("data"), place.path("before")).unwrap();
    place.good(&["restore", backup.to_str().unwrap()]);
    let list = place.good(&["list", "--format", "json"]);
    assert!(list.contains("\"origin\":\"upload\"") && list.contains("\"origin\":\"local\""));
}

/// That a package is attested may be known, where it was built only if that was
/// decided.
#[test]
fn provenance_is_shown_as_far_as_it_was_decided() {
    let place = Place::new();
    for (name, public) in [("open", true), ("quiet", false), ("plain", false)] {
        place.add(name, "1.0-1", "", &[]);
        let mut args = vec![
            "identity",
            "add",
            name,
            "--kind",
            "github",
            "--package",
            name,
        ];
        args.extend([
            "--repository",
            "a/b",
            "--repository-id",
            "1",
            "--owner-id",
            "2",
        ]);
        let workflow = format!("{name}.yml");
        args.extend(["--workflow", &workflow, "--ref", "refs/tags/*"]);
        if public {
            args.push("--public");
        }
        place.good(&args);
    }
    let mut storage = nasdepot::storage::Storage::open(&place.path("data")).unwrap();
    for release in storage.db.releases().unwrap() {
        let attestation = nasdepot_db::Attestation {
            sha256: release.sha256,
            identity: release.package.clone(),
            repository: format!("https://github.com/secret/{}", release.package),
            commit: "0123456789abcdef0123".into(),
            reference: "refs/tags/v1".into(),
            run: "https://github.com/secret/<b>/actions/runs/77".into(),
            bundle: "{}".into(),
            time: 1,
        };
        let draft = nasdepot::storage::Storage::draft("attest", String::new(), String::new());
        if release.package != "plain" {
            storage.db.attest(&attestation, &draft).unwrap();
        }
    }
    drop(storage);
    let server = place.serve("");
    let open = html(&server, "/p/open");
    assert!(open.contains("attested by a trusted workflow"));
    assert!(open.contains("https://github.com/secret/open") && open.contains(">0123456789ab<"));
    assert!(open.contains("runs/77") && !open.contains("/<b>/"));
    let quiet = html(&server, "/p/quiet");
    assert!(quiet.contains("attested by a trusted workflow"));
    assert!(!quiet.contains("secret") && !quiet.contains("runs/77"));
    assert!(!html(&server, "/p/plain").contains("attested"));
    place.good(&["identity", "remove", "open"]);
    wait_for("not trusted any more", || {
        !html(&server, "/p/open").contains("attested")
    });
}

/// Path of the only download in the list for a device.
fn link(server: &Server, path: &str) -> String {
    let query = DEVICE.trim_start_matches('/');
    let packages = server.packages(&format!("{path}{query}"));
    server.path_of(&packages[0]["link"])
}

fn with(link: &str, note: &str) -> String {
    let sign = if link.contains('?') { '&' } else { '?' };
    format!("{link}{sign}{note}")
}

#[test]
fn downloads_are_counted_without_personal_data() {
    let place = Place::new();
    place.add("demo", "1.0-1", "", &[]);
    place.add("secret", "1.0-1", "", &[]);
    let key = place.key("team");
    place.good(&["feed", "add", "team", "secret"]);
    // Off: nothing is counted.
    let server = place.serve("");
    server.get(&with(&link(&server, "/"), DEVICE_NOTE));
    stop(server);
    assert_eq!(place.stats().len(), 0);
    let config = "trusted_proxies = [\"127.0.0.1/32\"]\n[statistics]\nenabled = true\n";
    let server = place.serve(config);
    let (demo, secret) = (link(&server, "/"), link(&server, &format!("{key}/")));
    let from = "X-Forwarded-For: 203.0.113.77\r\nUser-Agent: somebody-special\r\n";
    for _ in 0..2 {
        let (head, _) = get(server.address, &with(&demo, DEVICE_NOTE), from);
        assert!(head.contains(" 200 "));
    }
    server.get(&with(
        &demo,
        &DEVICE_NOTE.replace("mode=install", "mode=upgrade"),
    ));
    server.get(&demo);
    server.get(&with(&secret, DEVICE_NOTE));
    // What was not delivered does not count: only asked about, refused, broken off.
    request(
        server.address,
        &format!("HEAD {demo} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"),
    );
    server.get(&format!("/dl/{}/x.spk", "0".repeat(64)));
    server.get(secret.split('?').next().unwrap());
    assert_eq!(
        place.stats().len(),
        0,
        "nothing is written for a single download"
    );
    stop(server);
    let stats = place.stats();
    let lines: Vec<String> = stats
        .iter()
        .map(|s| {
            format!(
                "{} {} {} {} {} {}",
                s["package"], s["version"], s["platform"], s["dsm"], s["kind"], s["count"]
            )
            .replace('"', "")
        })
        .collect();
    assert_eq!(
        lines,
        [
            "demo 1.0-1 geminilake 7.2 install 2",
            "demo 1.0-1 geminilake 7.2 upgrade 1",
            "demo 1.0-1 other other other 1",
            "secret 1.0-1 geminilake 7.2 install 1",
        ]
    );
    // Neither who it was nor which device nor which key is anywhere.
    let mut data = std::fs::read(place.path("data/nasdepot.db")).unwrap();
    data.extend(place.good(&["audit", "--format", "json"]).into_bytes());
    let data = String::from_utf8_lossy(&data);
    for hidden in [
        "203.0.113",
        "somebody-special",
        "220+",
        "72806",
        "nasdepotfeed",
    ] {
        assert!(!data.contains(hidden), "{hidden}");
    }
    let text = place.good(&["stats"]);
    assert!(
        text.contains("demo 1.0-1: installed 2, updated 1, otherwise 1"),
        "{text}"
    );
    let only = place.good(&["stats", "--package", "secret"]);
    assert!(!only.contains("demo"), "{only}");
}

/// A download that breaks off was no download.
#[test]
fn only_complete_downloads_count() {
    let place = Place::new();
    let info = spk_format::testing::INFO.to_owned();
    let mut entries = spk_format::testing::complete(&info);
    entries.push(spk_format::testing::Item::file(
        "conf/filler",
        vec![7u8; 30_000_000],
    ));
    let file = place.path("in/big.spk");
    std::fs::write(&file, spk_format::testing::build(&entries)).unwrap();
    place.good(&["add", file.to_str().unwrap()]);
    let server = place.serve("[statistics]\nenabled = true\n");
    let link = link(&server, "/");
    let mut stream = TcpStream::connect(server.address).unwrap();
    stream
        .write_all(format!("GET {link} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
        .unwrap();
    let mut some = vec![0u8; 100_000];
    stream.read_exact(&mut some).unwrap();
    drop(stream);
    std::thread::sleep(Duration::from_millis(300));
    stop(server);
    assert_eq!(place.stats().len(), 0);
    let server = place.serve("[statistics]\nenabled = true\n");
    let (_, body) = server.get(&link);
    assert!(body.len() > 30_000_000);
    stop(server);
    assert_eq!(place.stats().len(), 1);
}

#[test]
fn numbers_are_shown_only_if_that_was_decided() {
    let place = Place::new();
    place.add("demo", "1.0-1", "", &[]);
    let quiet = "[statistics]\nenabled = true\n";
    let server = place.serve(quiet);
    for _ in 0..3 {
        server.get(&with(&link(&server, "/"), DEVICE_NOTE));
    }
    stop(server);
    let server = place.serve(quiet);
    assert_eq!(server.packages(DEVICE)[0]["download_count"], 0);
    assert!(!html(&server, "/p/demo").contains("Downloads"));
    stop(server);
    let server = place.serve(&format!("{quiet}publish = true\n"));
    assert_eq!(server.packages(DEVICE)[0]["download_count"], 3);
    assert_eq!(server.packages(DEVICE)[0]["recent_download_count"], 3);
    assert!(html(&server, "/p/demo").contains("3, of these in the last 90 days: 3"));
    stop(server);
    // Without counting there is nothing to show, whatever was counted before.
    let server = place.serve("[statistics]\npublish = true\n");
    assert_eq!(server.packages(DEVICE)[0]["download_count"], 0);
    assert!(!html(&server, "/p/demo").contains("Downloads"));
}

/// Drives sleep as long as nobody downloads anything, and while numbers gather.
#[test]
fn counting_leaves_the_disk_alone() {
    let place = Place::new();
    place.add("demo", "1.0-1", "", &[]);
    let server = place.serve("[statistics]\nenabled = true\npublish = true\n");
    let state = || {
        let mut all: Vec<_> = std::fs::read_dir(place.path("data"))
            .unwrap()
            .map(|file| file.unwrap())
            .map(|file| {
                (
                    file.file_name(),
                    file.metadata().unwrap().modified().unwrap(),
                )
            })
            .collect();
        all.sort();
        all
    };
    let before = state();
    for _ in 0..5 {
        server.get(&with(&link(&server, "/"), DEVICE_NOTE));
        html(&server, "/p/demo");
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(state(), before);
    stop(server);
    assert_ne!(state(), before);
    // Without downloads, stopping writes nothing. And it is no loss of anything.
    let server = place.serve("[statistics]\nenabled = true\n");
    let before = state();
    server.packages(DEVICE);
    let said = stop(server);
    assert!(!said.contains("has ended"), "{said}");
    assert_eq!(state(), before);
}

#[test]
fn stats_show_the_days_and_the_package_that_were_asked_for() {
    let place = Place::new();
    place.add("demo", "1.0-1", "", &[]);
    let today = nasdepot::statistics::today();
    let mut storage = nasdepot::storage::Storage::open(&place.path("data")).unwrap();
    let one = |package: &str, ago: i64, count: u64| nasdepot_db::Download {
        day: today - ago,
        package: package.into(),
        version: "1.0-1".into(),
        platform: "geminilake".into(),
        dsm: "7.2".into(),
        kind: "install".into(),
        count,
    };
    let all = [one("demo", 0, 1), one("demo", 20, 2), one("other", 5, 4)];
    storage.db.count_downloads(&all, 0).unwrap();
    drop(storage);
    let sum = |args: &[&str]| -> u64 {
        let args = [&["stats", "--format", "json"], args].concat();
        let lines = place.good(&args);
        let lines = lines
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap());
        lines.map(|line| line["count"].as_u64().unwrap()).sum()
    };
    assert_eq!(sum(&["--days", "30"]), 7);
    assert_eq!(sum(&["--days", "10"]), 5);
    assert_eq!(sum(&["--days", "30", "--package", "demo"]), 3);
    assert_eq!(sum(&["--days", "10", "--package", "demo"]), 1);
}

/// Long lists are told apart by pages, and none shows more than it may.
#[test]
fn long_lists_have_pages() {
    let place = Place::new();
    place.add("p00", "1.0-1", "", &[]);
    for number in 1..52 {
        let (file, name) = (format!("{number}.spk"), format!("p{number:02}"));
        spk(&place.path("folder"), &file, &name, "1.0-1", "");
    }
    let server = place.serve("[limits]\nrequests_per_minute = 5000\n");
    let list = |path: &str| -> Vec<String> {
        let mut all = all(&html(&server, path), "href");
        all.retain(|link| link.contains("/p/"));
        all
    };
    let (one, two) = (list("/"), list("/?page=2"));
    assert_eq!((one.len(), two.len()), (50, 2));
    assert_eq!(one[0], "/p/p00");
    assert_eq!(two, ["/p/p50", "/p/p51"]);
    assert_eq!(list("/?page=1"), one);
    assert_eq!(list("/?page=3"), [""; 0]);
    let text = html(&server, "/?lang=de&q=p");
    assert!(all(&text, "href").contains(&"?page=2&q=p&lang=de".to_owned()));
    // Where somebody is, is no link.
    assert!(html(&server, "/beta/").contains("<b>Beta</b>"));
    assert!(html(&server, "/").contains("<b>1</b>"));
}

fn free() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn metric(address: SocketAddr, name: &str) -> u64 {
    let (head, body) = get(address, "/metrics", "");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let text = String::from_utf8(body).unwrap();
    let line = text
        .lines()
        .find(|line| line.starts_with(&format!("{name} ")));
    line.unwrap_or_else(|| panic!("{name}: {text}"))
        .rsplit(' ')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn metrics_are_on_an_address_of_their_own_and_name_nobody() {
    let place = Place::new();
    place.add("demo", "1.0-1", "", &[]);
    place.add("secret", "1.0-1", "", &[]);
    let key = place.key("team");
    place.good(&["feed", "add", "team", "secret"]);
    let own = free();
    let server = place.serve(&format!("[metrics]\nlisten = \"{own}\"\n"));
    let count = |kind: &str, result: &str| {
        metric(
            own,
            &format!("nasdepot_requests_total{{kind=\"{kind}\",result=\"{result}\"}}"),
        )
    };
    assert_eq!(metric(own, "nasdepot_packages_offered"), 2);
    assert_eq!(metric(own, "nasdepot_ready"), 1);
    assert!(metric(own, "nasdepot_refreshes_total") >= 1);
    assert_eq!(metric(own, "nasdepot_failed_refreshes_total"), 0);
    assert_eq!(metric(own, "nasdepot_keeper_up"), 1);
    let before = count("feed", "ok");
    server.packages(DEVICE);
    html(&server, "/p/demo");
    let file = link(&server, "/");
    let (_, body) = server.get(&file);
    server.get(&format!("{key}x/"));
    let wrong = format!(
        "/f/{}/",
        nasdepot::token::Secret::generate_key().unwrap().reveal()
    );
    server.get(&wrong);
    server.get("/nowhere/at/all");
    assert_eq!(count("feed", "ok"), before + 2);
    assert_eq!(count("page", "ok"), 1);
    assert_eq!(count("download", "ok"), 1);
    assert_eq!(count("feed", "missing"), 2);
    assert_eq!(count("other", "missing"), 1);
    assert_eq!(metric(own, "nasdepot_downloads_total"), 1);
    assert_eq!(metric(own, "nasdepot_sent_bytes_total"), body.len() as u64);
    assert_eq!(metric(own, "nasdepot_wrong_secrets_total"), 2);
    let (head, text) = get(own, "/metrics", "");
    let text = String::from_utf8(text).unwrap();
    assert!(
        head.to_lowercase()
            .contains("content-type: text/plain; version=0.0.4")
    );
    for hidden in [
        "demo",
        "secret\"",
        "team",
        "nas",
        "127.0.0.1",
        "nasdepotfeed",
    ] {
        // Every metric is named after the program, which is no secret.
        let names = text.replace("nasdepot", "");
        assert!(!names.contains(hidden), "{hidden}");
    }
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let (name, value) = line.rsplit_once(' ').unwrap();
        assert!(
            name.starts_with("nasdepot_") && value.parse::<u64>().is_ok(),
            "{line}"
        );
    }
    // The other addresses know nothing about it, and this one about nothing else.
    assert!(server.get("/metrics").0.starts_with("HTTP/1.1 404"));
    for path in ["/", DEVICE, &file, "/api/waiting", "/healthz"] {
        assert!(get(own, path, "").0.starts_with("HTTP/1.1 404"), "{path}");
    }
    let gone = keeper(server.child.id()).to_string();
    let killed = std::process::Command::new("kill")
        .args(["-KILL", &gone])
        .status();
    assert!(killed.unwrap().success());
    wait_for("noticed", || metric(own, "nasdepot_keeper_up") == 0);
    assert_eq!(metric(own, "nasdepot_ready"), 0);
}

#[test]
fn metrics_are_only_for_the_named_networks() {
    let place = Place::new();
    place.add("demo", "1.0-1", "", &[]);
    let own = free();
    // Whoever is at the other end counts, not what a header says, even if a proxy
    // on this machine is trusted.
    let config = format!(
        "trusted_proxies = [\"127.0.0.1/32\"]\n[metrics]\nlisten = \"{own}\"\nallow_from = [\"192.0.2.0/24\"]\n"
    );
    let _server = place.serve(&config);
    let (head, _) = get(own, "/metrics", "X-Forwarded-For: 203.0.113.9\r\n");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let outside = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    // The address this machine has for others, if it has one. Nothing is sent.
    if outside.connect("192.0.2.1:9").is_err() {
        return;
    }
    let ip = outside.local_addr().unwrap().ip();
    if ip.is_loopback() {
        return;
    }
    let open = SocketAddr::new(ip, free().port());
    let config = format!("[metrics]\nlisten = \"{open}\"\nallow_from = [\"192.0.2.0/24\"]\n");
    let _server = place.serve(&config);
    let (head, _) = get(open, "/metrics", "X-Forwarded-For: 192.0.2.7\r\n");
    assert!(head.starts_with("HTTP/1.1 404"), "{head}");
    let allowed = SocketAddr::new(ip, free().port());
    let config = format!("[metrics]\nlisten = \"{allowed}\"\nallow_from = [\"{ip}/32\"]\n");
    let _server = place.serve(&config);
    assert!(get(allowed, "/metrics", "").0.starts_with("HTTP/1.1 200"));
}
