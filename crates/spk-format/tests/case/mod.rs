//! Turns a corpus file into an SPK. Shared with `cargo xtask corpus`.

use serde::Deserialize;
use spk_format::testing::{self, Item};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    pub findings: Vec<String>,
    pub fatal: Option<String>,
    info: Option<String>,
    #[serde(default)]
    remove: Vec<String>,
    tweak: Option<String>,
    #[serde(default)]
    entry: Vec<CaseEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaseEntry {
    path: String,
    text: Option<String>,
    kind: Option<String>,
    png: Option<[u32; 2]>,
    repeat: Option<usize>,
}

fn item(entry: &CaseEntry) -> Item {
    let kind = match entry.kind.as_deref() {
        None => b'0',
        Some("hardlink") => b'1',
        Some("symlink") => b'2',
        Some("device") => b'3',
        Some("sparse") => b'S',
        Some(other) => panic!("unknown kind {other}"),
    };
    let data = match (&entry.text, entry.png, entry.repeat) {
        (Some(text), None, None) => text.clone().into_bytes(),
        (None, Some([w, h]), None) => testing::png(w, h),
        (None, None, Some(count)) => vec![b'#'; count],
        (None, None, None) => Vec::new(),
        _ => panic!("more than one content"),
    };
    Item {
        path: entry.path.clone(),
        data,
        kind,
    }
}

fn pax(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut length = body.len() + 1;
    while length != body.len() + length.to_string().len() {
        length = body.len() + length.to_string().len();
    }
    format!("{length}{body}").into_bytes()
}

fn special(kind: u8, data: Vec<u8>) -> Item {
    Item {
        path: "PaxHeaders/x".into(),
        data,
        kind,
    }
}

pub fn spk(case: &Case) -> Vec<u8> {
    let mut items = testing::complete(case.info.as_deref().unwrap_or(testing::INFO));
    for path in &case.remove {
        let before = items.len();
        items.retain(|i| i.path != *path);
        assert!(items.len() < before, "nothing to remove at {path}");
    }
    items.extend(case.entry.iter().map(item));
    match case.tweak.as_deref() {
        None => testing::build(&items),
        Some("dot-slash") => {
            for item in &mut items {
                item.path.insert_str(0, "./");
            }
            items.insert(
                0,
                Item {
                    path: "./".into(),
                    data: Vec::new(),
                    kind: b'5',
                },
            );
            testing::build(&items)
        }
        Some("pax-path") => {
            items.push(special(b'x', pax("path", "ui/ä.png")));
            items.push(Item::file("ui/a.png", "x"));
            testing::build(&items)
        }
        Some("pax-size") => {
            items.push(special(b'x', pax("size", "1")));
            items.push(Item::file("ui/a.png", "x"));
            testing::build(&items)
        }
        Some("pax-global-path") => {
            items.push(special(b'g', pax("path", "INFO")));
            items.push(Item::file("ui/a.png", "x"));
            testing::build(&items)
        }
        Some("two-names") => {
            items.push(special(b'x', pax("path", "ui/b.png")));
            items.push(Item::file(&"a".repeat(120), "x"));
            testing::build(&items)
        }
        Some("trailing-data") => {
            let mut data = testing::build(&items);
            data.extend(testing::build(&[Item::file("INFO", "package=\"evil\"")]));
            data
        }
        Some("zero-padding") => {
            let mut data = testing::build(&items);
            data.extend(vec![0; 9 * 512]);
            data
        }
        Some("no-end") => {
            let mut data = testing::build(&items);
            data.truncate(data.len() - 1024);
            data
        }
        Some("cut") => {
            let mut data = testing::build(&items);
            data.truncate(data.len() / 2 + 7);
            data
        }
        Some("wrong-checksum") => {
            let mut data = testing::build(&items);
            data[1024] ^= 1;
            data
        }
        Some("gzip-magic") => {
            let mut data = vec![0x1f, 0x8b, 8, 0];
            data.resize(2048, 7);
            data
        }
        Some("empty") => Vec::new(),
        Some("base256") => {
            let mut data = testing::build(&items);
            data[1024 + 124] = 0x80;
            testing::checksum(&mut data[1024..1536]);
            data
        }
        Some("hidden-name") => {
            let mut data = testing::build(&items);
            data[1024 + 50] = b'x';
            testing::checksum(&mut data[1024..1536]);
            data
        }
        Some(other) => panic!("unknown tweak {other}"),
    }
}

pub fn cases() -> Vec<(String, Case)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus");
    let dir = dir.replace("/xtask/", "/crates/spk-format/");
    let mut cases: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|file| {
            let path = file.unwrap().path();
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            let case = toml::from_str(&std::fs::read_to_string(&path).unwrap())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            (name, case)
        })
        .collect();
    cases.sort_by(|a, b| a.0.cmp(&b.0));
    cases
}
