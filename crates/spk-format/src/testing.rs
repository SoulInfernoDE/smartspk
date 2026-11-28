//! Builds SPKs for tests, including broken ones no packaging tool would write.
//! Only available with the `testing` feature.

use crate::spk::Spk;

/// An entry for [`build`].
#[derive(Clone, Debug)]
pub struct Item {
    pub path: String,
    pub data: Vec<u8>,
    /// Tar entry type, `b'0'` for a file.
    pub kind: u8,
}

impl Item {
    pub fn file(path: &str, data: impl Into<Vec<u8>>) -> Self {
        Self {
            path: path.to_owned(),
            data: data.into(),
            kind: b'0',
        }
    }
}

/// `INFO` of a package without findings. `{payload_md5}` is filled by [`complete`].
pub const INFO: &str = "package=\"demo\"\nversion=\"1.0.0-1\"\nos_min_ver=\"7.0-40000\"\n\
description=\"Demonstration package\"\narch=\"noarch\"\nmaintainer=\"Example\"\n\
checksum=\"{payload_md5}\"\n";

/// Payload of the packages built here: a gzip header and nothing useful.
pub const PAYLOAD: &[u8] = b"\x1f\x8b\x08\x00demo";

/// All files of a package without findings.
pub fn complete(info: &str) -> Vec<Item> {
    let mut items = vec![
        Item::file("package.tgz", PAYLOAD),
        Item::file("PACKAGE_ICON.PNG", png(64, 64)),
        Item::file("PACKAGE_ICON_256.PNG", png(256, 256)),
        Item::file(
            "conf/privilege",
            &b"{\"defaults\":{\"run-as\":\"package\"}}"[..],
        ),
    ];
    for script in [
        "postinst",
        "postuninst",
        "postupgrade",
        "preinst",
        "preuninst",
        "preupgrade",
        "start-stop-status",
    ] {
        items.push(Item::file(&format!("scripts/{script}"), "#!/bin/sh\n"));
    }
    let md5 = payload_md5();
    items.insert(0, Item::file("INFO", info.replace("{payload_md5}", &md5)));
    items
}

fn payload_md5() -> String {
    let archive = build(&[Item::file("package.tgz", PAYLOAD)]);
    crate::spk::read(&archive[..], &crate::spk::Limits::default())
        .ok()
        .and_then(|spk: Spk| spk.payload_md5)
        .unwrap_or_default()
}

/// A PNG with the given size in its header and a meaningless image.
pub fn png(width: u32, height: u32) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = Vec::new();
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 6, 0, 0, 0]);
    for (kind, content) in [
        (b"IHDR", header.as_slice()),
        (b"IDAT", b"data"),
        (b"IEND", b""),
    ] {
        out.extend_from_slice(&u32::try_from(content.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(content);
        out.extend_from_slice(&[0; 4]);
    }
    out
}

/// A tar archive with an end marker.
pub fn build(items: &[Item]) -> Vec<u8> {
    let mut out = Vec::new();
    for item in items {
        append(&mut out, item);
    }
    out.extend_from_slice(&[0; 1024]);
    out
}

/// Appends one entry, with a GNU long name if the path needs it.
pub fn append(out: &mut Vec<u8>, item: &Item) {
    if item.path.len() > 100 {
        let mut name = item.path.clone().into_bytes();
        name.push(0);
        out.extend_from_slice(&header("././@LongLink", name.len(), b'L'));
        push_padded(out, &name);
    }
    out.extend_from_slice(&header(&item.path, item.data.len(), item.kind));
    push_padded(out, &item.data);
}

fn push_padded(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    while !out.len().is_multiple_of(512) {
        out.push(0);
    }
}

/// A GNU tar header.
pub fn header(path: &str, size: usize, kind: u8) -> Vec<u8> {
    let name: Vec<u8> = path.bytes().take(100).collect();
    let mut block = name;
    block.resize(100, 0);
    block.extend_from_slice(b"0000644\x000000000\x000000000\x00");
    block.extend_from_slice(format!("{size:011o}\0").as_bytes());
    block.extend_from_slice(b"00000000000\x00");
    block.extend_from_slice(b"        ");
    block.push(kind);
    block.resize(257, 0);
    block.extend_from_slice(b"ustar  \0");
    block.resize(512, 0);
    checksum(&mut block);
    block
}

/// Writes the checksum of a header block.
pub fn checksum(block: &mut [u8]) {
    let Some(field) = block.get_mut(148..156) else {
        return;
    };
    field.fill(b' ');
    let sum = block
        .iter()
        .take(512)
        .map(|b| u32::from(*b))
        .fold(0, u32::saturating_add);
    let text = format!("{sum:06o}\0 ");
    if let Some(field) = block.get_mut(148..156) {
        field.copy_from_slice(text.as_bytes());
    }
}
