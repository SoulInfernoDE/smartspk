//! Random and damaged input must never panic, run forever or exceed a limit.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    unreachable_pub
)]

use proptest::prelude::*;
use spk_format::testing;
use spk_format::{ArchiveError, Limits, lint, read};

fn small() -> Limits {
    Limits {
        max_spk_bytes: 1024 * 1024,
        max_entries: 64,
        max_text_bytes: 4096,
        max_icon_bytes: 4096,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn random_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(spk) = read(&data[..], &small()) {
            let _ = lint(&spk);
        }
    }

    #[test]
    fn damaged_packages_never_panic(
        changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        cut in proptest::option::of(any::<prop::sample::Index>()),
        repair in any::<bool>(),
    ) {
        let mut data = testing::build(&testing::complete(testing::INFO));
        for (at, value) in changes {
            let at = at.index(data.len());
            data[at] = value;
            if repair {
                // A valid checksum lets the change reach the code behind it.
                let block = at / 512 * 512;
                testing::checksum(&mut data[block..block + 512]);
            }
        }
        if let Some(cut) = cut {
            data.truncate(cut.index(data.len()));
        }
        if let Ok(spk) = read(&data[..], &small()) {
            let _ = lint(&spk);
        }
    }

    #[test]
    fn random_info_never_panics(text in ".{0,400}") {
        let items = testing::complete(&text);
        if let Ok(spk) = read(&testing::build(&items)[..], &small()) {
            let _ = lint(&spk);
        }
    }
}

#[test]
fn limits_hold() {
    let many: Vec<_> = (0..100)
        .map(|i| testing::Item::file(&format!("f{i}"), "x"))
        .collect();
    assert!(matches!(
        read(&testing::build(&many)[..], &small()),
        Err(ArchiveError::TooManyEntries)
    ));
    let big = [testing::Item::file("package.tgz", vec![1; 2 * 1024 * 1024])];
    assert!(matches!(
        read(&testing::build(&big)[..], &small()),
        Err(ArchiveError::TooLarge)
    ));
    // Endless zeros behind the end marker.
    let endless = std::io::Read::chain(
        std::io::Cursor::new(testing::build(&[])),
        std::io::repeat(0),
    );
    assert!(matches!(
        read(endless, &small()),
        Err(ArchiveError::TooLarge)
    ));
    let license = [testing::Item::file("LICENSE", vec![b'x'; 1024 * 1024])];
    let mut items = testing::complete(testing::INFO);
    items.extend(license);
    let spk = read(&testing::build(&items)[..], &Limits::default()).unwrap();
    assert!(lint(&spk).iter().any(|f| f.code == "license-too-large"));
}

#[test]
fn many_entries_are_read_in_reasonable_time() {
    let items: Vec<_> = (0..19_000)
        .map(|i| testing::Item::file(&format!("a/b/c/d/{i}"), ""))
        .collect();
    let data = testing::build(&items);
    let start = std::time::Instant::now();
    assert!(read(&data[..], &Limits::default()).is_ok());
    assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
}
