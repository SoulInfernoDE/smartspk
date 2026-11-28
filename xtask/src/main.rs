//! Project tasks, see the usage in `main`.

mod archs;
mod fmea;
mod hygiene;

// The code that turns corpus files into packages belongs to the tests.
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    dead_code,
    unreachable_pub
)]
#[path = "../../crates/spk-format/tests/case/mod.rs"]
mod case;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map_or_else(PathBuf::new, Path::to_owned);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["fmea"] => fmea::check(&root, false),
        ["fmea", "--write"] => fmea::check(&root, true),
        ["corpus", out] => corpus(&PathBuf::from(out)),
        ["archs", file] => archs::compare(Path::new(file)),
        ["languages"] => hygiene::languages(&root),
        ["private"] => hygiene::private(&root),
        _ => Err(
            "usage: cargo xtask fmea [--write] | languages | private | corpus OUT | archs ARCHS.MK"
                .to_owned(),
        ),
    };
    match result {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

/// Writes the test corpus as SPK files, for other programs that read packages.
fn corpus(out: &Path) -> Result<String, String> {
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let cases = case::cases();
    for (name, case) in &cases {
        let path = out.join(format!("{name}.spk"));
        std::fs::write(&path, case::spk(case)).map_err(|e| e.to_string())?;
    }
    Ok(format!(
        "{} packages written to {}",
        cases.len(),
        out.display()
    ))
}
