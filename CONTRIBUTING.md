# Contributing

[Deutsch](CONTRIBUTING.de.md)

Contributions are welcome. English is enough; the maintainer adds the German
version when merging. There is no contributor agreement: contributions come
under the license of the part they change.

## Checks

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features
cargo test --workspace --features spk-format/testing
cargo xtask fmea && cargo xtask languages && cargo xtask private
```

## Rules

- No `unsafe`, no panics in production code, no new dependency without a reason.
- Texts of the program belong into `crates/nasdepot/locales`, never into code.
- A new way to fail needs a row in `docs/fmea.toml` and its test in the same
  pull request. Afterwards run `cargo xtask fmea --write`.
- A new rule or a fixed reader bug needs a case in `crates/spk-format/corpus`.
- Examples only use `example.com` and documentation addresses.
