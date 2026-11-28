# Mitmachen

[English](CONTRIBUTING.md)

Beiträge sind willkommen. Englisch genügt; die deutsche Fassung ergänzt der
Betreuer beim Zusammenführen. Es gibt keine Beitragsvereinbarung: Beiträge
stehen unter der Lizenz des Teils, den sie ändern.

## Prüfungen

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features
cargo test --workspace --features spk-format/testing
cargo xtask fmea && cargo xtask languages && cargo xtask private
```

## Regeln

- Kein `unsafe`, keine Panik im Produktivcode, keine neue Abhängigkeit ohne Grund.
- Programmtexte gehören nach `crates/smartspk/locales`, nie in den Code.
- Eine neue Fehlermöglichkeit braucht eine Zeile in `docs/fmea.toml` und ihren
  Test im selben Pull Request. Danach `cargo xtask fmea --write` ausführen.
- Eine neue Regel oder ein behobener Lesefehler braucht einen Fall in
  `crates/spk-format/corpus`.
- Beispiele verwenden nur `example.com` und Dokumentationsadressen.
