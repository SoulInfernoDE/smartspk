# spk-format

[Deutsch](README.de.md)

Strict reader, device filter and linter for Synology SPK packages. Part of
[Smart NAS Depot](https://github.com/SoulInfernoDE/synology-nas-depot), usable on its own.

- Reads an SPK without unpacking it, in bounded memory, without `unsafe`.
- Reports everything two programs could read differently: a second `INFO`, a
  duplicate key, data behind the end of the archive, PAX tricks and more.
- Decides whether a package runs on the device behind a Package Center request.
- Checks the rules of Synology's developer guide for DSM 7.
- `corpus/` holds test cases in a neutral format, so other readers can be
  checked against them.

Not affiliated with Synology Inc. Licensed under MIT or Apache-2.0, at your option.
