# Changelog

[Deutsch](CHANGELOG.de.md)

Every minor version before 1.0 brings one topic and may change interfaces;
patch versions only bring corrections.

## Unreleased

## 0.1.1

- Fixed: the container image did not start without a configuration file. Now the
  safe defaults apply, and settings on the command line are enough.
- The image is tried before it is published, and on every change.
- README: how to run the image, and that verifying takes a recent `gh`.

## 0.1.0

First version.

- `lint`, `inspect`, `explain` and `preview` for SPK packages.
- `serve` offers a folder as a package source, `doctor` explains the settings.
- `mcp`: read-only MCP server over standard input and output or a Unix socket,
  with `mcp-connect` for clients that can only start programs.
- Unix sockets and systemd socket activation.
- Nothing on the disk is read or written as long as nothing changes.
- Library `spk-format` with a strict reader, device filter, linter and corpus.
- Sandbox with Landlock and a system call filter on Linux.
- FMEA and threat model, checked by the CI.
