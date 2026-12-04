<h1 align="center">Smart NAS Depot</h1>

<p align="center">
  <img src="docs/logo.svg" width="128" alt="Smart NAS Depot logo">
</p>

<p align="center"><em>A package source and registry for .spk files. Formerly smartspk.</em></p>

[Deutsch](README.de.md)

A self-hosted package registry for Synology Package Center: it checks SPK
packages, shows what a device would be offered, serves a folder of packages as
a package source, and offers the checks to AI assistants through MCP. One
static binary, no database server, no scripts in the browser.

**Who is it for?** Developers, groups and organizations that publish their own
packages for Synology DSM and want to check, approve and distribute them from
their own server, publicly or privately. If your packages already live in
Forgejo, Gitea or GitHub and you only want to show them in Package Center, you
do not need Smart NAS Depot; a read-only feed is enough.

> **Status: 0.10.** Checking packages, serving a folder, keeping packages in a storage
> of their own, receiving uploads, taking over releases, channels, private feeds,
> pages for browsers, workflows without secrets, attestations and databases on a
> server work. Until 0.9 the program was called smartspk; an update takes over
> everything of it, see [Renamed](docs/en/renamed.md). The rest follows in small steps, see the
> [roadmap](docs/en/roadmap.md). Until 1.0 anything may change between minor
> versions. [What has been tested and what has not](docs/en/testing.md).

## What it can do

- **Lint:** more than 40 rules from Synology's developer guide for DSM 7, with
  an explanation for each. Everything two programs could read differently is an
  error: a second `INFO`, a duplicate key, data behind the end of the archive.
- **Preview:** what a given model with a given DSM version would be offered,
  and why not the rest.
- **Package source:** serves a folder to Package Center, filtered by platform,
  DSM version, model and beta channel.
- **Storage:** keeps packages for good, with versions that can never be replaced,
  withdrawal, audit log, backup and restore. SQLite is built in, [PostgreSQL, MariaDB
  and MySQL](docs/en/databases.md) are possible. Optional: without
  a data folder Smart NAS Depot writes nothing. See [Storage](docs/en/storage.md).
- **Uploads:** from a CI, with spksrc's `make publish` or with curl, with tokens that
  are limited to packages, rights, networks and time. Every upload waits until
  somebody else releases it. Off by default. See [Uploads](docs/en/uploads.md).
- **Channels and private feeds:** `stable`, `beta` and `canary` under addresses of their
  own, and packages only those see who have a key, with signed links. See
  [Channels and private feeds](docs/en/feeds.md).
- **Taking over releases** from GitHub, Forgejo and Gitea, regularly or by webhook, into
  the same quarantine as uploads. Off by default. See [Sources](docs/en/sources.md).
- **Pages for people,** without scripts, and, if you want them, statistics without
  personal data and metrics for Prometheus. See [Pages](docs/en/catalog.md).
- **CI without secrets and provenance:** a workflow identifies itself instead of storing
  a token, and packages can be required to prove which workflow built them. See
  [Workflows](docs/en/identities.md).
- **MCP server:** lets an assistant lint, inspect, compare and preview packages.
  Read-only, confined to the folders you name, on request over the network. See [MCP](docs/en/mcp.md).
- **Library:** the reader, filter and linter are also available as the crate
  [`spk-format`](crates/spk-format/README.md).

## Checking packages

```sh
nasdepot lint mypackage.spk
nasdepot inspect mypackage.spk
nasdepot explain icon-size
nasdepot preview ./packages --arch r1000 --dsm 7.2-72806
```

`lint` ends with 1 if there are errors, `--strict` also for warnings. In GitHub
or Forgejo Actions, `--format github` shows the findings as annotations:

```yaml
- run: nasdepot lint --strict --format github dist/*.spk
```

## Serving a folder

```sh
nasdepot serve ./packages
```

By default only this machine can connect. To let devices in, Smart NAS Depot wants two
decisions: the address under which they reach it, and who may use it.

```toml
folder = "/srv/spk"
listen = "0.0.0.0:8080"
public_url = "https://packages.example.com"
allow_from = ["192.0.2.0/24"]   # or: public = true
```

```sh
nasdepot doctor --config nasdepot.toml
nasdepot serve --config nasdepot.toml
```

Behind a proxy on the same machine, a Unix socket or systemd socket activation
makes a port unnecessary, see [Sockets](docs/en/sockets.md). HTTPS is up to the
proxy for now. Examples are in [deploy](deploy); all
settings are in [nasdepot.example.toml](nasdepot.example.toml). In DSM, open
Package Center, then Settings, Package Sources, Add, and enter the address. DSM
shows a notice for every package that is not from Synology; signing cannot
change that.

A file is only offered if it has no errors, and only as long as it is exactly
the file that was checked. Folders starting with a dot, `#` or `@`, such as
recycle bins, are skipped.

## Keeping packages

```sh
nasdepot add demo.spk --data ./data
nasdepot yank demo 1.0-1 --data ./data
nasdepot backup /backup/nasdepot --data ./data
nasdepot serve --data ./data
```

A folder and the storage can be served together. What is promised, and how to
practice restoring a backup, is in [Storage](docs/en/storage.md).

## Easy on disks

As long as nothing changes, Smart NAS Depot neither reads nor writes anything on the
disk, so drives can sleep. The system reports changes in the folder; lists and
icons come from memory. After a change only the changed files are read. With
a data folder that is also true after a restart: unchanged packages are not even
opened. Without one, all packages are read once at every start. On network drives
other machines' changes are not reported; set `rescan_seconds` or run
`systemctl reload nasdepot` after changes.

## Installing

Releases contain static binaries and `.deb` packages for amd64 and arm64, and
there is a container image. Every file carries an attestation that names the
workflow and the commit it was built from:

```sh
gh attestation verify nasdepot_0.10.0_linux_amd64 --repo SoulInfernoDE/synology-nas-depot
```

This takes a recent version of `gh`; the 2.45 that Ubuntu 24.04 ships does not
know the command. The checksums are in `SHA256SUMS`.

The image needs a decision about who may connect, either in a configuration file
as in [compose.yaml](deploy/docker/compose.yaml) or on the command line:

```sh
docker run --read-only --cap-drop ALL -p 127.0.0.1:8085:8080 \
  -v "$PWD/packages:/packages:ro" ghcr.io/soulinfernode/nasdepot:0.10.0 \
  serve /packages --listen 0.0.0.0:8080 --public --public-url http://127.0.0.1:8085
```

From source: `cargo build --release -p nasdepot`. SQLite is compiled in, which
takes a C compiler; no system library is needed.

## Security

Smart NAS Depot is built on the assumption that packages are hostile. Nothing is
unpacked or executed; the program contains no `unsafe` code of its own. On Linux
it consists of separate processes with few rights each: the one that talks to the
network cannot write, the one that writes has no network, and the one that reads
a package can do neither. It says at every start how much of that the kernel
enforces. The
[threat model](docs/en/threat-model.md) covers attacks, the
[FMEA](docs/en/fmea.md) covers failures, and the CI refuses a release if a test
the FMEA asks for is missing.

**Passing the checks does not mean that a package is harmless.** Smart NAS Depot is not
a virus scanner. Please report problems as described in [SECURITY](SECURITY.md).

## License

The program is licensed under [GPL-3.0-or-later](LICENSE), the library
`spk-format` under MIT or Apache-2.0.

Smart NAS Depot is not affiliated with, endorsed or sponsored by Synology Inc.
Synology and DSM are trademarks of Synology Inc.
