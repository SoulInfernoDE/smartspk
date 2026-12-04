# Changelog

[Deutsch](CHANGELOG.de.md)

Every minor version before 1.0 brings one topic and may change interfaces;
patch versions only bring corrections.

## Unreleased

## 0.10.1

- Fixed: devices with beta updates switched on saw an update to a beta version that
  could not be installed, and the package was missing under Community. DSM 7.4 files
  entries of other sources that say `"beta": true` where Package Center does not look.
  The list no longer says so; which devices get beta versions is decided as before.
- Fixed: with `public_url`, Package Center on the NAS itself or at home got links to the
  name from `public_url`, and installing failed (4501) where it did not resolve. Links
  now lead back the way the list was asked for. A proxy in front of a TCP port has to
  pass on `Host` or `X-Forwarded-For`.

## 0.10.0

- smartspk is now called Smart NAS Depot: the command `nasdepot`, the package
  `nasdepot`, the image `ghcr.io/soulinfernode/nasdepot`, the repository
  `synology-nas-depot`. See [Renamed](docs/en/renamed.md).
- An update takes over everything: the package replaces smartspk and moves its data
  folder, configuration and settings of the units; the data folder and the databases
  get their new names at the first start; tokens and keys of before stay valid; the old
  environment variables still count; `smartspk` stays as a link.
- New tokens, keys, metrics, sockets and MCP resources carry the new name.

## 0.9.0

- MariaDB 10.11 to 12.3 and MySQL 8.4 and 9.7 as well, if wanted: `kind = "mariadb"` or
  `"mysql"`. With the same rules and the same tests as SQLite and PostgreSQL, encrypted by
  the same process of its own, also through a Unix socket.
- `move-database` moves between every kind of database.
- A server of MariaDB or MySQL that asks for a file, for the password in plain text without
  TLS, or answers more than it was asked gets nothing.
- `port` has the usual one of the kind if there is none: 5432 or 3306.

## 0.8.0

- PostgreSQL 15 to 19 instead of the file, if wanted: `[database]`. Encrypted over the
  network, by a process of its own, with the same rules and the same tests as SQLite.
- Packages are offered while the database cannot be reached, also after a restart.
- `move-database` moves everything into another database and back, and compares it.
- A data folder belongs to one database, and is not opened with another configuration.
- Private feeds without keys cannot be renamed in the database directly any more.
- New number `smartspk_database_up`.

## 0.7.0

- Workflows of GitHub and Forgejo can upload without a stored secret: `identity`,
  `[uploads] identities`. They may upload and nothing else.
- Attestations of GitHub are examined completely, without asking anybody, and can be
  required per package: `attest`. The database itself refuses releases without one.
- Taking over releases from GitHub also takes over attestations.
- MCP over the network, off by default and read-only: `mcp --listen`, `mcp-token`.
- A warning if the clock differs from that of another server.
- The upload action needs no token any more, and can send attestations.
- Names of tokens that begin with `identity-` are reserved.

## 0.6.0

- Pages for people, per channel and private feed: search, details of every package,
  versions, changes, origin. No scripts. `catalog = false` switches them off.
- Every page of a package says that the check is no virus scanner.
- Statistics without personal data, off by default: `[statistics]`, `stats`.
- Metrics for Prometheus on an address of their own, off by default: `[metrics]`.
- How a package got here is kept (`origin` in `list`), without names.
- Names of tokens that begin with `source-` are reserved for sources.
- Stopping is not reported as the loss of a process any more.

## 0.5.1

- Fixed: after a restart of smartspk, installing from a private feed failed until DSM
  fetched the list again, because the links in it had become invalid.
- Fixed: wrong keys from one address also locked out devices with a good key there.
- sha2 0.11.3 instead of 0.11.2, which its authors withdrew. The mistakes in it concern
  processors for which there are no programs here.
- Channels, private feeds and uploads were tried with Package Center of Virtual DSM.

## 0.5.0

- Releases of GitHub, Forgejo and Gitea are taken over into the quarantine, regularly or
  by webhook, off by default: `source`, `imports`.
- A process of its own talks to other servers. It has no files and no database.
- TLS with rustls is built in, with Mozilla's list of certificate authorities.

## 0.4.0

- Channels `stable`, `beta` and `canary` under addresses of their own: `--channel`,
  `move`, and over HTTP.
- Private feeds with keys that can be revoked one by one and limited to networks and
  time: `feed`. Links to private packages are signed.
- `main_feed = false` offers private feeds only.
- `yank --reason`.
- Backups contain channels, reasons and private feeds. Backups of 0.2 and 0.3 can be
  restored; earlier versions refuse the new ones.

## 0.3.0

- Uploads over HTTP, off by default: `POST /api/packages`, also from spksrc with
  `make publish`, and as an action for GitHub.
- Tokens per package, with rights, expiry and networks: `token create`, `list`,
  `revoke`. A token cannot upload and release.
- Quarantine: `waiting`, `approve`, `reject`, and the same over HTTP.
- Limits for uploads, disk space and wrong tokens.
- The database is brought up to date at the first start; a copy is made before.

## 0.2.0

- Storage: `add`, `list`, `yank`, `unyank`, `audit`, `verify`, `backup`, `restore`.
  A version can never be replaced. Optional; without `data` nothing is written.
- SQLite 3.54.1 is built in and hardened. Building from source takes a C compiler.
- After a restart only packages that changed are opened.
- Separate processes: for the network, for the database and for every package that
  is examined, each with its own sandbox.
- Messages show paths in full.
- `.deb`: the service runs as the user `smartspk` instead of a throw-away user and
  has a data folder. Updating also restarts the MCP service.
- Fixed: under systemd before 255 (Debian 12, Ubuntu 22.04) the unit forbade the
  calls with which smartspk locks itself in, so only the unit itself protected.
  Affects 0.1.0 and 0.1.1 when run as a service from the `.deb`.
- The `.deb` is tried on four distributions before it is published.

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
