# Renamed

[Deutsch](../de/renamed.md)

Until 0.9 the program was called smartspk. Since 0.10 it is called Smart NAS Depot,
the command is `nasdepot`, and the repository is `synology-nas-depot`. An update takes
over everything; in most cases nothing has to be done by hand.

| Before | Now |
|---|---|
| `smartspk` | `nasdepot`; the package keeps `smartspk` as a link to it |
| Package `smartspk` | Package `nasdepot`, which replaces it |
| `/etc/smartspk/smartspk.toml` | `/etc/nasdepot/nasdepot.toml` |
| `/var/lib/smartspk` | `/var/lib/nasdepot` |
| Sockets `/run/smartspk/…` | `/run/nasdepot/…`; MCP clients have to name the new one |
| User `smartspk` | User `nasdepot` |
| Units `smartspk.service`, `smartspk-mcp.socket`, … | `nasdepot.service`, `nasdepot-mcp.socket`, … |
| `SMARTSPK_DATA`, `SMARTSPK_CONFIG`, `SMARTSPK_LOG`, `SMARTSPK_LANGUAGE` | `NASDEPOT_…`; the old ones still count if the new ones are not set |
| `smartspk.db`, `smartspk.database`, `smartspk.catalog`, `smartspk.revision`, `smartspk.lock` | `nasdepot.…` |
| Schema `smartspk` in PostgreSQL | Schema `nasdepot` |
| Tokens and keys `smartspk_…`, `smartspkfeed_…`, `smartspkmcp_…` | `nasdepot_…`, `nasdepotfeed_…`, `nasdepotmcp_…`; the old ones stay valid |
| Image `ghcr.io/soulinfernode/smartspk` | `ghcr.io/soulinfernode/nasdepot` |
| Metrics `smartspk_…` | `nasdepot_…` |
| Resources of MCP `smartspk://…` | `nasdepot://…` |
| Action `SoulInfernoDE/smartspk/actions/upload` | `SoulInfernoDE/synology-nas-depot/actions/upload` |

## With the package

The package `nasdepot` replaces the package `smartspk`. It moves the data folder and
gives it to the new user, copies what is in `/etc/smartspk` to `/etc/nasdepot` with
the paths in `.toml` files changed, and copies own settings of the units
(`/etc/systemd/system/smartspk*.d`) under the new names.

The package of smartspk stops its units before the new one is installed, so nobody
can see afterwards which of them were switched on. The new package therefore starts
`nasdepot.service` if there was a data folder or a configuration, and `nasdepot-mcp.socket` if it had
settings of its own. Whoever used `smartspk.socket` switches the new one on again:

```sh
systemctl enable --now nasdepot.socket
```

`/etc/smartspk` and the user `smartspk` stay. Delete them when you do not need them any
more.

## In a container

The image has a new name. A Compose file from before keeps working for the time being:
the configuration is still found at `/etc/smartspk/smartspk.toml`, and `SMARTSPK_DATA`
still counts. A health check has to call `/nasdepot` instead of `/smartspk`.

## Data folder and databases

At the first start the files of the data folder get their new names, once, and only
while no older version uses the folder. If one still runs, nothing happens until it is
stopped. If both names exist, nothing is decided: the message names both files.

The schema in PostgreSQL gets its new name, and MariaDB and MySQL their new mark. The
id of a database stays the same, so the data folder still belongs to it.

## What keeps the old name

Three texts are part of hashes: `smartspk-token-1` of every token, `smartspk-audit-1`
of every entry of the log, `smartspk-link-2` of every signed link of a private feed.
Changing them would make every token invalid and every log unverifiable, so they stay.
So do the locks of PostgreSQL and of MariaDB and MySQL, so that an older version that
still runs and this one never change something at the same time.

## Back to 0.9

That needs the backup from before the update.
