# Storage

[Deutsch](../de/storage.md)

With a data folder, smartspk keeps packages for good and knows after a restart
what it read before. Without one it writes nothing at all.

```sh
smartspk serve ./packages --data /var/lib/smartspk
```

`--data`, the variable `SMARTSPK_DATA` and `data` in the configuration mean the
same. The `.deb` sets the variable for the service. The folder must belong to the
user smartspk runs as and to nobody else (`chmod 700`), must be on a local disk
and must not be inside the folder with packages. smartspk refuses anything else.

## Commands

| Command | What it does |
|---|---|
| `smartspk add FILE…` | Checks packages and takes over a copy |
| `smartspk list` | Shows what is stored |
| `smartspk yank PACKAGE VERSION` | Withdraws a version; `unyank` takes that back |
| `smartspk waiting` | Shows uploads; `approve` and `reject` decide, see [Uploads](uploads.md) |
| `smartspk move` | Moves a version into another channel, see [Channels](feeds.md) |
| `smartspk feed` | Manages private feeds and their keys |
| `smartspk source` | Manages other servers whose releases are taken over, see [Sources](sources.md) |
| `smartspk stats` | Shows how often packages were downloaded, see [Statistics](catalog.md) |
| `smartspk move-database` | Moves everything into another database, see [Databases](databases.md) |
| `smartspk identity` | Manages trusted workflows, see [Workflows](identities.md) |
| `smartspk attest` | Manages attestations, see [Workflows](identities.md) |
| `smartspk token` | Manages tokens for uploads |
| `smartspk audit` | Shows who did what and when |
| `smartspk verify` | Examines the database and reads every stored package |
| `smartspk backup FOLDER` | Writes a backup and reads it back |
| `smartspk restore FOLDER` | Restores the newest backup into an empty data folder |

`list` and `audit` also speak JSON (`--format json`). Run the commands as the
owner of the data folder:

```sh
runuser -u smartspk -- smartspk add --data /var/lib/smartspk /srv/spk/demo.spk
docker exec smartspk /smartspk add /packages/demo.spk
```

A running server notices changes by itself.

## What is promised

- **A version is never replaced.** Package, version and architecture exist once.
  Whoever wants to correct something needs a new version. A withdrawn version is
  not offered any more, but it is not free again either, and it does not come
  back through the folder.
- **All or nothing.** A package is written completely and through to the disk
  before it gets its name and its entry. Interrupted at any moment, it is there
  completely or not at all.
- **The storage comes first.** If a file in the folder has the same version as a
  stored package, the file is not offered.
- **Every action is logged.** Each entry contains the hash of the one before, so
  a changed or missing entry is noticed. Somebody who can write the database could
  calculate all of them again; a backup kept elsewhere reveals that.

## Database

SQLite is built in and needs no setup. smartspk refuses versions of SQLite with a
known bug that can damage files, and examines the database at every start. It is
hardened: strict tables, defensive mode, no loadable code. Other databases follow
in 0.8; a backup belongs to no database and can move there.

A database of an older version is brought up to date at the start. Before that,
an examined copy is made next to it (`smartspk.db.before-N`). A database of a
newer version, or of another program, is not touched.

Nothing is written without a change. There is no write-ahead log, so starting and
stopping leave the disk alone as well. What devices ask for comes from memory.

## Backup

```sh
runuser -u smartspk -- smartspk backup --data /var/lib/smartspk /backup/smartspk
```

Every run writes one file with releases and log, and those packages that are not
in the backup folder yet. Both are read back from the disk before the command
says that it succeeded. `--full` also reads the packages again that were there
before. If a stored package is damaged, there is no backup but an error.

Practice restoring before you need it:

```sh
smartspk restore /backup/smartspk --data ./trial
smartspk verify --data ./trial
smartspk list --data ./trial
```

Tokens, keys of private feeds, sources, identities, attestations, statistics and what nobody released yet are not
part of a backup.

Every package is checked again while it is restored. A single backup file instead
of the folder restores an older state.

## Processes

| Process | May | May not |
|---|---|---|
| Server | talk to the network, read released packages | write, start programs, read the database or the quarantine |
| Keeper | write in the data folder, read packages in the folder, check tokens | use the network, anything else |
| Fetch, only with `imports` | open connections, look up names | write, read packages or the database, start programs |
| Check, one per package | read the one opened file | open anything, write, use the network |

The server asks the keeper, and neither believes the other blindly. If the keeper
is lost, what is known is still offered; the log and the health check say so.
