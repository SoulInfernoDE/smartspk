# Databases

[Deutsch](../de/databases.md)

smartspk keeps everything in SQLite, in a file in the data folder. There is nothing to
set up and nothing to look after, and that is the right choice for nearly everybody.
Whoever has a PostgreSQL server that is backed up and looked after anyway can use that
instead. Packages stay in the data folder in both cases.

| Database | Versions |
|---|---|
| SQLite | built in |
| PostgreSQL | 15 to 19 |

## PostgreSQL

```sql
CREATE ROLE smartspk LOGIN PASSWORD '…';
CREATE DATABASE smartspk OWNER smartspk ENCODING 'UTF8' TEMPLATE template0;
```

```toml
data = "/var/lib/smartspk"

[database]
kind = "postgres"
host = "db.example.com"        # or the folder of a Unix socket, "/var/run/postgresql"
# port = 5432
# name = "smartspk"
# user = "smartspk"
password_file = "/etc/smartspk/database-password"
# ca_file = "/etc/smartspk/database-ca.pem"
# tls = true                   # also within this machine
```

- **The password** is in a file of its own that only the user of smartspk can read
  (`chmod 600`). It is never in the configuration.
- **Over the network only with TLS** and a certificate that fits the name, from a usual
  authority or the one in `ca_file`. A server that offers no TLS gets nothing. Without TLS
  the database can only be on this machine, and the address that was found decides.
- smartspk uses a schema of its own, `smartspk`, and creates it itself. Every data folder
  needs a database of its own.
- Commands need the configuration as well: `smartspk list --config …`, or
  `SMARTSPK_CONFIG`.

## A folder belongs to one database

The data folder notes in `smartspk.database` which database it belongs to. With another
configuration nothing is opened and nothing begun: otherwise smartspk would find an empty
database, offer nothing, and accept versions that exist already. The same is checked with
every new connection, in case there is another server behind the name by now.

## When it cannot be reached

What is offered is kept in `smartspk.catalog`, with a checksum, and written only when
something changed. As long as the database cannot be reached, smartspk offers what was
known last, also after a restart: public packages to everybody, private ones to those who
have a key. Uploads and releases are answered with 503, and numbers of downloads wait. As
soon as the database is back, everything goes on by itself, within half a minute.

What was changed while smartspk was not running and the database is away when it starts,
for example a revoked key, only takes effect when it is back.

## The same rules

Both databases pass the same tests. Releases, log, tokens, keys, sources, identities and
attestations cannot be changed afterwards, not even by somebody who talks to the database
directly with the rights of smartspk. Changes happen one after the other. Text is compared
byte by byte, whatever language the server prefers. Whoever owns the server can change
everything; a backup kept elsewhere reveals that.

## Moving

```sh
systemctl stop smartspk
smartspk backup /mnt/backup
smartspk move-database --config old.toml --to new.toml
```

It moves everything, in both directions and also between servers: releases, log, tokens,
keys, feeds, sources, identities, attestations, what waits, and numbers. It compares
completely whether everything arrived, and only then the folder belongs to the new
database. If anything goes wrong before, nothing has changed. It does not run while
somebody uses the folder, and only into an empty database.

The old one stays: the file as `smartspk.db.moved-…`, or the schema on the server. It
contains hashes of tokens and keys. Delete it when you do not need it any more.

## Backups

`smartspk backup` works the same and is independent of the database. It contains releases,
private feeds and the log, see [Storage](storage.md). For everything else, back up the
database as well.

## Who connects

A process of its own has the network and nothing else. It passes every connection on to
the keeper, which still has no network, and it can read no packages and no database. It
takes care of TLS. The server process, which answers devices, never sees the database.
