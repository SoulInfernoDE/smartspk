# Databases

[Deutsch](../de/databases.md)

Smart NAS Depot keeps everything in SQLite, in a file in the data folder. There is nothing to
set up and nothing to look after, and that is the right choice for nearly everybody.
Whoever has a PostgreSQL, MariaDB or MySQL server that is backed up and looked after
anyway can use that instead. Packages stay in the data folder in every case.

| Database | Versions |
|---|---|
| SQLite | built in |
| PostgreSQL | 15 to 19 |
| MariaDB | 10.11, 11.4, 11.8, 12.3 |
| MySQL | 8.4, 9.7 |

Older versions get no corrections any more from those who make them, and are refused.

## PostgreSQL

```sql
CREATE ROLE nasdepot LOGIN PASSWORD '…';
CREATE DATABASE nasdepot OWNER nasdepot ENCODING 'UTF8' TEMPLATE template0;
```

```toml
data = "/var/lib/nasdepot"

[database]
kind = "postgres"
host = "db.example.com"        # or the folder of a Unix socket, "/var/run/postgresql"
# port = 5432
# name = "nasdepot"
# user = "nasdepot"
password_file = "/etc/nasdepot/database-password"
# ca_file = "/etc/nasdepot/database-ca.pem"
# tls = true                   # also within this machine
```

- **The password** is in a file of its own that only the user of Smart NAS Depot can read
  (`chmod 600`). It is never in the configuration.
- **Over the network only with TLS** and a certificate that fits the name, from a usual
  authority or the one in `ca_file`. A server that offers no TLS gets nothing. Without TLS
  the database can only be on this machine, and the address that was found decides.
- Smart NAS Depot uses a schema of its own, `nasdepot`, and creates it itself. Every data folder
  needs a database of its own.
- Commands need the configuration as well: `nasdepot list --config …`, or
  `NASDEPOT_CONFIG`.

## MariaDB and MySQL

```sql
CREATE DATABASE nasdepot;
CREATE USER 'nasdepot'@'%' IDENTIFIED BY '…';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER, REFERENCES, TRIGGER
    ON nasdepot.* TO 'nasdepot'@'%';
```

```toml
data = "/var/lib/nasdepot"

[database]
kind = "mariadb"               # or "mysql"
host = "db.example.com"        # or the Unix socket itself, "/run/mysqld/mysqld.sock"
# port = 3306
# name = "nasdepot"
# user = "nasdepot"
password_file = "/etc/nasdepot/database-password"
# ca_file = "/etc/nasdepot/database-ca.pem"
# tls = true                   # also within this machine
```

- **Password, TLS and the configuration** work as with PostgreSQL.
- **The database belongs to Smart NAS Depot alone.** One that contains tables of others is left
  alone, because these servers have no schemas within a database.
- **No right to remove tables.** A table that is emptied at once (`TRUNCATE`) passes by the
  rules of the tables, and only whoever may remove a table may empty it. Smart NAS Depot needs
  neither, so the account above can do neither.
- **Binary log.** MySQL keeps one by default, and then only accounts with every right may
  create the rules of the tables, unless the server allows it:
  `SET PERSIST log_bin_trust_function_creators = ON;`. With MariaDB the same applies if the
  binary log is on (`log_bin_trust_function_creators = 1` in its configuration).
- **Logging in** with `caching_sha2_password` (the usual one of MySQL),
  `mysql_native_password` (the usual one of MariaDB) or `sha256_password`. The first time
  an account of MySQL logs in without TLS within this machine, the password is encrypted
  for the key of the server. A password in plain text only goes over TLS or a Unix socket.
  `ed25519` and `parsec` of MariaDB are not supported.
- **Text is kept as bytes.** The character set and the order of the database do not count.
  Names of packages, versions, feeds and tokens can have up to 255 bytes.
- **Changes of the tables** cannot be undone on these servers. If an update of Smart NAS Depot is
  interrupted while it changes them, it finishes them the next time it starts.

## A folder belongs to one database

The data folder notes in `nasdepot.database` which database it belongs to. With another
configuration nothing is opened and nothing begun: otherwise Smart NAS Depot would find an empty
database, offer nothing, and accept versions that exist already. The same is checked with
every new connection, in case there is another server behind the name by now.

## When it cannot be reached

What is offered is kept in `nasdepot.catalog`, with a checksum, and written only when
something changed. As long as the database cannot be reached, Smart NAS Depot offers what was
known last, also after a restart: public packages to everybody, private ones to those who
have a key. Uploads and releases are answered with 503, and numbers of downloads wait. As
soon as the database is back, everything goes on by itself, within half a minute.

What was changed while Smart NAS Depot was not running and the database is away when it starts,
for example a revoked key, only takes effect when it is back.

## The same rules

All databases pass the same tests. Releases, log, tokens, keys, sources, identities and
attestations cannot be changed afterwards, not even by somebody who talks to the database
directly with the rights of Smart NAS Depot. Changes happen one after the other. Text is compared
byte by byte, whatever language the server prefers. Whoever owns the server can change
everything; a backup kept elsewhere reveals that.

## Moving

```sh
systemctl stop nasdepot
nasdepot backup /mnt/backup
nasdepot move-database --config old.toml --to new.toml
```

It moves everything, in both directions and also between servers, of the same kind or
another: releases, log, tokens,
keys, feeds, sources, identities, attestations, what waits, and numbers. It compares
completely whether everything arrived, and only then the folder belongs to the new
database. If anything goes wrong before, nothing has changed. It does not run while
somebody uses the folder, and only into an empty database.

The old one stays: the file as `nasdepot.db.moved-…`, or the tables on the server. It
contains hashes of tokens and keys. Delete it when you do not need it any more.

## Backups

`nasdepot backup` works the same and is independent of the database. It contains releases,
private feeds and the log, see [Storage](storage.md). For everything else, back up the
database as well.

## Who connects

A process of its own has the network and nothing else. It passes every connection on to
the keeper, which still has no network, and it can read no packages and no database. It
takes care of TLS. The server process, which answers devices, never sees the database.
