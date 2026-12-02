# Pages, statistics and metrics

[Deutsch](../de/catalog.md)

## Pages for people

Whoever opens the address of the package source in a browser sees what there is: names,
descriptions, icons, versions, what they need, changes, checksums and how they got here,
in English or German. Every channel and every private feed has pages of its own.

The pages are made by the server, contain no scripts and load nothing from elsewhere.
Everything from a package is shown as text. Of the origin only the kind is shown
(uploaded, taken over, added by the operator, a file in the folder), never the name of a
token or the address of a server. To switch the pages off:

```toml
catalog = false
```

## What the check is not

smartspk checks the form of a package, not what it does. **It is no virus scanner.** A
package without findings can still do harm, and every page of a package says so. If you
want to have packages scanned before they are released, let the scanner of your choice
look at the files that wait:

```sh
smartspk waiting --format json
clamscan /var/lib/smartspk/waiting/*.spk
```

## Statistics

Off by default. When switched on, smartspk counts packages that were delivered to the
end, per day, package, version, platform, version of DSM, and whether they were installed
or updated:

```toml
[statistics]
enabled = true
# publish = false        # show the numbers in Package Center and on the pages
# write_minutes = 360    # gather them so long before they are written
# keep_days = 400
```

```sh
smartspk stats
smartspk stats --package demo --days 30 --format json
```

- **No personal data:** no addresses, no keys, no models, no builds. Platforms nobody
  knows and strange versions are counted as `other`. In a private feed with a single
  device, numbers say something about that device; leave them unpublished there.
- **Easy on disks:** numbers are gathered in memory and written at most every
  `write_minutes`, and when smartspk is stopped. Without downloads nothing is written. If
  it is killed, what was gathered is lost.
- They need a data folder and are not part of a backup.

## Metrics

Off unless they have an address. They are in the text format of Prometheus, on `/metrics`:

```toml
[metrics]
listen = "127.0.0.1:9100"
# allow_from = ["192.0.2.0/24"]
```

Only this machine and the named networks may ask; what counts is the connection, not what
a header says. If a proxy on this machine passes requests on to this address, they count
as coming from this machine. A Unix socket works as well. Metrics are only in memory. They
name neither packages nor clients.

| Name | Meaning |
|---|---|
| `smartspk_requests_total` | Requests by `kind` and `result` |
| `smartspk_downloads_total` | Packages delivered to the end |
| `smartspk_sent_bytes_total` | Bytes of packages sent |
| `smartspk_wrong_secrets_total` | Wrong tokens, keys and signatures |
| `smartspk_packages_offered`, `smartspk_packages_refused` | Packages and refused files |
| `smartspk_refreshes_total`, `smartspk_failed_refreshes_total` | How often packages were read |
| `smartspk_ready`, `smartspk_keeper_up` | 1 if everything runs |
| `smartspk_database_up` | 1 if the database can be reached |
| `smartspk_uptime_seconds`, `smartspk_info` | Since when, and which version |
