# Channels and private feeds

[Deutsch](../de/feeds.md)

What a device sees depends on the address it was given. Both need a data folder.

## Channels

| Channel | Address | Contains |
|---|---|---|
| `stable` | `https://packages.example.com/` | released for everybody |
| `beta` | `https://packages.example.com/beta/` | the above and `beta` |
| `canary` | `https://packages.example.com/canary/` | everything |

```sh
nasdepot add demo.spk --channel beta
nasdepot approve demo 2.0-1 --channel beta
nasdepot move demo 2.0-1 --channel stable
```

Whoever uploads proposes a channel (`POST /api/packages?channel=beta`), whoever
releases decides. Moving takes the right to release as well:
`POST /api/packages/SHA256/move?channel=stable`. Files in the folder are `stable`.

This has nothing to do with `beta="yes"` in a package: Smart NAS Depot offers those only
to devices on which beta updates are switched on, in whatever channel they are (setting
`beta`).

## Withdrawing

```sh
nasdepot yank demo 2.0-1 --reason "loses data"
```

The version leaves every list and every link at once. The reason is in `nasdepot list`
and in the log. Devices that have it keep it: DSM does not install an older version, so
only a newer one helps them.

## Private feeds

A package in a private feed is in no other list, whatever channel it is in, and even if
it is in the folder. Names that differ only in upper and lower case count as the same.

```sh
nasdepot feed create team
nasdepot feed add team demo
nasdepot feed key team nas-of-anna --from 192.0.2.0/24 --days 365
nasdepot feed list
nasdepot feed revoke team nas-of-anna
```

`feed key` prints the address to enter in Package Center, once. Give every device its
own: then one can be revoked without the others noticing. Only a hash is stored, so a
lost address cannot be shown again. Channels work here too (`…/beta/`).

Put a package into its feed **before** you release its first version. If nothing is
supposed to be public at all, switch the main feed off; then a package that was
forgotten is seen by nobody instead of by everybody:

```toml
main_feed = false
```

Taking a package out of its last private feed would publish it, so that is refused
unless you add `--make-public`.

## What protects you

- **The key is only in the address of the list.** Links to packages and icons carry a
  signature instead. It is valid for one package and at least 24 hours, and not longer
  than the key: whoever revokes it ends the links at once. A restart does not, because
  DSM keeps lists for a while and uses the links in them.
- **Guessing is hopeless:** 256 random bits, ten wrong attempts per minute and address,
  and an answer that looks like any wrong address. A good key is never refused because of
  somebody else's wrong ones.
- **Nothing is mixed up:** prepared answers are kept per channel and per key.
- **Smart NAS Depot logs no addresses.** Your proxy does. For nginx, this keeps the keys out:

```nginx
map $request_uri $logged_uri {
    ~^/f/  "/f/...";
    default $request_uri;
}
log_format nasdepot '$remote_addr [$time_local] "$request_method $logged_uri" $status';
```

- **Backups contain the feeds and not the keys.** What is private stays so after a
  restore, and a key that was revoked since does not work again.
- Without https, everybody on the way can read the address.
