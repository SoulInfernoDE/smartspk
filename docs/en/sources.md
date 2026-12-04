# Taking over releases

[Deutsch](../de/sources.md)

Whoever publishes packages as releases on GitHub, Forgejo or Gitea does not have to
upload them a second time: Smart NAS Depot looks there and takes new files over. They land in
the quarantine, are examined like an upload and wait for their release like one.

## Switching it on

It is off by default, because then Smart NAS Depot connects to other servers. It needs a data
folder:

```toml
data = "/var/lib/nasdepot"

[imports]
enabled = true
every_minutes = 60    # 0: only when a webhook asks for it
```

## Sources

```sh
nasdepot source add demo --kind github --repository owner/demo --package demo
nasdepot source add tool --kind forgejo --url https://git.example.com \
  --repository team/tool --package tool --prereleases beta
nasdepot source list
nasdepot source show demo
nasdepot source check demo
nasdepot source forget demo
nasdepot source remove demo
```

| Option | Meaning |
|---|---|
| `--kind` | `github`, `forgejo` or `gitea` |
| `--url` | Address of the server; not needed for github.com |
| `--package` | Names the source may bring, may be given several times |
| `--files` | Which files are packages, `*.spk` unless changed |
| `--newest` | How many of the newest releases are looked at, 3 unless changed |
| `--prereleases` | Channel for unfinished releases; unless changed, they are skipped |
| `--token-file` | File with an access token, for private repositories |
| `--ca-file` | Certificate authority of the server, instead of the usual ones |
| `--allow-network` | Network that may be reached besides the public one |

`check` asks at once, `show` says what became of every file, `forget` has all of them
looked at again. A source cannot be changed afterwards, and its name is never free
again, so that the log stays unambiguous. Sources and their secrets are not part of a
backup.

## Webhooks

`source add` shows a secret once. Enter it in the settings of the repository together
with the address `https://packages.example.com/api/hooks/NAME`, as a JSON webhook for
releases. Only the signature counts: what is in the message is not used, the source is
just asked as usual, at most every 30 seconds.

## What protects you

- **Nothing is offered by itself.** Whoever takes over the other account can make a
  package wait here, and nothing more. Look at what you release, see
  [Uploads](uploads.md).
- **Only named packages.** A source belongs to a token of its own
  (`token list`), which nobody knows and which can be revoked.
- **A process of its own.** The one that talks to other servers has neither files nor
  database. The one that decides has no network. What is brought is believed only after
  it was examined, like everything else.
- **No way into your network.** Only addresses of the public network are reached, unless
  you name others. The address is checked after the name was looked up, and then it is
  the one that is used; the same goes for every redirect.
- **Only https,** with a verified certificate. The access token is sent to the server it
  is for, and not along with a redirect to another one.
- **Limits** for lists, files, redirects, time, speed and disk space. If GitHub announces
  a checksum, it has to be right.
- **Easy on disks:** asking writes nothing. A file that was looked at once is not fetched
  again, whatever became of it.
