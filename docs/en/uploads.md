# Uploads

[Deutsch](../de/uploads.md)

Packages can be sent over the network, by a person, a CI or spksrc. They wait in
quarantine until somebody else releases them, and are offered to nobody before.

## Switching it on

Uploads are off by default. They need a data folder, and an https address, because
a token that travels readable is a stolen token:

```toml
data = "/var/lib/nasdepot"
public_url = "https://packages.example.com"

[uploads]
enabled = true
# listen = "127.0.0.1:8081"        # an address of their own
# allow_from = ["192.0.2.0/24"]    # only from these networks
```

All settings are in [nasdepot.example.toml](../../nasdepot.example.toml). A proxy
in front has to let large requests through (nginx: `client_max_body_size`).

## Tokens

```sh
nasdepot token create ci --right upload --package demo --days 90
nasdepot token create boss --right release --package demo --from 192.0.2.7
nasdepot token list
nasdepot token revoke ci
```

| Right | Allows |
|---|---|
| `upload` | sending new versions |
| `release` | releasing or rejecting what is waiting |
| `yank` | withdrawing released versions, and taking that back |

- A token cannot upload **and** release: whoever steals the one of the CI cannot
  put anything on a device.
- Every token names its packages. New package names only come into being this way,
  through whoever runs the server; `*` means all packages that exist already. Names
  of Synology's own packages are refused unless you insist, and so are names that
  differ from an existing one only in upper and lower case.
- Every token expires, after 366 days at the latest, and can be limited to networks.
- Only a hash is stored. The token is shown once, and it begins with `nasdepot_` so
  that secret scanners can recognize it. It is never part of a backup: a token that
  was revoked does not come back with an old one.

## Uploading

```sh
curl --fail-with-body --header @token-header.txt \
  --data-binary @demo.spk https://packages.example.com/api/packages
```

`token-header.txt` contains `Authorization: Bearer nasdepot_…`. In GitHub Actions:

```yaml
- uses: SoulInfernoDE/synology-nas-depot/actions/upload@v0.10.0
  with:
    url: https://packages.example.com
    token: ${{ secrets.NASDEPOT_TOKEN }}
    files: dist/*.spk
```

Without any stored secret, see [Workflows](identities.md).

With spksrc, `make publish` works as with spkrepo:

```sh
make publish PUBLISH_URL=https://packages.example.com/api PUBLISH_API_KEY=nasdepot_…
```

spksrc does not verify the certificate of the server when publishing. Somebody in
between could read the token, so use a short-lived one that is limited to a network.

| Answer | Meaning |
|---|---|
| 201 | Accepted, waits for its release |
| 200 | Exactly this file is waiting already |
| 401, 403 | No valid token, or not for this package |
| 409 | This version exists already |
| 411, 413 | Size not announced, or too large |
| 422 | The package has errors; the answer names them |
| 429 | Too many uploads, too many at once, or too much is waiting |
| 507 | The limits for disk space are reached |

## Releasing

```sh
nasdepot waiting
nasdepot lint /var/lib/nasdepot/waiting/*.spk
nasdepot approve demo 1.0-1 --sha256 ab12…
nasdepot reject demo 1.0-1
```

Run these as the owner of the data folder, see [Storage](storage.md). Over the
network, with a token, packages are named by their content, so nobody can release
another one than the one they looked at:

| Request | Right |
|---|---|
| `GET /api/waiting` | any |
| `POST /api/packages/SHA256/attestation` | `upload` |
| `POST /api/packages/SHA256/release` | `release` |
| `POST /api/packages/SHA256/reject` | `release` |
| `POST /api/packages/SHA256/move?channel=beta` | `release` |
| `POST /api/packages/SHA256/yank?reason=…` | `yank` |
| `POST /api/packages/SHA256/unyank` | `yank` |

Before it is released, the content is compared once more with what was examined.
What was rejected was never offered to anybody, so its version is free again. What
nobody releases is thrown away after 30 days.

An assistant can look at what is waiting, without being able to release anything:
`nasdepot mcp --root /var/lib/nasdepot/waiting`, see [MCP](mcp.md).

## What protects you

- **The server decides nothing.** It passes on what it receives. The keeper, which
  has no network, looks up the token for every single action. Somebody who takes
  over the server cannot reach the quarantine, but can see and use tokens that pass
  through while they are there. Whoever wants to rule that out releases locally,
  with `nasdepot approve`.
- **Limits** for wrong tokens, uploads per hour and token, uploads at the same time,
  what is waiting, total size, free disk space, time and speed. When they are
  reached, uploads stop, and devices do not notice.
- **Every step is logged** with the name of the token, and every upload is reported
  in the log of the service.
