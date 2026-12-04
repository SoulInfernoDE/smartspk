# Workflows and attestations

[Deutsch](../de/identities.md)

A CI can upload without a stored secret, and prove what it built a package from. Both
rest on an identity: a description of exactly one workflow.

## Identities

```sh
nasdepot identity add demo-ci --kind github --repository owner/demo \
  --repository-id 123456 --owner-id 7890 \
  --workflow .github/workflows/release.yml --ref 'refs/tags/v*' \
  --environment release --package demo
nasdepot identity list
nasdepot identity remove demo-ci
```

`gh api repos/owner/demo -q '.id, .owner.id'` prints the two numbers. They are what
counts: names can be given up and taken by somebody else, numbers cannot.

| Option | Meaning |
|---|---|
| `--kind` | `github` or `forgejo` |
| `--url` | Address of the server; not needed for github.com |
| `--workflow` | File of the workflow in the repository |
| `--ref` | What it has to run for; begins with `refs/tags/` or `refs/heads/` |
| `--environment` | Environment it has to run in (GitHub). Recommended: there you decide who may approve |
| `--package` | Names it may bring, may be given several times |
| `--from` | Networks it may upload from |
| `--self-hosted` | Also trust machines of the owner (GitHub) |
| `--public` | Pages may show the repository, commit and run |
| `--ca-file`, `--allow-network` | For a server of your own, as with [sources](sources.md) |

Everything an identity names has to be the same, and nothing may be missing. Runs for
pull requests are never accepted. An identity cannot be changed, and its name is never
free again. Servers have to state the numbers: GitHub does, Forgejo does in newer
versions.

## Uploading without a secret

```toml
public_url = "https://packages.example.com"

[uploads]
enabled = true
identities = true
```

```yaml
permissions:
  id-token: write
steps:
  - uses: SoulInfernoDE/synology-nas-depot/actions/upload@v0.10.0
    with:
      url: https://packages.example.com
      files: dist/*.spk
```

The CI's server signs a statement that is valid for some minutes and for this address
only; it is sent as `Authorization: Bearer`. An identity may upload and nothing else:
it releases nothing, and what it uploads waits like everything. Which run it was is in
the log (`nasdepot audit`).

To examine statements, Smart NAS Depot asks the server of the CI for its public keys, and only
when somebody uploads with a statement of a server you named. They are kept for an hour.

## Attestations

GitHub Actions can attest what it built (`actions/attest`). Smart NAS Depot examines such an
attestation completely, without asking anybody: signature, certificate, entry in the
public log, and what it says.

```sh
nasdepot attest require demo --identity demo-ci
nasdepot attest add demo.spk bundle.json
nasdepot attest list
nasdepot attest show SHA256 demo-ci
nasdepot attest waive demo
```

- **Required** means: the database refuses every release of this package that has no
  attestation of this identity, no matter which way it comes. Files in the folder are not
  in the storage and not affected.
- **With an upload,** give the action `attestation: ${{ steps.attest.outputs.bundle-path }}`,
  or send it to `/api/packages/SHA256/attestation`.
- **When taking over releases** from GitHub, Smart NAS Depot asks there itself. If it was not
  there yet: `gh attestation download demo.spk --repo owner/demo`, then `attest add`.
- `add` takes one statement or one per line, as `gh` writes them.
- Pages say that a package is attested. Where it was built they only say with `--public`.

The roots of trust of Sigstore and GitHub are built in. Should they change before the
next release, put a `trusted_root.json` (`gh attestation trusted-root`, the line you want)
into the data folder.

Identities, requirements and attestations are not part of a backup. After restoring one,
set them up again before anything is released.

## What an attestation is not

It says from which repository, commit and workflow something was built. It does not say
that what is in there is harmless, and whoever controls the repository can attest
anything that its workflow builds.

## What protects you

- Only asymmetric procedures (RS256, ES256, Ed25519); the kind of the key decides, never
  the statement. Keys that come along with it are ignored.
- Keys only come from the server that was named, over verified TLS, without redirects.
- Statements of other servers cause no connection at all. Unknown keys are asked for at
  most once a minute.
- Attestations are examined in a process of their own that has neither files nor network.
- If the clock differs from that of the other server by more than 30 seconds, the log
  says so. 60 seconds are tolerated; statements older than 15 minutes are refused.
