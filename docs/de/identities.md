# Workflows und Attestierungen

[English](../en/identities.md)

Eine CI kann ohne gespeichertes Geheimnis hochladen und belegen, woraus sie ein Paket
gebaut hat. Beides beruht auf einer Identität: der Beschreibung genau eines Workflows.

## Identitäten

```sh
nasdepot identity add demo-ci --kind github --repository owner/demo \
  --repository-id 123456 --owner-id 7890 \
  --workflow .github/workflows/release.yml --ref 'refs/tags/v*' \
  --environment release --package demo
nasdepot identity list
nasdepot identity remove demo-ci
```

`gh api repos/owner/demo -q '.id, .owner.id'` gibt die beiden Nummern aus. Auf sie kommt
es an: Namen lassen sich aufgeben und von anderen übernehmen, Nummern nicht.

| Option | Bedeutung |
|---|---|
| `--kind` | `github` oder `forgejo` |
| `--url` | Adresse des Servers; für github.com nicht nötig |
| `--workflow` | Datei des Workflows im Repository |
| `--ref` | Wofür er laufen muss; beginnt mit `refs/tags/` oder `refs/heads/` |
| `--environment` | Umgebung, in der er laufen muss (GitHub). Empfohlen: Dort bestimmt man, wer freigibt |
| `--package` | Namen, die er bringen darf, mehrfach möglich |
| `--from` | Netze, aus denen er hochladen darf |
| `--self-hosted` | Auch Maschinen des Besitzers vertrauen (GitHub) |
| `--public` | Seiten dürfen Repository, Commit und Lauf zeigen |
| `--ca-file`, `--allow-network` | Für einen eigenen Server, wie bei [Quellen](sources.md) |

Alles, was eine Identität nennt, muss übereinstimmen, und nichts darf fehlen. Läufe für
Pull Requests werden nie angenommen. Eine Identität lässt sich nicht ändern, und ihr Name
wird nie wieder frei. Server müssen die Nummern angeben: GitHub tut es, Forgejo in neueren
Versionen.

## Hochladen ohne Geheimnis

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

Der Server der CI signiert eine Aussage, die einige Minuten und nur für diese Adresse
gilt; sie wird als `Authorization: Bearer` geschickt. Eine Identität darf hochladen und
sonst nichts: Sie gibt nichts frei, und was sie hochlädt, wartet wie alles. Welcher Lauf es
war, steht im Protokoll (`nasdepot audit`).

Um Aussagen zu prüfen, fragt Smart NAS Depot den Server der CI nach seinen öffentlichen
Schlüsseln, und nur, wenn jemand mit der Aussage eines Servers hochlädt, der genannt wurde.
Sie werden eine Stunde behalten.

## Attestierungen

GitHub Actions kann attestieren, was es gebaut hat (`actions/attest`). Smart NAS Depot prüft eine
solche Attestierung vollständig und ohne jemanden zu fragen: Signatur, Zertifikat, Eintrag
im öffentlichen Protokoll und was sie sagt.

```sh
nasdepot attest require demo --identity demo-ci
nasdepot attest add demo.spk bundle.json
nasdepot attest list
nasdepot attest show SHA256 demo-ci
nasdepot attest waive demo
```

- **Gefordert** heißt: Die Datenbank lehnt jede Veröffentlichung dieses Pakets ab, die
  keine Attestierung dieser Identität hat, egal auf welchem Weg sie kommt. Dateien im
  Ordner liegen nicht in der Ablage und sind nicht betroffen.
- **Beim Hochladen** bekommt die Action
  `attestation: ${{ steps.attest.outputs.bundle-path }}`, oder man schickt sie an
  `/api/packages/SHA256/attestation`.
- **Beim Übernehmen von Releases** von GitHub fragt Smart NAS Depot dort selbst. War sie noch
  nicht da: `gh attestation download demo.spk --repo owner/demo`, dann `attest add`.
- `add` nimmt eine Aussage oder eine je Zeile, wie `gh` sie schreibt.
- Seiten sagen, dass ein Paket attestiert ist. Wo es gebaut wurde, sagen sie nur mit
  `--public`.

Die Vertrauensanker von Sigstore und GitHub sind eingebaut. Sollten sie sich vor dem
nächsten Release ändern, kommt eine `trusted_root.json` (`gh attestation trusted-root`, die
gewünschte Zeile) in den Datenordner.

Identitäten, Forderungen und Attestierungen gehören nicht zum Backup. Nach dem
Wiederherstellen sind sie neu einzurichten, bevor etwas freigegeben wird.

## Was eine Attestierung nicht ist

Sie sagt, aus welchem Repository, Commit und Workflow etwas gebaut wurde. Sie sagt nicht,
dass der Inhalt harmlos ist, und wer das Repository beherrscht, kann alles attestieren, was
dessen Workflow baut.

## Was schützt

- Nur asymmetrische Verfahren (RS256, ES256, Ed25519); die Art des Schlüssels entscheidet,
  nie die Aussage. Mitgeschickte Schlüssel werden nicht beachtet.
- Schlüssel kommen nur von dem genannten Server, über geprüftes TLS, ohne Weiterleitungen.
- Aussagen anderer Server lösen gar keine Verbindung aus. Nach unbekannten Schlüsseln wird
  höchstens einmal je Minute gefragt.
- Attestierungen prüft ein eigener Prozess, der weder Dateien noch Netz hat.
- Weicht die Uhr um mehr als 30 Sekunden von der des anderen Servers ab, steht das im
  Protokoll. 60 Sekunden werden geduldet; Aussagen, die älter als 15 Minuten sind, werden
  abgelehnt.
