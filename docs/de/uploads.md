# Uploads

[English](../en/uploads.md)

Pakete lassen sich über das Netz schicken, von einer Person, einer CI oder spksrc.
Sie warten in Quarantäne, bis jemand anderes sie freigibt, und werden vorher niemandem
angeboten.

## Einschalten

Uploads sind ab Werk aus. Sie brauchen einen Datenordner und eine https-Adresse, denn
ein Token, der lesbar reist, ist ein gestohlener Token:

```toml
data = "/var/lib/nasdepot"
public_url = "https://packages.example.com"

[uploads]
enabled = true
# listen = "127.0.0.1:8081"        # eine eigene Adresse
# allow_from = ["192.0.2.0/24"]    # nur aus diesen Netzen
```

Alle Einstellungen stehen in [nasdepot.example.toml](../../nasdepot.example.toml). Ein
Proxy davor muss große Anfragen durchlassen (nginx: `client_max_body_size`).

## Tokens

```sh
nasdepot token create ci --right upload --package demo --days 90
nasdepot token create chef --right release --package demo --from 192.0.2.7
nasdepot token list
nasdepot token revoke ci
```

| Recht | Erlaubt |
|---|---|
| `upload` | neue Versionen schicken |
| `release` | Wartendes freigeben oder ablehnen |
| `yank` | freigegebene Versionen zurückziehen und das rückgängig machen |

- Ein Token kann nicht hochladen **und** freigeben: Wer den der CI stiehlt, bringt
  damit nichts auf ein Gerät.
- Jeder Token nennt seine Pakete. Neue Paketnamen entstehen nur so, durch den
  Betreiber; `*` meint alle schon vorhandenen Pakete. Namen von Synologys eigenen
  Paketen werden abgelehnt, sofern niemand darauf besteht, ebenso Namen, die sich von
  einem vorhandenen nur in Groß- und Kleinschreibung unterscheiden.
- Jeder Token läuft ab, spätestens nach 366 Tagen, und lässt sich auf Netze beschränken.
- Gespeichert wird nur ein Hash. Der Token wird einmal angezeigt und beginnt mit
  `nasdepot_`, damit Secret-Scanner ihn erkennen. Er ist nie Teil eines Backups: Ein
  widerrufener Token kommt mit einem alten nicht zurück.

## Hochladen

```sh
curl --fail-with-body --header @token-header.txt \
  --data-binary @demo.spk https://packages.example.com/api/packages
```

`token-header.txt` enthält `Authorization: Bearer nasdepot_…`. In GitHub Actions:

```yaml
- uses: SoulInfernoDE/synology-nas-depot/actions/upload@v0.10.1
  with:
    url: https://packages.example.com
    token: ${{ secrets.NASDEPOT_TOKEN }}
    files: dist/*.spk
```

Ganz ohne gespeichertes Geheimnis: siehe [Workflows](identities.md).

Mit spksrc funktioniert `make publish` wie mit spkrepo:

```sh
make publish PUBLISH_URL=https://packages.example.com/api PUBLISH_API_KEY=nasdepot_…
```

spksrc prüft beim Veröffentlichen das Zertifikat des Servers nicht. Jemand dazwischen
könnte den Token lesen, deshalb bitte einen kurzlebigen verwenden, der auf ein Netz
beschränkt ist.

| Antwort | Bedeutung |
|---|---|
| 201 | Angenommen, wartet auf die Freigabe |
| 200 | Genau diese Datei wartet schon |
| 401, 403 | Kein gültiger Token, oder nicht für dieses Paket |
| 409 | Diese Version gibt es schon |
| 411, 413 | Größe nicht angekündigt, oder zu groß |
| 422 | Das Paket hat Fehler; die Antwort nennt sie |
| 429 | Zu viele Uploads, zu viele zugleich oder zu viel Wartendes |
| 507 | Die Grenzen für den Speicherplatz sind erreicht |

## Freigeben

```sh
nasdepot waiting
nasdepot lint /var/lib/nasdepot/waiting/*.spk
nasdepot approve demo 1.0-1 --sha256 ab12…
nasdepot reject demo 1.0-1
```

Ausgeführt wird das als Besitzer des Datenordners, siehe [Ablage](storage.md). Über das
Netz, mit Token, werden Pakete nach ihrem Inhalt benannt. Niemand kann also ein anderes
freigeben als das, das er angesehen hat:

| Anfrage | Recht |
|---|---|
| `GET /api/waiting` | beliebig |
| `POST /api/packages/SHA256/attestation` | `upload` |
| `POST /api/packages/SHA256/release` | `release` |
| `POST /api/packages/SHA256/reject` | `release` |
| `POST /api/packages/SHA256/move?channel=beta` | `release` |
| `POST /api/packages/SHA256/yank?reason=…` | `yank` |
| `POST /api/packages/SHA256/unyank` | `yank` |

Vor der Freigabe wird der Inhalt noch einmal mit dem Geprüften verglichen. Was abgelehnt
wurde, wurde nie jemandem angeboten, also ist seine Version wieder frei. Was niemand
freigibt, wird nach 30 Tagen weggeworfen.

Ein Assistent kann ansehen, was wartet, ohne etwas freigeben zu können:
`nasdepot mcp --root /var/lib/nasdepot/waiting`, siehe [MCP](mcp.md).

## Was schützt

- **Der Server entscheidet nichts.** Er reicht weiter, was er empfängt. Der Keeper, der
  kein Netz hat, schlägt den Token bei jeder einzelnen Handlung nach. Wer den Server
  übernimmt, erreicht die Quarantäne nicht, kann aber Tokens sehen und benutzen, die in
  dieser Zeit durchkommen. Wer das ausschließen will, gibt lokal frei, mit
  `nasdepot approve`.
- **Grenzen** für falsche Tokens, Uploads je Stunde und Token, gleichzeitige Uploads,
  Wartendes, Gesamtgröße, freien Platz, Zeit und Geschwindigkeit. Sind sie erreicht,
  ruhen die Uploads, und Geräte merken nichts davon.
- **Jeder Schritt wird protokolliert,** mit dem Namen des Tokens, und jeder Upload steht
  im Log des Dienstes.
