# Umbenannt

[English](../en/renamed.md)

Bis 0.9 hieß das Programm smartspk. Seit 0.10 heißt es Smart NAS Depot, der Befehl
`nasdepot`, das Repository `synology-nas-depot`. Ein Update übernimmt alles; meist ist
nichts von Hand zu tun.

| Vorher | Jetzt |
|---|---|
| `smartspk` | `nasdepot`; das Paket behält `smartspk` als Verweis darauf |
| Paket `smartspk` | Paket `nasdepot`, das es ersetzt |
| `/etc/smartspk/smartspk.toml` | `/etc/nasdepot/nasdepot.toml` |
| `/var/lib/smartspk` | `/var/lib/nasdepot` |
| Sockets `/run/smartspk/…` | `/run/nasdepot/…`; MCP-Clients müssen den neuen nennen |
| Benutzer `smartspk` | Benutzer `nasdepot` |
| Units `smartspk.service`, `smartspk-mcp.socket`, … | `nasdepot.service`, `nasdepot-mcp.socket`, … |
| `SMARTSPK_DATA`, `SMARTSPK_CONFIG`, `SMARTSPK_LOG`, `SMARTSPK_LANGUAGE` | `NASDEPOT_…`; die alten gelten weiter, wenn die neuen nicht gesetzt sind |
| `smartspk.db`, `smartspk.database`, `smartspk.catalog`, `smartspk.revision`, `smartspk.lock` | `nasdepot.…` |
| Schema `smartspk` in PostgreSQL | Schema `nasdepot` |
| Tokens und Schlüssel `smartspk_…`, `smartspkfeed_…`, `smartspkmcp_…` | `nasdepot_…`, `nasdepotfeed_…`, `nasdepotmcp_…`; die alten bleiben gültig |
| Image `ghcr.io/soulinfernode/smartspk` | `ghcr.io/soulinfernode/nasdepot` |
| Kennzahlen `smartspk_…` | `nasdepot_…` |
| Ressourcen von MCP `smartspk://…` | `nasdepot://…` |
| Action `SoulInfernoDE/smartspk/actions/upload` | `SoulInfernoDE/synology-nas-depot/actions/upload` |

## Mit dem Paket

Das Paket `nasdepot` ersetzt das Paket `smartspk`. Es verschiebt den Datenordner und
übergibt ihn dem neuen Benutzer, kopiert, was in `/etc/smartspk` liegt, nach
`/etc/nasdepot`, mit geänderten Pfaden in `.toml`-Dateien, und kopiert eigene
Einstellungen der Units (`/etc/systemd/system/smartspk*.d`) unter den neuen Namen.

Das Paket von smartspk beendet seine Units, bevor das neue installiert wird; danach
kann niemand mehr sehen, welche eingeschaltet waren. Das neue Paket startet deshalb
`nasdepot.service`, wenn es einen Datenordner oder eine Konfiguration gab, und `nasdepot-mcp.socket`, wenn es
eigene Einstellungen hatte. Wer `smartspk.socket` benutzt hat, schaltet den neuen
wieder ein:

```sh
systemctl enable --now nasdepot.socket
```

`/etc/smartspk` und der Benutzer `smartspk` bleiben. Sie können gelöscht werden, sobald
sie nicht mehr gebraucht werden.

## Im Container

Das Image hat einen neuen Namen. Eine Compose-Datei von vorher funktioniert vorerst
weiter: Die Konfiguration wird auch unter `/etc/smartspk/smartspk.toml` gefunden, und
`SMARTSPK_DATA` gilt weiter. Ein Healthcheck muss `/nasdepot` statt `/smartspk` aufrufen.

## Datenordner und Datenbanken

Beim ersten Start bekommen die Dateien des Datenordners ihre neuen Namen, einmal, und
nur, solange keine ältere Version den Ordner benutzt. Läuft noch eine, geschieht nichts,
bis sie beendet ist. Gibt es beide Namen, wird nichts entschieden: Die Meldung nennt
beide Dateien.

Das Schema in PostgreSQL bekommt seinen neuen Namen, MariaDB und MySQL ihre neue
Kennung. Die Kennung einer Datenbank bleibt dieselbe, der Datenordner gehört also
weiter zu ihr.

## Was den alten Namen behält

Drei Texte sind Teil von Prüfsummen: `smartspk-token-1` jedes Tokens, `smartspk-audit-1`
jedes Eintrags im Protokoll, `smartspk-link-2` jedes signierten Links eines privaten
Feeds. Würden sie geändert, wäre jedes Token ungültig und jedes Protokoll nicht mehr
prüfbar; deshalb bleiben sie. Ebenso die Sperren von PostgreSQL sowie von MariaDB und
MySQL, damit eine noch laufende ältere Version und diese nie gleichzeitig etwas ändern.

## Zurück zu 0.9

Dafür braucht es das Backup von vor dem Update.
