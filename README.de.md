<h1 align="center">smartspk</h1>

<p align="center">
  <img src="docs/logo.svg" width="128" alt="smartspk-Logo">
</p>

[English](README.md)

Ein selbst betriebenes Paketregister für das Synology-Paket-Zentrum: Es prüft
SPK-Pakete, zeigt, was ein Gerät angeboten bekäme, bietet einen Ordner mit
Paketen als Paketquelle an und stellt die Prüfungen über MCP auch
KI-Assistenten bereit. Ein statisches Programm, kein Datenbankserver, keine
Skripte im Browser.

**Für wen?** Für Entwickler, Gruppen und Organisationen, die eigene Pakete für
Synology DSM veröffentlichen und sie auf einem eigenen Server prüfen, freigeben
und verteilen wollen, öffentlich oder privat. Wer seine Pakete schon in
Forgejo, Gitea oder auf GitHub hat und sie nur im Paket-Zentrum anzeigen will,
braucht smartspk nicht; dafür genügt ein reiner Lese-Feed.

> **Stand: 0.8.** Pakete prüfen, einen Ordner anbieten, Pakete in einer eigenen Ablage
> aufbewahren, Uploads annehmen, Releases übernehmen, Kanäle, private Feeds,
> Seiten für Browser, Workflows ohne Geheimnis und Attestierungen funktionieren. Das Übrige folgt in kleinen Schritten,
> siehe [Fahrplan](docs/de/roadmap.md). Bis 1.0 kann sich zwischen
> Minor-Versionen alles ändern. [Was getestet ist und was nicht](docs/de/testing.md).

## Was es kann

- **Prüfen:** mehr als 40 Regeln aus Synologys Entwicklerhandbuch für DSM 7,
  jede mit Erklärung. Alles, was zwei Programme verschieden lesen könnten, ist
  ein Fehler: eine zweite `INFO`, ein doppelter Schlüssel, Daten hinter dem
  Archivende.
- **Vorschau:** was ein bestimmtes Modell mit einer bestimmten DSM-Version
  angeboten bekäme und warum das Übrige nicht.
- **Paketquelle:** bietet einen Ordner dem Paket-Zentrum an, gefiltert nach
  Plattform, DSM-Version, Modell und Beta-Kanal.
- **Ablage:** bewahrt Pakete dauerhaft auf, mit nie ersetzbaren Versionen,
  Zurückziehen, Protokoll, Backup und Wiederherstellung. SQLite ist eingebaut,
  [PostgreSQL, MariaDB und MySQL](docs/de/databases.md) sind möglich.
  Freiwillig: Ohne Datenordner schreibt smartspk nichts. Siehe
  [Ablage](docs/de/storage.md).
- **Uploads:** aus einer CI, mit `make publish` von spksrc oder mit curl, mit Tokens,
  die auf Pakete, Rechte, Netze und Zeit beschränkt sind. Jeder Upload wartet, bis
  jemand anderes ihn freigibt. Ab Werk aus. Siehe [Uploads](docs/de/uploads.md).
- **Kanäle und private Feeds:** `stable`, `beta` und `canary` unter eigenen Adressen,
  und Pakete, die nur sieht, wer einen Schlüssel hat, mit signierten Links. Siehe
  [Kanäle und private Feeds](docs/de/feeds.md).
- **Releases übernehmen** aus GitHub, Forgejo und Gitea, regelmäßig oder per Webhook, in
  dieselbe Quarantäne wie Uploads. Ab Werk aus. Siehe [Quellen](docs/de/sources.md).
- **Seiten für Menschen,** ohne Skripte, und auf Wunsch Statistik ohne personenbezogene
  Daten und Metriken für Prometheus. Siehe [Seiten](docs/de/catalog.md).
- **CI ohne Geheimnisse und Herkunft:** Ein Workflow weist sich aus, statt einen Token zu
  speichern, und Pakete lassen sich verpflichten, zu belegen, welcher Workflow sie gebaut
  hat. Siehe [Workflows](docs/de/identities.md).
- **MCP-Server:** lässt einen Assistenten Pakete prüfen, ansehen, vergleichen
  und Vorschauen erstellen. Nur lesend und auf die genannten Ordner beschränkt.
  Siehe [MCP](docs/de/mcp.md).
- **Bibliothek:** Leser, Filter und Linter gibt es auch als Crate
  [`spk-format`](crates/spk-format/README.de.md).

## Pakete prüfen

```sh
smartspk lint meinpaket.spk
smartspk inspect meinpaket.spk
smartspk explain icon-size
smartspk preview ./pakete --arch r1000 --dsm 7.2-72806
```

`lint` endet bei Fehlern mit 1, mit `--strict` auch bei Warnungen. In GitHub
oder Forgejo Actions zeigt `--format github` die Befunde als Anmerkungen:

```yaml
- run: smartspk lint --strict --format github dist/*.spk
```

## Einen Ordner anbieten

```sh
smartspk serve ./pakete
```

Ab Werk kann sich nur dieser Rechner verbinden. Um Geräte zuzulassen, verlangt
smartspk zwei Entscheidungen: die Adresse, unter der sie es erreichen, und wer
es nutzen darf.

```toml
folder = "/srv/spk"
listen = "0.0.0.0:8080"
public_url = "https://packages.example.com"
allow_from = ["192.0.2.0/24"]   # oder: public = true
```

```sh
smartspk doctor --config smartspk.toml
smartspk serve --config smartspk.toml
```

Hinter einem Proxy auf demselben Rechner macht ein Unix-Socket oder die
Socket-Aktivierung von systemd einen Port überflüssig, siehe
[Sockets](docs/de/sockets.md). Für HTTPS sorgt vorerst der Proxy. Beispiele liegen in
[deploy](deploy), alle Einstellungen in
[smartspk.example.toml](smartspk.example.toml). In DSM das Paket-Zentrum öffnen,
dann Einstellungen, Paketquellen, Hinzufügen, und die Adresse eintragen. DSM
zeigt bei jedem Paket, das nicht von Synology stammt, einen Hinweis; Signieren
ändert daran nichts.

Eine Datei wird nur angeboten, wenn sie keine Fehler hat, und nur, solange sie
genau die geprüfte Datei ist. Ordner, die mit Punkt, `#` oder `@` beginnen, etwa
Papierkörbe, werden übersprungen.

## Pakete aufbewahren

```sh
smartspk add demo.spk --data ./daten
smartspk yank demo 1.0-1 --data ./daten
smartspk backup /backup/smartspk --data ./daten
smartspk serve --data ./daten
```

Ordner und Ablage lassen sich zusammen anbieten. Was zugesagt ist und wie sich das
Einspielen eines Backups üben lässt, steht unter [Ablage](docs/de/storage.md).

## Schonend für Festplatten

Solange sich nichts ändert, liest und schreibt smartspk nichts auf der Platte,
Laufwerke können also schlafen. Das System meldet Änderungen im Ordner; Listen
und Symbole kommen aus dem Arbeitsspeicher. Nach einer Änderung werden nur die
geänderten Dateien gelesen. Mit einem Datenordner gilt das auch nach einem
Neustart: Unveränderte Pakete werden nicht einmal geöffnet. Ohne ihn werden bei
jedem Start alle Pakete einmal gelesen. Bei Netzlaufwerken werden Änderungen durch
andere Rechner nicht gemeldet; dafür `rescan_seconds` setzen oder nach Änderungen
`systemctl reload smartspk` ausführen.

## Installieren

Releases enthalten statische Programme und `.deb`-Pakete für amd64 und arm64,
dazu gibt es ein Container-Image. Jede Datei trägt eine Attestierung, die den
Workflow und den Commit nennt, aus dem sie gebaut wurde:

```sh
gh attestation verify smartspk_0.9.0_linux_amd64 --repo SoulInfernoDE/smartspk
```

Das braucht eine neuere Version von `gh`; die 2.45 aus Ubuntu 24.04 kennt den
Befehl nicht. Die Prüfsummen stehen in `SHA256SUMS`.

Das Image braucht eine Entscheidung, wer sich verbinden darf, entweder in einer
Konfigurationsdatei wie in [compose.yaml](deploy/docker/compose.yaml) oder auf der
Befehlszeile:

```sh
docker run --read-only --cap-drop ALL -p 127.0.0.1:8085:8080 \
  -v "$PWD/packages:/packages:ro" ghcr.io/soulinfernode/smartspk:0.9.0 \
  serve /packages --listen 0.0.0.0:8080 --public --public-url http://127.0.0.1:8085
```

Aus dem Quelltext: `cargo build --release -p smartspk`. SQLite wird einkompiliert,
das braucht einen C-Compiler; Systembibliotheken sind nicht nötig.

## Sicherheit

smartspk geht davon aus, dass Pakete feindlich sind. Nichts wird entpackt oder
ausgeführt; das Programm enthält kein eigenes `unsafe`. Unter Linux besteht es aus
getrennten Prozessen mit jeweils wenigen Rechten: Der eine spricht mit dem Netz und
kann nicht schreiben, der andere schreibt und hat kein Netz, und der dritte, der
ein Paket liest, kann beides nicht. Bei jedem Start sagt es, wie viel davon der
Kernel durchsetzt. Das
[Bedrohungsmodell](docs/de/threat-model.md) behandelt Angriffe, die
[FMEA](docs/de/fmea.md) Fehler, und die CI verweigert ein Release, wenn ein
Test fehlt, den die FMEA verlangt.

**Bestandene Prüfungen bedeuten nicht, dass ein Paket harmlos ist.** smartspk
ist kein Virenscanner. Probleme bitte wie in [SECURITY](SECURITY.de.md)
beschrieben melden.

## Lizenz

Das Programm steht unter [GPL-3.0-or-later](LICENSE), die Bibliothek
`spk-format` unter MIT oder Apache-2.0.

smartspk ist nicht mit Synology Inc. verbunden und wird von Synology Inc. weder
unterstützt noch gefördert. Synology und DSM sind Marken der Synology Inc.
