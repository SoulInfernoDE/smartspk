# Änderungen

[English](CHANGELOG.md)

Jede Minor-Version vor 1.0 bringt ein Thema und darf Schnittstellen ändern;
Patch-Versionen bringen nur Korrekturen.

## Unveröffentlicht

## 0.10.1

- Behoben: Geräte mit eingeschalteten Beta-Aktualisierungen sahen ein Update auf eine
  Betaversion, das sich nicht installieren ließ, und unter Community fehlte das Paket.
  DSM 7.4 legt Einträge fremder Quellen mit `"beta": true` dort ab, wo das Paket-Zentrum
  nicht nachsieht. Die Liste sagt das nicht mehr; welche Geräte Betaversionen bekommen,
  wird wie bisher entschieden.
- Behoben: Mit `public_url` bekam das Paket-Zentrum auf der NAS selbst oder im Heimnetz
  Links auf den Namen aus `public_url`, und das Installieren scheiterte (4501), wo er
  nicht auflöst. Links führen jetzt auf dem Weg zurück, auf dem die Liste verlangt
  wurde. Ein Proxy vor einem TCP-Port muss `Host` oder `X-Forwarded-For` weitergeben.

## 0.10.0

- smartspk heißt jetzt Smart NAS Depot: der Befehl `nasdepot`, das Paket `nasdepot`,
  das Image `ghcr.io/soulinfernode/nasdepot`, das Repository `synology-nas-depot`.
  Siehe [Umbenannt](docs/de/renamed.md).
- Ein Update übernimmt alles: Das Paket ersetzt smartspk und verschiebt dessen
  Datenordner, Konfiguration und Einstellungen der Units; Datenordner und Datenbanken
  bekommen beim ersten Start ihre neuen Namen; Tokens und Schlüssel von vorher bleiben
  gültig; die alten Umgebungsvariablen gelten weiter; `smartspk` bleibt als Verweis.
- Neue Tokens, Schlüssel, Kennzahlen, Sockets und Ressourcen von MCP tragen den neuen
  Namen.

## 0.9.0

- Auf Wunsch auch MariaDB 10.11 bis 12.3 und MySQL 8.4 und 9.7: `kind = "mariadb"` oder
  `"mysql"`. Mit denselben Regeln und Tests wie SQLite und PostgreSQL, verschlüsselt durch
  denselben eigenen Prozess, auch über einen Unix-Socket.
- `move-database` zieht zwischen allen Arten von Datenbanken um.
- Ein Server von MariaDB oder MySQL, der eine Datei, das Passwort im Klartext ohne TLS
  verlangt oder mehr antwortet als gefragt, bekommt nichts.
- Ohne `port` gilt der übliche der jeweiligen Art: 5432 oder 3306.

## 0.8.0

- Auf Wunsch PostgreSQL 15 bis 19 statt der Datei: `[database]`. Über das Netz
  verschlüsselt, durch einen eigenen Prozess, mit denselben Regeln und Tests wie SQLite.
- Pakete werden angeboten, solange die Datenbank nicht erreichbar ist, auch nach einem
  Neustart.
- `move-database` zieht mit allem in eine andere Datenbank um und zurück und vergleicht es.
- Ein Datenordner gehört zu einer Datenbank und wird mit einer anderen Konfiguration nicht
  geöffnet.
- Private Feeds ohne Schlüssel lassen sich in der Datenbank nicht mehr direkt umbenennen.
- Neue Zahl `smartspk_database_up`.

## 0.7.0

- Workflows von GitHub und Forgejo können ohne gespeichertes Geheimnis hochladen:
  `identity`, `[uploads] identities`. Sie dürfen hochladen und sonst nichts.
- Attestierungen von GitHub werden vollständig und ohne Rückfrage bei anderen geprüft und
  lassen sich je Paket fordern: `attest`. Die Datenbank selbst lehnt Veröffentlichungen ohne
  sie ab.
- Beim Übernehmen von Releases von GitHub werden auch Attestierungen übernommen.
- MCP über das Netz, ab Werk aus und nur lesend: `mcp --listen`, `mcp-token`.
- Eine Warnung, wenn die Uhr von der eines anderen Servers abweicht.
- Die Upload-Action braucht keinen Token mehr und kann Attestierungen mitschicken.
- Tokennamen, die mit `identity-` beginnen, sind reserviert.

## 0.6.0

- Seiten für Menschen, je Kanal und privatem Feed: Suche, Einzelheiten zu jedem Paket,
  Versionen, Änderungen, Herkunft. Keine Skripte. `catalog = false` schaltet sie ab.
- Jede Seite eines Pakets sagt, dass die Prüfung kein Virenscanner ist.
- Statistik ohne personenbezogene Daten, ab Werk aus: `[statistics]`, `stats`.
- Metriken für Prometheus auf eigener Adresse, ab Werk aus: `[metrics]`.
- Wie ein Paket hierher kam, wird vermerkt (`origin` in `list`), ohne Namen.
- Tokennamen, die mit `source-` beginnen, sind Quellen vorbehalten.
- Das Beenden wird nicht mehr als Verlust eines Prozesses gemeldet.

## 0.5.1

- Behoben: Nach einem Neustart von smartspk schlug das Installieren aus einem privaten
  Feed fehl, bis DSM die Liste neu holte, weil die Links darin ungültig geworden waren.
- Behoben: Falsche Schlüssel von einer Adresse sperrten auch Geräte mit gutem Schlüssel
  dort aus.
- sha2 0.11.3 statt 0.11.2, die ihre Autoren zurückgezogen haben. Die Fehler darin betreffen
  Prozessoren, für die es hier keine Programme gibt.
- Kanäle, private Feeds und Uploads wurden mit dem Paket-Zentrum von Virtual DSM
  ausprobiert.

## 0.5.0

- Releases aus GitHub, Forgejo und Gitea werden in die Quarantäne übernommen, regelmäßig
  oder per Webhook, ab Werk aus: `source`, `imports`.
- Ein eigener Prozess spricht mit anderen Servern. Er hat keine Dateien und keine
  Datenbank.
- TLS mit rustls ist eingebaut, mit Mozillas Liste der Zertifizierungsstellen.

## 0.4.0

- Kanäle `stable`, `beta` und `canary` unter eigenen Adressen: `--channel`, `move` und
  über HTTP.
- Private Feeds mit einzeln widerrufbaren Schlüsseln, beschränkbar auf Netze und Zeit:
  `feed`. Links zu privaten Paketen sind signiert.
- `main_feed = false` bietet nur private Feeds an.
- `yank --reason`.
- Backups enthalten Kanäle, Gründe und private Feeds. Backups von 0.2 und 0.3 lassen sich
  einspielen; frühere Versionen lehnen die neuen ab.

## 0.3.0

- Uploads über HTTP, ab Werk aus: `POST /api/packages`, auch aus spksrc mit
  `make publish`, und als Action für GitHub.
- Tokens je Paket, mit Rechten, Ablauf und Netzen: `token create`, `list`, `revoke`.
  Ein Token kann nicht hochladen und freigeben.
- Quarantäne: `waiting`, `approve`, `reject`, und dasselbe über HTTP.
- Grenzen für Uploads, Speicherplatz und falsche Tokens.
- Die Datenbank wird beim ersten Start aktualisiert; vorher entsteht eine Kopie.

## 0.2.0

- Ablage: `add`, `list`, `yank`, `unyank`, `audit`, `verify`, `backup`, `restore`.
  Eine Version kann nie ersetzt werden. Freiwillig; ohne `data` wird nichts geschrieben.
- SQLite 3.54.1 ist eingebaut und gehärtet. Das Bauen aus dem Quelltext braucht einen
  C-Compiler.
- Nach einem Neustart werden nur geänderte Pakete geöffnet.
- Getrennte Prozesse: für das Netz, für die Datenbank und für jedes Paket, das geprüft
  wird, jeder mit eigener Sandbox.
- Meldungen zeigen Pfade vollständig.
- `.deb`: Der Dienst läuft als Benutzer `smartspk` statt als Wegwerf-Benutzer und hat
  einen Datenordner. Beim Aktualisieren wird auch der MCP-Dienst neu gestartet.
- Behoben: Unter systemd vor 255 (Debian 12, Ubuntu 22.04) verbot die Unit die
  Aufrufe, mit denen sich smartspk einschließt, sodass nur die Unit selbst schützte.
  Betrifft 0.1.0 und 0.1.1 als Dienst aus dem `.deb`.
- Das `.deb` wird vor dem Veröffentlichen auf vier Distributionen ausprobiert.

## 0.1.1

- Behoben: Das Container-Image startete nicht ohne Konfigurationsdatei. Jetzt
  gelten die sicheren Vorgaben, und Angaben auf der Befehlszeile genügen.
- Das Image wird vor dem Veröffentlichen und bei jeder Änderung ausprobiert.
- README: wie das Image gestartet wird und dass das Prüfen ein neueres `gh` braucht.

## 0.1.0

Erste Version.

- `lint`, `inspect`, `explain` und `preview` für SPK-Pakete.
- `serve` bietet einen Ordner als Paketquelle an, `doctor` erklärt die Einstellungen.
- `mcp`: nur lesender MCP-Server über die Standardein- und -ausgabe oder einen
  Unix-Socket, mit `mcp-connect` für Clients, die nur Programme starten können.
- Unix-Sockets und Socket-Aktivierung von systemd.
- Auf der Platte wird nichts gelesen oder geschrieben, solange sich nichts ändert.
- Bibliothek `spk-format` mit strengem Leser, Gerätefilter, Linter und Testkorpus.
- Sandbox mit Landlock und Systemaufruf-Filter unter Linux.
- FMEA und Bedrohungsmodell, von der CI geprüft.
