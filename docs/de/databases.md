# Datenbanken

[English](../en/databases.md)

smartspk bewahrt alles in SQLite auf, in einer Datei im Datenordner. Einzurichten und zu
pflegen ist nichts, und für fast alle ist das die richtige Wahl. Wer ohnehin einen
gepflegten und gesicherten PostgreSQL-Server hat, kann stattdessen diesen benutzen. Die
Pakete bleiben in beiden Fällen im Datenordner.

| Datenbank | Versionen |
|---|---|
| SQLite | eingebaut |
| PostgreSQL | 15 bis 19 |

## PostgreSQL

```sql
CREATE ROLE smartspk LOGIN PASSWORD '…';
CREATE DATABASE smartspk OWNER smartspk ENCODING 'UTF8' TEMPLATE template0;
```

```toml
data = "/var/lib/smartspk"

[database]
kind = "postgres"
host = "db.example.com"        # oder der Ordner eines Unix-Sockets, "/var/run/postgresql"
# port = 5432
# name = "smartspk"
# user = "smartspk"
password_file = "/etc/smartspk/database-password"
# ca_file = "/etc/smartspk/database-ca.pem"
# tls = true                   # auch innerhalb dieses Rechners
```

- **Das Passwort** steht in einer eigenen Datei, die nur der Benutzer von smartspk lesen
  kann (`chmod 600`). In der Konfiguration steht es nie.
- **Über das Netz nur mit TLS** und einem Zertifikat, das zum Namen passt, von einer
  üblichen Zertifizierungsstelle oder der in `ca_file`. Ein Server ohne TLS bekommt nichts.
  Ohne TLS kann die Datenbank nur auf diesem Rechner sein, und es entscheidet die gefundene
  Adresse.
- smartspk benutzt ein eigenes Schema, `smartspk`, und legt es selbst an. Jeder Datenordner
  braucht eine eigene Datenbank.
- Auch Befehle brauchen die Konfiguration: `smartspk list --config …` oder
  `SMARTSPK_CONFIG`.

## Ein Ordner gehört zu einer Datenbank

Der Datenordner vermerkt in `smartspk.database`, zu welcher Datenbank er gehört. Mit einer
anderen Konfiguration wird nichts geöffnet und nichts begonnen: Sonst fände smartspk eine
leere Datenbank, böte nichts an und nähme Versionen an, die es schon gibt. Dasselbe wird bei
jeder neuen Verbindung geprüft, falls hinter dem Namen inzwischen ein anderer Server steht.

## Wenn sie nicht erreichbar ist

Was angeboten wird, steht mit einer Prüfsumme in `smartspk.catalog` und wird nur
geschrieben, wenn sich etwas geändert hat. Solange die Datenbank nicht erreichbar ist, bietet
smartspk an, was zuletzt bekannt war, auch nach einem Neustart: öffentliche Pakete allen,
private denen, die einen Schlüssel haben. Uploads und Freigaben werden mit 503 beantwortet,
und Downloadzahlen warten. Sobald die Datenbank wieder da ist, geht alles von selbst weiter,
innerhalb einer halben Minute.

Was geändert wurde, während smartspk nicht lief, und beim Start ist die Datenbank weg, zum
Beispiel ein widerrufener Schlüssel, wirkt erst, wenn sie wieder da ist.

## Dieselben Regeln

Beide Datenbanken bestehen dieselben Tests. Veröffentlichungen, Protokoll, Tokens, Schlüssel,
Quellen, Identitäten und Attestierungen lassen sich nachträglich nicht ändern, auch nicht
von jemandem, der mit den Rechten von smartspk direkt mit der Datenbank spricht. Änderungen
geschehen nacheinander. Text wird Byte für Byte verglichen, welche Sprache der Server auch
bevorzugt. Wem der Server gehört, der kann alles ändern; ein anderswo aufbewahrtes Backup
verrät das.

## Umziehen

```sh
systemctl stop smartspk
smartspk backup /mnt/backup
smartspk move-database --config alt.toml --to neu.toml
```

Der Befehl zieht alles um, in beide Richtungen und auch zwischen Servern: Veröffentlichungen,
Protokoll, Tokens, Schlüssel, Feeds, Quellen, Identitäten, Attestierungen, Wartendes und
Zahlen. Er vergleicht vollständig, ob alles angekommen ist, und erst dann gehört der Ordner
zur neuen Datenbank. Geht vorher etwas schief, hat sich nichts geändert. Er läuft nicht,
solange jemand den Ordner benutzt, und nur in eine leere Datenbank.

Die alte bleibt: die Datei als `smartspk.db.moved-…` oder das Schema auf dem Server. Sie
enthält Hashes von Tokens und Schlüsseln und kann gelöscht werden, sobald sie nicht mehr
gebraucht wird.

## Backups

`smartspk backup` funktioniert gleich und ist von der Datenbank unabhängig. Es enthält
Veröffentlichungen, private Feeds und das Protokoll, siehe [Ablage](storage.md). Für alles
Übrige ist auch die Datenbank zu sichern.

## Wer sich verbindet

Ein eigener Prozess hat das Netz und sonst nichts. Er reicht jede Verbindung an den Keeper
weiter, der weiterhin kein Netz hat, und kann weder Pakete noch Datenbank lesen. Um TLS
kümmert er sich. Der Serverprozess, der Geräten antwortet, sieht die Datenbank nie.
