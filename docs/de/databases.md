# Datenbanken

[English](../en/databases.md)

Smart NAS Depot bewahrt alles in SQLite auf, in einer Datei im Datenordner. Einzurichten und zu
pflegen ist nichts, und für fast alle ist das die richtige Wahl. Wer ohnehin einen
gepflegten und gesicherten Server mit PostgreSQL, MariaDB oder MySQL hat, kann stattdessen
diesen benutzen. Die Pakete bleiben in jedem Fall im Datenordner.

| Datenbank | Versionen |
|---|---|
| SQLite | eingebaut |
| PostgreSQL | 15 bis 19 |
| MariaDB | 10.11, 11.4, 11.8, 12.3 |
| MySQL | 8.4, 9.7 |

Ältere Versionen bekommen von ihren Herstellern keine Korrekturen mehr und werden
abgelehnt.

## PostgreSQL

```sql
CREATE ROLE nasdepot LOGIN PASSWORD '…';
CREATE DATABASE nasdepot OWNER nasdepot ENCODING 'UTF8' TEMPLATE template0;
```

```toml
data = "/var/lib/nasdepot"

[database]
kind = "postgres"
host = "db.example.com"        # oder der Ordner eines Unix-Sockets, "/var/run/postgresql"
# port = 5432
# name = "nasdepot"
# user = "nasdepot"
password_file = "/etc/nasdepot/database-password"
# ca_file = "/etc/nasdepot/database-ca.pem"
# tls = true                   # auch innerhalb dieses Rechners
```

- **Das Passwort** steht in einer eigenen Datei, die nur der Benutzer von Smart NAS Depot lesen
  kann (`chmod 600`). In der Konfiguration steht es nie.
- **Über das Netz nur mit TLS** und einem Zertifikat, das zum Namen passt, von einer
  üblichen Zertifizierungsstelle oder der in `ca_file`. Ein Server ohne TLS bekommt nichts.
  Ohne TLS kann die Datenbank nur auf diesem Rechner sein, und es entscheidet die gefundene
  Adresse.
- Smart NAS Depot benutzt ein eigenes Schema, `nasdepot`, und legt es selbst an. Jeder Datenordner
  braucht eine eigene Datenbank.
- Auch Befehle brauchen die Konfiguration: `nasdepot list --config …` oder
  `NASDEPOT_CONFIG`.

## MariaDB und MySQL

```sql
CREATE DATABASE nasdepot;
CREATE USER 'nasdepot'@'%' IDENTIFIED BY '…';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX, ALTER, REFERENCES, TRIGGER
    ON nasdepot.* TO 'nasdepot'@'%';
```

```toml
data = "/var/lib/nasdepot"

[database]
kind = "mariadb"               # oder "mysql"
host = "db.example.com"        # oder der Unix-Socket selbst, "/run/mysqld/mysqld.sock"
# port = 3306
# name = "nasdepot"
# user = "nasdepot"
password_file = "/etc/nasdepot/database-password"
# ca_file = "/etc/nasdepot/database-ca.pem"
# tls = true                   # auch innerhalb dieses Rechners
```

- **Passwort, TLS und die Konfiguration** funktionieren wie bei PostgreSQL.
- **Die Datenbank gehört Smart NAS Depot allein.** Eine, in der Tabellen anderer stehen, bleibt
  unangetastet, weil diese Server innerhalb einer Datenbank keine Schemas kennen.
- **Kein Recht, Tabellen zu entfernen.** Eine Tabelle, die auf einmal geleert wird
  (`TRUNCATE`), geht an den Regeln der Tabellen vorbei, und leeren darf sie nur, wer sie
  entfernen darf. Smart NAS Depot braucht beides nicht, also kann das Konto oben beides nicht.
- **Binärlog.** MySQL führt eines von Haus aus, und dann dürfen nur Konten mit allen Rechten
  die Regeln der Tabellen anlegen, außer der Server erlaubt es:
  `SET PERSIST log_bin_trust_function_creators = ON;`. Bei MariaDB gilt dasselbe, wenn das
  Binärlog an ist (`log_bin_trust_function_creators = 1` in ihrer Konfiguration).
- **Anmelden** mit `caching_sha2_password` (dem üblichen von MySQL),
  `mysql_native_password` (dem üblichen von MariaDB) oder `sha256_password`. Meldet sich ein
  Konto von MySQL zum ersten Mal ohne TLS innerhalb dieses Rechners an, wird das Passwort
  für den Schlüssel des Servers verschlüsselt. Ein Passwort im Klartext geht nur über TLS
  oder einen Unix-Socket. `ed25519` und `parsec` von MariaDB werden nicht unterstützt.
- **Text wird als Bytes aufbewahrt.** Zeichensatz und Sortierung der Datenbank zählen
  nicht. Namen von Paketen, Versionen, Feeds und Tokens können bis zu 255 Bytes lang sein.
- **Änderungen an den Tabellen** lassen sich auf diesen Servern nicht rückgängig machen. Wird
  ein Update von Smart NAS Depot unterbrochen, während es sie ändert, vollendet es sie beim
  nächsten Start.

## Ein Ordner gehört zu einer Datenbank

Der Datenordner vermerkt in `nasdepot.database`, zu welcher Datenbank er gehört. Mit einer
anderen Konfiguration wird nichts geöffnet und nichts begonnen: Sonst fände Smart NAS Depot eine
leere Datenbank, böte nichts an und nähme Versionen an, die es schon gibt. Dasselbe wird bei
jeder neuen Verbindung geprüft, falls hinter dem Namen inzwischen ein anderer Server steht.

## Wenn sie nicht erreichbar ist

Was angeboten wird, steht mit einer Prüfsumme in `nasdepot.catalog` und wird nur
geschrieben, wenn sich etwas geändert hat. Solange die Datenbank nicht erreichbar ist, bietet
Smart NAS Depot an, was zuletzt bekannt war, auch nach einem Neustart: öffentliche Pakete allen,
private denen, die einen Schlüssel haben. Uploads und Freigaben werden mit 503 beantwortet,
und Downloadzahlen warten. Sobald die Datenbank wieder da ist, geht alles von selbst weiter,
innerhalb einer halben Minute.

Was geändert wurde, während Smart NAS Depot nicht lief, und beim Start ist die Datenbank weg, zum
Beispiel ein widerrufener Schlüssel, wirkt erst, wenn sie wieder da ist.

## Dieselben Regeln

Alle Datenbanken bestehen dieselben Tests. Veröffentlichungen, Protokoll, Tokens, Schlüssel,
Quellen, Identitäten und Attestierungen lassen sich nachträglich nicht ändern, auch nicht
von jemandem, der mit den Rechten von Smart NAS Depot direkt mit der Datenbank spricht. Änderungen
geschehen nacheinander. Text wird Byte für Byte verglichen, welche Sprache der Server auch
bevorzugt. Wem der Server gehört, der kann alles ändern; ein anderswo aufbewahrtes Backup
verrät das.

## Umziehen

```sh
systemctl stop nasdepot
nasdepot backup /mnt/backup
nasdepot move-database --config alt.toml --to neu.toml
```

Der Befehl zieht alles um, in beide Richtungen und auch zwischen Servern, gleicher oder
anderer Art: Veröffentlichungen,
Protokoll, Tokens, Schlüssel, Feeds, Quellen, Identitäten, Attestierungen, Wartendes und
Zahlen. Er vergleicht vollständig, ob alles angekommen ist, und erst dann gehört der Ordner
zur neuen Datenbank. Geht vorher etwas schief, hat sich nichts geändert. Er läuft nicht,
solange jemand den Ordner benutzt, und nur in eine leere Datenbank.

Die alte bleibt: die Datei als `nasdepot.db.moved-…` oder die Tabellen auf dem Server. Sie
enthält Hashes von Tokens und Schlüsseln und kann gelöscht werden, sobald sie nicht mehr
gebraucht wird.

## Backups

`nasdepot backup` funktioniert gleich und ist von der Datenbank unabhängig. Es enthält
Veröffentlichungen, private Feeds und das Protokoll, siehe [Ablage](storage.md). Für alles
Übrige ist auch die Datenbank zu sichern.

## Wer sich verbindet

Ein eigener Prozess hat das Netz und sonst nichts. Er reicht jede Verbindung an den Keeper
weiter, der weiterhin kein Netz hat, und kann weder Pakete noch Datenbank lesen. Um TLS
kümmert er sich. Der Serverprozess, der Geräten antwortet, sieht die Datenbank nie.
