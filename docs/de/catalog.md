# Seiten, Statistik und Metriken

[English](../en/catalog.md)

## Seiten für Menschen

Wer die Adresse der Paketquelle im Browser öffnet, sieht, was es gibt: Namen,
Beschreibungen, Symbole, Versionen, was sie brauchen, Änderungen, Prüfsummen und wie sie
hierher kamen, auf Deutsch oder Englisch. Jeder Kanal und jeder private Feed hat eigene
Seiten.

Die Seiten erzeugt der Server, sie enthalten keine Skripte und laden nichts von anderswo.
Alles aus einem Paket wird als Text gezeigt. Von der Herkunft wird nur die Art gezeigt
(hochgeladen, übernommen, vom Betreiber hinzugefügt, Datei im Ordner), nie der Name eines
Tokens oder die Adresse eines Servers. Die Seiten abschalten:

```toml
catalog = false
```

## Was die Prüfung nicht ist

smartspk prüft die Form eines Pakets, nicht, was es tut. **Es ist kein Virenscanner.** Auch
ein Paket ohne Befunde kann Schaden anrichten, und jede Seite eines Pakets sagt das. Wer
Pakete vor der Freigabe scannen lassen will, lässt den Scanner seiner Wahl die wartenden
Dateien ansehen:

```sh
smartspk waiting --format json
clamscan /var/lib/smartspk/waiting/*.spk
```

## Statistik

Ab Werk aus. Eingeschaltet zählt smartspk bis zum Ende ausgelieferte Pakete, je Tag, Paket,
Version, Plattform, DSM-Version und danach, ob sie installiert oder aktualisiert wurden:

```toml
[statistics]
enabled = true
# publish = false        # Zahlen im Paket-Zentrum und auf den Seiten zeigen
# write_minutes = 360    # so lange sammeln, bevor geschrieben wird
# keep_days = 400
```

```sh
smartspk stats
smartspk stats --package demo --days 30 --format json
```

- **Keine personenbezogenen Daten:** keine Adressen, keine Schlüssel, keine Modelle, keine
  Build-Nummern. Unbekannte Plattformen und seltsame Versionen zählen als `other`. In einem
  privaten Feed mit einem einzigen Gerät sagen Zahlen etwas über dieses Gerät; dort bitte
  nicht veröffentlichen.
- **Schonend für Festplatten:** Zahlen werden im Speicher gesammelt und höchstens alle
  `write_minutes` geschrieben, und wenn smartspk beendet wird. Ohne Downloads wird nichts
  geschrieben. Wird es abgeschossen, geht das Gesammelte verloren.
- Sie brauchen einen Datenordner und gehören nicht zum Backup.

## Metriken

Aus, solange sie keine Adresse haben. Sie stehen im Textformat von Prometheus unter
`/metrics`:

```toml
[metrics]
listen = "127.0.0.1:9100"
# allow_from = ["192.0.2.0/24"]
```

Fragen dürfen nur dieser Rechner und die genannten Netze; es zählt die Verbindung, nicht,
was ein Header sagt. Reicht ein Proxy auf diesem Rechner Anfragen an diese Adresse weiter,
gelten sie als von diesem Rechner. Ein Unix-Socket funktioniert ebenfalls. Metriken stehen
nur im Speicher. Sie nennen weder Pakete noch Clients.

| Name | Bedeutung |
|---|---|
| `smartspk_requests_total` | Anfragen nach Zweck (`kind`) und Ergebnis (`result`) |
| `smartspk_downloads_total` | Bis zum Ende ausgelieferte Pakete |
| `smartspk_sent_bytes_total` | Gesendete Bytes von Paketen |
| `smartspk_wrong_secrets_total` | Falsche Tokens, Schlüssel und Signaturen |
| `smartspk_packages_offered`, `smartspk_packages_refused` | Pakete und abgelehnte Dateien |
| `smartspk_refreshes_total`, `smartspk_failed_refreshes_total` | Wie oft Pakete gelesen wurden |
| `smartspk_ready`, `smartspk_keeper_up` | 1, wenn alles läuft |
| `smartspk_database_up` | 1, wenn die Datenbank erreichbar ist |
| `smartspk_uptime_seconds`, `smartspk_info` | Seit wann und welche Version |
