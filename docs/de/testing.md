# Was getestet ist

[English](../en/testing.md)

Stand von Version 0.1.0. Die Lücken stehen offen da, damit jeder entscheiden
kann, ob es für den eigenen Zweck reicht.

## Automatische Tests

Bei jeder Änderung laufen mehr als 80 Tests: Unit-Tests, ein Korpus aus 67 guten
und kaputten Paketen, Property-Tests mit beschädigten und zufälligen Eingaben,
Tests des fertigen Programms über echte Verbindungen und der MCP-Server über
rohe Protokollnachrichten in der aktuellen und der vorigen Fassung. Der strenge
Leser wird mit einer üblichen tar-Bibliothek verglichen. Vor diesem Release
wurden 29 Schutzmaßnahmen einzeln entfernt; die Tests bemerkten 27, für die
beiden anderen kamen Tests hinzu.

## Von Hand ausprobiert

- Das statische amd64-Programm: 4,6 MB; etwa 5 MB Speicher mit 300 Paketen ohne
  Symbole; eine vorbereitete Antwort dauert 0,15 ms, eine neue 6 ms; die Prüfung
  eines 1 GB großen Pakets braucht 14 MB Speicher.
- Das Container-Image, nur lesbar, ohne Capabilities, als gewöhnlicher Benutzer:
  Liste, Download, Zustandsprüfung, Beenden, unlesbare Konfiguration, MCP ohne
  Netz.
- Das `.deb`: installieren, Befehl ausführen und entfernen unter Debian 12.
- Prüfen von fünf echten Paketen, gebaut mit spksrc und mit anderen Werkzeugen.
- Der Systemaufruf-Filter auf amd64.

## Noch nicht getestet

- smartspk mit dem Paket-Zentrum. Das Format der Antwort wurde auf Virtual DSM
  7.4.1 mit einem anderen Server erprobt, der dieselben Felder verwendet.
- Echte Synology-Geräte und das Programm auf arm64. Für arm64 lässt es sich bauen.
- Landlock: Die Entwicklungsrechner bieten es nicht. Die CI verlangt es.
- Die Compose-Datei, die systemd-Unit im Betrieb und Reverse-Proxys.
- MCP mit tatsächlichen Assistenten; getestet sind nur Protokollnachrichten.
- Die Workflows für CI und Releases vor ihrem ersten Lauf.
