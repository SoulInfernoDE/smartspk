# Was getestet ist

[English](../en/testing.md)

Stand von Version 0.1.0. Die Lücken stehen offen da, damit jeder entscheiden
kann, ob es für den eigenen Zweck reicht.

## Automatische Tests

Bei jeder Änderung laufen 93 Tests: Unit-Tests, ein Korpus aus 67 guten und
kaputten Paketen, Property-Tests mit beschädigten und zufälligen Eingaben, Tests
des fertigen Programms über TCP, Unix-Sockets und Socket-Aktivierung und der
MCP-Server über rohe Protokollnachrichten in der aktuellen und der vorigen
Fassung. Der strenge Leser wird mit einer üblichen tar-Bibliothek verglichen.
Vor diesem Release wurden 48 Schutzmaßnahmen einzeln entfernt. Die Tests
bemerkten 43; für vier weitere kamen Tests hinzu, und eine ist eine zweite
Sicherung hinter einer anderen.

## Von Hand ausprobiert

- **Das Paket-Zentrum von Virtual DSM 7.4.1:** Liste, Symbole und Filter nach
  Plattform, ausgeschlossener Plattform und DSM-Version; Beta-Kanal;
  Installieren, Aktualisieren und Installieren einer Beta-Version, über die
  Schnittstellen, die das Paket-Zentrum verwendet. Was dabei über DSM zu erfahren
  war, steht unter [Protokoll](protocol.md).
- **Die systemd-Units** unter Debian 13, aus dem `.deb`: der Dienst mit Port,
  Socket-Aktivierung ganz ohne Netz und MCP über seinen Socket, mit zugelassenen
  und abgewiesenen Benutzern. Dabei fiel ein echter Fehler auf: Mit
  `PrivateUsers=yes` meldet der Kernel alle Fremden als einen Benutzer, und einer
  von ihnen wurde eingelassen.
- **Das statische amd64-Programm:** 5 MB; etwa 5 MB Speicher mit 300 Paketen ohne
  Symbole; eine vorbereitete Antwort dauert 0,15 ms, eine neue 6 ms; die Prüfung
  eines 1 GB großen Pakets braucht 14 MB Speicher.
- **Das Container-Image** eines früheren Stands, nur lesbar, ohne Capabilities, als
  gewöhnlicher Benutzer: Liste, Download, Zustandsprüfung, Beenden, unlesbare
  Konfiguration, MCP ohne Netz.
- Prüfen von fünf echten Paketen, gebaut mit spksrc und mit anderen Werkzeugen.

## Noch nicht getestet

- Das Klicken im Paket-Zentrum; die Tests riefen die Schnittstellen dahinter auf.
- Echte Synology-Geräte, andere DSM-Versionen und das Programm auf arm64. Für
  arm64 lässt es sich bauen.
- Landlock: Die Entwicklungsrechner bieten es nicht. Die CI verlangt es.
- Die Compose-Datei und Reverse-Proxys, auch nginx mit einem Unix-Socket.
- MCP mit tatsächlichen Assistenten; getestet sind nur Protokollnachrichten.
- Die Workflows für CI und Releases vor ihrem ersten Lauf.
