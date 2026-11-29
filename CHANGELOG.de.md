# Änderungen

[English](CHANGELOG.md)

Jede Minor-Version vor 1.0 bringt ein Thema und darf Schnittstellen ändern;
Patch-Versionen bringen nur Korrekturen.

## Unveröffentlicht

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
