# spk-format

[English](README.md)

Strenger Leser, Gerätefilter und Linter für Synology-SPK-Pakete. Teil von
[Smart NAS Depot](https://github.com/SoulInfernoDE/synology-nas-depot), auch einzeln nutzbar.

- Liest ein SPK, ohne es zu entpacken, mit begrenztem Speicher und ohne `unsafe`.
- Meldet alles, was zwei Programme verschieden lesen könnten: eine zweite
  `INFO`, doppelte Schlüssel, Daten hinter dem Archivende, PAX-Tricks und mehr.
- Entscheidet, ob ein Paket auf dem Gerät hinter einer Anfrage des Paket-Zentrums läuft.
- Prüft die Regeln aus Synologys Entwicklerhandbuch für DSM 7.
- `corpus/` enthält Testfälle in einem neutralen Format, an denen sich auch
  andere Leser prüfen lassen.

Keine Verbindung zu Synology Inc. Lizenz nach Wahl MIT oder Apache-2.0.
