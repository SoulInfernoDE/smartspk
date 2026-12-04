# Fahrplan

[English](../en/roadmap.md)

Kleine Schritte, jeder nützlich und veröffentlicht. `0.x.0` bringt ein Thema,
`0.x.y` nur Korrekturen. Sind mehr Schritte nötig, folgen 0.10 und 0.11. Vor 1.0
dürfen sich Schnittstellen zwischen Minor-Versionen ändern, mit Hinweis in den
Änderungen.

| Version | Thema |
|---|---|
| 0.1 | Linter, Vorschau, Paketquelle aus einem Ordner, MCP, FMEA |
| 0.2 | SQLite, Index über Neustarts hinweg, unveränderliche Ablage, eigener Prüfprozess, Audit, Backup |
| 0.3 | Uploads, Tokens, Freigabe, `make publish` aus spksrc |
| 0.4 | Kanäle, Rücknahme, private Feeds |
| 0.5 | Übernahme von Releases aus GitHub, Forgejo und Gitea |
| 0.6 | Web-Katalog, Statistik ohne personenbezogene Daten, Metriken |
| 0.7 | CI ohne gespeicherte Geheimnisse (OIDC), Herkunft, MCP über das Netz |
| 0.8 | PostgreSQL; Umzug zwischen Datenbanken |
| 0.9 | MariaDB, MySQL |
| **0.10** | Neuer Name: Smart NAS Depot |
| 0.11 | Echte Geräte, arm64, Durchsicht durch andere, eingefrorene Schnittstellen |
| 1.0.0-rc | Nur Korrekturen, mindestens vier Wochen |
| **1.0.0** | Stabil |

1.0 verlangt: keine Zeile der FMEA mit hoher Priorität, kein offenes
Sicherheitsproblem, alle Datenbanken bestehen dieselben Tests, Aktualisierung
von jeder 0.x erprobt, Tests auf echten x86_64- und arm64-Geräten.
