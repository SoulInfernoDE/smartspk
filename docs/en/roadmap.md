# Roadmap

[Deutsch](../de/roadmap.md)

Small steps, each useful and published. `0.x.0` brings one topic, `0.x.y` only
corrections. If more steps are needed, 0.10 and 0.11 follow. Before 1.0,
interfaces may change between minor versions, with a note in the changelog.

| Version | Topic |
|---|---|
| 0.1 | Linter, preview, package source from a folder, MCP, FMEA |
| 0.2 | SQLite, index across restarts, immutable storage, separate checking process, audit, backup |
| 0.3 | Uploads, tokens, approval, `make publish` from spksrc |
| 0.4 | Channels, withdrawal, private feeds |
| 0.5 | Taking over releases from GitHub, Forgejo and Gitea |
| 0.6 | Web catalog, statistics without personal data, metrics |
| 0.7 | CI without stored secrets (OIDC), provenance, MCP over the network |
| 0.8 | PostgreSQL; moving between databases |
| 0.9 | MariaDB, MySQL |
| **0.10** | New name: Smart NAS Depot |
| 0.11 | Real devices, arm64, review by others, frozen interfaces |
| 1.0.0-rc | Corrections only, at least four weeks |
| **1.0.0** | Stable |

1.0 needs: no row of the FMEA with high priority, no open security problem, all
databases pass the same tests, updates from every 0.x tried, tests on real
x86_64 and arm64 devices.
