# Was getestet ist

[English](../en/testing.md)

Stand von Version 0.10.1. Die Lücken stehen offen da, damit jeder entscheiden
kann, ob es für den eigenen Zweck reicht.

## Automatische Tests

Bei jeder Änderung laufen mehr als 340 Tests, auf amd64 und arm64, Landlock und
Systemaufruf-Filter sind dabei Pflicht: Unit-Tests, ein Korpus aus 67 guten und
kaputten Paketen, Property-Tests mit beschädigten und zufälligen Eingaben, Tests
des fertigen Programms über TCP, Unix-Sockets und Socket-Aktivierung und der
MCP-Server über rohe Protokollnachrichten in der aktuellen und der vorigen
Fassung. Der strenge Leser wird mit einer üblichen tar-Bibliothek verglichen.
Für 0.1 wurden 58 Schutzmaßnahmen einzeln entfernt, für 0.2 weitere 74. Von diesen
bemerkten die Tests zunächst 51; für 17 weitere kamen Tests hinzu. Bei den übrigen
sechs greift eine andere Maßnahme dahinter, oder es bräuchte eine defekte Platte.

Die Ablage wird auf die harte Art geprüft: Prozesse werden beim Schreiben beendet,
jede Seite der Datenbank und jedes Byte einer Backup-Datei beschädigt, der
Zeitstempel eines veränderten Pakets zurückgesetzt, und der Prozess, der Pakete
prüft, hängt, scheitert und lügt.

Uploads werden mit falschen, abgelaufenen, widerrufenen und fremden Tokens ausprobiert,
in vielen und wenigen Stücken, an mehreren Stellen und durch Beenden des Servers
unterbrochen, mit voller Platte, mit Dateien, die sich beim Warten ändern, und mit
Nachrichten, die ein übernommener Server schicken könnte. Dasselbe geschieht mit dem
`.deb` auf vier Distributionen und mit dem Image.

Private Feeds werden so ausprobiert, wie es jemand täte, der mehr sehen will: ohne
Schlüssel, mit fremden, widerrufenen und abgelaufenen, aus anderen Netzen, mit gekürzten,
veränderten oder für ein anderes Paket gemachten Links, über Symbole, die Seite für
Browser, den Ordner, gemerkte Antworten, Backups und Logs.

Das Übernehmen von Releases wird gegen einen eigenen Server ausprobiert, der sich gut,
schlecht und wie ein Angreifer verhält: falsche Zertifikate, Weiterleitungen in andere
Netze und zu anderen Servern, endlose, kaputte und falsche Antworten, gefälschte Webhooks,
Dateien, die sich ändern.

Seiten werden mit Paketen voller Markup ausprobiert, jedem Link auf jeder Seite wird
gefolgt, auch hinter einem Pfad eines Proxys, und private Pakete werden auf allen gesucht.
Statistik und Metriken werden nach allem durchsucht, was sie nicht enthalten dürfen.

Aussagen einer CI werden auf jede dafür bekannte Art gefälscht, und jede einzelne Angabe
einer Identität wird verändert. Eine echte Attestierung wird mit jedem einzelnen
veränderten Zeichen ihres Protokolleintrags und Checkpoints geprüft und mit fehlenden
Teilen. MCP über das Netz fragen Fremde, mit fremden Tokens, unter fremden Namen und von
Webseiten aus.

SQLite, PostgreSQL, MariaDB und MySQL bestehen dieselben Tests, auch gegen jemanden, der
direkt mit der Datenbank spricht. PostgreSQL wird in den Versionen 15 bis 19 ausprobiert,
MariaDB in 10.11, 11.4, 11.8 und 12.3, MySQL in 8.4 und 9.7: mit mehreren gleichzeitig,
verlorenen Verbindungen, Neustarts, Verbindungen, die verstummen, Datenbanken unter falschem
Namen, Sprachen und Zeichensätzen, die anders vergleichen, Konten, die sich zum ersten Mal
anmelden, und jemandem dazwischen, der mitlesen will. Ältere Versionen werden abgelehnt. Ein
Server, der eine Datei verlangt, mehr schickt als gefragt oder ein Passwort im Klartext ohne
TLS will, bekommt nichts. Der Umzug wird an vielen Stellen unterbrochen und führt von jeder
Art von Server zu jeder anderen.

## Von Hand ausprobiert

- **Die Seiten** in Firefox und in Chromium, breit und schmal, hell und dunkel, in beiden
  Sprachen. Dabei fiel auf, dass lange Beschreibungen abgeschnitten wurden.
- **Echte Server nach Releases fragen:** GitHub und Codeberg (Forgejo), und ein Server mit
  abgelaufenem Zertifikat, der abgelehnt wurde. Von GitHub wurde mit dem
  Programm von Release 0.5.0 ein freies Paket übernommen: Es ist identisch mit dem, was ein
  Browser bekommt, wartet auf die Freigabe und wird nicht noch einmal geholt.
- **Das Paket-Zentrum von Virtual DSM 7.4.1:** Liste, Symbole und Filter nach
  Plattform, ausgeschlossener Plattform und DSM-Version; Beta-Kanal;
  Installieren, Aktualisieren und Installieren einer Beta-Version, über die
  Schnittstellen, die das Paket-Zentrum verwendet. Was dabei über DSM zu erfahren
  war, steht unter [Protokoll](protocol.md).
- **Kanäle, private Feeds und Uploads mit dem Paket-Zentrum von Virtual DSM 7.4.1,** mit
  0.5.0 und 0.5.1: Listen, Installieren und Aktualisieren über jede Art von Adresse, Wechsel
  des Kanals, ein Upload vor und nach der Freigabe, Zurückziehen, Widerruf eines Schlüssels,
  ein Schlüssel für ein anderes Netz, abgeschalteter allgemeiner Feed. Dabei fielen zwei
  Fehler auf, beide in 0.5.1 behoben: Links wurden mit einem Neustart ungültig, obwohl DSM
  Listen aufbewahrt, und falsche Schlüssel sperrten auch Geräte mit gutem Schlüssel hinter
  derselben Adresse aus.
- **Betaversionen und Links mit dem Paket-Zentrum von Virtual DSM 7.4.1,** mit 0.10.0
  und 0.10.1, der Server auf einem anderen Rechner und `public_url` auf einen Namen, der
  nicht auflöst. Mit 0.10.0 legte DSM die Betaversion unter `beta_packages` ab, wo der
  Code des Paket-Zentrums nicht nach Updates fremder Quellen sucht, und der Download über
  den Link auf diesen Namen scheiterte. Mit 0.10.1 stand der Eintrag unter `packages`,
  der Link führte zu der Adresse, die DSM gefragt hatte, und das Update von 1.0-1 auf die
  Betaversion 1.1-2 ging durch. Die früheren Tests hatten Betaversionen über die
  Schnittstellen installiert und nicht über die Oberfläche; deshalb fiel es nicht auf.
- **Die systemd-Units** unter Debian 13, aus dem `.deb`: der Dienst mit Port,
  Socket-Aktivierung ganz ohne Netz und MCP über seinen Socket, mit zugelassenen
  und abgewiesenen Benutzern. Dabei fiel ein echter Fehler auf: Mit
  `PrivateUsers=yes` meldet der Kernel alle Fremden als einen Benutzer, und einer
  von ihnen wurde eingelassen.
- **Das statische amd64-Programm:** 7,6 MB, ab 0.5 mit TLS 9,8 MB. Mit 300 Paketen zu 1 MB, ohne Symbole,
  braucht der Server 6 MB Speicher und der Keeper weitere 6 MB. Der erste Start
  dauert 4 s (0.1.1: 1,4 bis 2,6 s), weil jedes Paket einen eigenen Prozess bekommt;
  ein Neustart mit Datenordner dauert 0,4 s.
- **Landlock:** Alle Tests von Programm, Ablage und Sandbox liefen auch in einer
  virtuellen Maschine, deren Kernel es durchsetzt.
- **Das `.deb`** unter systemd auf Debian 12 und 13, Ubuntu 22.04 und 24.04, neu
  installiert und als Aktualisierung eines laufenden 0.1.1, bei jeder Änderung und vor
  jedem Release: Benutzer und Datenordner, Hinzufügen, Abweisen Fremder, MCP,
  Neustarten, Beenden, Entfernen und ob beide Schichten der Sandbox aktiv sind. Dabei
  fielen drei Fehler auf, alle behoben: Unter systemd vor 255 schaltete die Unit die
  Sandbox ab, MCP lief nach einer Aktualisierung in der alten Version weiter, und das
  Beenden wartete nicht auf den zweiten Prozess. Ein Test fand, dass dieser die von
  systemd übergebenen Sockets erbte. `sudo -u` ließ sich in den Containern nicht
  ausprobieren.
- **Das Container-Image** wird auch bei jeder Änderung und vor jedem Release
  ausprobiert: nur lesbar, ohne Capabilities, als gewöhnlicher Benutzer, mit und
  ohne Konfiguration und Datenordner. Ein 1 GB großes Paket wird innerhalb von 128 MB
  Speicher geprüft und abgelegt. 0.1.0 erschien ohne das und startete nicht ohne eine.
- **Ein großer Upload:** 1 GB dauert über Loopback 5,5 s; der Server braucht danach
  11 MB Speicher und der Keeper 9 MB.
- **Die Dateien von Release 0.1.0:** Prüfsummen und Attestierungen sind gültig, und
  eine veränderte Datei fällt auf.
- **Plattenzugriffe:** Im Leerlauf und während Listen abgefragt werden, meldet der
  Kernel keinen Zugriff auf den Ordner und kein gelesenes oder geschriebenes Byte.
  Eine Zustandsprüfung im Container ließ Docker jedes Mal 4 KB schreiben, deshalb
  enthält das Image keine.
- Prüfen von fünf echten Paketen, gebaut mit spksrc und mit anderen Werkzeugen.

## Noch nicht getestet

- Das Klicken im Paket-Zentrum; die Tests riefen die Schnittstellen dahinter auf.
- Pakete von einem echten Forgejo oder Gitea übernehmen, Webhooks eines echten Servers.
- Uploads mit einem echten spksrc-Bau; was es schickt, wurde nach dem Quelltext
  nachgebildet.
- Stromausfälle und defekte Platten; nur beendete Prozesse und beschädigte Dateien.
- Echte Synology-Geräte und andere DSM-Versionen; arm64 über die automatischen
  Tests hinaus.
- Die Compose-Datei und Reverse-Proxys, auch nginx mit einem Unix-Socket.
- MCP mit echten Assistenten, auch über das Netz; getestet wurden nur Protokollnachrichten.
- Ein Upload durch einen echten Workflow von GitHub oder Forgejo ohne Geheimnis und eine
  echte Attestierung eines Pakets. Ausprobiert wurden die vom Dienst geholten Schlüssel von
  github.com, eine echte Attestierung eines Releases von Smart NAS Depot und ein eigener Server,
  der Aussagen signiert.
- Das Image für arm64 über das Programm darin hinaus.
