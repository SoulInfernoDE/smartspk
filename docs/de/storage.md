# Ablage

[English](../en/storage.md)

Mit einem Datenordner bewahrt Smart NAS Depot Pakete dauerhaft auf und weiß nach einem
Neustart noch, was es schon gelesen hat. Ohne ihn schreibt es überhaupt nichts.

```sh
nasdepot serve ./pakete --data /var/lib/nasdepot
```

`--data`, die Variable `NASDEPOT_DATA` und `data` in der Konfiguration bedeuten
dasselbe. Das `.deb` setzt die Variable für den Dienst. Der Ordner muss dem
Benutzer gehören, unter dem Smart NAS Depot läuft, und niemandem sonst (`chmod 700`), auf
einer lokalen Platte liegen und darf nicht im Paketordner liegen. Alles andere
verweigert Smart NAS Depot.

## Befehle

| Befehl | Was er tut |
|---|---|
| `nasdepot add DATEI…` | Prüft Pakete und übernimmt eine Kopie |
| `nasdepot list` | Zeigt, was abgelegt ist |
| `nasdepot yank PAKET VERSION` | Zieht eine Version zurück; `unyank` hebt das auf |
| `nasdepot waiting` | Zeigt Uploads; `approve` und `reject` entscheiden, siehe [Uploads](uploads.md) |
| `nasdepot move` | Verschiebt eine Version in einen anderen Kanal, siehe [Kanäle](feeds.md) |
| `nasdepot feed` | Verwaltet private Feeds und ihre Schlüssel |
| `nasdepot source` | Verwaltet andere Server, deren Releases übernommen werden, siehe [Quellen](sources.md) |
| `nasdepot stats` | Zeigt, wie oft Pakete heruntergeladen wurden, siehe [Statistik](catalog.md) |
| `nasdepot move-database` | Zieht mit allem in eine andere Datenbank um, siehe [Datenbanken](databases.md) |
| `nasdepot identity` | Verwaltet vertraute Workflows, siehe [Workflows](identities.md) |
| `nasdepot attest` | Verwaltet Attestierungen, siehe [Workflows](identities.md) |
| `nasdepot token` | Verwaltet Tokens für Uploads |
| `nasdepot audit` | Zeigt, wer wann was getan hat |
| `nasdepot verify` | Untersucht die Datenbank und liest jedes abgelegte Paket |
| `nasdepot backup ORDNER` | Schreibt ein Backup und liest es zurück |
| `nasdepot restore ORDNER` | Spielt das neueste Backup in einen leeren Datenordner ein |

`list` und `audit` können auch JSON (`--format json`). Die Befehle als Besitzer
des Datenordners ausführen:

```sh
runuser -u nasdepot -- nasdepot add --data /var/lib/nasdepot /srv/spk/demo.spk
docker exec nasdepot /nasdepot add /packages/demo.spk
```

Ein laufender Server bemerkt Änderungen von selbst.

## Was zugesagt ist

- **Eine Version wird nie ersetzt.** Paket, Version und Architektur gibt es einmal.
  Wer etwas berichtigen will, braucht eine neue Version. Eine zurückgezogene
  Version wird nicht mehr angeboten, ist aber auch nicht wieder frei und kommt
  nicht über den Ordner zurück.
- **Ganz oder gar nicht.** Ein Paket wird vollständig und bis auf die Platte
  geschrieben, bevor es seinen Namen und seinen Eintrag erhält. In jedem Moment
  unterbrochen, ist es ganz da oder gar nicht.
- **Die Ablage geht vor.** Hat eine Datei im Ordner dieselbe Version wie ein
  abgelegtes Paket, wird die Datei nicht angeboten.
- **Jede Handlung wird protokolliert.** Jeder Eintrag enthält die Prüfsumme des
  vorigen, ein veränderter oder fehlender fällt also auf. Wer die Datenbank
  schreiben kann, könnte alle neu berechnen; ein anderswo aufbewahrtes Backup
  verrät das.

## Datenbank

SQLite ist eingebaut und braucht keine Einrichtung. Smart NAS Depot verweigert Fassungen
von SQLite mit einem bekannten Fehler, der Dateien beschädigen kann, und untersucht
die Datenbank bei jedem Start. Sie ist gehärtet: strenge Tabellen, Defensivmodus,
kein ladbarer Code. Andere Datenbanken folgen in 0.8; ein Backup gehört zu keiner
Datenbank und kann dorthin umziehen.

Eine Datenbank einer älteren Version wird beim Start auf den neuen Stand gebracht.
Davor entsteht daneben eine geprüfte Kopie (`nasdepot.db.before-N`). Eine Datenbank
einer neueren Version oder eines anderen Programms wird nicht angetastet.

Ohne Änderung wird nichts geschrieben. Es gibt kein Write-Ahead-Log, deshalb lassen
auch Starten und Beenden die Platte in Ruhe. Was Geräte abfragen, kommt aus dem
Arbeitsspeicher.

## Backup

```sh
runuser -u nasdepot -- nasdepot backup --data /var/lib/nasdepot /backup/nasdepot
```

Jeder Lauf schreibt eine Datei mit Veröffentlichungen und Protokoll sowie die
Pakete, die noch nicht im Backup-Ordner liegen. Beides wird von der Platte
zurückgelesen, bevor der Befehl Erfolg meldet. `--full` liest auch die Pakete
erneut, die schon da waren. Ist ein abgelegtes Paket beschädigt, gibt es kein
Backup, sondern einen Fehler.

Das Einspielen üben, bevor es nötig wird:

```sh
nasdepot restore /backup/nasdepot --data ./probe
nasdepot verify --data ./probe
nasdepot list --data ./probe
```

Tokens, Schlüssel privater Feeds, Quellen, Identitäten, Attestierungen, Statistik und was noch niemand freigegeben hat,
gehören nicht zum Backup.

Jedes Paket wird beim Einspielen erneut geprüft. Eine einzelne Backup-Datei statt
des Ordners stellt einen älteren Stand her.

## Prozesse

| Prozess | Darf | Darf nicht |
|---|---|---|
| Server | mit dem Netz sprechen, freigegebene Pakete lesen | schreiben, Programme starten, Datenbank oder Quarantäne lesen |
| Keeper | im Datenordner schreiben, Pakete im Ordner lesen, Tokens prüfen | das Netz benutzen, alles andere |
| Holen, nur mit `imports` | Verbindungen öffnen, Namen nachschlagen | schreiben, Pakete oder Datenbank lesen, Programme starten |
| Prüfung, je Paket einer | die eine geöffnete Datei lesen | etwas öffnen, schreiben, das Netz benutzen |

Der Server fragt den Keeper, und keiner glaubt dem anderen blind. Geht der Keeper
verloren, wird Bekanntes weiter angeboten; Protokoll und Zustandsprüfung sagen es.
