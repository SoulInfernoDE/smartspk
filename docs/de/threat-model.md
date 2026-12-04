# Bedrohungsmodell

[English](../en/threat-model.md)

Was Smart NAS Depot schützt, vor wem, und wo der Schutz endet. Fehler ohne Angreifer
stehen in der [FMEA](fmea.md). Geschrieben für Version 0.8; es wird vor jeder
Minor-Version überprüft.

## Was schützenswert ist

1. **Geräte.** Pakete laufen auf Rechnern mit privaten Daten. Ein fremdes Paket,
   das als bekanntes angeboten wird, ist der schlimmste Fall, schlimmer als ein
   Ausfall.
2. **Der Server** und was sonst auf ihm läuft.
3. **Menschen, die Pakete prüfen:** ihr Terminal, ihre CI, ihr Assistent.

## Wer angreifen könnte

- Jemand, der ein Paket liefert (Autor, gestohlenes Konto, beschädigter Download).
- Jemand, der Anfragen an den Server senden kann.
- Jemand zwischen Server und Gerät.
- Jemand, der die Konten des Projekts oder eine Abhängigkeit übernimmt.

Vertraut wird dem Betreiber, der Administration des Rechners und jedem, der in
den Ordner oder, als dessen Besitzer, in den Datenordner schreiben darf.

## Angriffe und Antworten (STRIDE)

| Art | Angriff | Antwort |
|---|---|---|
| Vortäuschung | Gefälschte Client-Adresse, um Grenzen zu umgehen | `X-Forwarded-For` nur von genannten Proxys, von rechts gelesen |
| Vortäuschung | Gefälschte Paketliste auf dem Weg zum Gerät | HTTPS über einen Proxy; `doctor` warnt vor http |
| Manipulation | Datei zwischen Prüfung und Auslieferung verändert | Identität bei jedem Download und währenddessen geprüft |
| Manipulation | Paket wird anders gelesen als von DSM | Strenger Leser, alles Mehrdeutige ist ein Fehler |
| Manipulation | Zwei Dateien für dieselbe Version | Keine wird angeboten; ein abgelegtes Paket bleibt und ist nicht ersetzbar |
| Manipulation | Abgelegtes Paket oder Protokoll nachträglich verändert | Prüfsumme im Namen, Prüfsumme aus der Datenbank, verkettetes Protokoll, `verify` |
| Abstreitbarkeit | Niemand weiß, wer was abgelegt oder zurückgezogen hat | Protokoll, jeder Eintrag enthält die Prüfsumme des vorigen |
| Abstreitbarkeit | Niemand weiß, was ausgeliefert oder gefragt wurde | Downloads und MCP-Aufrufe werden protokolliert |
| Vortäuschung | Gestohlener oder erratener Token | 256 zufällige Bits, nur Hash, Rechte je Paket, Ablauf, Netze, Grenzen für Versuche; wer hochlädt, kann nicht freigeben |
| Manipulation | Freigegeben wird etwas anderes als das Geprüfte | Entscheidungen nennen den Inhalt, dessen Prüfsumme vor der Freigabe neu berechnet wird |
| Rechteausweitung | Upload unter dem Namen eines fremden Pakets | Namen nur vom Betreiber, Namen von Synology werden abgelehnt |
| Offenlegung | Private Pakete in einer Liste, einem Link, einem Symbol oder der Seite für Browser | Feed und Kanal werden für jedes davon geprüft; Links sind signiert und an Paket, Schlüssel, Netz und Zeit gebunden |
| Offenlegung | Schlüssel eines privaten Feeds in einem Log | Nichts protokolliert Adressen; Links enthalten ihn nicht; Schlüssel sind einzeln widerrufbar |
| Vortäuschung | Gefälschte Aussage einer CI oder eine für jemand anderen | Aussteller, Empfänger, Nummern von Repository und Besitzer, Workflow, Ref und Umgebung werden verglichen; nur asymmetrische Schlüssel vom genannten Server; sie darf hochladen und sonst nichts |
| Vortäuschung | Gefälschte oder fremde Attestierung | Vollständig geprüft in einem Prozess ohne Rechte, mit einer Identität verglichen; die Datenbank lehnt Veröffentlichungen ohne sie ab, wo sie gefordert ist |
| Vortäuschung | Ein Fremder oder eine Webseite benutzt MCP über das Netz | Tokens, die sonst nichts öffnen, nur die genannte Adresse, kein `Origin`; ab Werk aus, nur lesend |
| Offenlegung | Jemand liest zwischen Smart NAS Depot und seiner Datenbank mit oder gibt sich für sie aus | TLS mit geprüftem Zertifikat, ohne Rückweg; bei jeder Verbindung wird geprüft, ob es dieselbe Datenbank ist |
| Offenlegung | Ein Server von MariaDB oder MySQL verlangt eine Datei, das Passwort im Klartext oder antwortet mehr als gefragt | Dateien und mehrere Anweisungen werden nicht verstanden; ein Passwort im Klartext nur über TLS oder einen Unix-Socket; mehr als eine Antwort beendet die Verbindung |
| Manipulation | Jemand mit den Rechten von Smart NAS Depot leert eine Tabelle von MariaDB oder MySQL auf einmal, an ihren Regeln vorbei | Das Konto braucht kein Recht, Tabellen zu entfernen, und ohne dieses kann niemand eine leeren |
| Manipulation | Eine andere Datenbank unter demselben Namen oder derselbe Ordner mit anderer Konfiguration | Der Ordner nennt seine Datenbank; sonst wird nichts geöffnet und nichts begonnen |
| Überlastung | Die Datenbank ist nicht erreichbar | Angeboten wird das zuletzt Bekannte, mit Prüfsumme, auch nach einem Neustart |
| Offenlegung | Das Fragen eines anderen Servers erreicht etwas im eigenen Netz | Nur öffentliche Adressen, sofern keine anderen genannt sind, geprüft nach dem Nachschlagen des Namens und bei jeder Weiterleitung |
| Offenlegung | Zugriffstoken einer Quelle | Nur an den eigenen Server über geprüftes TLS, in einer eigenen Datei, in keinem Backup |
| Vortäuschung | Gefälschter Webhook | Signatur mit einem Geheimnis je Quelle; der Inhalt wird nicht verwendet |
| Rechteausweitung | Antwort eines anderen Servers übernimmt den Prozess | Er hat das Netz und sonst nichts; was er bringt, wird geprüft und wartet |
| Offenlegung | Statistik oder Metriken sagen etwas über Menschen | Keine Adressen, Modelle, Schlüssel oder Namen darin; ab Werk aus; Metriken auf eigener Adresse |
| Offenlegung | Dateien außerhalb des Ordners | Keine Verknüpfungen, keine Pfade aus Anfragen, Datei-Sandbox |
| Vortäuschung | Fremder Benutzer an einem Unix-Socket | Rechte von Anfang an, der Kernel nennt den Benutzer, niemand steht für Fremde |
| Offenlegung | Assistent liest fremde Dateien | Nur freigegebene Ordner, einheitliche Antworten |
| Überlastung | Riesige oder endlose Archive, langsame Clients, Fluten | Grenzen für Größe, Einträge, Zeit, Verbindungen, Anfragen, Speicher |
| Rechteausweitung | Paket greift den Leser an | Kein `unsafe`, kein C-Parser, nichts wird entpackt, eigener Prozess ohne Rechte, seine Antwort wird geprüft |
| Rechteausweitung | Anfrage übernimmt den Server | Er kann nichts schreiben und nichts starten; der Keeper, der es kann, hat kein Netz und liest nur Pakete im Ordner |
| Rechteausweitung | Paket oder Datei greift SQLite an | Nur geprüfte Werte gelangen dorthin, kein SQL von außen, Defensivmodus, kein ladbarer Code |
| Rechteausweitung | Paket greift Browser, Terminal, CI oder Assistent an | Maskierung, CSP ohne Skripte, entschärfte Ausgabe, Daten als Daten gekennzeichnet |
| Rechteausweitung | Veröffentlichtes Programm wurde manipuliert | Bau nur auf GitHub, Attestierung, festgelegte Actions und Abhängigkeiten |

## Wo der Schutz endet

- **SQLite ist C-Code.** Es ist der einzige Teil ohne Speichersicherheit. Es sieht nur
  Werte, die vorher geprüft wurden, und seine eigene Datei.
- **Wem der Datenbankserver gehört,** der kann alles darin ändern, auch das Protokoll. Nur
  ein anderswo aufbewahrtes Backup verrät das.
- **Wem der Datenordner gehört,** der kann alles darin ändern, auch das Protokoll. Nur
  ein anderswo aufbewahrtes Backup verrät das.
- **Bösartige, aber wohlgeformte Pakete.** Smart NAS Depot kann sie nicht erkennen.
- **Was DSM tut.** DSM vergleicht Downloads mit der MD5-Summe in der Liste. Das
  erkennt Schäden, schützt aber nicht vor Angreifern.
- **Andere Paketquellen auf demselben Gerät.** DSM nimmt die höchste Version eines
  Pakets aus irgendeiner Quelle. Eine fremde Quelle kann also eine Aktualisierung
  für ein Paket aus der eigenen anbieten. Nur vertraute Quellen eintragen.
- **Wer in den Ordner schreiben darf,** bestimmt, was daraus angeboten wird. Uploads
  brauchen einen Token und eine Freigabe.
- **Wer die Adresse eines privaten Feeds hat,** sieht ihn, bis ihr Schlüssel widerrufen
  ist. Ein Proxy, der Adressen protokolliert, protokolliert Schlüssel, siehe
  [Private Feeds](feeds.md).
- **Wer das Konto einer Quelle übernimmt,** kann Pakete warten lassen. Ob sie freigegeben
  werden, entscheidet ein Mensch, der [Attestierungen](identities.md) fordern kann. Wer
  Repository und Workflow beherrscht, kann allerdings auch attestieren.
- **Der Prozess, der andere Server fragt,** darf `/etc` lesen, weil das Nachschlagen von
  Namen es braucht. Nichts Geheimes von Smart NAS Depot liegt dort.
- **Ein übernommener Server** sieht Tokens, die ihn durchlaufen, und kann sie benutzen.
  Aus der Quarantäne bekommt er nichts, und ohne Token nichts.
- **Assistenten** können durch Texte in Paketen beeinflusst werden, siehe
  [MCP](mcp.md).
- **Die Sandbox** hängt vom Kernel ab. Lesen außerhalb des Ordners ist nur
  verhindert, wo Landlock aktiv ist. Der Systemaufruf-Filter verbietet bekannte
  Aufrufe und ist die zweite Linie, nicht die erste.
