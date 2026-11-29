# Bedrohungsmodell

[English](../en/threat-model.md)

Was smartspk schützt, vor wem, und wo der Schutz endet. Fehler ohne Angreifer
stehen in der [FMEA](fmea.md). Geschrieben für Version 0.1; es wird vor jeder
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
den Ordner schreiben darf.

## Angriffe und Antworten (STRIDE)

| Art | Angriff | Antwort |
|---|---|---|
| Vortäuschung | Gefälschte Client-Adresse, um Grenzen zu umgehen | `X-Forwarded-For` nur von genannten Proxys, von rechts gelesen |
| Vortäuschung | Gefälschte Paketliste auf dem Weg zum Gerät | HTTPS über einen Proxy; `doctor` warnt vor http |
| Manipulation | Datei zwischen Prüfung und Auslieferung verändert | Identität bei jedem Download und währenddessen geprüft |
| Manipulation | Paket wird anders gelesen als von DSM | Strenger Leser, alles Mehrdeutige ist ein Fehler |
| Manipulation | Zwei Dateien für dieselbe Version | Keine wird angeboten |
| Abstreitbarkeit | Niemand weiß, was ausgeliefert oder gefragt wurde | Downloads und MCP-Aufrufe werden protokolliert |
| Offenlegung | Dateien außerhalb des Ordners | Keine Verknüpfungen, keine Pfade aus Anfragen, Datei-Sandbox |
| Vortäuschung | Fremder Benutzer an einem Unix-Socket | Rechte von Anfang an, der Kernel nennt den Benutzer, niemand steht für Fremde |
| Offenlegung | Assistent liest fremde Dateien | Nur freigegebene Ordner, einheitliche Antworten |
| Überlastung | Riesige oder endlose Archive, langsame Clients, Fluten | Grenzen für Größe, Einträge, Zeit, Verbindungen, Anfragen, Speicher |
| Rechteausweitung | Paket greift den Leser an | Kein `unsafe`, kein C-Parser, nichts wird entpackt, Sandbox |
| Rechteausweitung | Paket greift Browser, Terminal, CI oder Assistent an | Maskierung, CSP ohne Skripte, entschärfte Ausgabe, Daten als Daten gekennzeichnet |
| Rechteausweitung | Veröffentlichtes Programm wurde manipuliert | Bau nur auf GitHub, Attestierung, festgelegte Actions und Abhängigkeiten |

## Wo der Schutz endet

- **Bösartige, aber wohlgeformte Pakete.** smartspk kann sie nicht erkennen.
- **Was DSM tut.** DSM vergleicht Downloads mit der MD5-Summe in der Liste. Das
  erkennt Schäden, schützt aber nicht vor Angreifern.
- **Andere Paketquellen auf demselben Gerät.** DSM nimmt die höchste Version eines
  Pakets aus irgendeiner Quelle. Eine fremde Quelle kann also eine Aktualisierung
  für ein Paket aus der eigenen anbieten. Nur vertraute Quellen eintragen.
- **Wer in den Ordner schreiben darf,** bestimmt, was angeboten wird, solange es
  keine Uploads mit eigenen Rechten gibt.
- **Assistenten** können durch Texte in Paketen beeinflusst werden, siehe
  [MCP](mcp.md).
- **Die Sandbox** hängt vom Kernel ab. Lesen außerhalb des Ordners ist nur
  verhindert, wo Landlock aktiv ist. Der Systemaufruf-Filter verbietet bekannte
  Aufrufe und ist die zweite Linie, nicht die erste.
