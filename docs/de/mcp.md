# MCP-Server

[English](../en/mcp.md)

`smartspk mcp` stellt die Paketprüfungen Assistenten bereit, die das
[Model Context Protocol](https://modelcontextprotocol.io) sprechen. Unterstützt
werden die Fassung 2026-07-28 und die früheren bis zurück zu 2024-11-05, über
das offizielle Rust-SDK.

## Einrichten

Der Client startet das Programm und spricht mit ihm über die Standardein- und
-ausgabe. Einen Netzwerkport gibt es nicht. Die übliche Konfiguration sieht so
aus:

```json
{
  "mcpServers": {
    "smartspk": {
      "command": "smartspk",
      "args": ["mcp", "--root", "/srv/spk"]
    }
  }
}
```

`--root` darf mehrfach angegeben werden. Dateien heißen dann mit der Nummer des
Ordners, zum Beispiel `1:meinpaket.spk`.

Mehrere Clients können sich einen Server über einen Unix-Socket teilen:

```sh
smartspk mcp --root /srv/spk --socket unix:/run/smartspk/mcp.sock
```

Clients, die nur Programme starten können, verwenden als Befehl `smartspk
mcp-connect /run/smartspk/mcp.sock`. Verbinden dürfen sich nur der Benutzer des
Servers und die mit `--allow-user` genannten. Siehe [Sockets](sockets.md).

## Was er bietet

| Werkzeug | Zweck |
|---|---|
| `lint_package` | Befunde mit Schwere, Text und Rat |
| `inspect_package` | Name, Version, Prüfsummen, `INFO`, Dateiliste |
| `list_packages` | Pakete in den Ordnern, mit dem Grund für abgelehnte Dateien |
| `preview_device` | Was ein Gerät angeboten bekäme und warum das Übrige nicht |
| `compare_packages` | Unterschiede zwischen zwei Paketen |
| `explain_finding` | Was ein Befund bedeutet und wie er zu beheben ist |

Dazu kommen die Ressourcen `smartspk://rules` und `smartspk://platforms`, die
Vorlage `smartspk://package/{sha256}`, die Prompts `review_package` und
`release_checklist`, Vervollständigung von Dateinamen, strukturierte Ergebnisse
mit Schemas und Seiten für lange Listen.

## Was schützt

- **Nur lesend.** Kein Werkzeug ändert, lädt hoch oder führt etwas aus, und jedes
  Werkzeug ist entsprechend gekennzeichnet.
- **Eingegrenzt.** Nur SPK-Dateien in den freigegebenen Ordnern, mit einfachen
  relativen Namen. Verknüpfungen werden nicht verfolgt. Auf jeden abgelehnten
  Namen folgt dieselbe Antwort.
- **Sandbox.** Vor der ersten Nachricht gibt der Prozess das Schreiben, das
  Starten von Programmen und das Öffnen von Verbindungen auf; wo der Kernel
  Landlock bietet, auch das Lesen außerhalb der Ordner. Was davon aktiv ist,
  steht im Protokoll.
- **Pakete sind Daten.** Ein Paket kann Text enthalten, der wie eine Anweisung an
  den Assistenten aussieht. Solche Texte stehen nur unter `data`, neben einem
  Hinweis, mit sichtbar gemachten unsichtbaren Zeichen und nie in Prompts. Das
  verringert das Risiko, beseitigt es aber nicht: Ein Assistent mit weiteren
  Werkzeugen kann trotzdem beeinflusst werden. Bestätigungen für diese Werkzeuge
  sollten eingeschaltet bleiben.
- **Grenzen** für Nachrichten, Ergebnisse, parallele Aufrufe und Zeit.
- **Protokoll.** Jeder Aufruf steht auf der Standardfehlerausgabe.

## Über das Netz

Aus, solange es niemand verlangt. Die Werkzeuge sind dieselben, und sie lesen nur:

```sh
smartspk mcp-token create laptop --tokens /etc/smartspk/mcp-tokens --days 90
smartspk mcp --root /srv/spk --listen 127.0.0.1:8900 \
  --tokens /etc/smartspk/mcp-tokens --public-url https://mcp.example.com
```

Clients verbinden sich mit `https://mcp.example.com/mcp` und schicken den Token als
`Authorization: Bearer`. Um TLS kümmert sich ein Proxy davor.

- **Eigene Tokens,** die mit `smartspkmcp_` beginnen und sonst nichts öffnen; Tokens für
  Uploads oder private Feeds sind hier nichts wert. Die Datei enthält nur Hashes, gehört
  dem Benutzer des Servers (oder root), und sonst darf sie niemand beschreiben.
  `mcp-token revoke` wirkt sofort, und der Name wird nie wieder frei.
- **Nur die genannte Adresse** bekommt Antwort, und keine Webseite: Anfragen mit `Origin`
  werden abgelehnt, damit keine Seite einen Server auf dem Rechner ihres Besuchers erreicht.
- **Im Netz** nur mit `--public-url` (https) und `--allow-from`, das zum Proxy gehört. Ohne
  sie hört es nur auf diesem Rechner.
- **Grenzen** für Anfragen, falsche Tokens, Größen, Verbindungen und Zeit. Wer einen guten
  Token hat, wird nie wegen der falschen von jemand anderem abgewiesen.
- Der Token wird an niemanden weitergereicht. Sitzungen gibt es nicht.

## Was ein Assistent nicht kann

Über Uploads zu entscheiden, geht über MCP mit Absicht nicht: Ein Assistent kann ansehen,
was wartet (`--root /var/lib/smartspk/waiting`), und ein Mensch gibt es mit
`smartspk approve` frei.
