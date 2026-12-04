# Releases übernehmen

[English](../en/sources.md)

Wer Pakete als Releases auf GitHub, Forgejo oder Gitea veröffentlicht, muss sie nicht ein
zweites Mal hochladen: Smart NAS Depot sieht dort nach und übernimmt neue Dateien. Sie landen in
der Quarantäne, werden geprüft wie ein Upload und warten wie einer auf die Freigabe.

## Einschalten

Ab Werk ist es aus, denn Smart NAS Depot verbindet sich dann mit anderen Servern. Es braucht
einen Datenordner:

```toml
data = "/var/lib/nasdepot"

[imports]
enabled = true
every_minutes = 60    # 0: nur wenn ein Webhook darum bittet
```

## Quellen

```sh
nasdepot source add demo --kind github --repository owner/demo --package demo
nasdepot source add tool --kind forgejo --url https://git.example.com \
  --repository team/tool --package tool --prereleases beta
nasdepot source list
nasdepot source show demo
nasdepot source check demo
nasdepot source forget demo
nasdepot source remove demo
```

| Option | Bedeutung |
|---|---|
| `--kind` | `github`, `forgejo` oder `gitea` |
| `--url` | Adresse des Servers; für github.com nicht nötig |
| `--package` | Namen, die die Quelle bringen darf, mehrfach möglich |
| `--files` | Welche Dateien Pakete sind, ab Werk `*.spk` |
| `--newest` | Wie viele der neuesten Releases angesehen werden, ab Werk 3 |
| `--prereleases` | Kanal für Vorabversionen; ab Werk werden sie ausgelassen |
| `--token-file` | Datei mit einem Zugriffstoken, für private Repositories |
| `--ca-file` | Zertifizierungsstelle des Servers, statt der üblichen |
| `--allow-network` | Netz, das außer dem öffentlichen erreicht werden darf |

`check` fragt sofort, `show` sagt, was aus jeder Datei wurde, `forget` lässt alle neu
ansehen. Eine Quelle lässt sich nachträglich nicht ändern, und ihr Name wird nie wieder
frei, damit das Protokoll eindeutig bleibt. Quellen und ihre Geheimnisse gehören nicht zum
Backup.

## Webhooks

`source add` zeigt einmalig ein Geheimnis an. Es gehört in die Einstellungen des
Repositorys, zusammen mit der Adresse `https://packages.example.com/api/hooks/NAME`, als
JSON-Webhook für Releases. Es zählt nur die Signatur: Was in der Nachricht steht, wird
nicht verwendet, die Quelle wird einfach wie üblich gefragt, höchstens alle 30 Sekunden.

## Was schützt

- **Nichts wird von selbst angeboten.** Wer das andere Konto übernimmt, kann hier ein
  Paket warten lassen, mehr nicht. Bitte ansehen, was freigegeben wird, siehe
  [Uploads](uploads.md).
- **Nur genannte Pakete.** Zu einer Quelle gehört ein eigener Token (`token list`), den
  niemand kennt und der sich widerrufen lässt.
- **Ein eigener Prozess.** Der, der mit anderen Servern spricht, hat weder Dateien noch
  Datenbank. Der, der entscheidet, hat kein Netz. Was gebracht wird, wird erst geglaubt,
  wenn es geprüft ist, wie alles andere.
- **Kein Weg ins eigene Netz.** Erreicht werden nur Adressen des öffentlichen Netzes,
  sofern keine anderen genannt sind. Die Adresse wird geprüft, nachdem der Name
  nachgeschlagen wurde, und genau sie wird dann benutzt; dasselbe gilt für jede
  Weiterleitung.
- **Nur https,** mit geprüftem Zertifikat. Das Zugriffstoken geht an den Server, für den es
  ist, und nicht mit einer Weiterleitung an einen anderen.
- **Grenzen** für Listen, Dateien, Weiterleitungen, Zeit, Tempo und Speicherplatz. Nennt
  GitHub eine Prüfsumme, muss sie stimmen.
- **Schonend für Festplatten:** Fragen schreibt nichts. Eine einmal angesehene Datei wird
  nicht noch einmal geholt, was auch immer aus ihr wurde.
