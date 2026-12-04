# Kanäle und private Feeds

[English](../en/feeds.md)

Was ein Gerät sieht, hängt von der Adresse ab, die es bekommen hat. Beides braucht einen
Datenordner.

## Kanäle

| Kanal | Adresse | Enthält |
|---|---|---|
| `stable` | `https://packages.example.com/` | für alle freigegeben |
| `beta` | `https://packages.example.com/beta/` | das obige und `beta` |
| `canary` | `https://packages.example.com/canary/` | alles |

```sh
nasdepot add demo.spk --channel beta
nasdepot approve demo 2.0-1 --channel beta
nasdepot move demo 2.0-1 --channel stable
```

Wer hochlädt, schlägt einen Kanal vor (`POST /api/packages?channel=beta`), wer freigibt,
entscheidet. Auch das Verschieben braucht das Recht zum Freigeben:
`POST /api/packages/SHA256/move?channel=stable`. Dateien im Ordner sind `stable`.

Mit `beta="yes"` in einem Paket hat das nichts zu tun: Solche Pakete bietet Smart NAS
Depot nur Geräten an, auf denen Beta-Aktualisierungen eingeschaltet sind, in jedem Kanal
(Einstellung `beta`).

## Zurückziehen

```sh
nasdepot yank demo 2.0-1 --reason "verliert Daten"
```

Die Version verschwindet sofort aus jeder Liste und jedem Link. Der Grund steht in
`nasdepot list` und im Protokoll. Geräte, die sie haben, behalten sie: DSM installiert
keine ältere Version, also hilft ihnen nur eine neuere.

## Private Feeds

Ein Paket in einem privaten Feed steht in keiner anderen Liste, gleich in welchem Kanal,
und auch dann nicht, wenn es im Ordner liegt. Namen, die sich nur in Groß- und
Kleinschreibung unterscheiden, gelten als derselbe.

```sh
nasdepot feed create team
nasdepot feed add team demo
nasdepot feed key team nas-von-anna --from 192.0.2.0/24 --days 365
nasdepot feed list
nasdepot feed revoke team nas-von-anna
```

`feed key` gibt einmalig die Adresse aus, die im Paket-Zentrum einzutragen ist. Am besten
bekommt jedes Gerät eine eigene: Dann lässt sich eine widerrufen, ohne dass die anderen
etwas merken. Gespeichert wird nur ein Hash, eine verlorene Adresse lässt sich also nicht
noch einmal anzeigen. Kanäle funktionieren auch hier (`…/beta/`).

Ein Paket bitte in seinen Feed aufnehmen, **bevor** die erste Version freigegeben wird.
Soll überhaupt nichts öffentlich sein, den allgemeinen Feed ausschalten; ein vergessenes
Paket sieht dann niemand statt jeder:

```toml
main_feed = false
```

Ein Paket aus seinem letzten privaten Feed zu nehmen, würde es veröffentlichen. Das wird
deshalb abgelehnt, sofern nicht `--make-public` dabeisteht.

## Was schützt

- **Der Schlüssel steht nur in der Adresse der Liste.** Links zu Paketen und Symbolen
  tragen stattdessen eine Signatur. Sie gilt für ein Paket und mindestens 24 Stunden, und
  nicht länger als der Schlüssel: Wer ihn widerruft, beendet die Links sofort. Ein
  Neustart tut das nicht, denn DSM behält Listen eine Zeit lang und benutzt die Links
  darin.
- **Raten ist aussichtslos:** 256 zufällige Bits, zehn Fehlversuche je Minute und Adresse,
  und eine Antwort, die aussieht wie jede falsche Adresse. Ein guter Schlüssel wird nie
  wegen falscher Schlüssel anderer abgewiesen.
- **Nichts wird verwechselt:** Vorbereitete Antworten werden je Kanal und je Schlüssel
  aufbewahrt.
- **Smart NAS Depot protokolliert keine Adressen.** Der Proxy schon. Bei nginx hält das die
  Schlüssel heraus:

```nginx
map $request_uri $logged_uri {
    ~^/f/  "/f/...";
    default $request_uri;
}
log_format nasdepot '$remote_addr [$time_local] "$request_method $logged_uri" $status';
```

- **Backups enthalten die Feeds und nicht die Schlüssel.** Was privat ist, bleibt es nach
  dem Einspielen, und ein seither widerrufener Schlüssel funktioniert nicht wieder.
- Ohne https kann jeder auf dem Weg die Adresse lesen.
