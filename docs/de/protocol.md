# Protokoll des Paket-Zentrums

[English](../en/protocol.md)

Was DSM 7 an eine Paketquelle sendet und was Smart NAS Depot antwortet. Die Anfrage
wurde auf DSM 7.4.1-90080 (Virtual DSM) gemessen. Die Antwort folgt den Feldern,
die SynoCommunitys spkrepo für DSM 7 verwendet.

## Anfrage

`GET` auf die im Paket-Zentrum eingetragene Adresse, mit diesen Parametern:

```
/?package_update_channel=beta&unique=synology_kvmx64_virtualdsm&build=90080&language=enu&major=7&micro=1&arch=kvmx64&minor=4&timezone=Amsterdam&nano=0
```

| Parameter | Bedeutung |
|---|---|
| `arch` | Plattform wie `r1000` oder `kvmx64`, keine CPU-Familie |
| `build`, `major`, `minor` | DSM-Version |
| `language` | Drei Buchstaben, zum Beispiel `enu` oder `ger` |
| `unique` | Plattform und Modell. Trotz des Namens nicht eindeutig für ein Gerät |
| `package_update_channel` | `beta`, wenn Beta-Aktualisierungen eingeschaltet sind |

Ein mit `POST` gesendetes Formular wird ebenfalls angenommen; beobachtet wurde
nur `GET`.

## Antwort

```json
{"packages": [{
  "package": "demo", "version": "1.0.0-1", "dname": "Demo", "desc": "…",
  "link": "https://…/dl/<sha256>/demo_1.0.0-1_noarch.spk", "size": 20480, "md5": "…",
  "thumbnail": ["https://…/64.png", "https://…/256.png"],
  "qinst": true, "qupgrade": true, "qstart": true,
  "deppkgs": "packageA>2.2.2:packageB", "conflictpkgs": null, "depsers": null
}]}
```

Die Antwort hat kein Feld für die Architektur, deshalb muss der Server filtern.
`qinst` und `qupgrade` sind falsch, wenn das Paket eine Lizenz oder einen
Assistenten hat.

## Gemessenes Verhalten

Gemessen auf DSM 7.4.1 über die Schnittstellen, die das Paket-Zentrum selbst
verwendet.

- **MD5:** Passt eine heruntergeladene Datei nicht zur MD5-Summe in der Liste,
  lehnt DSM sie ab (Fehler 4501). Der Wert stammt aus DSMs eigener Kopie der
  Liste; was ein Client beim Start der Installation übergibt, wird ignoriert.
- **`checksum` in `INFO`:** Eine falsche MD5-Summe von `package.tgz` wird
  abgelehnt (4522).
- **Beta:** DSM legt Einträge fremder Quellen mit `"beta": true` unter
  `beta_packages` ab, wo das Paket-Zentrum nicht nachsieht: Ein installiertes Paket
  zeigt ein Update an, der Knopf öffnet es nur, und unter Community fehlt das Paket.
  Die Liste sagt deshalb nie `beta`; Betaversionen stehen nur in den Listen von
  Geräten, die mit `package_update_channel=beta` fragen. Im stabilen Kanal fragt DSM
  mit `stable`.
- **Ältere Versionen:** DSM ersetzt ein Paket nicht durch ein älteres (4546).
- **Gleiche Namen:** Bieten mehrere Quellen dasselbe Paket an, gewinnt die
  höchste Version, egal von wem, und auch als Aktualisierung für ein Paket aus
  einer anderen Quelle. Zu DSM gehörende Pakete wurden nicht angezeigt.
- **Namen in der Liste:** DSM installiert, was die Datei enthält, auch wenn die
  Liste ein anderes Paket nennt.
- **Benutzer und Passwort in der Adresse** werden bei der Anfrage der Liste als
  `Authorization: Basic` gesendet, bei Downloads nicht.
- **Komprimierung:** Eine Antwort mit `Content-Encoding: gzip` wird verstanden.
- **Downloads** bekommen `unique`, `build`, `major`, `minor`, `micro`, `nano`,
  `pkg_version` und `mode` angehängt, mit `&`, wenn der Link schon Parameter hat.

- **Adressen** dürfen einen Pfad haben, die Parameter werden daran angehängt, mit und
  ohne Schrägstrich am Ende. Beim Hinzufügen einer Quelle fragt DSM mit `GET` und, wenn
  das scheitert, mit `POST`; scheitert auch das, wird die Quelle abgelehnt (4590). Später
  fehlt eine Quelle, die mit 404 antwortet, ohne Meldung in der Liste und wird ebenfalls
  jedes Mal zweimal gefragt.
- **Listen werden aufbewahrt** in `/run/synopkg/pkglist` und samt der Links darin
  wiederverwendet, sofern keine neue verlangt wird: nach 12 Minuten noch, nach 31 nicht
  mehr. Links müssen also eine Zeit lang funktionieren, auch nach einem Neustart des
  Servers.
- **Ein Link, der nicht funktioniert,** beendet die Installation mit dem Fehler 4501.
  Das Paket-Zentrum auf der NAS selbst fragt zum Beispiel `http://127.0.0.1:5080/`, und
  im Heimnetz löst ein Name aus dem Internet oft nicht auf. Links führen deshalb auf dem
  Weg zurück, auf dem die Liste verlangt wurde: `public_url` bei Anfragen über einen
  Proxy (ein Unix-Socket oder einer von `Forwarded`, `X-Forwarded-For`,
  `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Real-IP`) und bei Anfragen nach ihrem
  Host, sonst der Host, nach dem gefragt wurde.
- **Eine zurückgezogene Version** verschwindet aus der Liste und bleibt installiert. An
  ihrer Stelle wird nichts angeboten.

## Nicht geprüft

- die Frage, die das Paket-Zentrum vor dem Installieren eines Pakets stellt, das
  nicht von Synology stammt; die Tests haben sie über die Schnittstelle beantwortet,
- andere DSM-Versionen und echte Geräte.
