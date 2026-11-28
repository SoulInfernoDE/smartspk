# Protokoll des Paket-Zentrums

[English](../en/protocol.md)

Was DSM 7 an eine Paketquelle sendet und was smartspk antwortet. Die Anfrage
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

## Nicht geprüft

- ob DSM eine falsche MD5-Prüfsumme oder Größe ablehnt,
- ob DSM 7 Einträge mit `"beta": true` anzeigt; spkrepo bietet DSM 7 nie
  Beta-Pakete an, SSPKS entfernt dort das Feld,
- ob DSM eine ältere Version als Aktualisierung anbietet,
- ob Benutzer und Passwort in der Adresse verwendet werden.
