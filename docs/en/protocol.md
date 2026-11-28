# Package Center protocol

[Deutsch](../de/protocol.md)

What DSM 7 sends to a package source and what smartspk answers. The request was
measured on DSM 7.4.1-90080 (Virtual DSM). The answer follows the fields
SynoCommunity's spkrepo uses for DSM 7.

## Request

`GET` on the address entered in Package Center, with these parameters:

```
/?package_update_channel=beta&unique=synology_kvmx64_virtualdsm&build=90080&language=enu&major=7&micro=1&arch=kvmx64&minor=4&timezone=Amsterdam&nano=0
```

| Parameter | Meaning |
|---|---|
| `arch` | Platform such as `r1000` or `kvmx64`, not a CPU family |
| `build`, `major`, `minor` | DSM version |
| `language` | Three letters, for example `enu` or `ger` |
| `unique` | Platform and model. Not unique to a device, despite its name |
| `package_update_channel` | `beta` if beta updates are enabled |

A form sent with `POST` is accepted as well; only `GET` was observed.

## Answer

```json
{"packages": [{
  "package": "demo", "version": "1.0.0-1", "dname": "Demo", "desc": "…",
  "link": "https://…/dl/<sha256>/demo_1.0.0-1_noarch.spk", "size": 20480, "md5": "…",
  "thumbnail": ["https://…/64.png", "https://…/256.png"],
  "qinst": true, "qupgrade": true, "qstart": true,
  "deppkgs": "packageA>2.2.2:packageB", "conflictpkgs": null, "depsers": null
}]}
```

The answer has no field for the architecture, so the server has to filter.
`qinst` and `qupgrade` are false if the package has a license or a wizard.

## Not verified

- whether DSM refuses a wrong MD5 or size,
- whether DSM 7 displays entries with `"beta": true`; spkrepo never offers beta
  packages to DSM 7, SSPKS removes the field there,
- whether DSM offers an older version as an update,
- whether user and password in the address are used.
