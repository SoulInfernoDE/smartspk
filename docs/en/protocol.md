# Package Center protocol

[Deutsch](../de/protocol.md)

What DSM 7 sends to a package source and what Smart NAS Depot answers. The request was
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

## Measured behavior

Measured on DSM 7.4.1 through the interfaces Package Center itself uses.

- **MD5:** if a downloaded file does not match the MD5 in the list, DSM refuses
  it (error 4501). The value comes from DSM's own copy of the list; what a
  client passes when it starts the installation is ignored.
- **`checksum` in `INFO`:** a wrong MD5 of `package.tgz` is refused (4522).
- **Beta:** DSM files entries of other sources with `"beta": true` under
  `beta_packages`, where Package Center does not look: an installed package shows an
  update, the button only opens it, and the package is missing under Community. The
  list therefore never says `beta`; beta versions are only in the lists of devices
  that ask with `package_update_channel=beta`. On the stable channel DSM asks with
  `stable`.
- **Older versions:** DSM refuses to replace a package with an older one (4546).
- **Equal names:** if several sources offer the same package, the highest
  version wins, whoever offers it, and also as an update for a package that was
  installed from another source. Packages that are part of DSM were not shown.
- **Names in the list:** DSM installs what the file contains, even if the list
  names another package.
- **User and password in the address** are sent as `Authorization: Basic` with
  the request for the list, but not with downloads.
- **Compression:** an answer with `Content-Encoding: gzip` is understood.
- **Downloads** get `unique`, `build`, `major`, `minor`, `micro`, `nano`,
  `pkg_version` and `mode` appended, with `&` if the link has parameters already.

- **Addresses** may have a path, and the parameters are appended to it, with and
  without a slash at the end. When a source is added, DSM asks with `GET` and, if
  that fails, with `POST`; if that fails as well, the source is refused (4590). Later
  a source that answers with 404 is left out of the list without a message, and also
  asked twice each time.
- **Lists are kept** in `/run/synopkg/pkglist` and used again, with the links in them,
  unless a new one is asked for: still after 12 minutes, not any more after 31. Links
  therefore have to work for some time, also after the server was restarted.
- **A link that does not work** ends the installation with the error 4501. Package
  Center on the NAS itself asks, for example, `http://127.0.0.1:5080/`, and at home a
  name from the internet often does not resolve. Links therefore lead back the way the
  list was asked for: `public_url` for requests through a proxy (a Unix socket, or one
  of `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`,
  `X-Real-IP`) and for requests for its host, else the host that was asked for.
- **A withdrawn version** disappears from the list and stays installed. Nothing is
  offered in its place.

## Not verified

- the question Package Center asks before it installs a package that is not from
  Synology; the tests answered it through the interface,
- other DSM versions and real devices.
