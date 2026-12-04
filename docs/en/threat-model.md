# Threat model

[Deutsch](../de/threat-model.md)

What Smart NAS Depot protects, against whom, and where the protection ends. Failures
without an attacker are in the [FMEA](fmea.md). Written for version 0.8; it is
reviewed before every minor version.

## What is worth protecting

1. **Devices.** Packages run on machines with private data. A foreign package
   that is offered as a known one is the worst case, worse than an outage.
2. **The server** and what else runs on it.
3. **People who check packages:** their terminal, their CI, their assistant.

## Who could attack

- Someone who supplies a package (author, stolen account, damaged download).
- Someone who can send requests to the server.
- Someone between server and device.
- Someone who takes over the project's accounts or a dependency.

Trusted are the person who runs Smart NAS Depot, the machine's administrator and
whoever may write to the folder or, as its owner, to the data folder.

## Attacks and answers (STRIDE)

| Kind | Attack | Answer |
|---|---|---|
| Spoofing | Faked client address to bypass limits | `X-Forwarded-For` only from named proxies, read from the right |
| Spoofing | Faked package list on the way to the device | HTTPS through a proxy; `doctor` warns about http |
| Tampering | File changed between check and delivery | Identity checked on every download and during it |
| Tampering | Package read differently than by DSM | Strict reader, everything ambiguous is an error |
| Tampering | Two files for the same version | Neither is offered; a stored package stays and cannot be replaced |
| Tampering | Stored package or log changed afterwards | Hash in the name, checksum from the database, chained log, `verify` |
| Repudiation | Nobody knows who stored or withdrew what | Audit log, every entry contains the hash of the one before |
| Repudiation | Nobody knows what was delivered or asked | Downloads and MCP calls are logged |
| Spoofing | Stolen or guessed token | 256 random bits, hash only, rights per package, expiry, networks, limits for attempts; whoever uploads cannot release |
| Tampering | Something else is released than what was examined | Decisions name the content, which is hashed again before the release |
| Elevation of privilege | Upload under the name of a foreign package | Names only from whoever runs the server, names of Synology refused |
| Information disclosure | Private packages in a list, a link, an icon or the page for browsers | Feed and channel are checked for each of them; links are signed and bound to package, key, network and time |
| Information disclosure | Key of a private feed in a log | Nothing logs addresses; links do not contain it; keys can be revoked one by one |
| Spoofing | Forged statement of a CI, or one for somebody else | Issuer, recipient, numbers of repository and owner, workflow, ref and environment are compared; only asymmetric keys from the named server; it may upload and nothing else |
| Spoofing | Forged or foreign attestation | Examined completely in a process without rights, compared with an identity; the database refuses releases without one where it is required |
| Spoofing | A stranger or a web page uses MCP over the network | Tokens that open nothing else, only the named address, no `Origin`; off by default, read-only |
| Information disclosure | Somebody reads along between Smart NAS Depot and its database, or pretends to be it | TLS with a certificate that is examined, without a way back; the identity of the database is checked with every connection |
| Information disclosure | A server of MariaDB or MySQL asks for a file, for the password in plain text, or answers more than it was asked | Files and several statements are not understood; a password in plain text only over TLS or a Unix socket; more than one answer ends the connection |
| Tampering | Somebody with the rights of Smart NAS Depot empties a table of MariaDB or MySQL at once, past its rules | The account needs no right to remove tables, and without it nobody can empty one |
| Tampering | Another database under the same name, or the same folder with another configuration | The folder names its database; nothing is opened and nothing begun otherwise |
| Denial of service | The database cannot be reached | What was known last is offered, with a checksum, also after a restart |
| Information disclosure | Asking another server reaches something in one's own network | Only public addresses unless others are named, checked after the name was looked up and for every redirect |
| Information disclosure | Access token of a source | Only to its own server over verified TLS, in a file of its own, in no backup |
| Spoofing | Forged webhook | Signature with a secret per source; the content is not used |
| Elevation of privilege | Answer of another server takes over the process | It has the network and nothing else; what it brings is examined and waits |
| Information disclosure | Statistics or metrics say something about people | No addresses, models, keys or names in them; off by default; metrics on an address of their own |
| Information disclosure | Files outside of the folder | No links, no paths from requests, file sandbox |
| Spoofing | Foreign user on a Unix socket | Access rights from the start, the kernel names the user, nobody stands for strangers |
| Information disclosure | Assistant reads foreign files | Released folders only, uniform answers |
| Denial of service | Huge or endless archives, slow clients, floods | Limits for size, entries, time, connections, requests, memory |
| Elevation of privilege | Package attacks the reader | No `unsafe`, no C parser, nothing unpacked, own process without rights, its answer is checked |
| Elevation of privilege | Request takes over the server | It cannot write or start anything; the keeper that can has no network and reads only packages in the folder |
| Elevation of privilege | Package or file attacks SQLite | Only checked values get there, no SQL from outside, defensive mode, no loadable code |
| Elevation of privilege | Package attacks browser, terminal, CI or assistant | Escaping, CSP without scripts, harmless output, data marked as data |
| Elevation of privilege | Released program was manipulated | Build on GitHub only, attestation, pinned actions and dependencies |

## Where the protection ends

- **SQLite is C code.** It is the only part that is not memory safe. It only sees
  values that were checked before, and its own file.
- **Who owns the database server** can change everything in it, including the log. Only a
  backup kept elsewhere reveals that.
- **Who owns the data folder** can change everything in it, including the log. Only a
  backup kept elsewhere reveals that.
- **Malicious but well-formed packages.** Smart NAS Depot cannot recognize them.
- **What DSM does.** DSM compares downloads with the MD5 checksum in the list,
  which detects damage but does not protect against an attacker.
- **Other package sources on the same device.** DSM takes the highest version of
  a package from any source. A foreign source can therefore offer an update for
  a package that came from yours. Add only sources you trust.
- **Who may write to the folder** decides what is offered from it. Uploads need a token
  and a release.
- **Whoever has the address of a private feed** sees it, until its key is revoked. A proxy
  that logs addresses logs keys, see [Private feeds](feeds.md).
- **Whoever takes over the account of a source** can make packages wait. Whether they are
  released is up to a person, who can require [attestations](identities.md). Whoever
  controls the repository and its workflow can attest as well.
- **The process that asks other servers** may read `/etc`, because looking up names takes
  that. Nothing secret that belongs to Smart NAS Depot is there.
- **A server that was taken over** sees tokens that pass through it and can use them.
  It gets nothing from the quarantine, and nothing without a token.
- **Assistants** can be influenced by texts in packages, see [MCP](mcp.md).
- **The sandbox** depends on the kernel. Reading outside of the folder is only
  prevented where Landlock is active. The system call filter forbids known calls
  and is a second line, not the first.
