# Threat model

[Deutsch](../de/threat-model.md)

What smartspk protects, against whom, and where the protection ends. Failures
without an attacker are in the [FMEA](fmea.md). Written for version 0.1; it is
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

Trusted are the person who runs smartspk, the machine's administrator and
whoever may write to the folder.

## Attacks and answers (STRIDE)

| Kind | Attack | Answer |
|---|---|---|
| Spoofing | Faked client address to bypass limits | `X-Forwarded-For` only from named proxies, read from the right |
| Spoofing | Faked package list on the way to the device | HTTPS through a proxy; `doctor` warns about http |
| Tampering | File changed between check and delivery | Identity checked on every download and during it |
| Tampering | Package read differently than by DSM | Strict reader, everything ambiguous is an error |
| Tampering | Two files for the same version | Neither is offered |
| Repudiation | Nobody knows what was delivered or asked | Downloads and MCP calls are logged |
| Information disclosure | Files outside of the folder | No links, no paths from requests, file sandbox |
| Spoofing | Foreign user on a Unix socket | Access rights from the start, the kernel names the user, nobody stands for strangers |
| Information disclosure | Assistant reads foreign files | Released folders only, uniform answers |
| Denial of service | Huge or endless archives, slow clients, floods | Limits for size, entries, time, connections, requests, memory |
| Elevation of privilege | Package attacks the reader | No `unsafe`, no C parser, nothing unpacked, sandbox |
| Elevation of privilege | Package attacks browser, terminal, CI or assistant | Escaping, CSP without scripts, harmless output, data marked as data |
| Elevation of privilege | Released program was manipulated | Build on GitHub only, attestation, pinned actions and dependencies |

## Where the protection ends

- **Malicious but well-formed packages.** smartspk cannot recognize them.
- **What DSM does.** DSM compares downloads with the MD5 checksum in the list,
  which detects damage but does not protect against an attacker.
- **Other package sources on the same device.** DSM takes the highest version of
  a package from any source. A foreign source can therefore offer an update for
  a package that came from yours. Add only sources you trust.
- **Who may write to the folder** decides what is offered, as long as there are
  no uploads with rights of their own.
- **Assistants** can be influenced by texts in packages, see [MCP](mcp.md).
- **The sandbox** depends on the kernel. Reading outside of the folder is only
  prevented where Landlock is active. The system call filter forbids known calls
  and is a second line, not the first.
