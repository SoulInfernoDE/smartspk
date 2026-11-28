# What has been tested

[Deutsch](../de/testing.md)

State of version 0.1.0. Honest about the gaps, so that you can decide whether it
is enough for you.

## Automatic tests

More than 80 tests run on every change: unit tests, a corpus of 67 good and
broken packages, property tests with damaged and random input, tests of the
finished program over real connections, and the MCP server over plain protocol
messages in the current and the previous revision. The strict reader is compared
with a common tar library. Before this release, 29 protective measures were
removed one by one; the tests noticed 27, and tests for the other two were added.

## Tried by hand

- The static amd64 program: 4.6 MB; about 5 MB of memory with 300 packages
  without icons; a prepared answer takes 0.15 ms, a new one 6 ms; checking a
  package of 1 GB needs 14 MB of memory.
- The container image, read-only, without capabilities, as an ordinary user:
  list, download, health check, shutdown, unreadable configuration, MCP without
  network.
- The `.deb`: installing, running the command and removing it on Debian 12.
- Linting five real packages built with spksrc and with other tools.
- The system call filter on amd64.

## Not tested yet

- smartspk with Package Center. The format of the answer was tried on Virtual
  DSM 7.4.1 with another server that uses the same fields.
- Real Synology devices, and the program on arm64. It compiles for arm64.
- Landlock: the machines used for development do not offer it. The CI requires it.
- The compose file, the systemd unit in operation, and reverse proxies.
- MCP with actual assistants; only protocol messages were tested.
- The workflows for CI and releases before their first run.
