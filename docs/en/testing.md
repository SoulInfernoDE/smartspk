# What has been tested

[Deutsch](../de/testing.md)

State of version 0.1.1. Honest about the gaps, so that you can decide whether it
is enough for you.

## Automatic tests

101 tests run on every change, on amd64 and arm64, with Landlock and the system
call filter required: unit tests, a corpus of 67 good and broken
packages, property tests with damaged and random input, tests of the finished
program over TCP, Unix sockets and socket activation, and the MCP server over
plain protocol messages in the current and the previous revision. The strict
reader is compared with a common tar library. Before this release, 58 protective
measures were removed one by one. The tests noticed 51; six others got tests,
and one is a second safeguard behind another.

## Tried by hand

- **Package Center of Virtual DSM 7.4.1:** list, icons and filtering by platform,
  excluded platform and DSM version; beta channel; installing, updating and
  installing a beta version, through the interfaces Package Center uses. What was
  learned about DSM on the way is in [Protocol](protocol.md).
- **The systemd units** on Debian 13, from the `.deb`: the service with a port,
  socket activation without any network, and MCP over its socket, with admitted
  and refused users. This uncovered a real mistake: with `PrivateUsers=yes` the
  kernel reports all strangers as one user, and one of them was let in.
- **The static amd64 program:** 5 MB; about 5 MB of memory with 300 packages
  without icons; a prepared answer takes 0.15 ms, a new one 6 ms; checking a
  package of 1 GB needs 14 MB of memory.
- **The container image** is also tried on every change and before every release:
  read-only, without capabilities, as an ordinary user, with and without a
  configuration. 0.1.0 was published without that and did not start without one.
- **The files of release 0.1.0:** checksums and attestations are valid, and a
  changed file is noticed.
- **Disk access:** in the idle state, and while lists are requested, the kernel
  reports no access to the folder and no byte read or written. A container health
  check made Docker write 4 KB each time, so the image contains none.
- Linting five real packages built with spksrc and with other tools.

## Not tested yet

- Clicking through Package Center; the tests called the interfaces behind it.
- Real Synology devices and other DSM versions; arm64 beyond the automatic tests.
- The compose file and reverse proxies, including nginx with a Unix socket.
- MCP with actual assistants; only protocol messages were tested.
- The image for arm64 beyond the program in it.
