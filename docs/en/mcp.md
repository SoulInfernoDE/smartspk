# MCP server

[Deutsch](../de/mcp.md)

`smartspk mcp` offers the package checks to assistants that speak the
[Model Context Protocol](https://modelcontextprotocol.io). It supports the
revision 2026-07-28 and the earlier ones back to 2024-11-05, through the
official Rust SDK.

## Setting it up

The client starts the program and talks to it over standard input and output.
There is no network port. The usual configuration looks like this:

```json
{
  "mcpServers": {
    "smartspk": {
      "command": "smartspk",
      "args": ["mcp", "--root", "/srv/spk"]
    }
  }
}
```

`--root` may be given several times. Files are then named with the number of
the folder, for example `1:mypackage.spk`.

Several clients can share one server over a Unix socket:

```sh
smartspk mcp --root /srv/spk --socket unix:/run/smartspk/mcp.sock
```

Clients that can only start programs use `smartspk mcp-connect
/run/smartspk/mcp.sock` as their command. Only the user of the server may
connect, and those named with `--allow-user`. See [Sockets](sockets.md). MCP
never listens on the network.

## What it offers

| Tool | Purpose |
|---|---|
| `lint_package` | Findings with severity, text and advice |
| `inspect_package` | Name, version, checksums, `INFO`, list of files |
| `list_packages` | Packages in the folders, with the reason for refused files |
| `preview_device` | What a device would be offered, and why not the rest |
| `compare_packages` | Differences between two packages |
| `explain_finding` | What a finding means and how to fix it |

In addition there are the resources `smartspk://rules` and
`smartspk://platforms`, the template `smartspk://package/{sha256}`, the prompts
`review_package` and `release_checklist`, completion for file names, structured
results with schemas, and pages for long lists.

## What protects you

- **Read-only.** No tool changes, uploads or executes anything, and every tool
  is marked accordingly.
- **Confined.** Only SPK files in the released folders, by plain relative names.
  Links are not followed. Every refused name gets the same answer.
- **Sandbox.** Before the first message the process gives up writing, starting
  programs and opening connections; where the kernel offers Landlock, also
  reading anything outside of the folders. The log says what is active.
- **Packages are data.** A package can contain text that looks like an
  instruction to the assistant. Such texts only appear below `data`, next to a
  notice, with invisible characters made visible, and never in prompts. This
  reduces the risk but cannot remove it: an assistant that has other tools can
  still be influenced. Keep confirmations for those tools switched on.
- **Limits** for messages, results, parallel calls and time.
- **Log.** Every call is written to standard error.

## What comes later

Deciding about uploads through MCP is not possible on purpose: an assistant can look
at what is waiting (`--root /var/lib/smartspk/waiting`), and a person releases it with
`smartspk approve`. Access over the network follows with 0.7 and will be off by
default.
