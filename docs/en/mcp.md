# MCP server

[Deutsch](../de/mcp.md)

`nasdepot mcp` offers the package checks to assistants that speak the
[Model Context Protocol](https://modelcontextprotocol.io). It supports the
revision 2026-07-28 and the earlier ones back to 2024-11-05, through the
official Rust SDK.

## Setting it up

The client starts the program and talks to it over standard input and output.
There is no network port. The usual configuration looks like this:

```json
{
  "mcpServers": {
    "nasdepot": {
      "command": "nasdepot",
      "args": ["mcp", "--root", "/srv/spk"]
    }
  }
}
```

`--root` may be given several times. Files are then named with the number of
the folder, for example `1:mypackage.spk`.

Several clients can share one server over a Unix socket:

```sh
nasdepot mcp --root /srv/spk --socket unix:/run/nasdepot/mcp.sock
```

Clients that can only start programs use `nasdepot mcp-connect
/run/nasdepot/mcp.sock` as their command. Only the user of the server may
connect, and those named with `--allow-user`. See [Sockets](sockets.md).

## What it offers

| Tool | Purpose |
|---|---|
| `lint_package` | Findings with severity, text and advice |
| `inspect_package` | Name, version, checksums, `INFO`, list of files |
| `list_packages` | Packages in the folders, with the reason for refused files |
| `preview_device` | What a device would be offered, and why not the rest |
| `compare_packages` | Differences between two packages |
| `explain_finding` | What a finding means and how to fix it |

In addition there are the resources `nasdepot://rules` and
`nasdepot://platforms`, the template `nasdepot://package/{sha256}`, the prompts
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

## Over the network

Off unless you ask for it. The tools are the same, and they only read:

```sh
nasdepot mcp-token create laptop --tokens /etc/nasdepot/mcp-tokens --days 90
nasdepot mcp --root /srv/spk --listen 127.0.0.1:8900 \
  --tokens /etc/nasdepot/mcp-tokens --public-url https://mcp.example.com
```

Clients connect to `https://mcp.example.com/mcp` and send the token as
`Authorization: Bearer`. A proxy in front takes care of TLS.

- **Tokens** of their own that begin with `nasdepotmcp_` and open nothing else; tokens for
  uploads or private feeds are worth nothing here. The file only contains hashes, belongs
  to the user of the server (or root), and nobody else may write it. `mcp-token revoke`
  works at once, and the name is never free again.
- **Only the named address** is answered, and no web page: requests with an `Origin` are
  refused, so that no page can reach a server on the machine of its visitor.
- **On the network** only with `--public-url` (https) and `--allow-from`, which belongs to
  the proxy. Without them it listens on this machine alone.
- **Limits** for requests, wrong tokens, sizes, connections and time. Whoever has a good
  token is never refused because of somebody else's wrong ones.
- The token is not passed on to anybody. There are no sessions.

## What an assistant cannot do

Deciding about uploads through MCP is not possible on purpose: an assistant can look
at what is waiting (`--root /var/lib/nasdepot/waiting`), and a person releases it with
`nasdepot approve`.
