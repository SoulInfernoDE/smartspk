# Sockets

[Deutsch](../de/sockets.md)

Programs on the same machine do not need a network port to talk to each other.
smartspk can use Unix sockets for the package source and for MCP, and can take
sockets over from systemd.

## Package source

```toml
folder = "/srv/spk"
listen = "unix:/run/smartspk/http.sock"
public_url = "https://packages.example.com"
socket_mode = "0660"
trust_socket_proxy = true
```

`trust_socket_proxy` makes smartspk believe the client addresses the proxy
passes on. Switch it on only if nobody but the proxy can connect. Without it all
devices share one rate limit, and `allow_from` is refused. For nginx:

```nginx
location / {
    proxy_pass http://unix:/run/smartspk/http.sock;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

## Socket activation

With `listen = "systemd"`, systemd opens the socket and starts smartspk on the
first connection. The service then needs no network at all:

```sh
systemctl enable --now smartspk.socket
systemctl edit smartspk.service
```

```ini
[Service]
PrivateNetwork=yes
RestrictAddressFamilies=
RestrictAddressFamilies=AF_UNIX
```

Sockets passed by systemd are subject to the same rules as configured ones.

## MCP

`smartspk-mcp.socket` and `smartspk-mcp.service` offer MCP without any network.
Folder and user are set with `systemctl edit smartspk-mcp.service`:

```ini
[Service]
Environment=SMARTSPK_MCP_ROOT=/srv/spk
Environment=SMARTSPK_MCP_USER=1000
```

Clients then use the command `smartspk mcp-connect /run/smartspk/mcp.sock`.

## Who may connect

- The **access rights** of the socket decide first. It appears under its name
  only when they are set. The default is 0660, for MCP 0600.
- With `socket_users` or `--allow-user`, smartspk also asks the kernel **which
  user** is connecting and refuses everyone else, including root.
- The user 65534 can never be admitted. Inside of containers and user namespaces
  the kernel uses it for everyone it cannot name. For the same reason, do not
  combine these lists with `PrivateUsers=yes`.
- **Folders everyone can write to**, such as `/tmp`, are refused, because anyone
  could take the name of the socket there.
- **Existing files** are left alone, except for an abandoned socket of the same
  user. A socket in use is not taken over.
