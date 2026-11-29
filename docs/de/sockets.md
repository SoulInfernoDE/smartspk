# Sockets

[English](../en/sockets.md)

Programme auf demselben Rechner brauchen keinen Netzwerkport, um miteinander zu
sprechen. smartspk kann Unix-Sockets für die Paketquelle und für MCP verwenden
und Sockets von systemd übernehmen.

## Paketquelle

```toml
folder = "/srv/spk"
listen = "unix:/run/smartspk/http.sock"
public_url = "https://packages.example.com"
socket_mode = "0660"
trust_socket_proxy = true
```

Mit `trust_socket_proxy` glaubt smartspk die Client-Adressen, die der Proxy
weitergibt. Nur einschalten, wenn sich niemand außer dem Proxy verbinden kann.
Ohne diese Einstellung teilen sich alle Geräte ein Anfragelimit, und
`allow_from` wird abgelehnt. Für nginx:

```nginx
location / {
    proxy_pass http://unix:/run/smartspk/http.sock;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

## Socket-Aktivierung

Mit `listen = "systemd"` öffnet systemd den Socket und startet smartspk bei der
ersten Verbindung. Der Dienst braucht dann gar kein Netz:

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

Für Sockets von systemd gelten dieselben Regeln wie für konfigurierte.

## MCP

`smartspk-mcp.socket` und `smartspk-mcp.service` bieten MCP ganz ohne Netz.
Ordner und Benutzer werden mit `systemctl edit smartspk-mcp.service` gesetzt:

```ini
[Service]
Environment=SMARTSPK_MCP_ROOT=/srv/spk
Environment=SMARTSPK_MCP_USER=1000
```

Clients verwenden dann den Befehl `smartspk mcp-connect /run/smartspk/mcp.sock`.

## Wer sich verbinden darf

- Zuerst entscheiden die **Zugriffsrechte** des Sockets. Er erscheint unter seinem
  Namen erst, wenn sie gesetzt sind. Vorgabe ist 0660, für MCP 0600.
- Mit `socket_users` oder `--allow-user` fragt smartspk außerdem den Kernel,
  **welcher Benutzer** sich verbindet, und weist alle anderen ab, auch root.
- Der Benutzer 65534 lässt sich nie zulassen. In Containern und
  Benutzer-Namensräumen verwendet der Kernel ihn für alle, die er nicht benennen
  kann. Aus demselben Grund diese Listen nicht mit `PrivateUsers=yes` verbinden.
- **Ordner, in die jeder schreiben darf**, etwa `/tmp`, werden abgelehnt, weil dort
  jeder den Namen des Sockets belegen könnte.
- **Vorhandene Dateien** bleiben unangetastet, außer einem verwaisten Socket
  desselben Benutzers. Ein benutzter Socket wird nicht übernommen.
