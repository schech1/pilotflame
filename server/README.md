# Pilotflame server (self-hosted)

Your own MQTT relay between your hub and phones outside your Wi-Fi, plus ntfy for
generic pushes ("New message", "hub is back online"), instead of public brokers and ntfy.sh. Neither sees
message content: hub traffic is end-to-end encrypted and padded. Nothing is logged;
MQTT stores nothing, ntfy keeps a notice for 12 h. ntfy only accepts topics starting
with `gh-`, so it is not an open push service for others.

iPhones only get pushes through Apple, which ntfy reaches via ntfy.sh. So this ntfy
forwards a content-free "poll" to ntfy.sh (a hash of the topic URL, no text); the ntfy
app then fetches the message from your server. ntfy.sh learns *that* and *when* some
push happened, nothing else. Set `GH_NTFY_UPSTREAM=` (empty) in `.env` to turn this
off; iPhones then only see pushes when the ntfy app is open. Android is unaffected.

## Quick deploy to a Proxmox LXC or any Debian/Ubuntu machine

From your computer, in the repository:

```sh
./server/deploy.sh
```

It asks for the IP, the root password (or uses your SSH key), your domain and
how the server is reached, installs Docker if needed, copies this folder to
`/opt/pilotflame`, starts everything and prints the app code. Run it again to
update; settings and the relay password are kept. For an LXC, enable
*Options → Features → nesting* (and *keyctl* if unprivileged) first.

## Manual setup

Pick one of three ways to run it:

Option C is B with a tunnel you already run on another machine.

| | A) Own server | B) At home with Cloudflare Tunnel |
| --- | --- | --- |
| Where | VPS or any host with a public IP | Raspberry Pi, NAS, Mac at home |
| Open ports | 80, 443, 8883 (TCP) | none |
| Services | Mosquitto (TLS), ntfy, Caddy (Let's Encrypt, HTTPS) | Mosquitto (WebSocket), ntfy, cloudflared |
| Who sees metadata | your hosting provider | Cloudflare (terminates TLS: sees IPs, timing, relay password) |

*Direct connection* keeps using public STUN servers.

## A) Own server

1. Point a DNS name (e.g. `flame.example.com`) to the server.
2. Open ports 80, 443 and 8883 (TCP).
3. Configure and start:
   ```sh
   cp .env.example .env     # set GH_DOMAIN and GH_EMAIL
   ./setup.sh
   ```

## B) At home with a Cloudflare Tunnel

1. Your domain is managed by Cloudflare (its nameservers point to Cloudflare).
2. In the Cloudflare dashboard open **Zero Trust → Networks → Tunnels**, create a
   tunnel (type *Cloudflared*) and copy its token.
3. In the tunnel add two **public hostnames** for your domain (e.g. `flame.example.com`):
   - path `^/mqtt$` → service type **HTTP** → URL **`mqtt-ws:9001`**
   - no path → service type **HTTP** → URL **`ntfy:80`**

   Put the `/mqtt` entry first; Cloudflare uses the first match.
4. Configure and start:
   ```sh
   cp .env.example .env     # set GH_DOMAIN and CF_TUNNEL_TOKEN
   ./setup.sh
   ```

## C) You already run a Cloudflare Tunnel elsewhere

For example cloudflared in another LXC or VM on the same network.

1. Configure and start on the machine that runs Pilotflame:
   ```sh
   cp .env.example .env     # set GH_DOMAIN and GH_TUNNEL=external
   ./setup.sh
   ```
   MQTT-WebSocket is then open on port **9001** and ntfy on **8080** in your local
   network; `setup.sh` prints this machine's IP.
2. In your existing tunnel add two **public hostnames** for your domain:
   - path `^/mqtt$` → **HTTP** → `<ip>:9001`
   - no path → **HTTP** → `<ip>:8080`
3. Between the two machines the traffic is plain HTTP, so the relay password
   crosses your LAN unencrypted (messages stay end-to-end encrypted). Allow ports
   9001 and 8080 only from the tunnel machine, e.g. with the Proxmox firewall.

## In the app

`setup.sh` generates the relay password, starts the services and prints one code
(and a QR code if `qrencode` is installed). In the app open
**Settings → Self-hosted server** and scan or paste it. New hubs then use your
server automatically (relay and notifications); for an existing hub open it and choose
**Internet access → My server** (on the same Wi-Fi as the hub).

The code is a shared secret for using your relay. Anyone holding it can use
your relay bandwidth but cannot read messages; members receive it inside invites.

## Notes

- `setup.sh` stores the chosen mode in `.env` (`COMPOSE_PROFILES`), so
  `docker compose up -d` later starts the same services.
- Update with `docker compose pull && docker compose up -d`.
- To switch modes, change `.env` and run `./setup.sh` again; the password stays.
