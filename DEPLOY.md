# Deploying the hosted SharePoint connector (DigitalOcean + Grok Bot)

This branch (`docker-deploy`) runs the connector as a **remote MCP server over HTTPS** with **per-user Microsoft sign-in**. Each person connects Grok Bot with their own Microsoft account and gets only their own SharePoint/OneDrive access. There is no app-only (firm-wide) access and, by default, no client secret.

```
Grok Bot ──HTTPS──> Caddy (Let's Encrypt) ──> sharepoint-mcp :8080 ──> Microsoft Graph
                                                   │                       (as the signed-in user)
                                                   └─ /data: encrypted per-user sessions + audit log
```

The firm's deployment is at **`https://spmcp.bushlawgrp.com/mcp`** (Droplet `159.223.118.68`). Below, `<PUBLIC_HOST>` means `spmcp.bushlawgrp.com`.

## How people connect

Sign-in uses a Microsoft **device code** by default:
1. The connector shows the person a short code.
2. They open the Microsoft link the page shows (currently `login.microsoft.com/device`), enter the code there and sign in with their own account.
3. The connector's page notices within a few seconds and carries on.

There are two ways to start it:

1. **OAuth (preferred).** In Grok Bot, add a custom remote MCP server with the URL `https://<PUBLIC_HOST>/mcp`. Grok opens the connector's sign-in page, which shows the code. After sign-in, the page returns to Grok Bot by itself.
2. **Personal key (fallback, if Grok's OAuth for custom servers fails).** The person opens `https://<PUBLIC_HOST>/connect` and enters the code shown the same way. They copy the key it then displays, and tell Grok Bot in chat to add the server with the header `Authorization: Bearer <key>`. Keys last 180 days by default.

The `logout` tool signs that person out everywhere: it deletes their stored Microsoft session, their OAuth tokens and their personal keys.

## 1. Entra app: no change needed

Device-code sign-in doesn't redirect back to the server, so the app registration **Grok Bot SharePoint MCP** (`c69cdf91-8174-4afe-bf21-b3e827f65baa`) needs no new redirect URI and no secret. It needs only what it already has:
- **Allow public client flows = Yes** (Authentication tab)
- the delegated permissions with tenant-wide consent

If sign-in fails with `AADSTS7000218` or `invalid_client`, "Allow public client flows" has been turned off. If it fails with `AADSTS53003` ("blocked by Conditional Access"), the tenant blocks the device-code flow. In that case, use the redirect method instead:

**Optional redirect method** (one click less per sign-in; needs an Entra change):
1. IT adds `https://<PUBLIC_HOST>/oauth/callback` under Authentication → **Mobile and desktop applications**.
2. Set `SIGN_IN_METHOD=redirect` in `.env` and run `docker compose up -d`.

Grok then sends people straight to Microsoft's sign-in page, and Microsoft returns them to the connector. Register the address under **Mobile and desktop applications**, not **Web**: under Web, Microsoft demands a client secret (`AADSTS7000218`).

## 2. Create the Droplet

In the DigitalOcean console:

- **Create → Droplets**. Choose the Marketplace image **Docker on Ubuntu 24.04**, the **Basic, 2 GB RAM** plan (document parsing needs the memory), and your SSH key.
- **Networking → Firewalls**: allow inbound TCP 22 (from your IP only), 80 and 443. Attach the firewall to the Droplet.
- Note the Droplet's public IPv4, e.g. `203.0.113.10`.
- **DNS (GoDaddy, domain `bushlawgrp.com`)**: under DNS → Add New Record, add type **A**, name `spmcp`, value = the Droplet's IPv4, TTL 600 seconds. Don't add an AAAA record. Check that `dig +short spmcp.bushlawgrp.com` prints the IP before you start the containers. Caddy gets the HTTPS certificate only after the name resolves to the Droplet.
- No domain? Use the IP with dashes plus `.sslip.io` as the hostname, e.g. `203-0-113-10.sslip.io`. That needs no DNS.

## 3. Install and start

SSH in, then run:

```bash
ssh root@203.0.113.10
```

```bash
git clone -b docker-deploy https://github.com/Bush-Bush-Law-Group/bblg-sharepoint-mcp.git /opt/bblg-sharepoint-mcp
```

If the repository is private, git asks for a username and password. Use your GitHub username and a fine-grained personal access token with read-only **Contents** access to this repository.

```bash
cd /opt/bblg-sharepoint-mcp && cp .env.example .env
```

```bash
sed -i "s/^DATA_ENCRYPTION_KEY=.*/DATA_ENCRYPTION_KEY=$(openssl rand -base64 32)/" .env
```

`.env.example` already sets `PUBLIC_HOST=spmcp.bushlawgrp.com`. For another name, change it:

```bash
sed -i "s/^PUBLIC_HOST=.*/PUBLIC_HOST=spmcp.bushlawgrp.com/" .env
```

```bash
grep -E '^(PUBLIC_HOST|TENANT_ID|CLIENT_ID)=' .env
```

Copy the `DATA_ENCRYPTION_KEY` line from `.env` into the firm's password manager. If you lose it, every user has to sign in again.

```bash
docker compose up -d --build
```

## 4. Check it

```bash
docker compose ps
```

```bash
curl -s https://$(grep ^PUBLIC_HOST= .env | cut -d= -f2)/healthz
```

Expected output: `{"status":"ok","version":"0.2.0-bblg.1",...}`. The first HTTPS request can take about 30 seconds while Caddy gets the certificate.

```bash
docker compose logs --tail=50 sharepoint-mcp caddy
```

Then open `https://<PUBLIC_HOST>/connect` in a browser:
1. Open the Microsoft link it shows (`login.microsoft.com/device`), enter the code there and sign in.
2. Go back to the connector's tab. Within a few seconds it shows a personal key, which confirms Microsoft sign-in works end to end.

The key's owner can revoke it with the `logout` tool.

## 5. Add it to Grok Bot

- **OAuth:** add a custom remote MCP server named `SharePoint` with the URL `https://<PUBLIC_HOST>/mcp`. On the connector page that opens, open the Microsoft link it shows, enter the code there, then go back to that page.
- **Fallback:** if adding it fails with "fetch failed" or a redirect error before the connector's sign-in page appears, use the personal key from `/connect` and tell Grok Bot: "Add a custom remote MCP server named SharePoint, URL `https://<PUBLIC_HOST>/mcp`, with header `Authorization: Bearer <key>`."
- On a Grok Business/Enterprise team, an admin may have to add the server URL to the team's allowed connectors first.
- Test it by asking Grok Bot to run `get-auth-status`. It should show `"authMode": "oauth_delegated"` and your account.

## Operations

| Task | Command (in `/opt/bblg-sharepoint-mcp`) |
|---|---|
| Update to the latest branch | `git pull && docker compose up -d --build` |
| Logs | `docker compose logs -f sharepoint-mcp` |
| Audit log (who did what) | `docker compose exec sharepoint-mcp tail -n 50 /data/logs/mcp-audit.log` |
| Restart | `docker compose restart sharepoint-mcp` |
| Change the hostname | Point the new name's DNS A record at the Droplet first. Then set `PUBLIC_HOST` in `.env` and run `docker compose up -d`. The old URL stops working: everyone changes the URL in Grok Bot, and OAuth users sign in again. Personal keys keep working. With `SIGN_IN_METHOD=redirect`, IT must also register `https://<new host>/oauth/callback`. |
| Emergency read-only | add `EMERGENCY_READONLY=true` under `environment:` in `docker-compose.yml`, then `docker compose up -d` |
| Back up sessions | `docker run --rm -v bblg-sharepoint-mcp_connector-data:/d -v $PWD:/b alpine tar czf /b/connector-data.tgz -C /d .` (encrypted; useless without the key) |

## Settings (`.env`)

| Variable | Purpose | Default |
|---|---|---|
| `PUBLIC_HOST` | Public hostname Caddy serves and gets a certificate for | required |
| `TENANT_ID`, `CLIENT_ID` | Entra tenant and app registration | required |
| `DATA_ENCRYPTION_KEY` | AES-256 key for the session store (`openssl rand -base64 32`) | required |
| `SIGN_IN_METHOD` | `device_code` (no Entra change) or `redirect` (needs the callback URI registered) | `device_code` |
| `OAUTH_CLIENT_SECRET` | Only for `redirect` with the URI on the Web platform and a secret | empty |
| `CONFIRM_WRITES` | `false`, because Grok Bot auto-declines MCP confirmation forms | `false` |
| `ENABLE_AUDIT_LOG` | One JSON line per sign-in, write and block, with the acting user | `true` |
| `RATE_LIMIT_MAX` | Tool calls per minute, per user | `100` |
| `PERSONAL_KEY_TTL_DAYS` | Lifetime of `/connect` keys | `180` |

Other settings from README.md (`MAX_FILE_DOWNLOAD_SIZE`, `EMERGENCY_READONLY`, etc.) can be added under `environment:` in `docker-compose.yml`.

## Security notes

- Microsoft refresh tokens are stored only in `/data/store/connector-store.enc`, encrypted with `DATA_ENCRYPTION_KEY`. The connector stores only SHA-256 hashes of its own tokens and keys.
- An MCP session is bound to the user who opened it. A token for another user is refused on that session.
- Only accounts from `TENANT_ID` can sign in.
- **Device-code phishing.** Whoever opens a sign-in page gets the account of whoever enters its code. Never enter a code you didn't start yourself; the sign-in page says the same. Microsoft names the app (Grok Bot SharePoint MCP) before the person signs in. If that risk is unacceptable, use the redirect method, or block device code with Conditional Access.
- Device codes expire after 15 minutes. `/connect` is limited to 10 starts per IP per 15 minutes.
- `/mcp` requires a Bearer token. Discovery metadata, `/authorize`, `/token`, `/register`, `/connect` and `/healthz` are public by design, and the OAuth endpoints are rate limited.
- `saveToPath` on `download-file`/`get_content` writes to the **server's** disk, inside the container. For Grok Bot, use inline downloads.
