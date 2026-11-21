# Deploying the hosted SharePoint connector (DigitalOcean + Grok Bot)

This branch (`docker-deploy`) runs the connector as a **remote MCP server over HTTPS** with **per-user Microsoft sign-in**. Each person connects Grok Bot with their own Microsoft account and gets only their own SharePoint/OneDrive access. There is no app-only (firm-wide) access and, by default, no client secret.

```
Grok Bot ──HTTPS──> Caddy (Let's Encrypt) ──> sharepoint-mcp :8080 ──> Microsoft Graph
                                                   │                       (as the signed-in user)
                                                   └─ /data: encrypted per-user sessions + audit log
```

## How people connect

1. **OAuth (preferred).** In Grok Bot, add a custom remote MCP server with the URL `https://<PUBLIC_HOST>/mcp`. Grok opens Microsoft sign-in; the person signs in with their own account.
2. **Personal key (fallback, if Grok's OAuth for custom servers fails).** The person opens `https://<PUBLIC_HOST>/connect`, signs in with Microsoft, and copies the key shown. They then tell Grok Bot in chat to add the server with the header `Authorization: Bearer <key>`. Keys last 180 days by default.

The `logout` tool signs that person out everywhere: it deletes their stored Microsoft session, their OAuth tokens and their personal keys.

## 1. One-time Entra change (IT)

In Entra admin center → App registrations → **Grok Bot SharePoint MCP** (`c69cdf91-8174-4afe-bf21-b3e827f65baa`) → Authentication:

- Under **Mobile and desktop applications**, add the redirect URI `https://<PUBLIC_HOST>/oauth/callback`. Example: `https://203-0-113-10.sslip.io/oauth/callback`.
- Leave **Allow public client flows = Yes**. No secret and no API permission changes are needed. The delegated permissions and tenant-wide consent stay as they are.

If Microsoft sign-in later fails with `AADSTS7000218` ("client_assertion or client_secret required"), the redirect URI was added under the **Web** platform. Move it to **Mobile and desktop applications**. The alternative is to keep it under Web, create a client secret, and put it in `OAUTH_CLIENT_SECRET`, which needs a firm policy decision because the firm removed all secrets.

## 2. Create the Droplet

In the DigitalOcean console:

- **Create → Droplets**. Choose the Marketplace image **Docker on Ubuntu 24.04**, the **Basic, 2 GB RAM** plan (document parsing needs the memory), and your SSH key.
- **Networking → Firewalls**: allow inbound TCP 22 (from your IP only), 80 and 443. Attach the firewall to the Droplet.
- Note the Droplet's public IPv4, e.g. `203.0.113.10`. Your hostname is that IP with dashes plus `.sslip.io`: `203-0-113-10.sslip.io`. You need no DNS setup.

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

```bash
sed -i "s/^PUBLIC_HOST=.*/PUBLIC_HOST=$(curl -s -4 ifconfig.me | tr . -).sslip.io/" .env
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

Then open `https://<PUBLIC_HOST>/connect` in a browser and sign in. A page with a personal key confirms Microsoft sign-in works end to end. The key's owner can revoke it with the `logout` tool.

## 5. Add it to Grok Bot

- **OAuth:** add a custom remote MCP server named `SharePoint` with the URL `https://<PUBLIC_HOST>/mcp`, then complete Microsoft sign-in.
- **Fallback:** if adding it fails with "fetch failed" or a redirect error before the Microsoft page appears, use the personal key from `/connect` and tell Grok Bot: "Add a custom remote MCP server named SharePoint, URL `https://<PUBLIC_HOST>/mcp`, with header `Authorization: Bearer <key>`."
- On a Grok Business/Enterprise team, an admin may have to add the server URL to the team's allowed connectors first.
- Test it by asking Grok Bot to run `get-auth-status`. It should show `"authMode": "oauth_delegated"` and your account.

## Operations

| Task | Command (in `/opt/bblg-sharepoint-mcp`) |
|---|---|
| Update to the latest branch | `git pull && docker compose up -d --build` |
| Logs | `docker compose logs -f sharepoint-mcp` |
| Audit log (who did what) | `docker compose exec sharepoint-mcp tail -n 50 /data/logs/mcp-audit.log` |
| Restart | `docker compose restart sharepoint-mcp` |
| Emergency read-only | add `EMERGENCY_READONLY=true` under `environment:` in `docker-compose.yml`, then `docker compose up -d` |
| Back up sessions | `docker run --rm -v bblg-sharepoint-mcp_connector-data:/d -v $PWD:/b alpine tar czf /b/connector-data.tgz -C /d .` (encrypted; useless without the key) |

## Settings (`.env`)

| Variable | Purpose | Default |
|---|---|---|
| `PUBLIC_HOST` | Public hostname Caddy serves and gets a certificate for | required |
| `TENANT_ID`, `CLIENT_ID` | Entra tenant and app registration | required |
| `DATA_ENCRYPTION_KEY` | AES-256 key for the session store (`openssl rand -base64 32`) | required |
| `OAUTH_CLIENT_SECRET` | Only when the redirect URI is on the Web platform with a secret | empty |
| `CONFIRM_WRITES` | `false`, because Grok Bot auto-declines MCP confirmation forms | `false` |
| `ENABLE_AUDIT_LOG` | One JSON line per sign-in, write and block, with the acting user | `true` |
| `RATE_LIMIT_MAX` | Tool calls per minute, per user | `100` |
| `PERSONAL_KEY_TTL_DAYS` | Lifetime of `/connect` keys | `180` |

Other settings from README.md (`MAX_FILE_DOWNLOAD_SIZE`, `EMERGENCY_READONLY`, etc.) can be added under `environment:` in `docker-compose.yml`.

## Security notes

- Microsoft refresh tokens are stored only in `/data/store/connector-store.enc`, encrypted with `DATA_ENCRYPTION_KEY`. The connector stores only SHA-256 hashes of its own tokens and keys.
- An MCP session is bound to the user who opened it. A token for another user is refused on that session.
- Only accounts from `TENANT_ID` can sign in.
- `/mcp` requires a Bearer token. Discovery metadata, `/authorize`, `/token`, `/register`, `/connect` and `/healthz` are public by design, and the OAuth endpoints are rate limited.
- `saveToPath` on `download-file`/`get_content` writes to the **server's** disk, inside the container. For Grok Bot, use inline downloads.
