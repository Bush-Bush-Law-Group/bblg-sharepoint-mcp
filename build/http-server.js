/**
 * Hosted mode (MCP_TRANSPORT=http): the connector as a remote MCP server for cloud agents such as
 * Grok Bot, with per-user Microsoft sign-in.
 *
 *   POST/GET/DELETE /mcp                      MCP Streamable HTTP, Bearer token required
 *   /.well-known/oauth-protected-resource[/mcp], /.well-known/oauth-authorization-server
 *   /authorize, /token, /register, /revoke    OAuth 2.1 for MCP clients (SDK mcpAuthRouter)
 *   GET <OAUTH_REDIRECT_URI path>              Microsoft's redirect back after sign-in
 *   GET /connect                               sign in with Microsoft and get a personal key
 *   GET /healthz                               liveness, no auth
 *
 * Each MCP session gets its own createMcpServer() instance bound to the Bearer token's user, and
 * every later request on that session must carry a token for the same user.
 */
import express from "express";
import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";
import { mcpAuthRouter, getOAuthProtectedResourceMetadataUrl } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import { logger } from "./logger.js";
import { readPositiveInt } from "./constants.js";
import { createGraphClient } from "./graph-client.js";
import { EncryptedJsonStore, parseEncryptionKey } from "./secure-store.js";
import { EntraUpstream } from "./entra-upstream.js";
import { ConnectorAuthProvider, SignInError, emptyStoreDocument } from "./oauth-provider.js";
import { DelegatedAuthManager } from "./delegated-auth.js";
import { requestContext } from "./request-context.js";
const MULTI_TENANT = new Set(["common", "organizations", "consumers"]);
const SCOPES_SUPPORTED = ["sharepoint"];
/** stdout carries no protocol in HTTP mode, so short operational lines go to the container log too. */
function say(message) {
    process.stdout.write(`[sharepoint-mcp] ${message}\n`);
}
export function readHttpConfig(env = process.env) {
    const missing = ["PUBLIC_BASE_URL", "TENANT_ID", "CLIENT_ID", "DATA_ENCRYPTION_KEY"].filter((name) => !env[name]?.trim());
    if (missing.length > 0) {
        throw new Error(`HTTP mode needs ${missing.join(", ")}. See DEPLOY.md.`);
    }
    let publicBaseUrl;
    try {
        publicBaseUrl = new URL(env.PUBLIC_BASE_URL.trim());
    }
    catch {
        throw new Error(`PUBLIC_BASE_URL is not a valid URL: ${env.PUBLIC_BASE_URL}`);
    }
    if (publicBaseUrl.pathname !== "/" || publicBaseUrl.search || publicBaseUrl.hash) {
        throw new Error("PUBLIC_BASE_URL must be an origin only, e.g. https://203-0-113-10.sslip.io");
    }
    const tenantId = env.TENANT_ID.trim();
    if (MULTI_TENANT.has(tenantId.toLowerCase())) {
        throw new Error("HTTP mode needs your organisation's TENANT_ID (a GUID), not 'common': only your firm's accounts may sign in");
    }
    const redirectUri = env.OAUTH_REDIRECT_URI?.trim() || new URL("/oauth/callback", publicBaseUrl).href;
    const callbackPath = new URL(redirectUri).pathname || "/";
    if (["/mcp", "/authorize", "/token", "/register", "/revoke", "/connect", "/healthz"].includes(callbackPath)) {
        throw new Error(`OAUTH_REDIRECT_URI path ${callbackPath} collides with a connector endpoint`);
    }
    return {
        publicBaseUrl,
        tenantId,
        clientId: env.CLIENT_ID.trim(),
        clientSecret: env.OAUTH_CLIENT_SECRET?.trim() || undefined,
        redirectUri,
        callbackPath,
        authorityHost: env.ENTRA_AUTHORITY_HOST?.trim() || undefined,
        encryptionKey: env.DATA_ENCRYPTION_KEY,
        dataDir: env.DATA_DIR?.trim() || path.join(os.homedir(), ".sharepoint-mcp", "hosted"),
        host: env.HOST?.trim() || "0.0.0.0",
        port: readPositiveInt("PORT", 8080, { min: 1, max: 65535 }),
        personalKeyTtlDays: readPositiveInt("PERSONAL_KEY_TTL_DAYS", 180, { min: 1, max: 3650 }),
        sessionIdleMs: readPositiveInt("SESSION_IDLE_MINUTES", 120, { min: 5, max: 7 * 24 * 60 }) * 60 * 1000,
        maxBody: env.MAX_REQUEST_BODY?.trim() || "150mb",
        trustProxy: env.TRUST_PROXY?.trim() || "loopback, linklocal, uniquelocal",
    };
}
function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);
}
function sendPage(res, status, title, bodyHtml) {
    res.status(status);
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    res.type("html").send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title><style>
body{font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;max-width:720px;margin:40px auto;padding:0 16px;color:#1d1d1f;background:#fff}
@media (prefers-color-scheme:dark){body{color:#e8e8e8;background:#161616}code,pre{background:#262626!important}}
code,pre{background:#f2f2f2;border-radius:6px;padding:2px 6px;word-break:break-all}pre{padding:12px;white-space:pre-wrap}
.warn{border-left:4px solid #c27c0e;padding-left:12px}</style></head><body><h1>${escapeHtml(title)}</h1>${bodyHtml}</body></html>`);
}
function jsonRpcError(res, status, code, message) {
    res.status(status).json({ jsonrpc: "2.0", error: { code, message }, id: null });
}
export async function startHttpServer({ createMcpServer, version, env = process.env, fetchImpl }) {
    const config = readHttpConfig(env);
    const store = new EncryptedJsonStore(path.join(config.dataDir, "connector-store.enc"), parseEncryptionKey(config.encryptionKey), emptyStoreDocument);
    await store.open();
    const upstream = new EntraUpstream({
        tenantId: config.tenantId,
        clientId: config.clientId,
        clientSecret: config.clientSecret,
        redirectUri: config.redirectUri,
        authorityHost: config.authorityHost,
        fetchImpl,
    });
    const managers = new Map();
    const sessions = new Map();
    // eslint-disable-next-line prefer-const
    let provider;
    function managerFor(userKey) {
        let manager = managers.get(userKey);
        if (!manager) {
            manager = new DelegatedAuthManager({ userKey, store, upstream, signOut: (key) => provider.signOutUser(key) });
            managers.set(userKey, manager);
        }
        return manager;
    }
    provider = new ConnectorAuthProvider({
        store,
        upstream,
        personalKeyTtlDays: config.personalKeyTtlDays,
        onSignedIn: (userKey, signedIn) => {
            const manager = managerFor(userKey);
            manager.tokens.clear();
            manager.seed(signedIn.accessToken, signedIn.expiresAt);
        },
    });
    const mcpUrl = new URL("/mcp", config.publicBaseUrl);
    const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(mcpUrl);
    const app = express();
    app.disable("x-powered-by");
    app.set("trust proxy", config.trustProxy);
    app.use((_req, res, next) => {
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Referrer-Policy", "no-referrer");
        next();
    });
    app.get("/healthz", (_req, res) => {
        res.json({ status: "ok", version, sessions: sessions.size });
    });
    app.use(mcpAuthRouter({
        provider,
        issuerUrl: config.publicBaseUrl,
        resourceServerUrl: mcpUrl,
        scopesSupported: SCOPES_SUPPORTED,
        resourceName: "BBLG SharePoint (Microsoft Graph)",
        // Registered MCP clients keep working: no 30-day expiry on their client secrets.
        clientRegistrationOptions: { clientSecretExpirySeconds: 0 },
    }));
    // Some clients look for the protected-resource document at the root rather than under /mcp.
    app.get("/.well-known/oauth-protected-resource", (_req, res) => {
        res.json({
            resource: mcpUrl.href,
            authorization_servers: [config.publicBaseUrl.href],
            scopes_supported: SCOPES_SUPPORTED,
            resource_name: "BBLG SharePoint (Microsoft Graph)",
            bearer_methods_supported: ["header"],
        });
    });
    app.get(config.callbackPath, async (req, res, next) => {
        if (req.query.state === undefined && req.query.code === undefined && req.query.error === undefined) {
            next();
            return;
        }
        try {
            const outcome = await provider.completeSignIn(req.query);
            if (outcome.redirect) {
                res.setHeader("Cache-Control", "no-store");
                res.redirect(302, outcome.redirect);
                return;
            }
            sendPage(res, 200, "SharePoint connector key", `
<p>Signed in as <strong>${escapeHtml(outcome.user.username)}</strong>. This is your personal connector key. It is shown once; copy it now.</p>
<pre>${escapeHtml(outcome.personalKey)}</pre>
<p>It expires on ${escapeHtml(new Date(outcome.expiresAt).toUTCString())}.</p>
<h2>Add it to Grok Bot</h2>
<p>Tell Grok Bot in chat to add a custom remote MCP server:</p>
<pre>Name: SharePoint
URL: ${escapeHtml(mcpUrl.href)}
Header: Authorization: Bearer ${escapeHtml(outcome.personalKey)}</pre>
<p class="warn">Anyone holding this key can use SharePoint and OneDrive as you, with your permissions. Don't share it. To revoke it (and every other connection you have), run the connector's <code>logout</code> tool.</p>`);
        }
        catch (error) {
            logger.error("Sign-in callback failed", error);
            const message = error instanceof SignInError ? error.message : `Sign-in could not be completed: ${error?.message ?? error}`;
            sendPage(res, 400, "Sign-in failed", `<p>${escapeHtml(message)}</p><p><a href="/connect">Try again</a></p>`);
        }
    });
    app.get("/connect", (_req, res) => {
        res.setHeader("Cache-Control", "no-store");
        res.redirect(302, provider.beginPersonalKeySignIn());
    });
    app.get("/", (_req, res) => {
        sendPage(res, 200, "BBLG SharePoint connector", `
<p>This is a remote MCP server for SharePoint and OneDrive. Each person signs in with their own Microsoft account and gets only their own access.</p>
<p>MCP server URL: <code>${escapeHtml(mcpUrl.href)}</code></p>
<ul><li><strong>Clients with OAuth</strong>: add the URL above; the client opens Microsoft sign-in.</li>
<li><strong>Clients that need a static header</strong>: <a href="/connect">sign in here</a> to get a personal key.</li></ul>`);
    });
    const bearer = requireBearerAuth({ verifier: provider, resourceMetadataUrl });
    const jsonBody = express.json({ limit: config.maxBody });
    async function handleMcp(req, res) {
        const userKey = req.auth?.extra?.userKey;
        const actor = req.auth?.extra?.username;
        const sessionId = req.headers["mcp-session-id"];
        const inContext = (fn) => requestContext.run({ actor, userKey }, fn);
        try {
            if (typeof sessionId === "string" && sessionId) {
                const session = sessions.get(sessionId);
                if (!session) {
                    jsonRpcError(res, 404, -32001, "Session not found");
                    return;
                }
                if (session.userKey !== userKey) {
                    logger.audit("SESSION_USER_MISMATCH", { action: "MCP_REQUEST", result: "FAILURE", targetResource: `session:${sessionId}` });
                    jsonRpcError(res, 403, -32003, "This MCP session belongs to a different user");
                    return;
                }
                session.lastSeen = Date.now();
                await inContext(() => session.transport.handleRequest(req, res, req.body));
                return;
            }
            if (req.method === "POST" && isInitializeRequest(req.body)) {
                const authManager = managerFor(userKey);
                const instance = createMcpServer({
                    authManager,
                    graphClient: createGraphClient(authManager.getGraphAuthProvider()),
                    authInitialization: { state: "ready" },
                    subject: `user:${userKey}`,
                    hosted: true,
                });
                const transport = new StreamableHTTPServerTransport({
                    sessionIdGenerator: () => crypto.randomUUID(),
                    onsessioninitialized: (id) => {
                        sessions.set(id, { transport, instance, userKey, lastSeen: Date.now() });
                    },
                });
                transport.onclose = () => {
                    if (transport.sessionId)
                        sessions.delete(transport.sessionId);
                    instance.dispose();
                };
                await instance.server.connect(transport);
                await inContext(() => transport.handleRequest(req, res, req.body));
                return;
            }
            jsonRpcError(res, 400, -32000, "Bad Request: no valid MCP session. Send an initialize request first.");
        }
        catch (error) {
            logger.error("MCP request failed", error);
            if (!res.headersSent)
                jsonRpcError(res, 500, -32603, "Internal server error");
        }
    }
    app.post("/mcp", bearer, jsonBody, handleMcp);
    app.get("/mcp", bearer, handleMcp);
    app.delete("/mcp", bearer, handleMcp);
    app.use((error, _req, res, _next) => {
        logger.error("HTTP request error", error);
        if (res.headersSent)
            return;
        const status = error?.status ?? error?.statusCode ?? 500;
        res.status(status >= 400 && status < 600 ? status : 500).json({ error: status === 413 ? "Request body too large" : "Bad request" });
    });
    const sweeper = setInterval(() => {
        const cutoff = Date.now() - config.sessionIdleMs;
        for (const [id, session] of sessions) {
            if (session.lastSeen < cutoff) {
                sessions.delete(id);
                session.transport.close().catch(() => undefined);
            }
        }
        provider.sweep().catch((error) => logger.error("Credential sweep failed", error));
    }, 5 * 60 * 1000);
    sweeper.unref();
    const httpServer = await new Promise((resolve, reject) => {
        const listener = app.listen(config.port, config.host, () => resolve(listener));
        listener.once("error", reject);
    });
    say(`v${version} listening on ${config.host}:${config.port}; MCP URL ${mcpUrl.href}; Microsoft redirect ${config.redirectUri}`);
    logger.info("HTTP mode started", { mcpUrl: mcpUrl.href, redirectUri: config.redirectUri, dataDir: config.dataDir });
    const shutdown = (signal) => {
        say(`${signal} received, closing ${sessions.size} session(s)`);
        clearInterval(sweeper);
        for (const session of sessions.values())
            session.transport.close().catch(() => undefined);
        httpServer.close(() => process.exit(0));
        setTimeout(() => process.exit(0), 5000).unref();
    };
    process.once("SIGTERM", () => shutdown("SIGTERM"));
    process.once("SIGINT", () => shutdown("SIGINT"));
    return { app, httpServer, provider, store, sessions, config, close: () => new Promise((resolve) => { clearInterval(sweeper); for (const s of sessions.values()) s.transport.close().catch(() => undefined); httpServer.close(() => resolve()); }) };
}
