// Offline end-to-end test of the hosted (HTTP) mode. Starts a fake Microsoft Entra token service and the
// real server (`MCP_TRANSPORT=http node build/main.js`), then acts as an MCP client like Grok Bot:
// discovery, dynamic client registration with Grok's redirect URIs, authorization code + PKCE through
// Microsoft sign-in, token refresh, per-user MCP sessions, the /connect personal-key page, logout,
// persistence across restarts, and refusal of a wrong encryption key. No network access is needed.
import assert from "node:assert/strict";
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TENANT = "11111111-2222-3333-4444-555555555555";
const CLIENT = "99999999-8888-7777-6666-555555555555";
const GROK_REDIRECTS = ["cursor://anysphere.cursor-mcp/oauth/callback", "https://cursor.com/agents/mcp/oauth/callback"];
const users = {
    alice: { oid: "aaaaaaaa-0000-0000-0000-000000000001", preferred_username: "alice@bblg.test", name: "Alice" },
    bob: { oid: "bbbbbbbb-0000-0000-0000-000000000002", preferred_username: "bob@bblg.test", name: "Bob" },
};
const b64u = (b) => Buffer.from(b).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const jwt = (claims) => `${b64u(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64u(JSON.stringify(claims))}.sig`;
const sha256url = (s) => b64u(crypto.createHash("sha256").update(s).digest());
let step = 0;
const ok = (label) => console.log(`  ok ${++step} - ${label}`);
// ---------- fake Entra ----------
const entra = { nextUser: "alice", codes: new Map(), refresh: new Map(), refreshCalls: 0, devices: new Map(), devicePolls: 0 };
/** What a person does at microsoft.com/devicelogin: enter the code and sign in (or decline). */
entra.enterDeviceCode = (userCode, userName, decline = false) => {
    const device = [...entra.devices.values()].find((d) => d.userCode === userCode);
    assert.ok(device, `device code ${userCode} was issued`);
    if (decline) device.declined = true;
    else device.user = userName;
};
const fakeEntra = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    if (url.pathname === `/${TENANT}/oauth2/v2.0/devicecode` && req.method === "POST") {
        let body = "";
        for await (const chunk of req) body += chunk;
        const form = new URLSearchParams(body);
        assert.equal(form.get("client_id"), CLIENT);
        assert.match(form.get("scope"), /offline_access/);
        assert.equal(form.get("client_secret"), null);
        const deviceCode = `entra-device-${crypto.randomUUID()}`;
        const userCode = crypto.randomBytes(4).toString("hex").toUpperCase();
        entra.devices.set(deviceCode, { userCode, user: null, declined: false });
        res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({
            device_code: deviceCode, user_code: userCode, verification_uri: "https://microsoft.com/devicelogin",
            expires_in: 900, interval: 1, message: `To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code ${userCode} to authenticate.`,
        }));
        return;
    }
    if (url.pathname === `/${TENANT}/oauth2/v2.0/authorize`) {
        const q = url.searchParams;
        assert.equal(q.get("client_id"), CLIENT);
        assert.equal(q.get("code_challenge_method"), "S256");
        assert.match(q.get("scope"), /offline_access/);
        const code = `entra-code-${crypto.randomUUID()}`;
        entra.codes.set(code, { user: entra.nextUser, challenge: q.get("code_challenge"), redirectUri: q.get("redirect_uri") });
        const back = new URL(q.get("redirect_uri"));
        back.searchParams.set("code", code);
        back.searchParams.set("state", q.get("state"));
        res.writeHead(302, { Location: back.href }).end();
        return;
    }
    if (url.pathname === `/${TENANT}/oauth2/v2.0/token` && req.method === "POST") {
        let body = "";
        for await (const chunk of req) body += chunk;
        const form = new URLSearchParams(body);
        let userName;
        if (form.get("grant_type") === "authorization_code") {
            const record = entra.codes.get(form.get("code"));
            entra.codes.delete(form.get("code"));
            if (!record || record.redirectUri !== form.get("redirect_uri") || sha256url(form.get("code_verifier")) !== record.challenge) {
                res.writeHead(400, { "Content-Type": "application/json" }).end(JSON.stringify({ error: "invalid_grant", error_description: "bad code" }));
                return;
            }
            userName = record.user;
        }
        else if (form.get("grant_type") === "urn:ietf:params:oauth:grant-type:device_code") {
            entra.devicePolls++;
            const device = entra.devices.get(form.get("device_code"));
            const error = !device ? "expired_token" : device.declined ? "authorization_declined" : !device.user ? "authorization_pending" : null;
            if (error) {
                res.writeHead(400, { "Content-Type": "application/json" }).end(JSON.stringify({ error, error_description: `AADSTS: ${error}` }));
                return;
            }
            entra.devices.delete(form.get("device_code"));
            userName = device.user;
        }
        else if (form.get("grant_type") === "refresh_token") {
            entra.refreshCalls++;
            userName = entra.refresh.get(form.get("refresh_token"));
            entra.refresh.delete(form.get("refresh_token"));
            if (!userName) {
                res.writeHead(400, { "Content-Type": "application/json" }).end(JSON.stringify({ error: "invalid_grant", error_description: "AADSTS70008: expired" }));
                return;
            }
        }
        const u = users[userName];
        const refreshToken = `entra-rt-${crypto.randomUUID()}`;
        entra.refresh.set(refreshToken, userName);
        res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({
            token_type: "Bearer", expires_in: 3600, scope: "https://graph.microsoft.com/User.Read https://graph.microsoft.com/Files.ReadWrite.All",
            access_token: jwt({ aud: "https://graph.microsoft.com", tid: TENANT, oid: u.oid, scp: "User.Read Files.ReadWrite.All Sites.ReadWrite.All" }),
            refresh_token: refreshToken,
            ...(form.get("grant_type") !== "refresh_token" ? { id_token: jwt({ aud: CLIENT, tid: TENANT, oid: u.oid, preferred_username: u.preferred_username, name: u.name }) } : {}),
        }));
        return;
    }
    res.writeHead(404).end();
});
await new Promise((r) => fakeEntra.listen(0, "127.0.0.1", r));
const entraPort = fakeEntra.address().port;
// ---------- connector process ----------
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "bblg-http-test-"));
const port = 38000 + Math.floor(Math.random() * 1000);
const base = `http://localhost:${port}`;
const key = crypto.randomBytes(32).toString("base64");
function startServer(encryptionKey = key, extraEnv = { SIGN_IN_METHOD: "redirect" }) {
    const child = spawn(process.execPath, [path.join(root, "build/main.js")], {
        env: {
            ...extraEnv,
            PATH: process.env.PATH, HOME: dataDir, MCP_TRANSPORT: "http", PORT: String(port), HOST: "127.0.0.1",
            PUBLIC_BASE_URL: base, TENANT_ID: TENANT, CLIENT_ID: CLIENT, DATA_ENCRYPTION_KEY: encryptionKey,
            DATA_DIR: path.join(dataDir, "data"), ENTRA_AUTHORITY_HOST: `http://127.0.0.1:${entraPort}`,
            CONFIRM_WRITES: "false", ENABLE_AUDIT_LOG: "true", LOG_DIR: path.join(dataDir, "logs"),
            EMERGENCY_STATE_DIR: path.join(dataDir, "state"), TOKEN_REVOCATION_DIR: path.join(dataDir, "state"),
        },
        stdio: ["ignore", "pipe", "pipe"],
    });
    let output = "";
    child.stdout.on("data", (d) => { output += d; });
    child.stderr.on("data", (d) => { output += d; });
    const ready = new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`server did not start:\n${output}`)), 20000);
        child.stdout.on("data", () => { if (output.includes("listening on")) { clearTimeout(timer); resolve(); } });
        child.once("exit", (code) => { clearTimeout(timer); reject(Object.assign(new Error(`server exited ${code}:\n${output}`), { exitCode: code, output })); });
    });
    return { child, ready, output: () => output };
}
const stop = (proc) => new Promise((r) => { proc.child.once("exit", r); proc.child.kill("SIGTERM"); });
// ---------- helpers ----------
async function rpc(token, body, sessionId) {
    const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: {
            "Content-Type": "application/json", Accept: "application/json, text/event-stream",
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
            ...(sessionId ? { "mcp-session-id": sessionId, "mcp-protocol-version": "2025-06-18" } : {}),
        },
        body: JSON.stringify(body),
    });
    const text = await res.text();
    let json = null;
    if ((res.headers.get("content-type") || "").includes("text/event-stream")) {
        const data = text.split("\n").filter((l) => l.startsWith("data:")).map((l) => JSON.parse(l.slice(5)));
        json = data.find((m) => m.id === body.id) ?? data.at(-1) ?? null;
    }
    else if (text) {
        json = JSON.parse(text);
    }
    return { status: res.status, headers: res.headers, json, sessionId: res.headers.get("mcp-session-id") };
}
async function openSession(token) {
    const init = await rpc(token, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "grok-bot-test", version: "1" } } });
    assert.equal(init.status, 200, JSON.stringify(init.json));
    assert.ok(init.sessionId, "session id issued");
    const note = await rpc(token, { jsonrpc: "2.0", method: "notifications/initialized" }, init.sessionId);
    assert.equal(note.status, 202);
    return init.sessionId;
}
async function callTool(token, sessionId, name, args = {}) {
    const res = await rpc(token, { jsonrpc: "2.0", id: Math.floor(Math.random() * 1e9), method: "tools/call", params: { name, arguments: args } }, sessionId);
    return res;
}
/** Drives a browser through /authorize -> Microsoft -> connector callback, returning the final redirect. */
async function browserSignIn(startUrl, asUser) {
    entra.nextUser = asUser;
    let url = startUrl;
    for (let hop = 0; hop < 5; hop++) {
        const res = await fetch(url, { redirect: "manual" });
        const location = res.headers.get("location");
        if (res.status !== 302 || !location) return { status: res.status, body: await res.text(), url };
        if (!location.startsWith("http")) return { status: 302, location };
        if (location.startsWith(GROK_REDIRECTS[1])) return { status: 302, location };
        url = location;
    }
    throw new Error("too many redirects");
}
async function grokOAuth(asUser, redirectUri = GROK_REDIRECTS[0]) {
    const reg = await fetch(`${base}/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_name: "Grok Bot", redirect_uris: GROK_REDIRECTS, token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] }) });
    assert.equal(reg.status, 201, await reg.clone().text());
    const client = await reg.json();
    const verifier = b64u(crypto.randomBytes(32));
    const authorize = new URL(`${base}/authorize`);
    authorize.search = new URLSearchParams({ response_type: "code", client_id: client.client_id, redirect_uri: redirectUri, code_challenge: sha256url(verifier), code_challenge_method: "S256", state: "grok-state-1", scope: "sharepoint", resource: `${base}/mcp` }).toString();
    const done = await browserSignIn(authorize.href, asUser);
    assert.equal(done.status, 302);
    const back = new URL(done.location);
    assert.equal(`${back.protocol}//${back.host}${back.pathname}`, redirectUri);
    assert.equal(back.searchParams.get("state"), "grok-state-1");
    const code = back.searchParams.get("code");
    assert.ok(code);
    const tokenRes = await fetch(`${base}/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: client.client_id, redirect_uri: redirectUri, resource: `${base}/mcp` }).toString() });
    assert.equal(tokenRes.status, 200, await tokenRes.clone().text());
    const tokens = await tokenRes.json();
    assert.match(tokens.access_token, /^bmat_/);
    assert.match(tokens.refresh_token, /^bmrt_/);
    return { client, tokens, code, verifier, redirectUri };
}
const statusOf = (res) => JSON.parse(res.json.result.content[0].text);
// ---------- run ----------
let server = startServer();
try {
    await server.ready;
    console.log("hosted mode e2e");
    const health = await (await fetch(`${base}/healthz`)).json();
    assert.equal(health.status, "ok");
    ok(`healthz answers (v${health.version})`);
    const prm = await (await fetch(`${base}/.well-known/oauth-protected-resource/mcp`)).json();
    assert.equal(prm.resource, `${base}/mcp`);
    assert.deepEqual(prm.authorization_servers, [`${base}/`]);
    const prmRoot = await (await fetch(`${base}/.well-known/oauth-protected-resource`)).json();
    assert.equal(prmRoot.resource, `${base}/mcp`);
    const asMeta = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();
    assert.equal(asMeta.registration_endpoint, `${base}/register`);
    assert.deepEqual(asMeta.code_challenge_methods_supported, ["S256"]);
    ok("protected-resource and authorization-server metadata published");
    const anon = await rpc(null, { jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    assert.equal(anon.status, 401);
    assert.match(anon.headers.get("www-authenticate"), /resource_metadata="http:\/\/localhost:\d+\/\.well-known\/oauth-protected-resource\/mcp"/);
    ok("unauthenticated /mcp gets 401 with resource_metadata");
    const alice = await grokOAuth("alice");
    ok("Grok-style DCR + PKCE through Microsoft sign-in (cursor:// redirect) issues connector tokens");
    const bobFlow = await grokOAuth("bob", GROK_REDIRECTS[1]);
    ok("same flow with the https://cursor.com/agents/mcp/oauth/callback redirect");
    const replay = await fetch(`${base}/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code: alice.code, code_verifier: alice.verifier, client_id: alice.client.client_id, redirect_uri: alice.redirectUri }).toString() });
    assert.equal(replay.status, 400);
    ok("authorization code is single-use");
    const aliceSession = await openSession(alice.tokens.access_token);
    const list = await rpc(alice.tokens.access_token, { jsonrpc: "2.0", id: 2, method: "tools/list" }, aliceSession);
    const names = list.json.result.tools.map((t) => t.name).sort();
    assert.equal(names.length, 12);
    assert.ok(names.includes("download-file") && names.includes("sharepoint-site-files"));
    ok(`MCP session for alice lists ${names.length} tools`);
    const aliceStatus = statusOf(await callTool(alice.tokens.access_token, aliceSession, "get-auth-status"));
    assert.equal(aliceStatus.authMode, "oauth_delegated");
    assert.equal(aliceStatus.isAuthenticated, true);
    assert.equal(aliceStatus.tokenStatus.account, "alice@bblg.test");
    assert.ok(aliceStatus.tokenStatus.scopes.includes("Files.ReadWrite.All"));
    ok("get-auth-status reports alice's own Microsoft session");
    const bobSession = await openSession(bobFlow.tokens.access_token);
    const bobStatus = statusOf(await callTool(bobFlow.tokens.access_token, bobSession, "get-auth-status"));
    assert.equal(bobStatus.tokenStatus.account, "bob@bblg.test");
    ok("bob's session runs as bob");
    const hijack = await callTool(bobFlow.tokens.access_token, aliceSession, "get-auth-status");
    assert.equal(hijack.status, 403);
    ok("bob's token cannot use alice's session (403)");
    const refreshed = await fetch(`${base}/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: alice.tokens.refresh_token, client_id: alice.client.client_id }).toString() });
    assert.equal(refreshed.status, 200);
    const aliceTokens2 = await refreshed.json();
    const reused = await fetch(`${base}/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: alice.tokens.refresh_token, client_id: alice.client.client_id }).toString() });
    assert.equal(reused.status, 400);
    ok("refresh token rotates; the old one is refused");
    const keyPage = await browserSignIn(`${base}/connect`, "alice");
    assert.equal(keyPage.status, 200);
    const personalKey = keyPage.body.match(/bmpk_[A-Za-z0-9_-]+/)?.[0];
    assert.ok(personalKey, "personal key shown");
    assert.ok(keyPage.body.includes(`${base}/mcp`));
    const keySession = await openSession(personalKey);
    assert.equal(statusOf(await callTool(personalKey, keySession, "get-auth-status")).tokenStatus.account, "alice@bblg.test");
    ok("/connect personal key works as a static Bearer header");
    const store = fs.readFileSync(path.join(dataDir, "data", "connector-store.enc"));
    assert.ok(!store.includes("alice@bblg.test") && !store.includes("entra-rt-"), "store is encrypted");
    ok("on-disk store holds no plaintext user names or refresh tokens");
    const policyRefusal = await callTool(aliceTokens2.access_token, await openSession(aliceTokens2.access_token), "sharepoint-site-files", { siteName: "x", operation: "batch", operations: [] });
    assert.equal(policyRefusal.status, 200);
    ok("tool calls run (an invalid batch returns a tool error, not a transport error)");
    await stop(server);
    server = startServer();
    await server.ready;
    const afterRestart = await openSession(bobFlow.tokens.access_token);
    assert.equal(statusOf(await callTool(bobFlow.tokens.access_token, afterRestart, "get-auth-status")).tokenStatus.account, "bob@bblg.test");
    const stale = await callTool(bobFlow.tokens.access_token, bobSession, "get-auth-status");
    assert.equal(stale.status, 404);
    ok("tokens survive a restart; old sessions get 404 so clients re-initialize");
    const logoutSession = await openSession(aliceTokens2.access_token);
    const logout = await callTool(aliceTokens2.access_token, logoutSession, "logout");
    assert.match(logout.json.result.content[0].text, /Signed out/);
    assert.equal((await rpc(aliceTokens2.access_token, { jsonrpc: "2.0", id: 9, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } })).status, 401);
    assert.equal((await rpc(personalKey, { jsonrpc: "2.0", id: 9, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } })).status, 401);
    assert.equal(statusOf(await callTool(bobFlow.tokens.access_token, afterRestart, "get-auth-status")).tokenStatus.account, "bob@bblg.test");
    ok("logout revokes all of alice's connector credentials and leaves bob alone");
    const audit = fs.readFileSync(path.join(dataDir, "logs", "mcp-audit.log"), "utf8");
    assert.ok(audit.split("\n").some((l) => l.includes('"actor":"alice@bblg.test"')), "audit entries name the user");
    ok("audit log records the acting user");
    await stop(server);
    server = startServer(crypto.randomBytes(32).toString("base64"));
    const refused = await server.ready.then(() => null, (e) => e);
    assert.ok(refused && refused.exitCode !== 0 && /Cannot decrypt/.test(refused.output), "wrong key refused");
    ok("a wrong DATA_ENCRYPTION_KEY stops startup instead of wiping the store");
    // ---------- device-code sign-in (the default SIGN_IN_METHOD) ----------
    console.log("device-code sign-in (default)");
    server = startServer(key, {});
    await server.ready;
    assert.match(server.output(), /Microsoft sign-in: device code/);
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const pageOf = async (url) => {
        const r = await fetch(url, { redirect: "manual" });
        return { status: r.status, location: r.headers.get("location"), body: await r.text() };
    };
    const userCodeIn = (html) => html.match(/class="code">([A-F0-9]+)</)?.[1];
    async function grokAuthorize(redirectUri = GROK_REDIRECTS[0]) {
        const client = await (await fetch(`${base}/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_name: "Grok Bot", redirect_uris: GROK_REDIRECTS, token_endpoint_auth_method: "none" }) })).json();
        const verifier = b64u(crypto.randomBytes(32));
        const authorize = new URL(`${base}/authorize`);
        authorize.search = new URLSearchParams({ response_type: "code", client_id: client.client_id, redirect_uri: redirectUri, code_challenge: sha256url(verifier), code_challenge_method: "S256", state: "grok-state-1" }).toString();
        const res = await pageOf(authorize.href);
        assert.equal(res.status, 302);
        assert.ok(res.location.startsWith(`${base}/signin/dc_`), res.location);
        return { client, verifier, redirectUri, signinUrl: res.location };
    }
    const dcFlow = await grokAuthorize();
    const firstPage = await pageOf(dcFlow.signinUrl);
    const dcUserCode = userCodeIn(firstPage.body);
    assert.equal(firstPage.status, 200);
    assert.ok(dcUserCode, "user code shown");
    assert.ok(firstPage.body.includes("https://microsoft.com/devicelogin"));
    assert.match(firstPage.body, /http-equiv="refresh"/);
    ok("Grok's /authorize opens the connector's sign-in page showing a Microsoft device code");
    const pollsBefore = entra.devicePolls;
    assert.equal((await pageOf(dcFlow.signinUrl)).status, 200);
    assert.equal(entra.devicePolls, pollsBefore, "no poll inside Microsoft's interval");
    ok("refreshing the page within Microsoft's poll interval doesn't poll Microsoft again");
    entra.enterDeviceCode(dcUserCode, "alice");
    await sleep(1100);
    const dcDone = await pageOf(dcFlow.signinUrl);
    assert.equal(dcDone.status, 302);
    const dcBack = new URL(dcDone.location);
    assert.equal(`${dcBack.protocol}//${dcBack.host}${dcBack.pathname}`, GROK_REDIRECTS[0]);
    assert.equal(dcBack.searchParams.get("state"), "grok-state-1");
    const dcTokenRes = await fetch(`${base}/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code: dcBack.searchParams.get("code"), code_verifier: dcFlow.verifier, client_id: dcFlow.client.client_id, redirect_uri: dcFlow.redirectUri }).toString() });
    assert.equal(dcTokenRes.status, 200);
    const dcTokens = await dcTokenRes.json();
    const dcSession = await openSession(dcTokens.access_token);
    assert.equal(statusOf(await callTool(dcTokens.access_token, dcSession, "get-auth-status")).tokenStatus.account, "alice@bblg.test");
    ok("once the code is entered, the page returns to Grok with a code that works as alice");
    assert.equal((await pageOf(dcFlow.signinUrl)).status, 400);
    ok("a finished sign-in page can't be reused");
    const connectStart = await pageOf(`${base}/connect`);
    assert.equal(connectStart.status, 302);
    const keyFlowPage = await pageOf(connectStart.location);
    entra.enterDeviceCode(userCodeIn(keyFlowPage.body), "bob");
    await sleep(1100);
    const keyDone = await pageOf(connectStart.location);
    assert.equal(keyDone.status, 200);
    const bobKey = keyDone.body.match(/bmpk_[A-Za-z0-9_-]+/)?.[0];
    assert.ok(bobKey, "personal key shown");
    const bobKeySession = await openSession(bobKey);
    assert.equal(statusOf(await callTool(bobKey, bobKeySession, "get-auth-status")).tokenStatus.account, "bob@bblg.test");
    ok("/connect with device code gives bob a personal key that works");
    const declined = await grokAuthorize();
    entra.enterDeviceCode(userCodeIn((await pageOf(declined.signinUrl)).body), null, true);
    await sleep(1100);
    const declinedDone = await pageOf(declined.signinUrl);
    assert.equal(declinedDone.status, 302);
    const declinedBack = new URL(declinedDone.location);
    assert.equal(declinedBack.searchParams.get("error"), "access_denied");
    assert.equal(declinedBack.searchParams.get("state"), "grok-state-1");
    ok("declining at Microsoft sends access_denied back to Grok");
    let lastConnect;
    for (let i = 0; i < 10; i++) lastConnect = await pageOf(`${base}/connect`);
    assert.equal(lastConnect.status, 429);
    ok("/connect is rate limited per IP (10 per 15 minutes)");
    console.log(`hosted mode e2e passed (${step} checks, ${entra.refreshCalls} Microsoft refreshes, ${entra.devicePolls} device-code polls)`);
}
catch (error) {
    console.error(error);
    console.error("--- server output ---\n" + server.output());
    process.exitCode = 1;
}
finally {
    if (server.child.exitCode === null) await stop(server);
    fakeEntra.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
}
