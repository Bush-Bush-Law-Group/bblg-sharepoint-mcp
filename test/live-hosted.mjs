// Live, read-only check of the hosted (HTTP) mode against real Microsoft sign-in and Graph.
// Acts like Grok Bot: registers an OAuth client, prints the authorization URL for a person to open
// and sign in with their own Microsoft account, then lists tools, reads auth status, lists a few
// followed sites and downloads one known file. Prints only counts, sizes, hashes and booleans:
// never tokens, file content or download URLs.
//
//   LIVE_BASE=http://localhost:3000 node test/live-hosted.mjs
//   (optional) LIVE_DRIVE_ID, LIVE_ITEM_ID, LIVE_EXPECT_SIZE for the download check
import http from "node:http";
import crypto from "node:crypto";
const base = (process.env.LIVE_BASE || "http://localhost:3000").replace(/\/+$/, "");
const CALLBACK_PORT = Number(process.env.LIVE_CALLBACK_PORT || 8976);
const redirectUri = `http://127.0.0.1:${CALLBACK_PORT}/cb`;
const DRIVE = process.env.LIVE_DRIVE_ID || "b!ONB4fRN9gUiUlIAPbo5UJxWpiWMUjvhGixu8vLRFiuSmYrY3R_LLTogGs0Z-Vz8y";
const ITEM = process.env.LIVE_ITEM_ID || "01WNSDW22J4GAMDLFB2NFYGMEM6TCX3VT3";
const EXPECT_SIZE = Number(process.env.LIVE_EXPECT_SIZE || 22529);
const b64u = (b) => Buffer.from(b).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const leak = (t) => /downloadUrl|tempauth|download\.aspx|bmat_|bmrt_|eyJ0/i.test(t);
const report = (label, value) => console.log(`${label}: ${typeof value === "string" ? value : JSON.stringify(value)}`);
const reg = await (await fetch(`${base}/register`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_name: "live-check", redirect_uris: [redirectUri], token_endpoint_auth_method: "none" }) })).json();
const verifier = b64u(crypto.randomBytes(32));
const state = b64u(crypto.randomBytes(12));
const authorize = new URL(`${base}/authorize`);
authorize.search = new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: redirectUri, code_challenge: b64u(crypto.createHash("sha256").update(verifier).digest()), code_challenge_method: "S256", state }).toString();
const code = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("No sign-in within 10 minutes")), 10 * 60 * 1000);
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, redirectUri);
        if (url.pathname !== "/cb") { res.writeHead(404).end(); return; }
        res.writeHead(200, { "Content-Type": "text/plain" }).end(url.searchParams.get("error") ? "Sign-in failed; see the terminal." : "Signed in. You can close this tab.");
        clearTimeout(timer);
        server.close();
        if (url.searchParams.get("state") !== state) reject(new Error("state mismatch"));
        else if (url.searchParams.get("error")) reject(new Error(`${url.searchParams.get("error")}: ${url.searchParams.get("error_description")}`));
        else resolve(url.searchParams.get("code"));
    });
    server.listen(CALLBACK_PORT, "0.0.0.0", () => console.log(`OPEN THIS URL AND SIGN IN:\n${authorize.href}\n`));
});
const tokens = await (await fetch(`${base}/token`, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: reg.client_id, redirect_uri: redirectUri }).toString() })).json();
report("connector token issued", !!tokens.access_token);
let sessionId;
let nextId = 1;
async function rpc(method, params, notify = false) {
    const res = await fetch(`${base}/mcp`, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${tokens.access_token}`, ...(sessionId ? { "mcp-session-id": sessionId, "mcp-protocol-version": "2025-06-18" } : {}) }, body: JSON.stringify(notify ? { jsonrpc: "2.0", method, params } : { jsonrpc: "2.0", id: nextId++, method, params }) });
    sessionId ||= res.headers.get("mcp-session-id");
    const text = await res.text();
    if (!text) return null;
    const lines = text.split("\n").filter((l) => l.startsWith("data:"));
    return lines.length ? JSON.parse(lines.at(-1).slice(5)) : JSON.parse(text);
}
const tool = async (name, args = {}) => {
    const out = await rpc("tools/call", { name, arguments: args });
    const text = out?.result?.content?.[0]?.text ?? JSON.stringify(out);
    if (leak(text)) report(`WARNING ${name} output contains a URL or token pattern`, true);
    return { text, isError: !!out?.result?.isError };
};
await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "live-check", version: "1" } });
await rpc("notifications/initialized", {}, true);
report("tools", (await rpc("tools/list", {})).result.tools.length);
const status = JSON.parse((await tool("get-auth-status")).text);
report("auth", { mode: status.authMode, authenticated: status.isAuthenticated, signedInAs: status.tokenStatus.account, scopes: status.tokenStatus.scopes });
const me = await tool("microsoft-graph", { apiType: "graph", method: "get", path: "/me", queryParams: { $select: "id" } });
report("Graph GET /me", me.isError ? `ERROR ${me.text.slice(0, 200)}` : "ok");
const sites = await tool("sharepoint-site-discovery", { operation: "my_sites", maxResults: 3 });
report("followed sites (max 3)", sites.isError ? `ERROR ${sites.text.slice(0, 200)}` : JSON.parse(sites.text).totalSites);
const dl = await tool("download-file", { driveId: DRIVE, itemId: ITEM });
if (dl.isError) report("download-file", `ERROR ${dl.text.slice(0, 200)}`);
else {
    const j = JSON.parse(dl.text);
    const bytes = Buffer.from(j.content, "base64");
    report("download-file", { size: bytes.length, sizeMatches: bytes.length === EXPECT_SIZE, sha256Matches: crypto.createHash("sha256").update(bytes).digest("hex") === j.sha256, zip: bytes.subarray(0, 2).toString() === "PK" });
}
const logout = await tool("logout");
report("logout", logout.text.split("\n")[0]);
report("token refused after logout", (await fetch(`${base}/mcp`, { method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${tokens.access_token}` }, body: "{}" })).status === 401);
