// Regression check that the original stdio mode still starts after the createMcpServer() refactor:
// spawns `node build/main.js` in interactive mode with no saved session and lists the tools.
// No network or Microsoft account needed (nothing signs in).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const home = fs.mkdtempSync(path.join(os.tmpdir(), "bblg-stdio-test-"));
const transport = new StdioClientTransport({
    command: process.execPath,
    args: [path.join(root, "build/main.js")],
    env: { PATH: process.env.PATH, HOME: home, USE_INTERACTIVE: "true", TENANT_ID: "11111111-2222-3333-4444-555555555555", CLIENT_ID: "99999999-8888-7777-6666-555555555555", ENABLE_TOKEN_CACHE: "false", CONFIRM_WRITES: "false" },
    stderr: "pipe",
});
const client = new Client({ name: "stdio-smoke", version: "1" });
try {
    await client.connect(transport);
    const tools = (await client.listTools()).tools.map((t) => t.name);
    assert.equal(tools.length, 12);
    let status;
    for (let i = 0; i < 40; i++) {
        status = JSON.parse((await client.callTool({ name: "get-auth-status", arguments: {} })).content[0].text);
        if (status.initialization.state !== "pending") break;
        await new Promise((r) => setTimeout(r, 250));
    }
    assert.equal(status.authMode, "interactive");
    assert.equal(status.initialization.state, "ready");
    assert.equal(status.loginRequired, true);
    const files = await client.callTool({ name: "sharepoint-site-files", arguments: { siteName: "x", operation: "list" } });
    assert.match(files.content[0].text, /Not signed in/);
    console.log(`stdio smoke passed: ${tools.length} tools, interactive mode waits for 'login'`);
}
catch (error) {
    console.error(error);
    process.exitCode = 1;
}
finally {
    await client.close().catch(() => undefined);
    fs.rmSync(home, { recursive: true, force: true });
}
