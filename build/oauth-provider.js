/**
 * The connector's own OAuth 2.1 authorization server for the hosted (HTTP) mode, plugged into the
 * MCP SDK's mcpAuthRouter (discovery metadata, dynamic client registration, /authorize, /token,
 * /revoke) and requireBearerAuth.
 *
 * MCP clients such as Grok Bot register and run authorization code + PKCE against this server. The
 * actual sign-in is delegated to Microsoft Entra ID: /authorize redirects the user's browser to
 * Microsoft, Microsoft redirects back to OAUTH_REDIRECT_URI, and only then is a code for the MCP
 * client issued. The MCP client never sees a Microsoft token; it gets connector tokens that map to
 * one user's stored Microsoft session.
 *
 * Two ways to hold a connector credential:
 *   - OAuth access token ("bmat_…", 1 hour) + rotating refresh token ("bmrt_…", 90 days)
 *   - personal key ("bmpk_…", PERSONAL_KEY_TTL_DAYS, default 180) from the /connect page, for
 *     clients that can only send a static Authorization: Bearer header.
 * Only SHA-256 hashes of connector credentials are stored.
 */
import crypto from "node:crypto";
import { InvalidGrantError, InvalidTokenError } from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { base64url, pkcePair } from "./entra-upstream.js";
import { logger } from "./logger.js";
export const ACCESS_TOKEN_TTL_MS = 60 * 60 * 1000;
export const REFRESH_TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000;
const AUTH_CODE_TTL_MS = 10 * 60 * 1000;
const PENDING_SIGN_IN_TTL_MS = 15 * 60 * 1000;
const MAX_PENDING = 1000;
export function hashSecret(value) {
    return crypto.createHash("sha256").update(String(value)).digest("hex");
}
function newSecret(prefix) {
    return `${prefix}_${base64url(crypto.randomBytes(32))}`;
}
export function emptyStoreDocument() {
    return { version: 1, users: {}, clients: {}, accessTokens: {}, refreshTokens: {}, personalKeys: {} };
}
/** Thrown for problems the person signing in should read (rendered on an HTML page). */
export class SignInError extends Error {
    constructor(message) {
        super(message);
        this.name = "SignInError";
    }
}
export class ConnectorAuthProvider {
    store;
    upstream;
    personalKeyTtlMs;
    onSignedIn;
    /** In-flight Microsoft sign-ins, keyed by the `state` sent to Microsoft. Memory only. */
    pending = new Map();
    /** Issued authorization codes awaiting exchange. Memory only, single use, 10 minutes. */
    codes = new Map();
    constructor({ store, upstream, personalKeyTtlDays = 180, onSignedIn }) {
        this.store = store;
        this.upstream = upstream;
        this.personalKeyTtlMs = personalKeyTtlDays * 24 * 60 * 60 * 1000;
        this.onSignedIn = onSignedIn;
    }
    get clientsStore() {
        return {
            getClient: (clientId) => this.store.read().clients[clientId],
            registerClient: async (client) => {
                await this.store.mutate((data) => {
                    data.clients[client.client_id] = client;
                });
                logger.audit("OAUTH_CLIENT_REGISTERED", {
                    action: "REGISTER", result: "SUCCESS", targetResource: `client:${client.client_id}`,
                    metadata: { clientName: client.client_name, redirectUris: client.redirect_uris },
                });
                return client;
            },
        };
    }
    /** MCP client's /authorize: remember the request and send the browser to Microsoft. */
    async authorize(client, params, res) {
        const url = this.beginSignIn({
            kind: "mcp",
            clientId: client.client_id,
            redirectUri: params.redirectUri,
            codeChallenge: params.codeChallenge,
            state: params.state,
            scopes: params.scopes ?? [],
            resource: params.resource?.href,
        });
        res.redirect(302, url);
    }
    /** /connect page: Microsoft sign-in that ends with a personal key instead of an OAuth code. */
    beginPersonalKeySignIn() {
        return this.beginSignIn({ kind: "key" });
    }
    beginSignIn(request) {
        this.prune();
        if (this.pending.size >= MAX_PENDING) {
            const oldest = this.pending.keys().next().value;
            this.pending.delete(oldest);
        }
        const { verifier, challenge } = pkcePair();
        const state = newSecret("st");
        this.pending.set(state, { ...request, verifier, createdAt: Date.now() });
        return this.upstream.authorizeUrl({ state, codeChallenge: challenge });
    }
    /**
     * Microsoft's redirect back to OAUTH_REDIRECT_URI. Returns what the HTTP layer should do:
     * { redirect } for an MCP client, or { personalKey, user } for the /connect page.
     */
    async completeSignIn(query) {
        const state = typeof query.state === "string" ? query.state : "";
        const request = this.pending.get(state);
        this.pending.delete(state);
        if (!request || Date.now() - request.createdAt > PENDING_SIGN_IN_TTL_MS) {
            throw new SignInError("This sign-in link has expired or was already used. Start the connection again.");
        }
        if (query.error) {
            const description = String(query.error_description ?? "").split(/\r?\n/)[0].slice(0, 300);
            if (request.kind === "mcp") {
                const target = new URL(request.redirectUri);
                target.searchParams.set("error", query.error === "access_denied" ? "access_denied" : "server_error");
                target.searchParams.set("error_description", `Microsoft sign-in failed: ${query.error}${description ? ` - ${description}` : ""}`);
                if (request.state)
                    target.searchParams.set("state", request.state);
                return { redirect: target.href };
            }
            throw new SignInError(`Microsoft sign-in failed: ${query.error}${description ? ` - ${description}` : ""}`);
        }
        if (typeof query.code !== "string" || !query.code) {
            throw new SignInError("Microsoft did not return an authorization code.");
        }
        const signedIn = await this.upstream.redeemCode(query.code, request.verifier);
        const { identity } = signedIn;
        await this.store.mutate((data) => {
            const existing = data.users[identity.userKey] ?? { createdAt: Date.now() };
            data.users[identity.userKey] = {
                ...existing,
                oid: identity.oid,
                tid: identity.tid,
                username: identity.username,
                name: identity.name,
                refreshToken: signedIn.refreshToken,
                updatedAt: Date.now(),
            };
        });
        this.onSignedIn?.(identity.userKey, signedIn);
        logger.audit("USER_SIGNED_IN", {
            action: request.kind === "mcp" ? "OAUTH_SIGN_IN" : "PERSONAL_KEY_SIGN_IN",
            result: "SUCCESS", targetResource: `user:${identity.username}`,
            metadata: { clientId: request.clientId },
        });
        if (request.kind === "mcp") {
            const code = newSecret("code");
            this.codes.set(code, {
                userKey: identity.userKey,
                clientId: request.clientId,
                codeChallenge: request.codeChallenge,
                redirectUri: request.redirectUri,
                scopes: request.scopes,
                resource: request.resource,
                expiresAt: Date.now() + AUTH_CODE_TTL_MS,
            });
            const target = new URL(request.redirectUri);
            target.searchParams.set("code", code);
            if (request.state)
                target.searchParams.set("state", request.state);
            return { redirect: target.href, user: identity };
        }
        const personalKey = newSecret("bmpk");
        const expiresAt = Date.now() + this.personalKeyTtlMs;
        await this.store.mutate((data) => {
            data.personalKeys[hashSecret(personalKey)] = { userKey: identity.userKey, createdAt: Date.now(), expiresAt };
        });
        return { personalKey, expiresAt, user: identity };
    }
    async challengeForAuthorizationCode(client, authorizationCode) {
        return this.peekCode(client, authorizationCode).codeChallenge;
    }
    async exchangeAuthorizationCode(client, authorizationCode, _codeVerifier, redirectUri) {
        const record = this.peekCode(client, authorizationCode);
        this.codes.delete(authorizationCode);
        if (redirectUri !== undefined && redirectUri !== record.redirectUri) {
            throw new InvalidGrantError("redirect_uri does not match the authorization request");
        }
        if (!this.store.read().users[record.userKey]) {
            throw new InvalidGrantError("The Microsoft sign-in for this code is no longer stored");
        }
        return this.issueTokens(record.userKey, client.client_id, record.scopes, record.resource);
    }
    async exchangeRefreshToken(client, refreshToken) {
        const hash = hashSecret(refreshToken);
        const data = this.store.read();
        const record = data.refreshTokens[hash];
        if (!record || record.clientId !== client.client_id || record.expiresAt <= Date.now()) {
            throw new InvalidGrantError("Invalid or expired refresh token");
        }
        if (!data.users[record.userKey]) {
            throw new InvalidGrantError("Signed out: sign in again");
        }
        // Rotation: the presented refresh token stops working once the new pair is issued.
        await this.store.mutate((doc) => {
            delete doc.refreshTokens[hash];
        });
        return this.issueTokens(record.userKey, client.client_id, record.scopes, record.resource);
    }
    async issueTokens(userKey, clientId, scopes = [], resource) {
        const accessToken = newSecret("bmat");
        const refreshToken = newSecret("bmrt");
        const now = Date.now();
        await this.store.mutate((data) => {
            data.accessTokens[hashSecret(accessToken)] = { userKey, clientId, scopes, resource, expiresAt: now + ACCESS_TOKEN_TTL_MS };
            data.refreshTokens[hashSecret(refreshToken)] = { userKey, clientId, scopes, resource, expiresAt: now + REFRESH_TOKEN_TTL_MS };
            pruneDocument(data, now);
        });
        return {
            access_token: accessToken,
            token_type: "bearer",
            expires_in: Math.floor(ACCESS_TOKEN_TTL_MS / 1000),
            refresh_token: refreshToken,
            ...(scopes.length > 0 ? { scope: scopes.join(" ") } : {}),
        };
    }
    async verifyAccessToken(token) {
        const hash = hashSecret(token);
        const data = this.store.read();
        const oauth = data.accessTokens[hash];
        const key = oauth ? undefined : data.personalKeys[hash];
        const record = oauth ?? key;
        if (!record) {
            throw new InvalidTokenError("Invalid or revoked token");
        }
        if (record.expiresAt <= Date.now()) {
            throw new InvalidTokenError("Token has expired");
        }
        const user = data.users[record.userKey];
        if (!user?.refreshToken) {
            throw new InvalidTokenError("Signed out of Microsoft: sign in again");
        }
        return {
            token,
            clientId: oauth ? oauth.clientId : "personal-key",
            scopes: oauth?.scopes ?? [],
            expiresAt: Math.floor(record.expiresAt / 1000),
            resource: oauth?.resource ? new URL(oauth.resource) : undefined,
            extra: { userKey: record.userKey, username: user.username, via: oauth ? "oauth" : "personal-key" },
        };
    }
    async revokeToken(client, request) {
        const hash = hashSecret(request.token);
        await this.store.mutate((data) => {
            if (data.accessTokens[hash]?.clientId === client.client_id)
                delete data.accessTokens[hash];
            if (data.refreshTokens[hash]?.clientId === client.client_id)
                delete data.refreshTokens[hash];
        });
    }
    /** Deletes the user's Microsoft session and every connector credential that maps to it. */
    async signOutUser(userKey) {
        await this.store.mutate((data) => {
            delete data.users[userKey];
            for (const table of [data.accessTokens, data.refreshTokens, data.personalKeys]) {
                for (const [hash, record] of Object.entries(table)) {
                    if (record.userKey === userKey)
                        delete table[hash];
                }
            }
        });
        for (const [code, record] of this.codes) {
            if (record.userKey === userKey)
                this.codes.delete(code);
        }
        logger.audit("USER_SIGNED_OUT", { action: "LOGOUT", result: "SUCCESS", targetResource: `user:${userKey}` });
    }
    peekCode(client, authorizationCode) {
        const record = this.codes.get(authorizationCode);
        if (!record || record.clientId !== client.client_id || record.expiresAt <= Date.now()) {
            throw new InvalidGrantError("Invalid or expired authorization code");
        }
        return record;
    }
    prune() {
        const now = Date.now();
        for (const [state, request] of this.pending) {
            if (now - request.createdAt > PENDING_SIGN_IN_TTL_MS)
                this.pending.delete(state);
        }
        for (const [code, record] of this.codes) {
            if (record.expiresAt <= now)
                this.codes.delete(code);
        }
    }
    /** Periodic cleanup of expired credentials on disk. */
    async sweep() {
        this.prune();
        await this.store.mutate((data) => pruneDocument(data, Date.now()));
    }
}
function pruneDocument(data, now) {
    for (const table of [data.accessTokens, data.refreshTokens, data.personalKeys]) {
        for (const [hash, record] of Object.entries(table)) {
            if (record.expiresAt <= now)
                delete table[hash];
        }
    }
}
