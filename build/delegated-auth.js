/**
 * Hosted (HTTP) mode: one of these per signed-in user. It stands in for AuthManager inside
 * createMcpServer(), offering the subset of its interface the tools use, and acquires Microsoft
 * tokens for exactly one user from that user's stored refresh token.
 */
import { logger } from "./logger.js";
import { RevocationCheckedCredential, TokenCredentialAuthProvider } from "./auth.js";
import { tokenRevocationManager } from "./token-revocation.js";
import { GRAPH_DEFAULT_SCOPE, ReauthRequiredError, decodeJwtPayload } from "./entra-upstream.js";
export const DELEGATED_AUTH_MODE = "oauth_delegated";
const EXPIRY_MARGIN_MS = 2 * 60 * 1000;
function scopeKey(scopes) {
    const list = Array.isArray(scopes) ? scopes : [scopes];
    return list.filter(Boolean).join(" ") || GRAPH_DEFAULT_SCOPE;
}
function scopesOf(accessToken) {
    try {
        const claims = decodeJwtPayload(accessToken);
        if (typeof claims.scp === "string")
            return claims.scp.split(" ").filter(Boolean);
        if (Array.isArray(claims.roles))
            return claims.roles;
    }
    catch {
        // Not a JWT we can read; scopes are informational only.
    }
    return [];
}
export class DelegatedAuthManager {
    userKey;
    store;
    upstream;
    signOut;
    /** In-memory access tokens for this user, by requested scope. Never persisted. */
    tokens = new Map();
    /** One refresh at a time per user, so concurrent tool calls do not race on a rotating refresh token. */
    chain = Promise.resolve();
    constructor({ userKey, store, upstream, signOut }) {
        this.userKey = userKey;
        this.store = store;
        this.upstream = upstream;
        this.signOut = signOut;
    }
    get user() {
        return this.store.read().users[this.userKey];
    }
    /** Seeds the cache with the token Microsoft returned at sign-in, saving one refresh. */
    seed(accessToken, expiresAt) {
        this.tokens.set(GRAPH_DEFAULT_SCOPE, { token: accessToken, expiresOnTimestamp: expiresAt });
    }
    getToken(scopes) {
        const key = scopeKey(scopes);
        const cached = this.tokens.get(key);
        if (cached && cached.expiresOnTimestamp - EXPIRY_MARGIN_MS > Date.now()) {
            return Promise.resolve(cached);
        }
        const run = this.chain.then(async () => {
            const again = this.tokens.get(key);
            if (again && again.expiresOnTimestamp - EXPIRY_MARGIN_MS > Date.now())
                return again;
            const user = this.user;
            if (!user?.refreshToken) {
                throw new ReauthRequiredError("Not signed in to Microsoft. Reconnect the connector in Grok Bot, or sign in again at the connector's /connect page.");
            }
            const result = await this.upstream.refresh(user.refreshToken, key);
            if (result.refreshToken !== user.refreshToken) {
                await this.store.mutate((data) => {
                    if (data.users[this.userKey]) {
                        data.users[this.userKey].refreshToken = result.refreshToken;
                        data.users[this.userKey].updatedAt = Date.now();
                    }
                });
            }
            const token = { token: result.accessToken, expiresOnTimestamp: result.expiresAt };
            this.tokens.set(key, token);
            return token;
        });
        this.chain = run.catch(() => undefined);
        return run;
    }
    credential() {
        return new RevocationCheckedCredential({ getToken: (scopes) => this.getToken(scopes) }, undefined, undefined, () => false);
    }
    getAuthMode() {
        return DELEGATED_AUTH_MODE;
    }
    getGraphAuthProvider() {
        return new TokenCredentialAuthProvider(this.credential());
    }
    getAzureCredential() {
        return this.credential();
    }
    getPendingAuthInfo() {
        return null;
    }
    isLoginRequired() {
        return !this.user?.refreshToken;
    }
    async tryInitializeFromCache() {
        return false;
    }
    async getTokenStatus() {
        const user = this.user;
        if (!user?.refreshToken) {
            return { hasCredential: false, isExpired: true, loginRequired: true };
        }
        try {
            const token = await this.getToken(GRAPH_DEFAULT_SCOPE);
            return {
                hasCredential: true,
                isExpired: token.expiresOnTimestamp <= Date.now(),
                expiresOn: new Date(token.expiresOnTimestamp),
                scopes: scopesOf(token.token),
                account: user.username,
                loginRequired: false,
            };
        }
        catch (error) {
            return {
                hasCredential: true,
                isExpired: true,
                account: user.username,
                loginRequired: error instanceof ReauthRequiredError,
                error: error?.message,
            };
        }
    }
    /** The hosted connector has no in-process sign-in: the user signs in through OAuth or /connect. */
    async login() {
        const status = await this.getTokenStatus();
        if (!status.hasCredential || status.isExpired) {
            throw new Error(status.error || "Not signed in to Microsoft. Reconnect the connector in Grok Bot, or sign in again at the connector's /connect page.");
        }
        return status;
    }
    /**
     * Signs this user out of the connector: optionally revokes their Microsoft sessions, blocks the
     * current Graph token locally, and deletes their stored refresh token, connector tokens and
     * personal keys, so every Grok Bot connection of theirs has to sign in again.
     */
    async logout(options = {}, revokeAtMicrosoft) {
        const result = {
            localSessionCleared: [],
            tokenBlockedLocally: false,
            microsoftSessionsRevoked: options.revokeMicrosoftSessions ? false : "not_requested",
        };
        let current = null;
        try {
            current = await this.getToken(GRAPH_DEFAULT_SCOPE);
        }
        catch (error) {
            logger.warn("Could not fetch the current token during logout; clearing the session anyway", error);
        }
        if (options.revokeMicrosoftSessions && current) {
            try {
                await revokeAtMicrosoft?.();
                result.microsoftSessionsRevoked = true;
            }
            catch (error) {
                const status = error?.statusCode ?? error?.status;
                result.microsoftSessionsRevoked = status === 403 || status === 401 ? "not_permitted" : "failed";
                result.microsoftError = error?.message;
            }
        }
        try {
            if (current?.token) {
                await tokenRevocationManager.revokeToken(current.token, "User logout", new Date(current.expiresOnTimestamp), "logout-tool");
                result.tokenBlockedLocally = true;
            }
            await this.signOut(this.userKey);
            result.localSessionCleared = ["microsoft-refresh-token", "connector-tokens", "personal-keys"];
        }
        finally {
            this.tokens.clear();
        }
        return result;
    }
}
