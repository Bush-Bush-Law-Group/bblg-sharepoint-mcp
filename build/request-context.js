/**
 * Per-request context for the hosted (HTTP) mode, so audit entries can name the signed-in user
 * without threading it through every call. Empty in stdio mode.
 */
import { AsyncLocalStorage } from "node:async_hooks";
export const requestContext = new AsyncLocalStorage();
export function currentActor() {
    return requestContext.getStore()?.actor;
}
