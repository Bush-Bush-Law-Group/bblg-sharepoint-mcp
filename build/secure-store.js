/**
 * Encrypted JSON document on disk for the hosted (HTTP) mode: per-user Microsoft refresh tokens,
 * registered OAuth clients and the connector's own issued tokens.
 *
 * AES-256-GCM with a 32-byte key from DATA_ENCRYPTION_KEY. Each write goes to a fresh 0600 temp file
 * that is renamed into place, so a reader never sees a partial file. Writes are serialised.
 * A file that cannot be decrypted is never silently replaced: the server refuses to start instead,
 * because overwriting it would sign every user out and hide a key mix-up.
 */
import { promises as fs } from "node:fs";
import crypto from "node:crypto";
import path from "node:path";
const MAGIC = Buffer.from("BBLGSTORE1");
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
/** Accepts 32 random bytes as base64 (44 chars) or hex (64 chars). */
export function parseEncryptionKey(raw) {
    if (!raw || !raw.trim()) {
        throw new Error("DATA_ENCRYPTION_KEY is required in HTTP mode: 32 random bytes as base64 or hex. Generate one with: openssl rand -base64 32");
    }
    const text = raw.trim();
    const key = /^[0-9a-f]{64}$/i.test(text) ? Buffer.from(text, "hex") : Buffer.from(text, "base64");
    if (key.length !== 32) {
        throw new Error(`DATA_ENCRYPTION_KEY must decode to exactly 32 bytes (got ${key.length}). Generate one with: openssl rand -base64 32`);
    }
    return key;
}
export class EncryptedJsonStore {
    filePath;
    key;
    initial;
    data = null;
    chain = Promise.resolve();
    constructor(filePath, key, initial = () => ({})) {
        this.filePath = filePath;
        this.key = key;
        this.initial = initial;
    }
    async open() {
        let raw;
        try {
            raw = await fs.readFile(this.filePath);
        }
        catch (error) {
            if (error?.code !== "ENOENT")
                throw error;
            this.data = this.initial();
            await this.persist();
            return this.data;
        }
        this.data = { ...this.initial(), ...this.decrypt(raw) };
        return this.data;
    }
    /** The live document. Read freely; change it only inside mutate(). */
    read() {
        if (!this.data)
            throw new Error("Store not opened");
        return this.data;
    }
    /** Runs fn against the document and persists the result. Calls are applied one at a time. */
    mutate(fn) {
        const run = this.chain.then(async () => {
            const result = await fn(this.read());
            await this.persist();
            return result;
        });
        this.chain = run.catch(() => undefined);
        return run;
    }
    decrypt(raw) {
        if (raw.length < MAGIC.length + IV_LENGTH + TAG_LENGTH || !raw.subarray(0, MAGIC.length).equals(MAGIC)) {
            throw new Error(`${this.filePath} is not a connector data file`);
        }
        const iv = raw.subarray(MAGIC.length, MAGIC.length + IV_LENGTH);
        const tag = raw.subarray(MAGIC.length + IV_LENGTH, MAGIC.length + IV_LENGTH + TAG_LENGTH);
        const body = raw.subarray(MAGIC.length + IV_LENGTH + TAG_LENGTH);
        try {
            const decipher = crypto.createDecipheriv("aes-256-gcm", this.key, iv);
            decipher.setAAD(MAGIC);
            decipher.setAuthTag(tag);
            const plain = Buffer.concat([decipher.update(body), decipher.final()]);
            return JSON.parse(plain.toString("utf8"));
        }
        catch {
            throw new Error(`Cannot decrypt ${this.filePath}: DATA_ENCRYPTION_KEY is wrong or the file is damaged. ` +
                "Restore the original key, or move the file away to start over (every user will have to sign in again).");
        }
    }
    async persist() {
        const iv = crypto.randomBytes(IV_LENGTH);
        const cipher = crypto.createCipheriv("aes-256-gcm", this.key, iv);
        cipher.setAAD(MAGIC);
        const body = Buffer.concat([cipher.update(JSON.stringify(this.data), "utf8"), cipher.final()]);
        const payload = Buffer.concat([MAGIC, iv, cipher.getAuthTag(), body]);
        const dir = path.dirname(this.filePath);
        await fs.mkdir(dir, { recursive: true, mode: 0o700 });
        const temp = path.join(dir, `.${path.basename(this.filePath)}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`);
        const handle = await fs.open(temp, "wx", 0o600);
        try {
            try {
                await handle.writeFile(payload);
                await handle.sync();
            }
            finally {
                await handle.close();
            }
            await fs.rename(temp, this.filePath);
        }
        catch (error) {
            await fs.unlink(temp).catch(() => undefined);
            throw error;
        }
    }
}
