/**
 * secure-gateway / crypto — isomorphic WebCrypto helpers shared by the browser
 * patch and the server route. Uses only `globalThis.crypto.subtle`, which exists
 * in both browsers and Node 18+, so this one file serves both sides.
 *
 * Scheme (ECIES-style, stateless on the server):
 *   - the server holds a long-lived P-256 keypair;
 *   - the browser fetches the server's PUBLIC key once, generates its own
 *     ephemeral keypair, and ECDH-derives a shared AES-GCM key;
 *   - every request carries the browser's ephemeral public key, so the server
 *     re-derives the same shared key on the fly and needs no session store
 *     (which means it survives serverless cold starts and multiple instances).
 *
 * ⚠️ This is OBFUSCATION, not secrecy. The browser must be able to decrypt in
 * order to render the page, so anyone willing to read the running app recovers
 * the plaintext. It stops casual Network-tab inspection; it does not stop a
 * determined user. Never treat it as a substitute for backend authorization.
 */

const CURVE = { name: 'ECDH', namedCurve: 'P-256' } as const;
const AES = { name: 'AES-GCM', length: 256 } as const;
const IV_BYTES = 12;
/** Uncompressed P-256 public key: 0x04 || X(32) || Y(32). */
const PUBKEY_BYTES = 65;

const subtle = (): SubtleCrypto => globalThis.crypto.subtle;

/**
 * WebCrypto wants a BufferSource backed by a plain ArrayBuffer, but a Uint8Array
 * may be a view into a SharedArrayBuffer (or a slice of a larger buffer), which
 * TypeScript rejects. Copy when the backing isn't an exact standalone match.
 */
export function asBuffer(bytes: Uint8Array): ArrayBuffer {
  const exact = bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength;
  return exact && bytes.buffer instanceof ArrayBuffer
    ? bytes.buffer
    : (bytes.slice().buffer as ArrayBuffer);
}

// ── base64 (works in both runtimes, no Buffer dependency) ───────────────────

export function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

export function fromBase64(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

// ── keys ────────────────────────────────────────────────────────────────────

export async function generateKeyPair(): Promise<CryptoKeyPair> {
  return subtle().generateKey(CURVE, true, ['deriveKey']) as Promise<CryptoKeyPair>;
}

export async function exportPublicKey(key: CryptoKey): Promise<string> {
  return toBase64(new Uint8Array(await subtle().exportKey('raw', key)));
}

export async function importPublicKey(raw: string | Uint8Array): Promise<CryptoKey> {
  const bytes = typeof raw === 'string' ? fromBase64(raw) : raw;
  return subtle().importKey('raw', asBuffer(bytes), CURVE, false, []);
}

export async function exportPrivateKey(key: CryptoKey): Promise<string> {
  return toBase64(new Uint8Array(await subtle().exportKey('pkcs8', key)));
}

export async function importPrivateKey(raw: string): Promise<CryptoKey> {
  return subtle().importKey('pkcs8', asBuffer(fromBase64(raw)), CURVE, false, ['deriveKey']);
}

/** ECDH: our private key + their public key → one shared AES-GCM key. */
export async function deriveSharedKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
): Promise<CryptoKey> {
  return subtle().deriveKey({ name: 'ECDH', public: publicKey }, privateKey, AES, false, [
    'encrypt',
    'decrypt',
  ]);
}

// ── sealing ─────────────────────────────────────────────────────────────────

/**
 * Encrypt a JSON-serialisable value.
 *
 * `senderPublicKey` is prepended when the browser seals, so the server can
 * re-derive the shared key; the server omits it on the way back, since the
 * browser already holds the key.
 */
export async function seal(
  key: CryptoKey,
  payload: unknown,
  senderPublicKey?: string,
): Promise<string> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const ciphertext = new Uint8Array(
    await subtle().encrypt({ name: 'AES-GCM', iv: asBuffer(iv) }, key, asBuffer(plaintext)),
  );

  const prefix = senderPublicKey ? fromBase64(senderPublicKey) : new Uint8Array(0);
  const out = new Uint8Array(prefix.length + iv.length + ciphertext.length);
  out.set(prefix, 0);
  out.set(iv, prefix.length);
  out.set(ciphertext, prefix.length + iv.length);
  return toBase64(out);
}

/** Split a browser-sealed envelope into its ephemeral public key and the rest. */
export function splitEnvelope(envelope: string): { publicKey: Uint8Array; body: Uint8Array } {
  const bytes = fromBase64(envelope);
  return { publicKey: bytes.subarray(0, PUBKEY_BYTES), body: bytes.subarray(PUBKEY_BYTES) };
}

/** Decrypt an `iv || ciphertext` buffer produced by `seal`. */
export async function open<T>(key: CryptoKey, body: Uint8Array | string): Promise<T> {
  const bytes = typeof body === 'string' ? fromBase64(body) : body;
  const iv = bytes.subarray(0, IV_BYTES);
  const ciphertext = bytes.subarray(IV_BYTES);
  const plaintext = await subtle().decrypt(
    { name: 'AES-GCM', iv: asBuffer(iv) },
    key,
    asBuffer(ciphertext),
  );
  return JSON.parse(new TextDecoder().decode(plaintext)) as T;
}

// ── the envelope contract, shared by both sides ─────────────────────────────

/** One field of a multipart form, so uploads can be sealed rather than sent direct. */
export type FormPart =
  | { name: string; value: string }
  | { name: string; filename: string; type: string; b64: string };

/**
 * What the browser seals and sends.
 *
 * The full target URL travels inside the envelope, so the gateway needs no
 * per-project route table — it validates the URL's origin against the allowlist
 * it derived at runtime and forwards. `headers` carries whatever the calling
 * code set, INCLUDING Authorization: because the envelope is ciphertext, the
 * token never appears on the wire, and the gateway needs no cookie config to
 * reconstruct it.
 */
export interface RequestEnvelope {
  /** Absolute target URL, query string included. */
  url: string;
  method: string;
  headers: Record<string, string>;
  /** JSON-parsed body, a string, or null. Ignored when `form` is present. */
  body: unknown;
  /** Multipart fields; the gateway rebuilds a real FormData from these. */
  form?: FormPart[];
}

/**
 * What the server seals and returns.
 *
 * Textual bodies travel in `body`; anything else (images, PDFs, octet-stream)
 * travels base64 in `b64`, so binary responses survive the round trip intact.
 */
export interface ResponseEnvelope {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body?: unknown;
  b64?: string;
}

/** Content types safe to carry as text; everything else is base64'd. */
export function isTextualContentType(contentType: string | null): boolean {
  if (!contentType) return true; // empty body, or the server didn't say
  return /^(text\/|application\/(json|xml|javascript|x-www-form-urlencoded)|.*\+json)/i.test(
    contentType,
  );
}
