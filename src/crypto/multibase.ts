/**
 * Multibase (Base58BTC 'z') and Multicodec (Ed25519 pubkey 0xed01) encoding utilities.
 * Zero external runtime module-format issues; conforms to W3C Controlled Identifiers / Multikey spec.
 */

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

/** Multicodec varint prefix for Ed25519 public key (0xed, 0x01) */
export const ED25519_MULTICODEC_PREFIX = new Uint8Array([0xed, 0x01]);

/**
 * Encodes bytes into Base58BTC string (Bitcoin alphabet).
 */
export function base58btcEncode(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";

  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) {
    zeros++;
  }

  // Allocate enough space in big-endian base58 representation: log(256)/log(58) ≈ 1.3656
  const size = Math.ceil((bytes.length - zeros) * 1.38) + 1;
  const b58 = new Uint8Array(size);
  let length = 0;

  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    let j = 0;
    for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
      carry += 256 * b58[k];
      b58[k] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    length = j;
  }

  let it = size - length;
  while (it < size && b58[it] === 0) {
    it++;
  }

  let result = "1".repeat(zeros);
  for (; it < size; it++) {
    result += BASE58_ALPHABET[b58[it]];
  }
  return result;
}

/**
 * Decodes a Base58BTC string into a Uint8Array.
 */
export function base58btcDecode(input: string): Uint8Array {
  if (input.length === 0) return new Uint8Array(0);

  let zeros = 0;
  while (zeros < input.length && input[zeros] === "1") {
    zeros++;
  }

  const size = Math.ceil((input.length - zeros) * 0.733) + 1;
  const b256 = new Uint8Array(size);
  let length = 0;

  for (let i = zeros; i < input.length; i++) {
    const code = input.charCodeAt(i);
    const val = code < 128 ? BASE58_MAP[code] : -1;
    if (val === -1) {
      throw new Error(`Invalid Base58BTC character "${input[i]}" at index ${i}`);
    }

    let carry = val;
    let j = 0;
    for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
      carry += 58 * b256[k];
      b256[k] = carry % 256;
      carry = Math.floor(carry / 256);
    }
    length = j;
  }

  let it = size - length;
  while (it < size && b256[it] === 0) {
    it++;
  }

  const out = new Uint8Array(zeros + (size - it));
  out.fill(0, 0, zeros);
  let pos = zeros;
  for (; it < size; it++) {
    out[pos++] = b256[it];
  }
  return out;
}

/**
 * Encodes a 32-byte Ed25519 public key as a Multikey multibase string (`z6Mk...`).
 */
export function encodeEd25519Multikey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) {
    throw new Error(`Expected 32-byte Ed25519 public key, got ${publicKey.length} bytes`);
  }
  const prefixed = new Uint8Array(ED25519_MULTICODEC_PREFIX.length + publicKey.length);
  prefixed.set(ED25519_MULTICODEC_PREFIX, 0);
  prefixed.set(publicKey, ED25519_MULTICODEC_PREFIX.length);
  return `z${base58btcEncode(prefixed)}`;
}

/**
 * Decodes a Multikey multibase string (`z6Mk...`) back into a 32-byte Ed25519 public key.
 */
export function decodeEd25519Multikey(multibase: string): Uint8Array {
  if (!multibase.startsWith("z")) {
    throw new Error(`Unsupported multibase prefix in "${multibase}"; expected 'z' (base58btc)`);
  }
  const decoded = base58btcDecode(multibase.slice(1));
  if (
    decoded.length !== 34 ||
    decoded[0] !== ED25519_MULTICODEC_PREFIX[0] ||
    decoded[1] !== ED25519_MULTICODEC_PREFIX[1]
  ) {
    throw new Error("Invalid Ed25519 Multikey: expected 0xed01 multicodec header and 32-byte key");
  }
  return decoded.slice(2);
}

export function bytesToHex(bytes: Uint8Array, prefix = true): string {
  const hex = Buffer.from(bytes).toString("hex");
  return prefix ? `0x${hex}` : hex;
}

export function hexToBytes(hex: string): Uint8Array {
  const normalized = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (normalized.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(normalized)) {
    throw new Error(`Invalid hex string: "${hex}"`);
  }
  return new Uint8Array(Buffer.from(normalized, "hex"));
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(b64url)) {
    throw new Error("Invalid base64url string");
  }
  return new Uint8Array(Buffer.from(b64url, "base64url"));
}

