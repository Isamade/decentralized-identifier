import crypto from "node:crypto";
import { Ed25519KeyPair, PrivateKeyJwk, PublicKeyJwk } from "../types";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  decodeEd25519Multikey,
  encodeEd25519Multikey,
  hexToBytes,
} from "./multibase";

/**
 * Generates a fresh random Ed25519 cryptographic key pair with Multikey and JWK encodings.
 */
export function generateEd25519KeyPair(): Ed25519KeyPair {
  const seed = crypto.randomBytes(32);
  return ed25519KeyPairFromSeed(new Uint8Array(seed));
}

/**
 * Deterministically derives an Ed25519 key pair from a 32-byte private seed (Uint8Array or hex string).
 */
export function ed25519KeyPairFromSeed(seedInput: Uint8Array | string): Ed25519KeyPair {
  const seed = typeof seedInput === "string" ? hexToBytes(seedInput) : new Uint8Array(seedInput);
  if (seed.length !== 32) {
    throw new Error(`Ed25519 seed must be exactly 32 bytes, got ${seed.length}`);
  }

  const d = bytesToBase64Url(seed);
  // Construct an ephemeral Node KeyObject from seed via PKCS#8 DER header for Ed25519 (RFC 8410)
  const pkcs8Header = Buffer.from("302e020100300506032b657004220420", "hex");
  const pkcs8Der = Buffer.concat([pkcs8Header, Buffer.from(seed)]);

  const privateKeyObj = crypto.createPrivateKey({
    key: pkcs8Der,
    format: "der",
    type: "pkcs8",
  });

  const publicKeyObj = crypto.createPublicKey(privateKeyObj);
  const exportedJwk = publicKeyObj.export({ format: "jwk" }) as { x: string };

  const publicKey = base64UrlToBytes(exportedJwk.x);
  const publicKeyJwk: PublicKeyJwk = {
    kty: "OKP",
    crv: "Ed25519",
    x: exportedJwk.x,
  };

  void d; // private JWK parameter available via exportPrivateKeyJwk if needed

  return {
    privateKey: seed,
    publicKey,
    privateKeyHex: bytesToHex(seed),
    publicKeyHex: bytesToHex(publicKey),
    publicKeyMultibase: encodeEd25519Multikey(publicKey),
    publicKeyJwk,
  };
}

/**
 * Exports an Ed25519KeyPair as a full RFC 8037 PrivateKeyJwk.
 */
export function exportPrivateKeyJwk(keyPair: Ed25519KeyPair): PrivateKeyJwk {
  return {
    ...keyPair.publicKeyJwk,
    d: bytesToBase64Url(keyPair.privateKey),
  };
}

/**
 * Signs an arbitrary payload (Uint8Array or UTF-8 string) with a 32-byte Ed25519 private key.
 * @returns 64-byte Ed25519 signature
 */
export function signEd25519(
  message: Uint8Array | string,
  privateKeyInput: Uint8Array | string
): Uint8Array {
  const seed =
    typeof privateKeyInput === "string" ? hexToBytes(privateKeyInput) : privateKeyInput;
  if (seed.length !== 32) {
    throw new Error(`Ed25519 private key must be 32 bytes, got ${seed.length}`);
  }

  const pkcs8Header = Buffer.from("302e020100300506032b657004220420", "hex");
  const privateKeyObj = crypto.createPrivateKey({
    key: Buffer.concat([pkcs8Header, Buffer.from(seed)]),
    format: "der",
    type: "pkcs8",
  });

  const data = typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
  return new Uint8Array(crypto.sign(null, data, privateKeyObj));
}

/**
 * Verifies a 64-byte Ed25519 signature against a message and public key
 * (accepts raw 32-byte Uint8Array, 0x-hex string, Multikey 'z6Mk...', or PublicKeyJwk).
 */
export function verifyEd25519(
  message: Uint8Array | string,
  signatureInput: Uint8Array | string,
  publicKeyInput: Uint8Array | string | PublicKeyJwk
): boolean {
  try {
    const signature =
      typeof signatureInput === "string" ? hexToBytes(signatureInput) : signatureInput;
    if (signature.length !== 64) {
      return false;
    }

    const pubBytes = normalizeEd25519PublicKey(publicKeyInput);
    const spkiHeader = Buffer.from("302a300506032b6570032100", "hex");
    const publicKeyObj = crypto.createPublicKey({
      key: Buffer.concat([spkiHeader, Buffer.from(pubBytes)]),
      format: "der",
      type: "spki",
    });

    const data =
      typeof message === "string" ? Buffer.from(message, "utf8") : Buffer.from(message);
    return crypto.verify(null, data, publicKeyObj, Buffer.from(signature));
  } catch {
    return false;
  }
}

/**
 * Normalizes any supported Ed25519 public key format into a 32-byte Uint8Array.
 */
export function normalizeEd25519PublicKey(
  input: Uint8Array | string | PublicKeyJwk
): Uint8Array {
  if (input instanceof Uint8Array) {
    if (input.length !== 32) {
      throw new Error(`Expected 32-byte Ed25519 public key, got ${input.length} bytes`);
    }
    return input;
  }
  if (typeof input === "string") {
    if (input.startsWith("z")) {
      return decodeEd25519Multikey(input);
    }
    const bytes = hexToBytes(input);
    if (bytes.length !== 32) {
      throw new Error(`Expected 32-byte hex Ed25519 public key, got ${bytes.length} bytes`);
    }
    return bytes;
  }
  if (input && input.kty === "OKP" && input.crv === "Ed25519" && typeof input.x === "string") {
    const bytes = base64UrlToBytes(input.x);
    if (bytes.length !== 32) {
      throw new Error(`Expected 32-byte JWK public key, got ${bytes.length} bytes`);
    }
    return bytes;
  }
  throw new Error("Unsupported Ed25519 public key format");
}

