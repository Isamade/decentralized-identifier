import { FormatDidOptions, ParsedDid, PublicKeyJwk } from "../types";
import { normalizeEd25519PublicKey } from "../crypto/ed25519";
import { decodeEd25519Multikey, encodeEd25519Multikey } from "../crypto/multibase";

/**
 * W3C DID Core v1.0 compliant syntax validation and formatting.
 *
 * Default method: `did:anchor:[<network>:]<multikey>`
 *   - Example: `did:anchor:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH`
 *   - Scoped:  `did:anchor:sepolia:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH`
 * Also supports `did:key:<multikey>` formatting and parsing.
 */

const METHOD_NAME_REGEX = /^[a-z0-9]+$/;
const NETWORK_NAME_REGEX = /^[a-z0-9_-]+$/;
// W3C DID Core v1.0 method-specific-id: ( *idchar ":" ) 1*idchar where idchar = ALPHA / DIGIT / "." / "-" / "_" / pct-encoded
const METHOD_SPECIFIC_ID_SEGMENT_REGEX = /^(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+$/;

/**
 * Formats a W3C-compliant DID string from an Ed25519 public key.
 * Uses the Multikey fingerprint (`z6Mk...`) as a self-certifying method-specific identifier,
 * binding the DID cryptographically to its genesis Ed25519 key pair.
 */
export function formatDid(
  publicKeyInput: Uint8Array | string | PublicKeyJwk,
  options: FormatDidOptions = {}
): string {
  const method = options.method ?? "anchor";
  if (!METHOD_NAME_REGEX.test(method)) {
    throw new Error(
      `Invalid DID method "${method}": must contain only lowercase ASCII letters and digits`
    );
  }

  const pubKeyBytes = normalizeEd25519PublicKey(publicKeyInput);
  const multikey = encodeEd25519Multikey(pubKeyBytes);

  if (options.network !== undefined) {
    if (method === "key") {
      throw new Error("did:key does not support network namespaces");
    }
    if (!NETWORK_NAME_REGEX.test(options.network)) {
      throw new Error(
        `Invalid DID network "${options.network}": must match [a-z0-9_-]+`
      );
    }
    return `did:${method}:${options.network}:${multikey}`;
  }

  return `did:${method}:${multikey}`;
}

/**
 * Parses a DID or DID URL (including optional path, query, and fragment) per W3C DID Core v1.0 syntax.
 */
export function parseDid(didUrl: string): ParsedDid {
  if (typeof didUrl !== "string" || !didUrl.startsWith("did:")) {
    throw new Error(`Invalid DID "${didUrl}": must start with "did:"`);
  }

  let remainder = didUrl.slice(4);
  let fragment: string | undefined;
  let query: string | undefined;
  let path: string | undefined;

  const hashIdx = remainder.indexOf("#");
  if (hashIdx !== -1) {
    fragment = remainder.slice(hashIdx + 1);
    remainder = remainder.slice(0, hashIdx);
  }

  const queryIdx = remainder.indexOf("?");
  if (queryIdx !== -1) {
    query = remainder.slice(queryIdx + 1);
    remainder = remainder.slice(0, queryIdx);
  }

  const slashIdx = remainder.indexOf("/");
  if (slashIdx !== -1) {
    path = remainder.slice(slashIdx);
    remainder = remainder.slice(0, slashIdx);
  }

  const segments = remainder.split(":");
  if (segments.length < 2) {
    throw new Error(`Invalid DID "${didUrl}": missing method or method-specific-id`);
  }

  const method = segments[0];
  if (!METHOD_NAME_REGEX.test(method)) {
    throw new Error(
      `Invalid DID "${didUrl}": method "${method}" must only contain lowercase [a-z0-9]`
    );
  }

  const idSegments = segments.slice(1);
  for (const seg of idSegments) {
    if (!seg || !METHOD_SPECIFIC_ID_SEGMENT_REGEX.test(seg)) {
      throw new Error(`Invalid DID "${didUrl}": malformed method-specific-id segment "${seg}"`);
    }
  }

  let network: string | undefined;
  let id: string;

  if (idSegments.length === 2 && NETWORK_NAME_REGEX.test(idSegments[0])) {
    network = idSegments[0];
    id = idSegments[1];
  } else {
    id = idSegments.join(":");
  }

  const baseDid = `did:${method}:${idSegments.join(":")}`;

  return {
    did: baseDid,
    didUrl,
    method,
    ...(network ? { network } : {}),
    id,
    ...(path !== undefined ? { path } : {}),
    ...(query !== undefined ? { query } : {}),
    ...(fragment !== undefined ? { fragment } : {}),
  };
}

/**
 * Returns true if the input is a syntactically valid W3C DID (without path/query/fragment).
 */
export function isValidDid(did: string): boolean {
  try {
    const parsed = parseDid(did);
    return (
      parsed.path === undefined &&
      parsed.query === undefined &&
      parsed.fragment === undefined
    );
  } catch {
    return false;
  }
}

/**
 * Extracts the genesis 32-byte Ed25519 public key embedded in a self-certifying `did:anchor` or `did:key` string.
 */
export function extractGenesisPublicKey(did: string): Uint8Array {
  const parsed = parseDid(did);
  return decodeEd25519Multikey(parsed.id);
}

