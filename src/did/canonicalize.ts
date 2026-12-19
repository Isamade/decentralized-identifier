import crypto from "node:crypto";
import { DidDocument } from "../types";
import { bytesToHex } from "../crypto/multibase";

/**
 * Deterministic JSON serialization implementing RFC 8785 (JSON Canonicalization Scheme - JCS).
 * Ensures identical DID Documents always produce the exact same SHA-256 bytes32 anchor hash
 * regardless of JavaScript property insertion order.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null) {
    return "null";
  }
  const type = typeof value;
  if (type === "boolean") {
    return value ? "true" : "false";
  }
  if (type === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Cannot canonicalize non-finite JSON number (NaN or Infinity)");
    }
    // ES2015+ Number.prototype.toString() matches RFC 8785 Section 3.2.2.3 (handles -0 -> "0")
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (type === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) =>
      item === undefined || typeof item === "function" || typeof item === "symbol"
        ? "null"
        : canonicalizeJson(item)
    );
    return `[${items.join(",")}]`;
  }
  if (type === "object") {
    const record = value as Record<string, unknown>;
    // RFC 8785 sorts object keys lexicographically by UTF-16 code units (standard JS .sort())
    const keys = Object.keys(record)
      .filter((k) => {
        const v = record[k];
        return v !== undefined && typeof v !== "function" && typeof v !== "symbol";
      })
      .sort();

    const props = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(record[k])}`);
    return `{${props.join(",")}}`;
  }
  throw new Error(`Unsupported value type in JSON canonicalization: ${type}`);
}

/**
 * Computes the SHA-256 hash of the canonicalized W3C DID Document.
 * @returns 0x-prefixed 32-byte hex string suitable for Solidity `bytes32`
 */
export function computeDidDocumentHash(doc: DidDocument): string {
  const canonical = canonicalizeJson(doc);
  const digest = crypto.createHash("sha256").update(canonical, "utf8").digest();
  return bytesToHex(new Uint8Array(digest), true);
}

