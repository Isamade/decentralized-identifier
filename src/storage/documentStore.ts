import fs from "node:fs/promises";
import path from "node:path";
import { DidDocument } from "../types";
import { canonicalizeJson, computeDidDocumentHash } from "../did/canonicalize";
import { validateDidDocument } from "../did/document";

/**
 * Pluggable storage interface for off-chain or content-addressed DID Documents
 * (e.g. local CAS, filesystem, IPFS/Pinata, S3, or inline RFC 2397 data URIs).
 */
export interface DocumentStore {
  /** Stores a DID Document and returns its retrievable URI (e.g. `cas:sha256:...` or `ipfs://...`) */
  put(doc: DidDocument): Promise<string>;
  /** Retrieves a DID Document by its URI, or returns null if not found */
  get(uri: string): Promise<DidDocument | null>;
  /** Checks whether a URI exists in the store */
  has(uri: string): Promise<boolean>;
}

const DATA_URI_PREFIX = "data:application/did+json;base64,";
const CAS_URI_PREFIX = "cas:sha256:";

/**
 * Decodes an inline `data:application/did+json;base64,...` URI back into a DidDocument.
 */
export function decodeDataUriDocument(uri: string): DidDocument | null {
  if (!uri.startsWith(DATA_URI_PREFIX)) {
    return null;
  }
  const b64 = uri.slice(DATA_URI_PREFIX.length);
  const json = Buffer.from(b64, "base64").toString("utf8");
  return JSON.parse(json) as DidDocument;
}

/**
 * In-memory content-addressed DID Document store (`cas:sha256:<hex>`).
 * Ideal for unit tests, ephemeral sessions, and local prototyping.
 */
export class MemoryDocumentStore implements DocumentStore {
  private readonly docs = new Map<string, string>();

  async put(doc: DidDocument): Promise<string> {
    validateDidDocument(doc);
    const canonical = canonicalizeJson(doc);
    const hashHex = computeDidDocumentHash(doc).slice(2); // strip 0x
    const uri = `${CAS_URI_PREFIX}${hashHex}`;
    this.docs.set(uri, canonical);
    return uri;
  }

  async get(uri: string): Promise<DidDocument | null> {
    if (uri.startsWith(DATA_URI_PREFIX)) {
      return decodeDataUriDocument(uri);
    }
    const raw = this.docs.get(uri);
    if (!raw) return null;
    return JSON.parse(raw) as DidDocument;
  }

  async has(uri: string): Promise<boolean> {
    if (uri.startsWith(DATA_URI_PREFIX)) return true;
    return this.docs.has(uri);
  }

  /**
   * Test helper for simulating off-chain storage tampering to verify on-chain hash integrity checks.
   */
  unsafeOverwriteForTesting(uri: string, rawJson: string): void {
    this.docs.set(uri, rawJson);
  }
}

/**
 * File-system backed content-addressed DID Document store (`cas:sha256:<hex>`).
 * Persists each immutable document version as `<baseDir>/<sha256>.did.json`.
 */
export class FileSystemDocumentStore implements DocumentStore {
  constructor(private readonly baseDir: string) {}

  private resolveFilePath(uri: string): string | null {
    if (!uri.startsWith(CAS_URI_PREFIX)) return null;
    const digest = uri.slice(CAS_URI_PREFIX.length);
    if (!/^[0-9a-f]{64}$/i.test(digest)) {
      throw new Error(`Invalid content-addressed SHA-256 URI: "${uri}"`);
    }
    return path.join(this.baseDir, `${digest.toLowerCase()}.did.json`);
  }

  async put(doc: DidDocument): Promise<string> {
    validateDidDocument(doc);
    await fs.mkdir(this.baseDir, { recursive: true });
    const canonical = canonicalizeJson(doc);
    const hashHex = computeDidDocumentHash(doc).slice(2);
    const uri = `${CAS_URI_PREFIX}${hashHex}`;
    const filePath = path.join(this.baseDir, `${hashHex}.did.json`);
    await fs.writeFile(filePath, JSON.stringify(JSON.parse(canonical), null, 2), "utf8");
    return uri;
  }

  async get(uri: string): Promise<DidDocument | null> {
    if (uri.startsWith(DATA_URI_PREFIX)) {
      return decodeDataUriDocument(uri);
    }
    const filePath = this.resolveFilePath(uri);
    if (!filePath) return null;
    try {
      const content = await fs.readFile(filePath, "utf8");
      return JSON.parse(content) as DidDocument;
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        return null;
      }
      throw err;
    }
  }

  async has(uri: string): Promise<boolean> {
    if (uri.startsWith(DATA_URI_PREFIX)) return true;
    const filePath = this.resolveFilePath(uri);
    if (!filePath) return false;
    try {
      await fs.access(filePath);
      return true;
    } catch {
      return false;
    }
  }
}

/**
 * Inline Data-URI Document Store (`data:application/did+json;base64,...`).
 * Embeds the entire canonicalized DID Document directly inside the on-chain `docUri` string,
 * eliminating off-chain storage dependencies for compact DID Documents.
 */
export class InlineDataUriDocumentStore implements DocumentStore {
  async put(doc: DidDocument): Promise<string> {
    validateDidDocument(doc);
    const canonical = canonicalizeJson(doc);
    const b64 = Buffer.from(canonical, "utf8").toString("base64");
    return `${DATA_URI_PREFIX}${b64}`;
  }

  async get(uri: string): Promise<DidDocument | null> {
    return decodeDataUriDocument(uri);
  }

  async has(uri: string): Promise<boolean> {
    return uri.startsWith(DATA_URI_PREFIX);
  }
}

