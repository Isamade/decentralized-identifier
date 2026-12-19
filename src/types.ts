/**
 * W3C DID Core v1.0 & Anchoring SDK Type Definitions
 */

export interface PublicKeyJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string; // base64url-encoded 32-byte public key
}

export interface PrivateKeyJwk extends PublicKeyJwk {
  d: string; // base64url-encoded 32-byte private seed
}

export interface Ed25519KeyPair {
  /** 32-byte raw Ed25519 private seed */
  privateKey: Uint8Array;
  /** 32-byte raw Ed25519 public key */
  publicKey: Uint8Array;
  /** Hex-encoded 32-byte private seed (0x-prefixed) */
  privateKeyHex: string;
  /** Hex-encoded 32-byte public key (0x-prefixed) */
  publicKeyHex: string;
  /** Multibase (base58btc 'z') + Multicodec (0xed01) encoded public key (e.g. z6Mk...) */
  publicKeyMultibase: string;
  /** RFC 8037 JSON Web Key representation of the public key */
  publicKeyJwk: PublicKeyJwk;
}

export type VerificationMethodType =
  | "Multikey"
  | "Ed25519VerificationKey2020"
  | "JsonWebKey2020";

export interface VerificationMethod {
  id: string;
  type: VerificationMethodType;
  controller: string;
  publicKeyMultibase?: string;
  publicKeyJwk?: PublicKeyJwk;
}

export interface ServiceEndpoint {
  id: string;
  type: string | string[];
  serviceEndpoint: string | string[] | Record<string, unknown>;
  description?: string;
}

/**
 * W3C DID Core v1.0 DID Document
 */
export interface DidDocument {
  "@context": string | string[];
  id: string;
  alsoKnownAs?: string[];
  controller?: string | string[];
  verificationMethod?: VerificationMethod[];
  authentication?: (string | VerificationMethod)[];
  assertionMethod?: (string | VerificationMethod)[];
  keyAgreement?: (string | VerificationMethod)[];
  capabilityInvocation?: (string | VerificationMethod)[];
  capabilityDelegation?: (string | VerificationMethod)[];
  service?: ServiceEndpoint[];
}

export interface ParsedDid {
  /** Full normalized DID (without fragment/query/path) */
  did: string;
  /** Full original DID URL string */
  didUrl: string;
  /** DID method name (e.g. "anchor" or "key") */
  method: string;
  /** Optional network namespace (e.g. "hardhat", "sepolia", "mainnet") */
  network?: string;
  /** Method-specific identifier (e.g. "z6Mk...") */
  id: string;
  /** Optional URL path component */
  path?: string;
  /** Optional query string (without leading '?') */
  query?: string;
  /** Optional fragment identifier (without leading '#') */
  fragment?: string;
}

export interface FormatDidOptions {
  /** DID method name; defaults to "anchor" */
  method?: string;
  /** Optional network namespace (e.g., "local", "sepolia", "mainnet") */
  network?: string;
}

export interface OnChainAnchorRecord {
  controller: string;
  docHash: string;
  docUri: string;
  ed25519PubKey: string;
  createdAt: number;
  updatedAt: number;
  version: number;
  deactivated: boolean;
}

export interface AnchorReceipt {
  did: string;
  docHash: string;
  docUri: string;
  version: number;
  controller: string;
  txHash: string;
  blockNumber: number;
}

export interface DidDocumentMetadata {
  created?: string;
  updated?: string;
  deactivated?: boolean;
  versionId?: string;
  canonicalId?: string;
  anchor?: {
    controller: string;
    docHash: string;
    docUri: string;
    ed25519PubKey: string;
    registryAddress: string;
  };
}

export type DidResolutionErrorCode =
  | "invalidDid"
  | "notFound"
  | "representationNotSupported"
  | "methodNotSupported"
  | "integrityMismatch"
  | "storageUnavailable"
  | "internalError";

export interface DidResolutionMetadata {
  contentType?: string;
  error?: DidResolutionErrorCode;
  errorMessage?: string;
}

export interface DidResolutionResult {
  "@context": "https://w3id.org/did-resolution/v1";
  didDocument: DidDocument | null;
  didDocumentMetadata: DidDocumentMetadata;
  didResolutionMetadata: DidResolutionMetadata;
}

