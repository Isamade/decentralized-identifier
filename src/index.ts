export * from "./types";

export {
  ED25519_MULTICODEC_PREFIX,
  base58btcEncode,
  base58btcDecode,
  encodeEd25519Multikey,
  decodeEd25519Multikey,
  bytesToHex,
  hexToBytes,
  bytesToBase64Url,
  base64UrlToBytes,
} from "./crypto/multibase";

export {
  generateEd25519KeyPair,
  ed25519KeyPairFromSeed,
  exportPrivateKeyJwk,
  signEd25519,
  verifyEd25519,
  normalizeEd25519PublicKey,
} from "./crypto/ed25519";

export {
  formatDid,
  parseDid,
  isValidDid,
  extractGenesisPublicKey,
} from "./did/identifier";

export {
  canonicalizeJson,
  computeDidDocumentHash,
} from "./did/canonicalize";

export {
  DID_V1_CONTEXT,
  MULTIKEY_V1_CONTEXT,
  JWS_2020_V1_CONTEXT,
  ED25519_2020_V1_CONTEXT,
  VerificationRelationship,
  AddKeyOptions,
  CreateDidDocumentOptions,
  DidDocumentBuilder,
  createDidDocument,
  validateDidDocument,
} from "./did/document";

export {
  DocumentStore,
  MemoryDocumentStore,
  FileSystemDocumentStore,
  InlineDataUriDocumentStore,
  decodeDataUriDocument,
} from "./storage/documentStore";

export {
  DID_REGISTRY_ABI,
  AnchorOptions,
  DidRegistryClientOptions,
  loadDidRegistryArtifact,
  DidRegistryClient,
} from "./anchor/registryClient";

export { resolveAnchoredDid } from "./resolver/didResolver";

