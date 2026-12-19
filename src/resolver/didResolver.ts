import { DidResolutionResult, ParsedDid } from "../types";
import { computeDidDocumentHash } from "../did/canonicalize";
import { parseDid } from "../did/identifier";
import { DidRegistryClient } from "../anchor/registryClient";

const RESOLUTION_CONTEXT = "https://w3id.org/did-resolution/v1" as const;
const DID_LD_JSON = "application/did+ld+json";

/**
 * Resolves a DID anchored in `DIDRegistry`, fetching its stored DID Document and
 * cryptographically verifying its RFC 8785 canonical SHA-256 digest against the on-chain anchor.
 */
export async function resolveAnchoredDid(
  didUrl: string,
  client: DidRegistryClient
): Promise<DidResolutionResult> {
  let parsed: ParsedDid;
  try {
    parsed = parseDid(didUrl);
  } catch (err: unknown) {
    return {
      "@context": RESOLUTION_CONTEXT,
      didDocument: null,
      didDocumentMetadata: {},
      didResolutionMetadata: {
        error: "invalidDid",
        errorMessage: err instanceof Error ? err.message : String(err),
      },
    };
  }

  if (parsed.method !== "anchor") {
    return {
      "@context": RESOLUTION_CONTEXT,
      didDocument: null,
      didDocumentMetadata: {},
      didResolutionMetadata: {
        error: "methodNotSupported",
        errorMessage: `Resolver supports "did:anchor", received "did:${parsed.method}"`,
      },
    };
  }

  const record = await client.getAnchorRecord(parsed.did);
  if (!record) {
    return {
      "@context": RESOLUTION_CONTEXT,
      didDocument: null,
      didDocumentMetadata: {},
      didResolutionMetadata: {
        error: "notFound",
        errorMessage: `DID "${parsed.did}" is not registered on-chain`,
      },
    };
  }

  const baseMetadata = {
    created: new Date(record.createdAt * 1000).toISOString(),
    updated: new Date(record.updatedAt * 1000).toISOString(),
    versionId: String(record.version),
    deactivated: record.deactivated,
    anchor: {
      controller: record.controller,
      docHash: record.docHash,
      docUri: record.docUri,
      ed25519PubKey: record.ed25519PubKey,
      registryAddress: client.contractAddress,
    },
  };

  if (record.deactivated) {
    return {
      "@context": RESOLUTION_CONTEXT,
      didDocument: null,
      didDocumentMetadata: baseMetadata,
      didResolutionMetadata: {
        contentType: DID_LD_JSON,
      },
    };
  }

  const storedDoc = await client.store.get(record.docUri);
  if (!storedDoc) {
    return {
      "@context": RESOLUTION_CONTEXT,
      didDocument: null,
      didDocumentMetadata: baseMetadata,
      didResolutionMetadata: {
        error: "storageUnavailable",
        errorMessage: `Unable to retrieve DID Document from URI "${record.docUri}"`,
      },
    };
  }

  const computedHash = computeDidDocumentHash(storedDoc);
  if (computedHash.toLowerCase() !== record.docHash.toLowerCase()) {
    return {
      "@context": RESOLUTION_CONTEXT,
      didDocument: null,
      didDocumentMetadata: baseMetadata,
      didResolutionMetadata: {
        error: "integrityMismatch",
        errorMessage:
          `Off-chain DID Document integrity check failed: computed SHA-256 ${computedHash} ` +
          `does not match on-chain anchor ${record.docHash}`,
      },
    };
  }

  if (storedDoc.id !== parsed.did) {
    return {
      "@context": RESOLUTION_CONTEXT,
      didDocument: null,
      didDocumentMetadata: baseMetadata,
      didResolutionMetadata: {
        error: "integrityMismatch",
        errorMessage: `Resolved DID Document id "${storedDoc.id}" does not match queried DID "${parsed.did}"`,
      },
    };
  }

  return {
    "@context": RESOLUTION_CONTEXT,
    didDocument: storedDoc,
    didDocumentMetadata: baseMetadata,
    didResolutionMetadata: {
      contentType: DID_LD_JSON,
    },
  };
}

