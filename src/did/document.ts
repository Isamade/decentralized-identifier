import {
  DidDocument,
  PublicKeyJwk,
  ServiceEndpoint,
  VerificationMethod,
  VerificationMethodType,
} from "../types";
import { normalizeEd25519PublicKey } from "../crypto/ed25519";
import { bytesToBase64Url, encodeEd25519Multikey } from "../crypto/multibase";
import { isValidDid, parseDid } from "./identifier";

export const DID_V1_CONTEXT = "https://www.w3.org/ns/did/v1";
export const MULTIKEY_V1_CONTEXT = "https://w3id.org/security/multikey/v1";
export const JWS_2020_V1_CONTEXT = "https://w3id.org/security/suites/jws-2020/v1";
export const ED25519_2020_V1_CONTEXT = "https://w3id.org/security/suites/ed25519-2020/v1";

export type VerificationRelationship =
  | "authentication"
  | "assertionMethod"
  | "keyAgreement"
  | "capabilityInvocation"
  | "capabilityDelegation";

export interface AddKeyOptions {
  /** Key fragment ID (e.g. "key-1" or full DID URL "did:anchor:...#key-1"). Defaults to "key-<n>" */
  id?: string;
  /** Verification method format; defaults to "Multikey" */
  type?: VerificationMethodType;
  /** Controller DID; defaults to the document's `id` */
  controller?: string;
  /** Verification relationships to enable for this key */
  relationships?: VerificationRelationship[];
}

export interface CreateDidDocumentOptions {
  did: string;
  publicKey: Uint8Array | string | PublicKeyJwk;
  keyId?: string;
  keyType?: VerificationMethodType;
  controller?: string | string[];
  alsoKnownAs?: string[];
  relationships?: VerificationRelationship[];
  services?: ServiceEndpoint[];
}

/**
 * Fluent builder for constructing W3C DID Core v1.0 compliant DID Documents.
 */
export class DidDocumentBuilder {
  private readonly did: string;
  private readonly contexts: Set<string> = new Set([DID_V1_CONTEXT]);
  private controllerValue?: string | string[];
  private readonly alsoKnownAsSet: Set<string> = new Set();
  private readonly verificationMethods: VerificationMethod[] = [];
  private readonly relationships: Record<VerificationRelationship, (string | VerificationMethod)[]> =
    {
      authentication: [],
      assertionMethod: [],
      keyAgreement: [],
      capabilityInvocation: [],
      capabilityDelegation: [],
    };
  private readonly services: ServiceEndpoint[] = [];

  constructor(did: string) {
    if (!isValidDid(did)) {
      throw new Error(`Invalid base DID for DID Document: "${did}"`);
    }
    this.did = did;
  }

  addContext(contextUri: string): this {
    if (!contextUri.trim()) {
      throw new Error("Context URI cannot be empty");
    }
    this.contexts.add(contextUri);
    return this;
  }

  setController(controller: string | string[]): this {
    const controllers = Array.isArray(controller) ? controller : [controller];
    for (const c of controllers) {
      if (!isValidDid(c)) {
        throw new Error(`Invalid controller DID: "${c}"`);
      }
    }
    this.controllerValue = controller;
    return this;
  }

  addAlsoKnownAs(uri: string): this {
    if (!uri.trim()) {
      throw new Error("alsoKnownAs URI cannot be empty");
    }
    this.alsoKnownAsSet.add(uri);
    return this;
  }

  /**
   * Adds an Ed25519 verification method and optionally links it to verification relationships.
   */
  addEd25519Key(
    publicKeyInput: Uint8Array | string | PublicKeyJwk,
    options: AddKeyOptions = {}
  ): this {
    const pubBytes = normalizeEd25519PublicKey(publicKeyInput);
    const type: VerificationMethodType = options.type ?? "Multikey";
    const controller = options.controller ?? this.did;
    if (!isValidDid(controller)) {
      throw new Error(`Invalid verification method controller DID: "${controller}"`);
    }

    const defaultFragment = `key-${this.verificationMethods.length + 1}`;
    const rawId = options.id ?? defaultFragment;
    const fullKeyId = rawId.startsWith("did:")
      ? rawId
      : `${this.did}#${rawId.replace(/^#/, "")}`;

    if (this.verificationMethods.some((vm) => vm.id === fullKeyId)) {
      throw new Error(`Duplicate verificationMethod id: "${fullKeyId}"`);
    }

    let vm: VerificationMethod;
    if (type === "JsonWebKey2020") {
      this.contexts.add(JWS_2020_V1_CONTEXT);
      vm = {
        id: fullKeyId,
        type,
        controller,
        publicKeyJwk: {
          kty: "OKP",
          crv: "Ed25519",
          x: bytesToBase64Url(pubBytes),
        },
      };
    } else if (type === "Ed25519VerificationKey2020") {
      this.contexts.add(ED25519_2020_V1_CONTEXT);
      vm = {
        id: fullKeyId,
        type,
        controller,
        publicKeyMultibase: encodeEd25519Multikey(pubBytes),
      };
    } else {
      this.contexts.add(MULTIKEY_V1_CONTEXT);
      vm = {
        id: fullKeyId,
        type: "Multikey",
        controller,
        publicKeyMultibase: encodeEd25519Multikey(pubBytes),
      };
    }

    this.verificationMethods.push(vm);

    const rels: VerificationRelationship[] = options.relationships ?? [
      "authentication",
      "assertionMethod",
      "capabilityInvocation",
      "capabilityDelegation",
    ];

    for (const rel of rels) {
      if (!this.relationships[rel].includes(fullKeyId)) {
        this.relationships[rel].push(fullKeyId);
      }
    }

    return this;
  }

  /**
   * Adds a service endpoint to the DID Document.
   */
  addService(service: ServiceEndpoint): this {
    if (!service.id || !service.type || !service.serviceEndpoint) {
      throw new Error("Service endpoint requires id, type, and serviceEndpoint");
    }
    const fullServiceId = service.id.startsWith("did:")
      ? service.id
      : `${this.did}#${service.id.replace(/^#/, "")}`;

    if (this.services.some((s) => s.id === fullServiceId)) {
      throw new Error(`Duplicate service id: "${fullServiceId}"`);
    }

    this.services.push({
      ...service,
      id: fullServiceId,
    });
    return this;
  }

  /**
   * Builds and validates the W3C DID Document.
   */
  build(): DidDocument {
    const contextList = Array.from(this.contexts);
    const doc: DidDocument = {
      "@context": contextList.length === 1 ? contextList[0] : contextList,
      id: this.did,
    };

    if (this.controllerValue !== undefined) {
      doc.controller = Array.isArray(this.controllerValue)
        ? [...this.controllerValue]
        : this.controllerValue;
    }

    if (this.alsoKnownAsSet.size > 0) {
      doc.alsoKnownAs = Array.from(this.alsoKnownAsSet);
    }

    if (this.verificationMethods.length > 0) {
      doc.verificationMethod = this.verificationMethods.map((vm) => ({ ...vm }));
    }

    for (const rel of Object.keys(this.relationships) as VerificationRelationship[]) {
      if (this.relationships[rel].length > 0) {
        doc[rel] = [...this.relationships[rel]];
      }
    }

    if (this.services.length > 0) {
      doc.service = this.services.map((s) => ({ ...s }));
    }

    validateDidDocument(doc);
    return doc;
  }
}

/**
 * Convenience helper to construct a standard W3C DID Document in a single call.
 */
export function createDidDocument(options: CreateDidDocumentOptions): DidDocument {
  const builder = new DidDocumentBuilder(options.did);

  if (options.controller !== undefined) {
    builder.setController(options.controller);
  }
  if (options.alsoKnownAs) {
    for (const aka of options.alsoKnownAs) {
      builder.addAlsoKnownAs(aka);
    }
  }

  builder.addEd25519Key(options.publicKey, {
    id: options.keyId ?? "key-1",
    type: options.keyType ?? "Multikey",
    relationships: options.relationships,
  });

  if (options.services) {
    for (const svc of options.services) {
      builder.addService(svc);
    }
  }

  return builder.build();
}

/**
 * Validates that a DID Document conforms to W3C DID Core v1.0 structural rules.
 * Throws an Error with a descriptive message if invalid.
 */
export function validateDidDocument(doc: DidDocument): void {
  if (!doc || typeof doc !== "object") {
    throw new Error("DID Document must be an object");
  }

  const contexts = Array.isArray(doc["@context"]) ? doc["@context"] : [doc["@context"]];
  if (contexts.length === 0 || contexts[0] !== DID_V1_CONTEXT) {
    throw new Error(
      `DID Document @context must start with "${DID_V1_CONTEXT}"`
    );
  }

  if (!isValidDid(doc.id)) {
    throw new Error(`DID Document has invalid id: "${doc.id}"`);
  }

  if (doc.controller !== undefined) {
    const controllers = Array.isArray(doc.controller) ? doc.controller : [doc.controller];
    if (controllers.length === 0) {
      throw new Error("DID Document controller array cannot be empty");
    }
    for (const c of controllers) {
      if (!isValidDid(c)) {
        throw new Error(`Invalid controller DID in document: "${c}"`);
      }
    }
  }

  const vmIds = new Set<string>();
  if (doc.verificationMethod) {
    for (const vm of doc.verificationMethod) {
      if (!vm.id || !vm.type || !vm.controller) {
        throw new Error("Each verificationMethod must define id, type, and controller");
      }
      const parsedVmUrl = parseDid(vm.id);
      if (!parsedVmUrl.fragment) {
        throw new Error(`verificationMethod id "${vm.id}" must include a #fragment`);
      }
      if (!isValidDid(vm.controller)) {
        throw new Error(`Invalid controller "${vm.controller}" on verificationMethod "${vm.id}"`);
      }
      if (!vm.publicKeyMultibase && !vm.publicKeyJwk) {
        throw new Error(
          `verificationMethod "${vm.id}" must contain publicKeyMultibase or publicKeyJwk`
        );
      }
      if (vm.publicKeyMultibase && vm.publicKeyJwk) {
        throw new Error(
          `verificationMethod "${vm.id}" cannot contain both publicKeyMultibase and publicKeyJwk`
        );
      }
      if (vmIds.has(vm.id)) {
        throw new Error(`Duplicate verificationMethod id "${vm.id}"`);
      }
      vmIds.add(vm.id);
    }
  }

  const relationshipKeys: VerificationRelationship[] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
  ];

  for (const rel of relationshipKeys) {
    const entries = doc[rel];
    if (!entries) continue;
    for (const entry of entries) {
      if (typeof entry === "string") {
        if (!vmIds.has(entry)) {
          throw new Error(
            `Verification relationship "${rel}" references unknown verificationMethod "${entry}"`
          );
        }
      } else {
        if (!entry.id || !entry.type || !entry.controller) {
          throw new Error(`Embedded verificationMethod in "${rel}" is missing required fields`);
        }
      }
    }
  }

  if (doc.service) {
    const serviceIds = new Set<string>();
    for (const svc of doc.service) {
      if (!svc.id || !svc.type || svc.serviceEndpoint === undefined) {
        throw new Error("Each service entry must define id, type, and serviceEndpoint");
      }
      if (serviceIds.has(svc.id)) {
        throw new Error(`Duplicate service id "${svc.id}"`);
      }
      serviceIds.add(svc.id);
    }
  }
}

