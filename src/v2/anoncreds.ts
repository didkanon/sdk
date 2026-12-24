import { type BytesLike, concat, encodeBase58, getBytes, hexlify, keccak256, toUtf8Bytes, toUtf8String } from "ethers";

import { buildObjectId, buildOrgDid, bytes16ToUuid, bytes32ToFragment, fragmentToBytes32 } from "./identifiers";

export const KANON_STATUSES = ["NONE", "PENDING", "APPROVED", "SUSPENDED", "REVOKED", "ARCHIVED"] as const;
export type KanonStatus = (typeof KANON_STATUSES)[number];

export const SCHEMA_KINDS = ["GOVERNED", "ORG_OWNED"] as const;
export type SchemaKind = (typeof SCHEMA_KINDS)[number];

export const VERIFICATION_METHOD_TYPES = [
  "Ed25519VerificationKey2020",
  "EcdsaSecp256k1VerificationKey2019",
  "Bls12381G2Key2020",
  "JsonWebKey2020",
  "Multikey",
] as const;
export type VerificationMethodType = (typeof VERIFICATION_METHOD_TYPES)[number];

const SUITE_CONTEXTS: Record<VerificationMethodType, string> = {
  Ed25519VerificationKey2020: "https://w3id.org/security/suites/ed25519-2020/v1",
  EcdsaSecp256k1VerificationKey2019: "https://w3id.org/security/suites/secp256k1-2019/v1",
  Bls12381G2Key2020: "https://w3id.org/security/suites/bls12381-2020/v1",
  JsonWebKey2020: "https://w3id.org/security/suites/jws-2020/v1",
  Multikey: "https://w3id.org/security/multikey/v1",
};

export const DID_CORE_CONTEXT = "https://www.w3.org/ns/did/v1";

const RELATIONSHIPS = [
  "authentication",
  "assertionMethod",
  "keyAgreement",
  "capabilityInvocation",
  "capabilityDelegation",
] as const;
export type DidRelationship = (typeof RELATIONSHIPS)[number];

export class KanonConversionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "KanonConversionError";
  }
}

export function statusName(value: bigint | number): KanonStatus {
  const name = KANON_STATUSES[Number(value)];
  if (name === undefined) throw new KanonConversionError(`unknown status ${String(value)}`);
  return name;
}

export function statusIndex(name: KanonStatus): number {
  return KANON_STATUSES.indexOf(name);
}

export function schemaKindName(value: bigint | number): SchemaKind {
  const name = SCHEMA_KINDS[Number(value)];
  if (name === undefined) throw new KanonConversionError(`unknown schema kind ${String(value)}`);
  return name;
}

export function vmTypeName(value: bigint | number): VerificationMethodType {
  const name = VERIFICATION_METHOD_TYPES[Number(value)];
  if (name === undefined) throw new KanonConversionError(`unknown verification method type ${String(value)}`);
  return name;
}

export function vmTypeIndex(name: VerificationMethodType): number {
  const i = VERIFICATION_METHOD_TYPES.indexOf(name);
  if (i < 0) throw new KanonConversionError(`unsupported verification method type ${String(name)}`);
  return i;
}

export function encodeJsonValue(value: unknown): Uint8Array {
  return toUtf8Bytes(JSON.stringify(value));
}

export function decodeJsonValue(value: BytesLike, valueHash: string): unknown {
  if (keccak256(value).toLowerCase() !== valueHash.toLowerCase()) {
    throw new KanonConversionError("value does not match its on-chain hash");
  }
  return JSON.parse(toUtf8String(value));
}

export function multibaseBase58btc(bytes: BytesLike): string {
  return `z${encodeBase58(getBytes(bytes))}`;
}

export function ed25519PublicKeyMultibase(publicKey: BytesLike): string {
  return multibaseBase58btc(concat([new Uint8Array([0xed, 0x01]), getBytes(publicKey)]));
}

export function bls12381G2PublicKeyMultibase(publicKey: BytesLike): string {
  return multibaseBase58btc(concat([new Uint8Array([0xeb, 0x01]), getBytes(publicKey)]));
}

export interface ChainVerificationMethod {
  id: string;
  vmType: number;
  publicKey: string;
}

export interface ChainService {
  id: string;
  serviceType: string;
  endpoint: string;
}

export interface ChainDidDocument {
  verificationMethods: ChainVerificationMethod[];
  authentication: string[];
  assertionMethod: string[];
  keyAgreement: string[];
  capabilityInvocation: string[];
  capabilityDelegation: string[];
  services: ChainService[];
}

export interface ChainDidRecord {
  doc: ChainDidDocument;
  status: number;
  createdAt: number;
  updatedAt: number;
}

export interface DidKeyInput {
  fragment: string;
  type: VerificationMethodType;
  /** Raw key bytes for Ed25519, secp256k1 and BLS, a JWK for JsonWebKey2020, a multibase string for Multikey. */
  publicKey: BytesLike | Record<string, unknown>;
}

export interface DidServiceInput {
  fragment: string;
  type: string;
  serviceEndpoint: string;
}

export type DidRelationshipsInput = Partial<Record<DidRelationship, string[]>>;

export interface DidDocumentInput {
  keys: DidKeyInput[];
  services?: DidServiceInput[];
  relationships?: DidRelationshipsInput;
}

const JWK_PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] as const;
const JWK_PUBLIC_MEMBERS: Record<string, readonly string[]> = { EC: ["crv", "x", "y"], OKP: ["crv", "x"], RSA: ["n", "e"] };
const JWK_OPTIONAL_MEMBERS = ["kid", "alg", "use", "key_ops"] as const;

function parseJwk(key: DidKeyInput): unknown {
  if (typeof key.publicKey !== "string") return key.publicKey;
  try {
    return JSON.parse(key.publicKey);
  } catch {
    throw new KanonConversionError(`JsonWebKey2020 ${key.fragment} is not valid JSON`);
  }
}

// The DID document is public forever, so only public JWK members are written (CLIENT-SPEC.md, DID document).
function publicJwk(key: DidKeyInput): Record<string, unknown> {
  const jwk = parseJwk(key);
  if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk) || jwk instanceof Uint8Array) {
    throw new KanonConversionError(`JsonWebKey2020 ${key.fragment} needs a JWK object`);
  }
  const members = jwk as Record<string, unknown>;
  const leaked = JWK_PRIVATE_MEMBERS.filter((m) => m in members);
  if (leaked.length > 0) {
    throw new KanonConversionError(
      `JsonWebKey2020 ${key.fragment} has private key members ${leaked.join(", ")}, rotate that key`,
    );
  }
  const kty = members.kty;
  if (typeof kty !== "string" || !Object.hasOwn(JWK_PUBLIC_MEMBERS, kty)) {
    throw new KanonConversionError(`JsonWebKey2020 ${key.fragment} kty must be one of EC, OKP, RSA`);
  }
  const required = JWK_PUBLIC_MEMBERS[kty];
  const missing = required.filter((m) => typeof members[m] !== "string" || members[m] === "");
  if (missing.length > 0) {
    throw new KanonConversionError(`JsonWebKey2020 ${key.fragment} ${kty} needs ${missing.join(", ")}`);
  }
  const allowed = new Set<string>(["kty", ...required, ...JWK_OPTIONAL_MEMBERS]);
  return Object.fromEntries(Object.entries(members).filter(([name]) => allowed.has(name)));
}

function encodePublicKey(key: DidKeyInput): string {
  switch (key.type) {
    case "JsonWebKey2020":
      return hexlify(toUtf8Bytes(JSON.stringify(publicJwk(key))));
    case "Multikey":
      // multibase z is base58btc, u is base64url without padding (ML-DSA Multikeys)
      if (typeof key.publicKey !== "string" || !/^(z[1-9A-HJ-NP-Za-km-z]+|u(?:[A-Za-z0-9_-]{4})*[A-Za-z0-9_-]{2,4})$/.test(key.publicKey)) {
        throw new KanonConversionError(`Multikey ${key.fragment} needs a multibase string`);
      }
      return hexlify(toUtf8Bytes(key.publicKey));
    default:
      if (!(key.publicKey instanceof Uint8Array) && typeof key.publicKey !== "string") {
        throw new KanonConversionError(`${key.type} ${key.fragment} needs raw key bytes`);
      }
      return hexlify(getBytes(key.publicKey));
  }
}

const PCT = "%[0-9A-Fa-f]{2}";
const PATH = `(?:[\\w.~!$&'()*+,;=:@/-]|${PCT})*`;
const HOST = `(?:\\[[0-9A-Fa-f:.]+\\]|(?:[\\w.~!$&'()*+,;=-]|${PCT})*)`;
const AUTHORITY = `(?:(?:[\\w.~!$&'()*+,;=:-]|${PCT})*@)?${HOST}(?::\\d*)?`;
const QUERY = `(?:[\\w.~!$&'()*+,;=:@/?-]|${PCT})*`;
const URI_RE = new RegExp(`^[A-Za-z][A-Za-z0-9+.-]*:(?://${AUTHORITY}(?:/${PATH})?|(?!//)${PATH})(?:\\?${QUERY})?(?:#${QUERY})?$`);

// `new URL` alone accepts characters a URI cannot hold, and the pattern alone accepts an empty https host.
function isAbsoluteUri(value: string): boolean {
  try {
    return URI_RE.test(value) && Boolean(new URL(value));
  } catch {
    return false;
  }
}

/** Refuses anything but an RFC 3986 URI with a scheme (DID Core 5.1.3 and 5.4). */
export function requireAbsoluteUri(value: string, field: string): string {
  if (!isAbsoluteUri(value)) throw new KanonConversionError(`${field} must be an absolute URI (RFC 3986): ${value}`);
  return value;
}

export function buildChainDidDocument(input: DidDocumentInput): ChainDidDocument {
  const rel = (name: DidRelationship): string[] => (input.relationships?.[name] ?? []).map(fragmentToBytes32);
  return {
    verificationMethods: input.keys.map((k) => ({
      id: fragmentToBytes32(k.fragment),
      vmType: vmTypeIndex(k.type),
      publicKey: encodePublicKey(k),
    })),
    authentication: rel("authentication"),
    assertionMethod: rel("assertionMethod"),
    keyAgreement: rel("keyAgreement"),
    capabilityInvocation: rel("capabilityInvocation"),
    capabilityDelegation: rel("capabilityDelegation"),
    services: (input.services ?? []).map((s) => ({
      id: fragmentToBytes32(s.fragment),
      serviceType: s.type,
      endpoint: requireAbsoluteUri(s.serviceEndpoint, `service ${s.fragment} serviceEndpoint`),
    })),
  };
}

export interface DidVerificationMethod {
  id: string;
  type: VerificationMethodType;
  controller: string;
  publicKeyMultibase?: string;
  publicKeyHex?: string;
  publicKeyJwk?: Record<string, unknown>;
}

export interface DidServiceEntry {
  id: string;
  type: string;
  serviceEndpoint: string;
}

export interface DidDocument {
  "@context": string[];
  id: string;
  alsoKnownAs?: string[];
  controller: string;
  verificationMethod: DidVerificationMethod[];
  authentication?: string[];
  assertionMethod?: string[];
  keyAgreement?: string[];
  capabilityInvocation?: string[];
  capabilityDelegation?: string[];
  service?: DidServiceEntry[];
}

function toVerificationMethod(did: string, vm: ChainVerificationMethod): DidVerificationMethod {
  const type = vmTypeName(vm.vmType);
  const out: DidVerificationMethod = { id: `${did}#${bytes32ToFragment(vm.id)}`, type, controller: did };
  switch (type) {
    case "Ed25519VerificationKey2020":
      out.publicKeyMultibase = ed25519PublicKeyMultibase(vm.publicKey);
      break;
    case "EcdsaSecp256k1VerificationKey2019":
      out.publicKeyHex = hexlify(vm.publicKey).slice(2);
      break;
    case "Bls12381G2Key2020":
      out.publicKeyMultibase = bls12381G2PublicKeyMultibase(vm.publicKey);
      break;
    case "JsonWebKey2020":
      out.publicKeyJwk = JSON.parse(toUtf8String(vm.publicKey)) as Record<string, unknown>;
      break;
    case "Multikey":
      out.publicKeyMultibase = toUtf8String(vm.publicKey);
      break;
  }
  return out;
}

export function buildDidDocument(did: string, doc: ChainDidDocument, alsoKnownAs: string[] = []): DidDocument {
  const verificationMethod = doc.verificationMethods.map((vm) => toVerificationMethod(did, vm));
  const contexts = [DID_CORE_CONTEXT];
  for (const vm of verificationMethod) {
    const ctx = SUITE_CONTEXTS[vm.type];
    if (!contexts.includes(ctx)) contexts.push(ctx);
  }
  const out: DidDocument = { "@context": contexts, id: did, controller: did, verificationMethod };
  if (alsoKnownAs.length > 0) out.alsoKnownAs = alsoKnownAs;
  for (const name of RELATIONSHIPS) {
    if (doc[name].length > 0) out[name] = doc[name].map((ref) => `${did}#${bytes32ToFragment(ref)}`);
  }
  if (doc.services.length > 0) {
    out.service = doc.services.map((s) => ({
      id: `${did}#${bytes32ToFragment(s.id)}`,
      type: s.serviceType,
      serviceEndpoint: s.endpoint,
    }));
  }
  return out;
}

export function isoFromSeconds(seconds: number): string {
  return new Date(seconds * 1000).toISOString().replace(/\.000Z$/, "Z");
}

export interface ChainSchema {
  ownerOrgId: string;
  kind: number;
  status: number;
  name: string;
  version: string;
  attrNames: string[];
  createdAt: number;
  changedAt: number;
}

export interface ChainCredDef {
  issuerOrgId: string;
  schemaOwnerOrgId: string;
  schemaId: string;
  status: number;
  /** bytes16 hex, zero when the cred def is not revocable. */
  revRegId: string;
  tag: string;
  value: string;
  valueHash: string;
  createdAt: number;
  changedAt: number;
}

export interface AnonCredsSchema {
  issuerId: string;
  name: string;
  version: string;
  attrNames: string[];
}

export interface AnonCredsCredentialDefinition {
  issuerId: string;
  schemaId: string;
  type: "CL";
  tag: string;
  value: Record<string, unknown>;
}

export function orgDidFromBytes16(vdr: string, orgId: string): string {
  return buildOrgDid(vdr, bytes16ToUuid(orgId));
}

export function schemaFromChain(vdr: string, record: ChainSchema): AnonCredsSchema {
  return {
    issuerId: orgDidFromBytes16(vdr, record.ownerOrgId),
    name: record.name,
    version: record.version,
    attrNames: [...record.attrNames],
  };
}

export function credDefFromChain(vdr: string, record: ChainCredDef): AnonCredsCredentialDefinition {
  return {
    issuerId: orgDidFromBytes16(vdr, record.issuerOrgId),
    schemaId: buildObjectId(orgDidFromBytes16(vdr, record.schemaOwnerOrgId), "SCHEMA", bytes16ToUuid(record.schemaId)),
    type: "CL",
    tag: record.tag,
    value: decodeJsonValue(record.value, record.valueHash) as Record<string, unknown>,
  };
}

export function hasRevocation(value: Record<string, unknown>): boolean {
  return Object.prototype.hasOwnProperty.call(value, "revocation");
}

export function isZeroBytes16(value: string): boolean {
  return /^0x0{32}$/i.test(value);
}
