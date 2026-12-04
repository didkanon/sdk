export type KanonObjectType = "SCHEMA" | "CLAIM_DEF" | "REV_REG_DEF";

export const KANON_OBJECT_TYPES: readonly KanonObjectType[] = ["SCHEMA", "CLAIM_DEF", "REV_REG_DEF"];

export const RESERVED_VDR_NAMES: readonly string[] = ["org", "user", "kanon", "did", "schema", "creddef", "revreg"];

export type KanonIdErrorCode =
  | "invalidDid"
  | "invalidObjectId"
  | "invalidVdrName"
  | "reservedVdrName"
  | "invalidUuid"
  | "invalidFragment";

export class KanonIdError extends Error {
  readonly code: KanonIdErrorCode;

  constructor(code: KanonIdErrorCode, message: string) {
    super(message);
    this.name = "KanonIdError";
    this.code = code;
  }
}

export interface ParsedKanonDid {
  did: string;
  vdr: string;
  orgUuid: string;
}

export interface ParsedKanonObjectId extends ParsedKanonDid {
  id: string;
  type: KanonObjectType;
  objectUuid: string;
}

export interface ParsedKanonDidUrl extends ParsedKanonDid {
  didUrl: string;
  fragment?: string;
}

export type ParsedKanonId =
  | ({ kind: "did" } & ParsedKanonDid)
  | ({ kind: "object" } & ParsedKanonObjectId)
  | ({ kind: "didUrl" } & ParsedKanonDidUrl & { fragment: string });

const VDR_NAME = "[a-z][a-z0-9]{2,15}";
const UUID_V4 = "[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
const FRAGMENT = "[A-Za-z0-9._-]{1,32}";
const DID = `did:kanon:(${VDR_NAME}):org:(${UUID_V4})`;

const VDR_NAME_RE = new RegExp(`^${VDR_NAME}$`);
const UUID_V4_RE = new RegExp(`^${UUID_V4}$`);
const FRAGMENT_RE = new RegExp(`^${FRAGMENT}$`);
const DID_RE = new RegExp(`^${DID}$`);
const OBJECT_ID_RE = new RegExp(`^(${DID})/anoncreds/v0/(SCHEMA|CLAIM_DEF|REV_REG_DEF)/(${UUID_V4})$`);
const DID_URL_RE = new RegExp(`^(${DID})(?:#(${FRAGMENT}))?$`);
const BYTES16_RE = /^0x[0-9a-fA-F]{32}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;

export function isReservedVdrName(name: string): boolean {
  return RESERVED_VDR_NAMES.includes(name);
}

export function isValidVdrName(name: string): boolean {
  return VDR_NAME_RE.test(name) && !isReservedVdrName(name);
}

export function isUuidV4(s: string): boolean {
  return UUID_V4_RE.test(s);
}

export function uuidToBytes16(uuid: string): string {
  if (!isUuidV4(uuid)) {
    throw new KanonIdError("invalidUuid", `not a lowercase v4 uuid: ${uuid}`);
  }
  return `0x${uuid.replace(/-/g, "")}`;
}

export function bytes16ToUuid(bytes16: string): string {
  if (!BYTES16_RE.test(bytes16)) {
    throw new KanonIdError("invalidUuid", `not a bytes16 hex value: ${bytes16}`);
  }
  const h = bytes16.slice(2).toLowerCase();
  const uuid = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  if (!isUuidV4(uuid)) {
    throw new KanonIdError("invalidUuid", `bytes16 is not a v4 uuid: ${bytes16}`);
  }
  return uuid;
}

export function fragmentToBytes32(fragment: string): string {
  if (!FRAGMENT_RE.test(fragment)) {
    throw new KanonIdError("invalidFragment", `invalid fragment: ${fragment}`);
  }
  let hex = "";
  for (let i = 0; i < fragment.length; i++) {
    hex += fragment.charCodeAt(i).toString(16).padStart(2, "0");
  }
  return `0x${hex.padEnd(64, "0")}`;
}

export function bytes32ToFragment(bytes32: string): string {
  if (!BYTES32_RE.test(bytes32)) {
    throw new KanonIdError("invalidFragment", `not a bytes32 hex value: ${bytes32}`);
  }
  const hex = bytes32.slice(2).toLowerCase();
  let fragment = "";
  let i = 0;
  for (; i < hex.length; i += 2) {
    const code = parseInt(hex.slice(i, i + 2), 16);
    if (code === 0) break;
    fragment += String.fromCharCode(code);
  }
  if (!/^0*$/.test(hex.slice(i)) || !FRAGMENT_RE.test(fragment)) {
    throw new KanonIdError("invalidFragment", `bytes32 is not a valid fragment: ${bytes32}`);
  }
  return fragment;
}

function assertVdrName(vdr: string): void {
  if (!VDR_NAME_RE.test(vdr)) {
    throw new KanonIdError("invalidVdrName", `invalid VDR name: ${vdr}`);
  }
  if (isReservedVdrName(vdr)) {
    throw new KanonIdError("reservedVdrName", `reserved VDR name: ${vdr}`);
  }
}

export function buildOrgDid(vdr: string, orgUuid: string): string {
  assertVdrName(vdr);
  if (!isUuidV4(orgUuid)) {
    throw new KanonIdError("invalidUuid", `not a lowercase v4 uuid: ${orgUuid}`);
  }
  return `did:kanon:${vdr}:org:${orgUuid}`;
}

export function buildObjectId(did: string, type: KanonObjectType, uuid: string): string {
  if (parseDid(did) === null) {
    throw new KanonIdError("invalidDid", `invalid did:kanon org DID: ${did}`);
  }
  if (!KANON_OBJECT_TYPES.includes(type)) {
    throw new KanonIdError("invalidObjectId", `unknown object type: ${String(type)}`);
  }
  if (!isUuidV4(uuid)) {
    throw new KanonIdError("invalidUuid", `not a lowercase v4 uuid: ${uuid}`);
  }
  return `${did}/anoncreds/v0/${type}/${uuid}`;
}

export function parseDid(s: string): ParsedKanonDid | null {
  const m = DID_RE.exec(s);
  if (m === null || isReservedVdrName(m[1])) return null;
  return { did: s, vdr: m[1], orgUuid: m[2] };
}

export function parseObjectId(s: string): ParsedKanonObjectId | null {
  const m = OBJECT_ID_RE.exec(s);
  if (m === null || isReservedVdrName(m[2])) return null;
  return {
    id: s,
    did: m[1],
    vdr: m[2],
    orgUuid: m[3],
    type: m[4] as KanonObjectType,
    objectUuid: m[5],
  };
}

export function parseDidUrl(s: string): ParsedKanonDidUrl | null {
  const m = DID_URL_RE.exec(s);
  if (m === null || isReservedVdrName(m[2])) return null;
  const parsed: ParsedKanonDidUrl = { didUrl: s, did: m[1], vdr: m[2], orgUuid: m[3] };
  if (m[4] !== undefined) parsed.fragment = m[4];
  return parsed;
}

export function parseKanonId(s: string): ParsedKanonId | null {
  const object = parseObjectId(s);
  if (object !== null) return { kind: "object", ...object };
  const didUrl = parseDidUrl(s);
  if (didUrl === null) return null;
  if (didUrl.fragment === undefined) {
    return { kind: "did", did: didUrl.did, vdr: didUrl.vdr, orgUuid: didUrl.orgUuid };
  }
  return { kind: "didUrl", ...didUrl, fragment: didUrl.fragment };
}
