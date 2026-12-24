import {
  type ContractRunner,
  type InterfaceAbi,
  type Result,
  type Signer,
  type TransactionReceipt,
  AbiCoder,
  Contract,
  ErrorFragment,
  Interface,
  JsonRpcProvider,
  Network,
  hexlify,
  isHexString,
  keccak256,
  randomBytes,
} from "ethers";

import credDefAbi from "./abi/KanonCredDefRegistry.json";
import didAbi from "./abi/KanonDidRegistry.json";
import governorAbi from "./abi/KanonGovernor.json";
import membershipAbi from "./abi/KanonMembership.json";
import orgAbi from "./abi/KanonOrgRegistry.json";
import resolverAbi from "./abi/KanonResolverRegistry.json";
import revocationAbi from "./abi/KanonRevocationRegistry.json";
import schemaAbi from "./abi/KanonSchemaRegistry.json";
import nrVerifierAbi from "./abi/KanonNrVerifierV2.json";
import vdrInfoAbi from "./abi/KanonVdrInfo.json";
import {
  type AnonCredsCredentialDefinition,
  type AnonCredsSchema,
  type ChainCredDef,
  type ChainDidDocument,
  type ChainDidRecord,
  type ChainSchema,
  type DidDocument,
  type DidDocumentInput,
  type KanonStatus,
  type SchemaKind,
  KanonConversionError,
  buildChainDidDocument,
  buildDidDocument,
  credDefFromChain,
  encodeJsonValue,
  hasRevocation,
  isZeroBytes16,
  isoFromSeconds,
  orgDidFromBytes16,
  requireAbsoluteUri,
  schemaFromChain,
  schemaKindName,
  statusName,
} from "./anoncreds";
import {
  type KanonObjectType,
  type ParsedKanonObjectId,
  buildObjectId,
  buildOrgDid,
  bytes16ToUuid,
  parseDid,
  parseObjectId,
  uuidToBytes16,
} from "./identifiers";
import {
  KANON_REVOC_DEF_TYPE,
  MAX_HEAD_LAG_SECONDS,
  MAX_REVOCABLE_ATTRS,
  TREE_DEPTH,
  VERIFY_GAS,
  VERIFY_RESULTS,
  type VerifyResultName,
} from "./revocation/constants";
import { credDefKey } from "./revocation/encoding";
import type { BlockHead, LeafInsertedLog, ReadAt, RevocationRegistryState } from "./revocation/holder";
import type { InsertLeavesResult, RevokeIndicesResult } from "./revocation/issuer";
import type { RevocationChunk, RevocationEntry } from "./revocation/tree";
import type { NonRevocationProofInput } from "./revocation/verifier";

export const KANON_V2_ABIS = {
  resolverRegistry: resolverAbi as InterfaceAbi,
  vdrInfo: vdrInfoAbi as InterfaceAbi,
  orgRegistry: orgAbi as InterfaceAbi,
  didRegistry: didAbi as InterfaceAbi,
  schemaRegistry: schemaAbi as InterfaceAbi,
  credDefRegistry: credDefAbi as InterfaceAbi,
  revocationRegistry: revocationAbi as InterfaceAbi,
  governor: governorAbi as InterfaceAbi,
  membership: membershipAbi as InterfaceAbi,
  nrVerifier: nrVerifierAbi as InterfaceAbi,
} as const;

export const REGISTRY_CACHE_TTL_MS = 60_000;

export interface KanonV2Config {
  chainId: number | bigint;
  rpcUrls: string[];
  resolverRegistryAddress: string;
  vdr: string;
  signer?: Signer;
  /** Org the signer writes for. Defaults to `orgOf(signer)` on the org registry. */
  orgUuid?: string;
  /** How long a write waits for its receipt. Default 120000. */
  txTimeoutMs?: number;
  /** Allows plain http to a non-loopback host, for a private network such as an in-cluster node. */
  allowInsecureRpc?: boolean;
}

const DEFAULT_TX_TIMEOUT_MS = 120_000;
const RECEIPT_POLL_MS = 500;
const RPC_COOLDOWN_MS = 30_000;
const RPC_NETWORK_TRIES = 3;
const RPC_RETRY_BASE_MS = 200;
const ALREADY_KNOWN = /already known|known transaction|already imported|already exists|alreadyknown/i;

export interface VdrRegistries {
  orgRegistry: string;
  didRegistry: string;
  schemaRegistry: string;
  credDefRegistry: string;
  revocationRegistry: string;
}

export type KanonReadErrorCode = "invalidDid" | "invalid" | "notFound" | "internalError";

export interface KanonReadError {
  error: KanonReadErrorCode;
  message: string;
}

export type KanonReadResult<T> = T | KanonReadError;

export function isKanonReadError(value: unknown): value is KanonReadError {
  return typeof value === "object" && value !== null && "error" in value && typeof value.error === "string";
}

const URL_RE = /\b(?:https?|wss?):\/\/[^\s"'<>()]+/gi;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Every url in `text` cut to scheme, host and port. Hosted RPC urls carry API keys in the path, query or user info. */
export function redactUrls(text: string): string {
  return text.replace(URL_RE, (url) => {
    try {
      const u = new URL(url);
      return `${u.protocol}//${u.host}`;
    } catch {
      return "[redacted url]";
    }
  });
}

/** CLIENT-SPEC: `https`, or `http` to a loopback host unless `allowInsecure`. */
export function isAllowedRpcUrl(url: string, allowInsecure = false): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.protocol === "https:") return true;
  return parsed.protocol === "http:" && (allowInsecure || LOOPBACK_HOSTS.has(parsed.hostname));
}

export class KanonV2Error extends Error {
  readonly code: string;
  readonly contractError?: string;
  readonly args?: unknown[];

  constructor(code: string, message: string, contractError?: string, args?: unknown[]) {
    super(redactUrls(message));
    this.name = "KanonV2Error";
    this.code = code;
    this.contractError = contractError;
    this.args = args;
  }
}

export interface DidDocumentMetadata {
  deactivated: boolean;
  created: string;
  updated: string;
  /** `versionOf`: 1 after registerDid, one more per updateDid or setAlsoKnownAs. */
  versionId?: string;
  kanon: { vdr: string; vdrActive: boolean; didStatus: KanonStatus; orgStatus: KanonStatus };
}

export interface DidResolution {
  didDocument: DidDocument;
  didDocumentMetadata: DidDocumentMetadata;
}

export interface SchemaResolution {
  schemaId: string;
  schema: AnonCredsSchema;
  schemaMetadata: {
    kanon: { vdr: string; vdrActive: boolean; kind: SchemaKind; status: KanonStatus; ownerOrgStatus: KanonStatus };
  };
}

export interface GovernedSchemaEntry {
  schemaId: string;
  schema: AnonCredsSchema;
  status: "APPROVED" | "ARCHIVED";
  blockNumber: number;
  txHash: string;
}

export interface CredDefAuthorization {
  credDef: KanonStatus;
  issuerOrg: KanonStatus;
  /** Issuer org DID status. `authorized` needs it APPROVED, SUSPENDED or ARCHIVED. */
  did: KanonStatus;
  schema: KanonStatus;
  /** Gates only new cred defs, so it is reported but not part of `authorized`. */
  grant: KanonStatus;
  schemaOwnerOrg: KanonStatus;
  schemaKind: SchemaKind;
  authorized: boolean;
}

export interface OrgCapabilities {
  canRegisterDid: boolean;
  canCreateOwnSchemas: boolean;
  canIssue: boolean;
}

export interface CredDefAuthorizationWithVdr extends CredDefAuthorization {
  vdrActive: boolean;
}

export interface CredDefRevocationMetadata {
  revRegId: string;
  type: typeof KANON_REVOC_DEF_TYPE;
  registry: string;
  circuit: number;
  depth: number;
  graceSeconds: number;
}

export interface CredentialDefinitionResolution {
  credentialDefinitionId: string;
  credentialDefinition: AnonCredsCredentialDefinition;
  credentialDefinitionMetadata: {
    kanon: {
      vdr: string;
      vdrActive: boolean;
      authorization: CredDefAuthorization;
      revocation?: CredDefRevocationMetadata;
    };
  };
}

/** A REV_REG_DEF id resolved through the Kanon API. Not an AnonCreds rev reg def (REVOCATION.md section 3). */
export interface KanonRevocationRegistryResolution {
  revocationRegistryDefinitionId: string;
  issuerId: string;
  credDefId: string;
  revocDefType: typeof KANON_REVOC_DEF_TYPE;
  value: {
    root: string;
    revEpoch: number;
    revEpochStartedAt: number;
    nextIndex: number;
    revokedCount: number;
    graceSeconds: number;
    circuit: number;
  };
}

export interface RevocationVerifierInfo {
  circuit: number;
  address: string;
  vkeyHash: string;
  isDev: boolean;
}

export interface WriteResult {
  txHash: string;
}

export interface CredentialDefinitionInput {
  issuerId: string;
  schemaId: string;
  tag: string;
  type?: string;
  /** The AnonCreds `value`. It must not have a `revocation` key. */
  value: Record<string, unknown>;
  /** `kanon_revocable`: gives the cred def a KNR-2 revocation registry. */
  revocable?: boolean;
}

export const DID_STATUS_BY_GOVERNANCE =
  "not supported, DID status is changed by VDR governance (setDidStatus)";

const NOT_FOUND_ERRORS = new Set([
  "VdrNotFound",
  "OrgNotFound",
  "DidNotFound",
  "SchemaNotFound",
  "CredDefNotFound",
]);

const NETWORK_CODES = new Set(["NETWORK_ERROR", "TIMEOUT", "SERVER_ERROR"]);

const ERRORS_INTERFACE = ((): Interface => {
  const seen = new Map<string, ErrorFragment>();
  for (const abi of Object.values(KANON_V2_ABIS)) {
    for (const fragment of new Interface(abi).fragments) {
      if (fragment instanceof ErrorFragment) seen.set(fragment.selector, fragment);
    }
  }
  return new Interface([...seen.values()]);
})();

export function uuidV4(): string {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  return bytes16ToUuid(hexlify(b));
}

export interface NextAdminDigestInput {
  chainId: number | bigint;
  /** The org registry of the org's VDR (`getRegistries().orgRegistry`). */
  orgRegistry: string;
  orgUuid: string;
  nextAdmin: string;
  salt: string;
}

/** The digest `rotateAdmin` rebuilds on chain. Use a fresh next admin key per org, and keep nextAdmin and salt off any RPC until the rotation. */
export function nextAdminDigest(input: NextAdminDigestInput): string {
  return keccak256(
    AbiCoder.defaultAbiCoder().encode(
      ["uint256", "address", "bytes16", "address", "bytes32"],
      [input.chainId, input.orgRegistry, uuidToBytes16(input.orgUuid), input.nextAdmin, input.salt],
    ),
  );
}

function lowerFirst(s: string): string {
  return s.charAt(0).toLowerCase() + s.slice(1);
}

function isNetworkError(e: unknown): boolean {
  if (e instanceof KanonV2Error) return false;
  const code = (e as { code?: unknown } | null)?.code;
  if (typeof code === "string" && (NETWORK_CODES.has(code) || /^E[A-Z_]+$/.test(code))) return true;
  return e instanceof TypeError && /fetch/i.test(e.message);
}

function isHttpClientError(e: unknown): boolean {
  const status = (e as { response?: { statusCode?: unknown } } | null)?.response?.statusCode;
  return typeof status === "number" && status >= 400 && status < 500;
}

/** An eth_call the node answered with a JSON-RPC error that is not a revert (CALL_EXCEPTION with no revert data). */
function isNodeCallError(e: unknown): boolean {
  const o = e as { code?: unknown; action?: unknown; data?: unknown; info?: { error?: { message?: unknown } } } | null;
  if (o?.code !== "CALL_EXCEPTION" || o.action !== "call" || o.data != null || findRevertData(e) !== undefined) return false;
  const node = o.info?.error;
  return node != null && !/revert/i.test(typeof node.message === "string" ? node.message : "");
}

/** What a registry from before `alsoKnownAsOf` answers. The getter itself never reverts, and any other failure has other data or none. */
function isEmptyRevert(e: unknown): boolean {
  const o = e as { code?: unknown; data?: unknown } | null;
  return o?.code === "CALL_EXCEPTION" && o.data === "0x";
}

function rpcFailureMessage(e: unknown): string {
  const message = e instanceof Error ? e.message : String(e);
  const node = (e as { info?: { error?: { message?: unknown } } } | null)?.info?.error?.message;
  return typeof node === "string" ? `${message} (node said: ${node})` : message;
}

const NONCE_CODES = new Set(["NONCE_EXPIRED", "REPLACEMENT_UNDERPRICED"]);
const NONCE_MESSAGES = /nonce too low|nonce has already been used|replacement (transaction|fee) (underpriced|too low)|replacement-underpriced/i;

/** Another write from the same key took this nonce. Retrying the write is safe. */
function isNonceConflict(e: unknown): boolean {
  const code = (e as { code?: unknown } | null)?.code;
  if (typeof code === "string" && NONCE_CODES.has(code)) return true;
  return NONCE_MESSAGES.test(e instanceof Error ? e.message : String(e));
}

function findRevertData(e: unknown, depth = 0): string | undefined {
  if (typeof e !== "object" || e === null || depth > 4) return undefined;
  const o = e as { data?: unknown; error?: unknown; info?: { error?: unknown }; cause?: unknown };
  if (typeof o.data === "string" && isHexString(o.data) && o.data.length >= 10) return o.data;
  return findRevertData(o.error, depth + 1) ?? findRevertData(o.info?.error, depth + 1) ?? findRevertData(o.cause, depth + 1);
}

export interface DecodedRevert {
  name: string;
  args: unknown[];
}

export function decodeKanonRevert(e: unknown): DecodedRevert | null {
  const data = findRevertData(e);
  if (data === undefined) return null;
  try {
    const parsed = ERRORS_INTERFACE.parseError(data);
    return parsed === null ? null : { name: parsed.name, args: [...parsed.args] };
  } catch {
    return null;
  }
}

function formatArg(arg: unknown): string {
  if (typeof arg === "string" && /^0x[0-9a-fA-F]{32}$/.test(arg)) {
    try {
      return bytes16ToUuid(arg);
    } catch {
      return arg;
    }
  }
  return String(arg);
}

export function toKanonV2Error(e: unknown): KanonV2Error {
  if (e instanceof KanonV2Error) return e;
  const revert = decodeKanonRevert(e);
  if (revert !== null) {
    return new KanonV2Error(
      lowerFirst(revert.name),
      `${revert.name}(${revert.args.map(formatArg).join(", ")})`,
      revert.name,
      revert.args,
    );
  }
  if ((e as { code?: unknown } | null)?.code === "CALL_EXCEPTION") {
    return new KanonV2Error("reverted", (e as Error).message);
  }
  if (isNetworkError(e)) return new KanonV2Error("rpcUnavailable", (e as Error).message);
  if (isNonceConflict(e)) return new KanonV2Error("nonceConflict", (e as Error).message);
  return new KanonV2Error("internalError", e instanceof Error ? e.message : String(e));
}

export function toKanonReadError(e: unknown): KanonReadError {
  if (e instanceof KanonConversionError) return { error: "internalError", message: redactUrls(e.message) };
  const revert = decodeKanonRevert(e);
  if (revert !== null && NOT_FOUND_ERRORS.has(revert.name)) {
    return { error: "notFound", message: `${revert.name}(${revert.args.map(formatArg).join(", ")})` };
  }
  return { error: "internalError", message: redactUrls(e instanceof Error ? e.message : String(e)) };
}

function num(v: unknown): number {
  return Number(v as bigint);
}

function blockTagOf(at: ReadAt | undefined): number | undefined {
  return typeof at === "object" ? at.number : at;
}

function strings(v: unknown): string[] {
  return [...(v as Result)].map(String);
}

function toChainDidRecord(r: Result): ChainDidRecord {
  const d = r.doc as Result;
  const doc: ChainDidDocument = {
    verificationMethods: [...(d.verificationMethods as Result)].map((vm: Result) => ({
      id: String(vm.id),
      vmType: num(vm.vmType),
      publicKey: String(vm.publicKey),
    })),
    authentication: strings(d.authentication),
    assertionMethod: strings(d.assertionMethod),
    keyAgreement: strings(d.keyAgreement),
    capabilityInvocation: strings(d.capabilityInvocation),
    capabilityDelegation: strings(d.capabilityDelegation),
    services: [...(d.services as Result)].map((s: Result) => ({
      id: String(s.id),
      serviceType: String(s.serviceType),
      endpoint: String(s.endpoint),
    })),
  };
  return { doc, status: num(r.status), createdAt: num(r.createdAt), updatedAt: num(r.updatedAt) };
}

function toChainSchema(r: Result): ChainSchema {
  return {
    ownerOrgId: String(r.ownerOrgId),
    kind: num(r.kind),
    status: num(r.status),
    name: String(r.name),
    version: String(r.version),
    attrNames: strings(r.attrNames),
    createdAt: num(r.createdAt),
    changedAt: num(r.changedAt),
  };
}

function toChainCredDef(r: Result): ChainCredDef {
  return {
    issuerOrgId: String(r.issuerOrgId),
    schemaOwnerOrgId: String(r.schemaOwnerOrgId),
    schemaId: String(r.schemaId),
    status: num(r.status),
    revRegId: String(r.revRegId),
    tag: String(r.tag),
    value: String(r.value),
    valueHash: String(r.valueHash),
    createdAt: num(r.createdAt),
    changedAt: num(r.changedAt),
  };
}

function toRegistryState(r: Result): RevocationRegistryState {
  return {
    exists: Boolean(r.exists),
    circuit: num(r.circuit),
    nextIndex: num(r.nextIndex),
    revokedCount: num(r.revokedCount),
    revEpoch: num(r.revEpoch),
    revEpochStartedAt: num(r.revEpochStartedAt),
    createdAt: num(r.createdAt),
    root: BigInt(r.root as bigint),
  };
}

function toAuthorization(r: Result): CredDefAuthorization {
  return {
    credDef: statusName(r.credDef as bigint),
    issuerOrg: statusName(r.issuerOrg as bigint),
    did: statusName(r.did as bigint),
    schema: statusName(r.schema as bigint),
    grant: statusName(r.grant as bigint),
    schemaOwnerOrg: statusName(r.schemaOwnerOrg as bigint),
    schemaKind: schemaKindName(r.schemaKind as bigint),
    authorized: Boolean(r.authorized),
  };
}

const SEND_LOCKS = new Map<string, Promise<void>>();

/** One write at a time per signer address, across every client in this process. */
async function withSendLock<T>(address: string, fn: () => Promise<T>): Promise<T> {
  const run = (SEND_LOCKS.get(address) ?? Promise.resolve()).then(fn);
  const tail = run.then(
    () => undefined,
    () => undefined,
  );
  SEND_LOCKS.set(address, tail);
  try {
    return await run;
  } finally {
    if (SEND_LOCKS.get(address) === tail) SEND_LOCKS.delete(address);
  }
}

class RpcPool {
  private readonly providers: JsonRpcProvider[];
  private readonly verified: boolean[];
  private readonly downUntil: number[];

  constructor(
    urls: string[],
    private readonly chainId: bigint,
  ) {
    const network = Network.from(chainId);
    this.providers = urls.map((url) => new JsonRpcProvider(url, network, { staticNetwork: network, cacheTimeout: -1 }));
    this.verified = urls.map(() => false);
    this.downUntil = urls.map(() => 0);
  }

  /** Configured order, with urls that failed in the last RPC_COOLDOWN_MS moved to the end. */
  private order(): number[] {
    const now = Date.now();
    const all = this.providers.map((_, i) => i);
    return [...all.filter((i) => this.downUntil[i] <= now), ...all.filter((i) => this.downUntil[i] > now)];
  }

  private markDown(i: number): void {
    this.downUntil[i] = Date.now() + RPC_COOLDOWN_MS;
  }

  /** A single-url pool has nowhere to fail over to, so it retries a transient network error on that url. */
  private async attempt<T>(i: number, fn: (provider: JsonRpcProvider) => Promise<T>): Promise<T> {
    for (let attempt = 1; ; attempt++) {
      try {
        await this.verify(i);
        return await fn(this.providers[i]);
      } catch (e) {
        if (this.providers.length > 1 || attempt >= RPC_NETWORK_TRIES || !isNetworkError(e) || isHttpClientError(e)) throw e;
        await new Promise((r) => setTimeout(r, RPC_RETRY_BASE_MS * 2 ** (attempt - 1)));
      }
    }
  }

  /** A head with an `endpoint` pins the call to that url, with no failover (CLIENT-SPEC VER-001 rule 2). */
  async run<T>(fn: (provider: JsonRpcProvider) => Promise<T>, at?: ReadAt): Promise<T> {
    const pinned = typeof at === "object" ? at.endpoint : undefined;
    if (pinned !== undefined) return this.runOn(pinned, fn);
    const order = this.order();
    const tries = order.length === 1 ? 2 : 1;
    let last: unknown;
    for (const i of order) {
      for (let attempt = 1; attempt <= tries; attempt++) {
        try {
          const out = await this.attempt(i, fn);
          this.downUntil[i] = 0;
          return out;
        } catch (e) {
          const nodeError = isNodeCallError(e);
          if (!nodeError && !isNetworkError(e)) throw e;
          last = e;
          if (!nodeError) break;
        }
      }
      this.markDown(i);
    }
    throw new KanonV2Error("rpcUnavailable", `no rpc url answered: ${rpcFailureMessage(last)}`);
  }

  private async runOn<T>(i: number, fn: (provider: JsonRpcProvider) => Promise<T>): Promise<T> {
    const provider = this.providers[i];
    if (provider === undefined) throw new KanonV2Error("invalidHead", `no rpc url ${i} in this client`);
    try {
      return await this.attempt(i, fn);
    } catch (e) {
      if (!isNetworkError(e)) throw e;
      this.markDown(i);
      throw new KanonV2Error("rpcUnavailable", `rpc url ${i} that served the head did not answer: ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  /** The first head no older than maxLagSeconds, else the freshest one. A lagging url counts as failed. */
  async freshest(read: (provider: JsonRpcProvider) => Promise<BlockHead>, maxLagSeconds: number): Promise<BlockHead> {
    let best: BlockHead | undefined;
    let last: unknown;
    for (const i of this.order()) {
      try {
        const head = { ...(await this.attempt(i, read)), endpoint: i };
        if (Math.floor(Date.now() / 1000) - head.timestamp <= maxLagSeconds) {
          this.downUntil[i] = 0;
          return head;
        }
        this.markDown(i);
        if (best === undefined || head.timestamp > best.timestamp) best = head;
      } catch (e) {
        if (!isNetworkError(e)) throw e;
        this.markDown(i);
        last = e;
      }
    }
    if (best !== undefined) return best;
    throw new KanonV2Error("rpcUnavailable", `no rpc url answered: ${last instanceof Error ? last.message : String(last)}`);
  }

  private async verify(i: number): Promise<void> {
    if (this.verified[i]) return;
    const got = BigInt(String(await this.providers[i].send("eth_chainId", [])));
    if (got !== this.chainId) {
      throw new KanonV2Error("chainIdMismatch", `rpc url ${i} reports chain ${got}, expected ${this.chainId}`);
    }
    this.verified[i] = true;
  }

  destroy(): void {
    for (const p of this.providers) p.destroy();
  }
}

interface CacheEntry {
  expires: number;
  info: string;
  registries: VdrRegistries;
}

export class KanonV2Client {
  private readonly cache = new Map<string, CacheEntry>();

  private constructor(
    private readonly config: KanonV2Config,
    private readonly pool: RpcPool,
  ) {}

  static async connect(config: KanonV2Config): Promise<KanonV2Client> {
    if (config.rpcUrls.length === 0) throw new KanonV2Error("invalidConfig", "rpcUrls is empty");
    config.rpcUrls.forEach((url, i) => {
      if (!isAllowedRpcUrl(url, config.allowInsecureRpc === true)) {
        throw new KanonV2Error("invalidConfig", `rpcUrls[${i}] must be an https url (http only for localhost, or set allowInsecureRpc)`);
      }
    });
    const pool = new RpcPool(config.rpcUrls, BigInt(config.chainId));
    const client = new KanonV2Client(config, pool);
    try {
      await pool.run(async () => undefined);
    } catch (e) {
      pool.destroy();
      throw toKanonV2Error(e);
    }
    return client;
  }

  get vdr(): string {
    return this.config.vdr;
  }

  destroy(): void {
    this.pool.destroy();
  }

  private resolver(runner: ContractRunner): Contract {
    return new Contract(this.config.resolverRegistryAddress, KANON_V2_ABIS.resolverRegistry, runner);
  }

  private async entry(vdr: string, provider: JsonRpcProvider): Promise<CacheEntry> {
    const cached = this.cache.get(vdr);
    if (cached !== undefined && cached.expires > Date.now()) return cached;
    const info = String(await this.resolver(provider).infoOf(vdr));
    const r = (await new Contract(info, KANON_V2_ABIS.vdrInfo, provider).registries()) as Result;
    const fresh: CacheEntry = {
      expires: Date.now() + REGISTRY_CACHE_TTL_MS,
      info,
      registries: {
        orgRegistry: String(r.orgRegistry),
        didRegistry: String(r.didRegistry),
        schemaRegistry: String(r.schemaRegistry),
        credDefRegistry: String(r.credDefRegistry),
        revocationRegistry: String(r.revocationRegistry),
      },
    };
    this.cache.set(vdr, fresh);
    return fresh;
  }

  private async registry(
    vdr: string,
    name: keyof VdrRegistries,
    provider: JsonRpcProvider,
    runner: ContractRunner = provider,
  ): Promise<Contract> {
    const { registries } = await this.entry(vdr, provider);
    return new Contract(registries[name], KANON_V2_ABIS[name], runner);
  }

  async getRegistries(vdr: string = this.config.vdr): Promise<VdrRegistries> {
    return this.pool.run(async (p) => ({ ...(await this.entry(vdr, p)).registries }));
  }

  async getVdrInfoAddress(vdr: string = this.config.vdr): Promise<string> {
    return this.pool.run(async (p) => (await this.entry(vdr, p)).info);
  }

  async isVdrActive(name: string, at?: ReadAt): Promise<boolean> {
    return this.pool.run(async (p) => Boolean(await this.resolver(p).isActive(name, { blockTag: blockTagOf(at) })), at);
  }

  async getGovernanceOrgUuid(vdr: string = this.config.vdr): Promise<string> {
    return this.pool.run(async (p) => {
      const { info } = await this.entry(vdr, p);
      return bytes16ToUuid(String(await new Contract(info, KANON_V2_ABIS.vdrInfo, p).governanceOrgId()));
    });
  }

  async resolveDid(did: string): Promise<KanonReadResult<DidResolution>> {
    const parsed = parseDid(did);
    if (parsed === null) return { error: "invalidDid", message: `not a did:kanon org DID: ${did}` };
    const orgId = uuidToBytes16(parsed.orgUuid);
    try {
      return await this.pool.run(async (p) => {
        const dids = await this.registry(parsed.vdr, "didRegistry", p);
        const at = { blockTag: await p.getBlockNumber() };
        const [record, state, [version], alsoKnownAs, vdrActive] = await Promise.all([
          dids.getDid(orgId, at) as Promise<Result>,
          dids.stateOf(orgId, at) as Promise<Result>,
          dids.versionOf(orgId, at) as Promise<Result>,
          (dids.alsoKnownAsOf(orgId, at) as Promise<Result>).then(strings, (e: unknown): string[] => {
            if (isEmptyRevert(e)) return [];
            throw e;
          }),
          this.resolver(p).isActive(parsed.vdr, at) as Promise<boolean>,
        ]);
        const rec = toChainDidRecord(record);
        const didStatus = statusName(rec.status);
        return {
          didDocument: buildDidDocument(did, rec.doc, alsoKnownAs),
          didDocumentMetadata: {
            deactivated: didStatus === "ARCHIVED" || didStatus === "REVOKED",
            created: isoFromSeconds(rec.createdAt),
            updated: isoFromSeconds(rec.updatedAt),
            ...(version > 0n ? { versionId: version.toString() } : {}),
            kanon: {
              vdr: parsed.vdr,
              vdrActive: Boolean(vdrActive),
              didStatus,
              orgStatus: statusName(state[1] as bigint),
            },
          },
        };
      });
    } catch (e) {
      return toKanonReadError(e);
    }
  }

  /** All false for an org that does not exist. */
  async getOrgCapabilities(did: string): Promise<KanonReadResult<OrgCapabilities>> {
    const parsed = parseDid(did);
    if (parsed === null) return { error: "invalidDid", message: `not a did:kanon org DID: ${did}` };
    try {
      return await this.pool.run(async (p) => {
        const orgs = await this.registry(parsed.vdr, "orgRegistry", p);
        const caps = (await orgs.capabilitiesOf(uuidToBytes16(parsed.orgUuid))) as Result;
        return {
          canRegisterDid: Boolean(caps.canRegisterDid),
          canCreateOwnSchemas: Boolean(caps.canCreateOwnSchemas),
          canIssue: Boolean(caps.canIssue),
        };
      });
    } catch (e) {
      return toKanonReadError(e);
    }
  }

  private parseObject(id: string, type: KanonObjectType): ParsedKanonObjectId | KanonReadError {
    const parsed = parseObjectId(id);
    if (parsed === null || parsed.type !== type) return { error: "invalid", message: `not a did:kanon ${type} id: ${id}` };
    return parsed;
  }

  async getSchema(schemaId: string): Promise<KanonReadResult<SchemaResolution>> {
    const parsed = this.parseObject(schemaId, "SCHEMA");
    if (isKanonReadError(parsed)) return parsed;
    try {
      return await this.pool.run(async (p) => {
        const [schemas, orgs] = await Promise.all([
          this.registry(parsed.vdr, "schemaRegistry", p),
          this.registry(parsed.vdr, "orgRegistry", p),
        ]);
        const record = toChainSchema(
          await schemas.getSchema(uuidToBytes16(parsed.orgUuid), uuidToBytes16(parsed.objectUuid)),
        );
        const [ownerOrgStatus, vdrActive] = await Promise.all([
          orgs.statusOf(record.ownerOrgId) as Promise<bigint>,
          this.resolver(p).isActive(parsed.vdr) as Promise<boolean>,
        ]);
        return {
          schemaId,
          schema: schemaFromChain(parsed.vdr, record),
          schemaMetadata: {
            kanon: {
              vdr: parsed.vdr,
              vdrActive: Boolean(vdrActive),
              kind: schemaKindName(record.kind),
              status: statusName(record.status),
              ownerOrgStatus: statusName(ownerOrgStatus),
            },
          },
        };
      });
    } catch (e) {
      return toKanonReadError(e);
    }
  }

  /**
   * One page of governed schemas registered in [fromBlock, toBlock] that are APPROVED or ARCHIVED at the latest block.
   * This is the list VDR governance publishes for verifiers (GOV-017, VER-009), read from events and checked on chain
   * (GOV-023). Verifiers accept both statuses (VER-001). Issuers pick only APPROVED ones for new cred defs.
   */
  async listGovernedSchemas(fromBlock: number, toBlock: number, vdr: string = this.config.vdr): Promise<GovernedSchemaEntry[]> {
    try {
      return await this.pool.run(async (p) => {
        const { info } = await this.entry(vdr, p);
        const [schemas, owner] = await Promise.all([
          this.registry(vdr, "schemaRegistry", p),
          new Contract(info, KANON_V2_ABIS.vdrInfo, p).governanceOrgId() as Promise<string>,
        ]);
        const logs = await schemas.queryFilter(schemas.filters.SchemaRegistered(owner), fromBlock, toBlock);
        const entries = await Promise.all(
          logs.map(async (log): Promise<GovernedSchemaEntry | null> => {
            const parsed = schemas.interface.parseLog(log);
            if (parsed === null) throw new KanonV2Error("internalError", "unparsable SchemaRegistered log");
            if (schemaKindName(parsed.args.kind as bigint) !== "GOVERNED") return null;
            const schemaUuid = String(parsed.args.schemaId);
            const record = toChainSchema(await schemas.getSchema(owner, schemaUuid));
            const status = statusName(record.status);
            if (schemaKindName(record.kind) !== "GOVERNED" || (status !== "APPROVED" && status !== "ARCHIVED")) return null;
            return {
              schemaId: buildObjectId(orgDidFromBytes16(vdr, owner), "SCHEMA", bytes16ToUuid(schemaUuid)),
              schema: schemaFromChain(vdr, record),
              status,
              blockNumber: log.blockNumber,
              txHash: log.transactionHash,
            };
          }),
        );
        return entries.filter((e): e is GovernedSchemaEntry => e !== null);
      });
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  async getCredentialDefinition(credDefId: string): Promise<KanonReadResult<CredentialDefinitionResolution>> {
    const parsed = this.parseObject(credDefId, "CLAIM_DEF");
    if (isKanonReadError(parsed)) return parsed;
    try {
      return await this.pool.run(async (p) => {
        const credDefs = await this.registry(parsed.vdr, "credDefRegistry", p);
        const org = uuidToBytes16(parsed.orgUuid);
        const uuid = uuidToBytes16(parsed.objectUuid);
        const [record, auth, vdrActive] = await Promise.all([
          credDefs.getCredDef(org, uuid) as Promise<Result>,
          credDefs.authorization(org, uuid) as Promise<Result>,
          this.resolver(p).isActive(parsed.vdr) as Promise<boolean>,
        ]);
        const rec = toChainCredDef(record);
        const credentialDefinition = credDefFromChain(parsed.vdr, rec);
        const kanon: CredentialDefinitionResolution["credentialDefinitionMetadata"]["kanon"] = {
          vdr: parsed.vdr,
          vdrActive: Boolean(vdrActive),
          authorization: toAuthorization(auth),
        };
        if (!isZeroBytes16(rec.revRegId)) {
          kanon.revocation = await this.revocationMetadata(parsed.vdr, credentialDefinition.issuerId, org, uuid, rec.revRegId, p);
        }
        return { credentialDefinitionId: credDefId, credentialDefinition, credentialDefinitionMetadata: { kanon } };
      });
    } catch (e) {
      return toKanonReadError(e);
    }
  }

  async getCredDefAuthorization(credDefId: string, at?: ReadAt): Promise<KanonReadResult<CredDefAuthorizationWithVdr>> {
    const parsed = this.parseObject(credDefId, "CLAIM_DEF");
    if (isKanonReadError(parsed)) return parsed;
    const blockTag = blockTagOf(at);
    try {
      return await this.pool.run(async (p) => {
        const credDefs = await this.registry(parsed.vdr, "credDefRegistry", p);
        const [auth, vdrActive] = await Promise.all([
          credDefs.authorization(uuidToBytes16(parsed.orgUuid), uuidToBytes16(parsed.objectUuid), { blockTag }) as Promise<Result>,
          this.resolver(p).isActive(parsed.vdr, { blockTag }) as Promise<boolean>,
        ]);
        return { ...toAuthorization(auth), vdrActive: Boolean(vdrActive) };
      }, at);
    } catch (e) {
      return toKanonReadError(e);
    }
  }

  /** The SCHEMA id the cred def's chain record names, built from its `schemaOwnerOrgId` and `schemaId`. */
  async getCredDefSchemaId(credDefId: string, at?: ReadAt): Promise<string> {
    const k = this.credDefKeys(credDefId);
    try {
      return await this.pool.run(async (p) => {
        const credDefs = await this.registry(k.vdr, "credDefRegistry", p);
        const rec = toChainCredDef((await credDefs.getCredDef(k.org, k.credDef, { blockTag: blockTagOf(at) })) as Result);
        return buildObjectId(orgDidFromBytes16(k.vdr, rec.schemaOwnerOrgId), "SCHEMA", bytes16ToUuid(rec.schemaId));
      }, at);
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  private async revocationMetadata(
    vdr: string,
    issuerDid: string,
    org: string,
    credDef: string,
    revRegId: string,
    p: JsonRpcProvider,
  ): Promise<CredDefRevocationMetadata> {
    const revocation = await this.registry(vdr, "revocationRegistry", p);
    const [reg, active, grace] = await Promise.all([
      revocation.registryOf(org, credDef) as Promise<Result>,
      revocation.activeCircuit() as Promise<bigint>,
      revocation.graceSeconds() as Promise<bigint>,
    ]);
    return {
      revRegId: buildObjectId(issuerDid, "REV_REG_DEF", bytes16ToUuid(revRegId)),
      type: KANON_REVOC_DEF_TYPE,
      registry: await revocation.getAddress(),
      circuit: Boolean(reg.exists) ? num(reg.circuit) : num(active),
      depth: TREE_DEPTH,
      graceSeconds: num(grace),
    };
  }

  async getKanonRevocationRegistry(revRegDefId: string): Promise<KanonReadResult<KanonRevocationRegistryResolution>> {
    const parsed = this.parseObject(revRegDefId, "REV_REG_DEF");
    if (isKanonReadError(parsed)) return parsed;
    try {
      return await this.pool.run(async (p) => {
        const org = uuidToBytes16(parsed.orgUuid);
        const credDefs = await this.registry(parsed.vdr, "credDefRegistry", p);
        const credDef = String(await credDefs.credDefOfRevReg(org, uuidToBytes16(parsed.objectUuid)));
        if (isZeroBytes16(credDef)) return { error: "notFound" as const, message: `no cred def points to ${revRegDefId}` };
        const revocation = await this.registry(parsed.vdr, "revocationRegistry", p);
        const [reg, active, grace, zeroRoot] = await Promise.all([
          revocation.registryOf(org, credDef) as Promise<Result>,
          revocation.activeCircuit() as Promise<bigint>,
          revocation.graceSeconds() as Promise<bigint>,
          revocation.zeroRoot() as Promise<bigint>,
        ]);
        const state = toRegistryState(reg);
        return {
          revocationRegistryDefinitionId: revRegDefId,
          issuerId: parsed.did,
          credDefId: buildObjectId(parsed.did, "CLAIM_DEF", bytes16ToUuid(credDef)),
          revocDefType: KANON_REVOC_DEF_TYPE,
          value: {
            root: (state.exists ? state.root : BigInt(zeroRoot)).toString(),
            revEpoch: state.revEpoch,
            revEpochStartedAt: state.revEpochStartedAt,
            nextIndex: state.nextIndex,
            revokedCount: state.revokedCount,
            graceSeconds: num(grace),
            circuit: state.exists ? state.circuit : num(active),
          },
        };
      });
    } catch (e) {
      return toKanonReadError(e);
    }
  }

  private credDefKeys(credDefId: string): { vdr: string; did: string; org: string; credDef: string } {
    const parsed = parseObjectId(credDefId);
    if (parsed === null || parsed.type !== "CLAIM_DEF") throw new KanonV2Error("invalidId", `not a did:kanon CLAIM_DEF id: ${credDefId}`);
    return { vdr: parsed.vdr, did: parsed.did, org: uuidToBytes16(parsed.orgUuid), credDef: uuidToBytes16(parsed.objectUuid) };
  }

  private async readRevocation<T>(
    credDefId: string,
    fn: (revocation: Contract, k: { org: string; credDef: string }, p: JsonRpcProvider) => Promise<T>,
    at?: ReadAt,
  ): Promise<T> {
    const k = this.credDefKeys(credDefId);
    try {
      return await this.pool.run(async (p) => fn(await this.registry(k.vdr, "revocationRegistry", p), k, p), at);
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  /** Fresh `revocationOf`. `revRegId` is the full REV_REG_DEF id, or null when the cred def is not revocable. */
  async getRevocationOf(credDefId: string, at?: ReadAt): Promise<{ status: KanonStatus; revRegId: string | null }> {
    const k = this.credDefKeys(credDefId);
    try {
      return await this.pool.run(async (p) => {
        const credDefs = await this.registry(k.vdr, "credDefRegistry", p);
        const [status, revRegId] = (await credDefs.revocationOf(k.org, k.credDef, { blockTag: blockTagOf(at) })) as Result;
        return {
          status: statusName(status as bigint),
          revRegId: isZeroBytes16(String(revRegId)) ? null : buildObjectId(k.did, "REV_REG_DEF", bytes16ToUuid(String(revRegId))),
        };
      }, at);
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  /** Schema attrNames of the cred def, read from the chain records only. */
  async getCredDefAttrNames(credDefId: string, at?: ReadAt): Promise<string[]> {
    const k = this.credDefKeys(credDefId);
    const blockTag = blockTagOf(at);
    try {
      return await this.pool.run(async (p) => {
        const credDefs = await this.registry(k.vdr, "credDefRegistry", p);
        const rec = toChainCredDef((await credDefs.getCredDef(k.org, k.credDef, { blockTag })) as Result);
        const schemas = await this.registry(k.vdr, "schemaRegistry", p);
        return toChainSchema((await schemas.getSchema(rec.schemaOwnerOrgId, rec.schemaId, { blockTag })) as Result).attrNames;
      }, at);
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  /** Prefers an rpc url whose head is within MAX_HEAD_LAG_SECONDS, so a lagging url is skipped while a fresh one answers. */
  async getLatestBlock(): Promise<BlockHead> {
    try {
      return await this.pool.freshest(async (p) => {
        const block = await p.getBlock("latest");
        if (block === null) throw new KanonV2Error("internalError", "rpc returned no latest block");
        return { number: block.number, timestamp: block.timestamp };
      }, MAX_HEAD_LAG_SECONDS);
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  async getRevocationRegistryState(credDefId: string, at?: ReadAt): Promise<RevocationRegistryState> {
    return this.readRevocation(
      credDefId,
      async (r, k) => toRegistryState((await r.registryOf(k.org, k.credDef, { blockTag: blockTagOf(at) })) as Result),
      at,
    );
  }

  async getRevocationChunk(credDefId: string, chunkIndex: number, at?: ReadAt): Promise<RevocationChunk> {
    const blockTag = blockTagOf(at);
    return this.readRevocation(credDefId, async (r, k) => {
      const [leaves, times, upperSiblings, root, revEpoch, nextIndex] = (await r.chunk(k.org, k.credDef, chunkIndex, { blockTag })) as Result;
      return {
        chunkIndex,
        leaves: [...(leaves as Result)].map((v) => BigInt(v as bigint)),
        times: [...(times as Result)].map((v) => BigInt(v as bigint)),
        upperSiblings: [...(upperSiblings as Result)].map((v) => BigInt(v as bigint)),
        root: BigInt(root as bigint),
        revEpoch: num(revEpoch),
        nextIndex: num(nextIndex),
      };
    }, at);
  }

  /** Issuer side only. A wallet reads the whole chunk, because this shows the rpc the exact index. */
  async getRevocationEntry(credDefId: string, index: number, blockTag?: number): Promise<RevocationEntry> {
    return this.readRevocation(credDefId, async (r, k) => {
      const [leaf, issuedAt, revokedAt] = (await r.entryAt(k.org, k.credDef, index, { blockTag })) as Result;
      return { leaf: BigInt(leaf as bigint), issuedAt: BigInt(issuedAt as bigint), revokedAt: BigInt(revokedAt as bigint) };
    });
  }

  async isRevocationRootAcceptable(credDefId: string, root: bigint, blockTag?: number): Promise<boolean> {
    return this.readRevocation(credDefId, async (r, k) => Boolean(await r.isRootAcceptable(k.org, k.credDef, root, { blockTag })));
  }

  /** One page of LeafInserted logs, filtered only by the cred def topic. */
  async findLeafInserted(credDefId: string, fromBlock: number, toBlock: number): Promise<LeafInsertedLog[]> {
    return this.readRevocation(credDefId, async (r, k) => {
      const filter = r.filters.LeafInserted(credDefKey(k.org, k.credDef));
      const logs = await r.queryFilter(filter, fromBlock, toBlock);
      return logs.map((log) => {
        const parsed = r.interface.parseLog(log);
        if (parsed === null) throw new KanonV2Error("internalError", "unparsable LeafInserted log");
        return { index: num(parsed.args.index), leaf: BigInt(parsed.args.leaf as bigint), blockNumber: log.blockNumber, txHash: log.transactionHash };
      });
    });
  }

  /** `eth_call` to `verifyNonRevocation`. credDefFelt is derived by the contract. */
  async verifyNonRevocation(credDefId: string, proof: NonRevocationProofInput, at?: ReadAt): Promise<VerifyResultName> {
    return this.checkNonRevocation(credDefId, "verifyNonRevocation", [], proof, at);
  }

  /** `eth_call` to `verifyNonRevocationAt`, `asOf` in unix seconds. */
  async verifyNonRevocationAt(credDefId: string, asOf: bigint, proof: NonRevocationProofInput, at?: ReadAt): Promise<VerifyResultName> {
    return this.checkNonRevocation(credDefId, "verifyNonRevocationAt", [asOf], proof, at);
  }

  private async checkNonRevocation(
    credDefId: string,
    method: "verifyNonRevocation" | "verifyNonRevocationAt",
    asOf: bigint[],
    proof: NonRevocationProofInput,
    at?: ReadAt,
  ): Promise<VerifyResultName> {
    const blockTag = blockTagOf(at);
    return this.readRevocation(credDefId, async (r, k) => {
      const out = Number(
        (await r[method](
          k.org,
          k.credDef,
          ...asOf,
          {
            proof: proof.proof.map(BigInt),
            root: proof.root,
            nonce: proof.nonce,
            revealDigest: proof.revealDigest,
            presentationTag: proof.presentationTag,
            tagSalt: proof.tagSalt,
          },
          { blockTag, gasLimit: VERIFY_GAS },
        )) as bigint,
      );
      const name = VERIFY_RESULTS[out];
      if (name === undefined) throw new KanonV2Error("internalError", `unknown VerifyResult ${out}`);
      return name;
    }, at);
  }

  async getRevocationVerifier(circuit: number, vdr: string = this.config.vdr): Promise<RevocationVerifierInfo> {
    try {
      return await this.pool.run(async (p) => {
        const revocation = await this.registry(vdr, "revocationRegistry", p);
        const address = String(await revocation.verifierOf(circuit));
        if (/^0x0{40}$/i.test(address)) throw new KanonV2Error("unknownCircuit", `no verifier for circuit ${circuit}`);
        const verifier = new Contract(address, KANON_V2_ABIS.nrVerifier, p);
        const [vkeyHash, isDev] = await Promise.all([verifier.VKEY_HASH() as Promise<string>, verifier.IS_DEV() as Promise<boolean>]);
        return { circuit, address, vkeyHash: String(vkeyHash), isDev: Boolean(isDev) };
      });
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  private writer(provider: JsonRpcProvider): Signer {
    const signer = this.config.signer;
    if (signer === undefined) throw new KanonV2Error("noSigner", "this client was connected without a signer");
    return signer.provider === null ? signer.connect(provider) : signer;
  }

  /**
   * Sign once, then only rebroadcast those exact bytes and poll for that hash, so a failover to the next rpc url
   * can never send the write twice.
   */
  private async send(
    name: keyof VdrRegistries,
    method: string,
    args: unknown[],
    requireActiveVdr = true,
  ): Promise<TransactionReceipt> {
    const signer = this.config.signer;
    if (signer === undefined) throw new KanonV2Error("noSigner", "this client was connected without a signer");
    let address: string;
    try {
      address = (await signer.getAddress()).toLowerCase();
    } catch (e) {
      throw toKanonV2Error(e);
    }
    // ethers takes the nonce from getTransactionCount("pending"), so two writes from one key must not overlap.
    return withSendLock(address, () => this.sendUnlocked(name, method, args, requireActiveVdr));
  }

  private async sendUnlocked(
    name: keyof VdrRegistries,
    method: string,
    args: unknown[],
    requireActiveVdr: boolean,
  ): Promise<TransactionReceipt> {
    try {
      const signed = await this.pool.run(async (p) => {
        const signer = this.writer(p);
        if (requireActiveVdr && !(await this.resolver(p).isActive(this.config.vdr))) {
          throw new KanonV2Error("vdrInactive", `VDR ${this.config.vdr} is not active`);
        }
        const contract = await this.registry(this.config.vdr, name, p, signer);
        const request = await signer.populateTransaction(await contract.getFunction(method).populateTransaction(...args));
        try {
          return { request, signer, raw: await signer.signTransaction(request) };
        } catch (e) {
          if ((e as { code?: unknown }).code !== "UNSUPPORTED_OPERATION") throw e;
          return { request, signer, raw: undefined };
        }
      });
      // Outside pool.run: a lost reply to eth_sendTransaction must not be retried or failed over.
      const hash = signed.raw === undefined ? (await signed.signer.sendTransaction(signed.request)).hash : await this.broadcast(signed.raw);
      const receipt = await this.waitForReceipt(hash, method);
      if (receipt.status !== 1) {
        await this.pool.run((p) => p.call({ ...signed.request, blockTag: receipt.blockNumber })).catch((e: unknown) => {
          if (!(e instanceof KanonV2Error && e.code === "rpcUnavailable")) throw e;
        });
        throw new KanonV2Error("reverted", `${method} reverted in ${hash}`);
      }
      return receipt;
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  private async broadcast(raw: string): Promise<string> {
    const hash = keccak256(raw);
    await this.pool.run(async (p) => {
      try {
        await p.broadcastTransaction(raw);
      } catch (e) {
        if (isNetworkError(e)) throw e;
        if (ALREADY_KNOWN.test(e instanceof Error ? e.message : String(e))) return;
        if ((await p.getTransaction(hash)) === null) throw e;
      }
    });
    return hash;
  }

  private async waitForReceipt(hash: string, method: string): Promise<TransactionReceipt> {
    const deadline = Date.now() + (this.config.txTimeoutMs ?? DEFAULT_TX_TIMEOUT_MS);
    for (;;) {
      const receipt = await this.pool.run((p) => p.getTransactionReceipt(hash));
      if (receipt !== null) return receipt;
      if (Date.now() >= deadline) throw new KanonV2Error("txPending", `${method} ${hash} has no receipt yet, it may still be mined`);
      await new Promise((r) => setTimeout(r, RECEIPT_POLL_MS));
    }
  }

  async getSignerOrgUuid(): Promise<string> {
    if (this.config.orgUuid !== undefined) return this.config.orgUuid;
    try {
      return await this.pool.run(async (p) => {
        const signer = this.writer(p);
        const orgs = await this.registry(this.config.vdr, "orgRegistry", p);
        const orgId = String(await orgs.orgOf(await signer.getAddress()));
        if (/^0x0{32}$/.test(orgId)) throw new KanonV2Error("noOrg", "the signer is not a member of any org in this VDR");
        return bytes16ToUuid(orgId);
      });
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  async getSignerOrgDid(): Promise<string> {
    return buildOrgDid(this.config.vdr, await this.getSignerOrgUuid());
  }

  private async requireIssuer(issuerId: string): Promise<string> {
    const own = await this.getSignerOrgDid();
    if (issuerId !== own) throw new KanonV2Error("issuerMismatch", `issuerId ${issuerId} is not the configured org DID ${own}`);
    return own;
  }

  private ownObject(id: string, type: KanonObjectType): ParsedKanonObjectId {
    const parsed = parseObjectId(id);
    if (parsed === null || parsed.type !== type) throw new KanonV2Error("invalidId", `not a did:kanon ${type} id: ${id}`);
    if (parsed.vdr !== this.config.vdr) {
      throw new KanonV2Error("wrongVdr", `${id} is not in the configured VDR ${this.config.vdr}`);
    }
    return parsed;
  }

  /** The DID starts PENDING while the VDR setting didApprovalRequired is true, and VDR governance approves it. */
  async registerDid(orgUuid: string, doc: DidDocumentInput): Promise<WriteResult & { did: string; status: KanonStatus }> {
    const did = buildOrgDid(this.config.vdr, orgUuid);
    const orgId = uuidToBytes16(orgUuid);
    const receipt = await this.send("didRegistry", "registerDid", [orgId, buildChainDidDocument(doc)]);
    return { did, status: await this.didStatusAt(orgId, receipt.blockNumber), txHash: receipt.hash };
  }

  /** Key rotation by the org admin, while the DID is PENDING or APPROVED. */
  async updateDid(orgUuid: string, doc: DidDocumentInput): Promise<WriteResult & { did: string }> {
    const did = buildOrgDid(this.config.vdr, orgUuid);
    const receipt = await this.send("didRegistry", "updateDid", [uuidToBytes16(orgUuid), buildChainDidDocument(doc)]);
    return { did, txHash: receipt.hash };
  }

  /** Replaces the whole list, and an empty one clears it. Same rules as updateDid. A link counts only when the other DID document names this DID too. */
  async setAlsoKnownAs(orgUuid: string, uris: string[]): Promise<WriteResult & { did: string }> {
    const did = buildOrgDid(this.config.vdr, orgUuid);
    const checked = uris.map((uri, i) => requireAbsoluteUri(uri, `alsoKnownAs[${i}]`));
    const receipt = await this.send("didRegistry", "setAlsoKnownAs", [uuidToBytes16(orgUuid), checked]);
    return { did, txHash: receipt.hash };
  }

  async getDidApprovalRequired(vdr: string = this.config.vdr): Promise<boolean> {
    try {
      return await this.pool.run(async (p) => Boolean(await (await this.registry(vdr, "didRegistry", p)).didApprovalRequired()));
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  private async didStatusAt(orgId: string, blockTag: number): Promise<KanonStatus> {
    try {
      return await this.pool.run(async (p) => {
        const [didStatus] = (await (await this.registry(this.config.vdr, "didRegistry", p)).stateOf(orgId, { blockTag })) as Result;
        return statusName(didStatus as bigint);
      });
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  async registerOrgSchema(schema: AnonCredsSchema): Promise<WriteResult & { schemaId: string }> {
    const issuer = parseDid(schema.issuerId);
    if (issuer !== null && issuer.vdr === this.config.vdr && issuer.orgUuid === (await this.getGovernanceOrgUuid())) {
      throw new KanonV2Error(
        "governedSchema",
        "governed schemas are registered by a VDR governance proposal (registerGovernedSchema), not by an org",
      );
    }
    const own = await this.requireIssuer(schema.issuerId);
    const uuid = uuidV4();
    const receipt = await this.send("schemaRegistry", "registerOrgSchema", [
      uuidToBytes16(await this.getSignerOrgUuid()),
      uuidToBytes16(uuid),
      schema.name,
      schema.version,
      schema.attrNames,
    ]);
    return { schemaId: buildObjectId(own, "SCHEMA", uuid), txHash: receipt.hash };
  }

  async registerCredentialDefinition(
    credDef: CredentialDefinitionInput,
  ): Promise<WriteResult & { credentialDefinitionId: string; revocationRegistryDefinitionId?: string }> {
    if (credDef.type !== undefined && credDef.type !== "CL") {
      throw new KanonV2Error("unsupportedType", `cred def type ${credDef.type} is not supported, only CL`);
    }
    if (hasRevocation(credDef.value)) {
      throw new KanonV2Error(
        "revocationKeyNotAllowed",
        "the cred def value has a revocation key. did:kanon cred defs are non-revocable AnonCreds, use revocable (kanon_revocable) for KNR-2",
      );
    }
    const own = await this.requireIssuer(credDef.issuerId);
    const schema = this.ownObject(credDef.schemaId, "SCHEMA");
    if (credDef.revocable === true) {
      const found = await this.getSchema(credDef.schemaId);
      if (isKanonReadError(found)) throw new KanonV2Error(found.error, found.message);
      if (found.schema.attrNames.length > MAX_REVOCABLE_ATTRS) {
        throw new KanonV2Error(
          "tooManyAttributesForRevocation",
          `schema has ${found.schema.attrNames.length} attributes, revocable cred defs allow ${MAX_REVOCABLE_ATTRS}`,
        );
      }
    }
    const uuid = uuidV4();
    const revRegUuid = credDef.revocable === true ? uuidV4() : undefined;
    const receipt = await this.send("credDefRegistry", "registerCredDef", [
      uuidToBytes16(await this.getSignerOrgUuid()),
      uuidToBytes16(uuid),
      uuidToBytes16(schema.orgUuid),
      uuidToBytes16(schema.objectUuid),
      credDef.tag,
      encodeJsonValue(credDef.value),
      revRegUuid === undefined ? `0x${"0".repeat(32)}` : uuidToBytes16(revRegUuid),
    ]);
    return {
      credentialDefinitionId: buildObjectId(own, "CLAIM_DEF", uuid),
      ...(revRegUuid === undefined ? {} : { revocationRegistryDefinitionId: buildObjectId(own, "REV_REG_DEF", revRegUuid) }),
      txHash: receipt.hash,
    };
  }

  /** KNR-2 insert. Needs the contracts unpaused, the org APPROVED with canIssue, its DID APPROVED and the cred def APPROVED. */
  async insertRevocationLeaves(credDefId: string, leaves: readonly bigint[]): Promise<InsertLeavesResult> {
    const k = this.ownCredDef(credDefId);
    const receipt = await this.send("revocationRegistry", "insertLeaves", [k.org, k.credDef, [...leaves]]);
    const iface = new Interface(KANON_V2_ABIS.revocationRegistry);
    const inserted: InsertLeavesResult["inserted"] = [];
    for (const log of receipt.logs) {
      const parsed = iface.parseLog(log);
      if (parsed?.name === "LeafInserted") inserted.push({ index: num(parsed.args.index), leaf: BigInt(parsed.args.leaf as bigint) });
    }
    if (inserted.length !== leaves.length) throw new KanonV2Error("internalError", "LeafInserted events missing from receipt");
    return { txHash: receipt.hash, firstIndex: inserted[0].index, inserted };
  }

  /** KNR-2 revoke by index. Works in any org, DID or cred def status, while paused, and while the VDR is inactive. */
  async revokeRevocationIndices(credDefId: string, indices: readonly number[]): Promise<RevokeIndicesResult> {
    const k = this.ownCredDef(credDefId);
    const receipt = await this.send("revocationRegistry", "revoke", [k.org, k.credDef, [...indices]], false);
    const iface = new Interface(KANON_V2_ABIS.revocationRegistry);
    let changed = 0;
    for (const log of receipt.logs) if (iface.parseLog(log)?.name === "LeafRevoked") changed++;
    return { txHash: receipt.hash, changed };
  }

  private ownCredDef(credDefId: string): { org: string; credDef: string } {
    const parsed = this.ownObject(credDefId, "CLAIM_DEF");
    return { org: uuidToBytes16(parsed.orgUuid), credDef: uuidToBytes16(parsed.objectUuid) };
  }

  async addMember(orgUuid: string, member: string): Promise<WriteResult> {
    return { txHash: (await this.send("orgRegistry", "addMember", [uuidToBytes16(orgUuid), member])).hash };
  }

  async acceptMembership(orgUuid: string): Promise<WriteResult> {
    return { txHash: (await this.send("orgRegistry", "acceptMembership", [uuidToBytes16(orgUuid)])).hash };
  }

  async removeMember(orgUuid: string, member: string): Promise<WriteResult> {
    return { txHash: (await this.send("orgRegistry", "removeMember", [uuidToBytes16(orgUuid), member])).hash };
  }

  /** Only offers the admin role. `newAdmin` takes it with acceptAdmin. */
  async transferAdmin(orgUuid: string, newAdmin: string): Promise<WriteResult> {
    return { txHash: (await this.send("orgRegistry", "transferAdmin", [uuidToBytes16(orgUuid), newAdmin])).hash };
  }

  async acceptAdmin(orgUuid: string): Promise<WriteResult> {
    return { txHash: (await this.send("orgRegistry", "acceptAdmin", [uuidToBytes16(orgUuid)])).hash };
  }

  async cancelAdminTransfer(orgUuid: string): Promise<WriteResult> {
    return { txHash: (await this.send("orgRegistry", "cancelAdminTransfer", [uuidToBytes16(orgUuid)])).hash };
  }

  /** The offered admin, or null when there is no open offer. */
  async getPendingAdmin(orgUuid: string, vdr: string = this.config.vdr): Promise<string | null> {
    try {
      return await this.pool.run(async (p) => {
        const pending = String(await (await this.registry(vdr, "orgRegistry", p)).pendingAdminOf(uuidToBytes16(orgUuid)));
        return /^0x0{40}$/i.test(pending) ? null : pending;
      });
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  /** Right after, compare `getNextAdminDigest` with the digest recomputed offline. */
  async commitNextAdmin(orgUuid: string, digest: string): Promise<WriteResult> {
    return { txHash: (await this.send("orgRegistry", "commitNextAdmin", [uuidToBytes16(orgUuid), digest])).hash };
  }

  /** Sent by the committed next admin, so this client's signer is the cold next admin key. Works in any org status. */
  async rotateAdmin(orgUuid: string, salt: string, newNextDigest: string): Promise<WriteResult> {
    return { txHash: (await this.send("orgRegistry", "rotateAdmin", [uuidToBytes16(orgUuid), salt, newNextDigest])).hash };
  }

  /** The committed next admin digest, or null when none is committed. */
  async getNextAdminDigest(orgUuid: string, vdr: string = this.config.vdr): Promise<string | null> {
    try {
      return await this.pool.run(async (p) => {
        const digest = String(await (await this.registry(vdr, "orgRegistry", p)).nextAdminDigestOf(uuidToBytes16(orgUuid)));
        return /^0x0{64}$/.test(digest) ? null : digest;
      });
    } catch (e) {
      throw toKanonV2Error(e);
    }
  }

  async leaveOrg(): Promise<WriteResult> {
    return { txHash: (await this.send("orgRegistry", "leaveOrg", [])).hash };
  }
}
