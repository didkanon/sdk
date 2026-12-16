import { hexlify, randomBytes } from "ethers";

import { parseObjectId, uuidToBytes16 } from "../identifiers";
import {
  ACTIVATION_START_BLOCK_OFFSET,
  CHUNK_SIZE,
  KanonRevocationError,
  LIVE,
  LOG_PAGE_BLOCKS,
  MAX_HEAD_LAG_SECONDS,
  NOW,
  WIRE_VERSION,
} from "./constants";
import {
  type AnonCredsPredicate,
  attributeFelts,
  attributeSlots,
  commitmentToEntropy,
  credDefFelt,
  normalizeAttrName,
  parseDecimal,
  revealStatement,
  splitLinkSecret,
} from "./encoding";
import type { KanonPoseidon } from "./poseidon";
import type { KanonCircuitInput, KanonProver } from "./prover";
import { type EntryDates, type RevocationChunk, chunkIndexOf, entryDates, verifiedPath } from "./tree";
import { type NonRevocationWire, encodeNonRevocationWire } from "./wire";

export interface BlockHead {
  number: number;
  timestamp: number;
  /** The `rpcUrls` index that served this head. A read at this head goes to that url only, with no failover. */
  endpoint?: number;
}

/** A block number, or a head from `getLatestBlock` to pin the read to its block and rpc url. */
export type ReadAt = number | BlockHead;

export interface LeafInsertedLog {
  index: number;
  leaf: bigint;
  blockNumber: number;
  txHash: string;
}

export interface RevocationRegistryState {
  exists: boolean;
  circuit: number;
  nextIndex: number;
  revokedCount: number;
  revEpoch: number;
  revEpochStartedAt: number;
  createdAt: number;
  root: bigint;
}

/** Read-only chain access a holder needs. `KanonV2Client` implements it. */
export interface KanonHolderReader {
  getLatestBlock(): Promise<BlockHead>;
  findLeafInserted(credDefId: string, fromBlock: number, toBlock: number): Promise<LeafInsertedLog[]>;
  getRevocationRegistryState(credDefId: string, blockTag?: number): Promise<RevocationRegistryState>;
  getRevocationChunk(credDefId: string, chunkIndex: number, blockTag?: number): Promise<RevocationChunk>;
}

export interface HolderSecret {
  lsLo: bigint;
  lsHi: bigint;
  blind: bigint;
  commitment: bigint;
  entropy: string;
}

export function randomFieldElement31(): bigint {
  return BigInt(hexlify(randomBytes(31)));
}

/** Commitment `Poseidon(3, lsLo, lsHi, blind)` from the AnonCreds link secret value, and its request entropy. */
export function createHolderCommitment(
  poseidon: KanonPoseidon,
  linkSecret: bigint | string,
  blind: bigint = randomFieldElement31(),
): HolderSecret {
  const { lsLo, lsHi } = splitLinkSecret(linkSecret);
  const commitment = poseidon.holderCommit(lsLo, lsHi, blind);
  return { lsLo, lsHi, blind, commitment, entropy: commitmentToEntropy(commitment) };
}

export function credDefFeltOf(credDefId: string): bigint {
  const parsed = parseObjectId(credDefId);
  if (parsed === null || parsed.type !== "CLAIM_DEF") throw new KanonRevocationError("invalidId", `not a did:kanon cred def id: ${credDefId}`);
  return credDefFelt(uuidToBytes16(parsed.orgUuid), uuidToBytes16(parsed.objectUuid));
}

export interface CredentialLeafInput {
  credDefId: string;
  attrNames: readonly string[];
  encodedValues: Readonly<Record<string, string>>;
  commitment: bigint;
}

export function credentialLeaf(poseidon: KanonPoseidon, input: CredentialLeafInput): bigint {
  const attrs = attributeFelts(attributeSlots(input.attrNames), input.encodedValues);
  return poseidon.leaf(credDefFeltOf(input.credDefId), attrs, input.commitment);
}

export async function activationStartBlock(reader: KanonHolderReader): Promise<number> {
  return Math.max(0, (await reader.getLatestBlock()).number - ACTIVATION_START_BLOCK_OFFSET);
}

export interface FoundLeaf {
  index: number;
  blockNumber: number;
}

/**
 * Scans LeafInserted by the cred def topic only, in pages of LOG_PAGE_BLOCKS, from `startBlock` to the head.
 * Returns null when the leaf is not on chain yet. The index is trusted only when its chunk slot holds
 * the leaf, and reading the chunk keeps the exact index from the RPC.
 */
export async function findLeafIndex(
  reader: KanonHolderReader,
  args: { credDefId: string; leaf: bigint; startBlock: number },
): Promise<FoundLeaf | null> {
  const head = (await reader.getLatestBlock()).number;
  for (let from = args.startBlock; from <= head; from += LOG_PAGE_BLOCKS) {
    const to = Math.min(head, from + LOG_PAGE_BLOCKS - 1);
    const hit = (await reader.findLeafInserted(args.credDefId, from, to)).find((l) => l.leaf === args.leaf);
    if (hit === undefined) continue;
    const chunk = await reader.getRevocationChunk(args.credDefId, chunkIndexOf(hit.index));
    if (chunk.leaves[hit.index & (CHUNK_SIZE - 1)] === args.leaf) return { index: hit.index, blockNumber: hit.blockNumber };
    throw new KanonRevocationError("leafMismatch", `leaf at index ${hit.index} is not this credential's leaf`);
  }
  return null;
}

export interface SyncedCredential extends EntryDates {
  blockNumber: number;
  blockTimestamp: number;
  root: bigint;
  revEpoch: number;
  revoked: boolean;
  path: bigint[];
}

export interface SyncOptions {
  maxHeadLagSeconds?: number;
  nowSeconds?: () => number;
}

/**
 * Reads registryOf and chunk(index >> 8) at one blockTag and rebuilds the path, checked against the root. Throws
 * `staleHead` when the RPC head is older than MAX_HEAD_LAG_SECONDS, which catches a lagging RPC, not a lying one.
 */
export async function syncCredential(
  reader: KanonHolderReader,
  poseidon: KanonPoseidon,
  args: { credDefId: string; leafIndex: number; leaf: bigint },
  options: SyncOptions = {},
): Promise<SyncedCredential> {
  const head = await reader.getLatestBlock();
  const lag = (options.nowSeconds ?? ((): number => Math.floor(Date.now() / 1000)))() - head.timestamp;
  const maxLag = options.maxHeadLagSeconds ?? MAX_HEAD_LAG_SECONDS;
  if (lag > maxLag) {
    throw new KanonRevocationError("staleHead", `rpc head ${head.number} is ${lag} s old, limit ${maxLag} s, the Kanon RPC is behind`);
  }
  const blockNumber = head.number;
  const [state, chunk] = await Promise.all([
    reader.getRevocationRegistryState(args.credDefId, blockNumber),
    reader.getRevocationChunk(args.credDefId, chunkIndexOf(args.leafIndex), blockNumber),
  ]);
  if (!state.exists) throw new KanonRevocationError("noRegistry", `no revocation registry for ${args.credDefId}`);
  if (state.root !== chunk.root || state.revEpoch !== chunk.revEpoch) {
    throw new KanonRevocationError("inconsistentRead", "registryOf and chunk disagree at the same block");
  }
  if (args.leafIndex >= chunk.nextIndex) throw new KanonRevocationError("notInserted", `index ${args.leafIndex} is not inserted yet`);
  const slot = args.leafIndex & (CHUNK_SIZE - 1);
  if (chunk.leaves[slot] !== args.leaf) {
    throw new KanonRevocationError("leafMismatch", `leaf at index ${args.leafIndex} is not this credential's leaf`);
  }
  const path = verifiedPath(poseidon, args.leafIndex, chunk);
  const dates = entryDates(chunk.times[slot]);
  return {
    blockNumber,
    blockTimestamp: head.timestamp,
    root: chunk.root,
    revEpoch: chunk.revEpoch,
    revoked: dates.revokedAt !== LIVE,
    ...dates,
    path,
  };
}

/**
 * Throws unless the entry was live at `asOf` and that moment is before the synced block. Call it before proving: a
 * native witness generator does not check the dates, so it can return a proof that never verifies.
 */
export function assertLiveAt(
  synced: Pick<SyncedCredential, "issuedAt" | "revokedAt" | "blockTimestamp">,
  asOf: bigint,
  credDefId: string,
): void {
  if (asOf !== NOW && asOf >= BigInt(synced.blockTimestamp)) {
    throw new KanonRevocationError("as_of_in_future", `${asOf} is not before the synced block time ${synced.blockTimestamp}`);
  }
  if (asOf < synced.issuedAt) {
    throw new KanonRevocationError("not_issued_yet", `the ${credDefId} credential was issued at ${synced.issuedAt}, after ${asOf}`);
  }
  if (asOf >= synced.revokedAt) {
    throw new KanonRevocationError("credential_revoked", `the ${credDefId} credential was revoked at ${synced.revokedAt}`, synced.revokedAt);
  }
}

export interface HolderCredentialProofInput extends Pick<SyncedCredential, "root" | "issuedAt" | "revokedAt" | "blockTimestamp"> {
  credDefId: string;
  attrNames: readonly string[];
  encodedValues: Readonly<Record<string, string>>;
  secret: Pick<HolderSecret, "lsLo" | "lsHi" | "blind">;
  leafIndex: number;
  path: readonly bigint[];
  /** The person chose to share this credential although it is revoked. Never set it by default, dated requests ignore it. */
  allowRevoked?: boolean;
  /** Attribute and predicate referents of the proof request this credential answers. */
  referents: readonly string[];
  /** Attribute names this credential reveals. */
  revealed: readonly string[];
  predicates: readonly AnonCredsPredicate[];
}

export interface NonRevocationPresentation {
  wire: NonRevocationWire;
  /** The `kanon_nonrev` self attested value. */
  encoded: string;
}

/**
 * One entry per revocable credential, all sharing one tagSalt and presentationTag (REVOCATION.md section 6 step 6).
 * `asOf` is `nonRevocationAsOf` of the request. Every date is checked before the first proof.
 */
export async function createNonRevocationPresentation(
  prover: KanonProver,
  poseidon: KanonPoseidon,
  args: { nonce: string; asOf: bigint; credentials: readonly HolderCredentialProofInput[]; tagSalt?: bigint },
): Promise<NonRevocationPresentation> {
  if (args.credentials.length === 0) throw new KanonRevocationError("invalidInput", "no revocable credentials to prove");
  const { lsLo, lsHi } = args.credentials[0].secret;
  if (args.credentials.some((c) => c.secret.lsLo !== lsLo || c.secret.lsHi !== lsHi)) {
    throw new KanonRevocationError("invalidInput", "every credential in one presentation must use the same link secret");
  }
  const isSharedRevoked = (c: HolderCredentialProofInput): boolean => c.allowRevoked === true && args.asOf === NOW && c.revokedAt !== LIVE;
  for (const c of args.credentials) if (!isSharedRevoked(c)) assertLiveAt(c, args.asOf, c.credDefId);
  const nonce = parseDecimal(args.nonce, "proof request nonce");
  const tagSalt = args.tagSalt ?? randomFieldElement31();
  const presentationTag = poseidon.presentationTag(lsLo, lsHi, nonce, tagSalt);
  const entries: NonRevocationWire["entries"] = [];
  for (const c of args.credentials) {
    const referents = [...new Set(c.referents)].sort();
    if (isSharedRevoked(c)) {
      entries.push({ credDefId: c.credDefId, referents, revoked: true });
      continue;
    }
    const slots = attributeSlots(c.attrNames);
    const attrs = attributeFelts(slots, c.encodedValues);
    const byName = new Map(Object.entries(c.encodedValues).map(([n, v]) => [normalizeAttrName(n), v]));
    const statement = revealStatement(
      slots,
      c.revealed.map((name) => {
        const encoded = byName.get(normalizeAttrName(name));
        if (encoded === undefined) throw new KanonRevocationError("unknownAttribute", `credential has no attribute ${name}`);
        return { name, encoded };
      }),
      c.predicates,
    );
    const input: KanonCircuitInput = {
      root: c.root,
      credDefFelt: credDefFeltOf(c.credDefId),
      nonce,
      revealDigest: poseidon.revealDigest(statement.maskNum, statement.masked, statement.triples),
      presentationTag,
      tagSalt,
      asOf: args.asOf,
      lsLo,
      lsHi,
      blind: c.secret.blind,
      issuedAt: c.issuedAt,
      revokedAt: c.revokedAt,
      attrs,
      revealMask: statement.revealMask,
      predIndex: statement.triples.map((t) => t.slot),
      predOp: statement.triples.map((t) => t.op),
      predThr: statement.triples.map((t) => t.thr),
      leafIndex: c.leafIndex,
      pathElements: [...c.path],
    };
    const { proof } = await prover.prove(input);
    entries.push({ credDefId: c.credDefId, referents, root: c.root.toString(), proof });
  }
  const wire: NonRevocationWire = {
    v: WIRE_VERSION,
    tagSalt: tagSalt.toString(),
    presentationTag: presentationTag.toString(),
    entries,
  };
  return { wire, encoded: encodeNonRevocationWire(wire) };
}
