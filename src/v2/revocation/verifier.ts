import type { KanonStatus } from "../anoncreds";
import { parseObjectId } from "../identifiers";
import {
  KanonRevocationError,
  MAX_HEAD_LAG_SECONDS,
  NONREV_REFERENT,
  NOW,
  STALE_RETRY_MS,
  STALE_RETRY_POLL_MS,
  type Ver002Reason,
  type VerifyResultName,
} from "./constants";
import { type AnonCredsPredicate, type RevealedValue, attributeSlots, parseDecimal, revealStatement } from "./encoding";
import type { BlockHead, ReadAt } from "./holder";
import type { KanonPoseidon } from "./poseidon";
import { type NonRevocationRequestLike, type RequestedAttributeLike, nonRevocationAsOf, pastDateCredDefs, subProofReferents } from "./request";
import { type NonRevocationProofEntry, type NonRevocationWire, decodeNonRevocationWire } from "./wire";

export interface AnonCredsProofRequestLike extends NonRevocationRequestLike {
  nonce: string;
  requested_attributes: Record<string, RequestedAttributeLike>;
}

interface EncodedAttr {
  raw?: string;
  encoded: string;
}

export interface AnonCredsRequestedProofLike {
  revealed_attrs?: Record<string, EncodedAttr & { sub_proof_index: number }>;
  revealed_attr_groups?: Record<string, { sub_proof_index: number; values: Record<string, EncodedAttr> }>;
  unrevealed_attrs?: Record<string, { sub_proof_index: number }>;
  self_attested_attrs?: Record<string, string>;
  predicates?: Record<string, { sub_proof_index: number }>;
}

export interface AnonCredsPresentationLike {
  requested_proof: AnonCredsRequestedProofLike;
  identifiers: { schema_id: string; cred_def_id: string; rev_reg_id?: string | null; timestamp?: number | null }[];
}

export interface NonRevocationProofInput {
  proof: string[];
  root: bigint;
  nonce: bigint;
  revealDigest: bigint;
  presentationTag: bigint;
  tagSalt: bigint;
}

/** Fresh chain reads VER-002 needs. `KanonV2Client` implements it. */
export interface KanonVerifierReader {
  getRevocationOf(credDefId: string, at?: ReadAt): Promise<{ status: KanonStatus; revRegId: string | null }>;
  getCredDefAttrNames(credDefId: string, at?: ReadAt): Promise<string[]>;
  getLatestBlock(): Promise<BlockHead>;
  verifyNonRevocation(credDefId: string, proof: NonRevocationProofInput, at?: ReadAt): Promise<VerifyResultName>;
  verifyNonRevocationAt(credDefId: string, asOf: bigint, proof: NonRevocationProofInput, at?: ReadAt): Promise<VerifyResultName>;
}

/** `ver001`: VER-001 failed at the newer block a stale retry moved to (VER-004, one decision block). */
export type Ver002Result =
  | { ok: true; checked: string[] }
  | {
      ok: false;
      reason: Ver002Reason | "ver001";
      credDefId: string;
      message: string;
      /** Cred defs the holder itself declared revoked, whatever `reason` is. A caller that tolerates other reasons must still refuse these. */
      revoked: string[];
    };

export interface Ver002Options {
  maxHeadLagSeconds?: number;
  nowSeconds?: () => number;
  /** How long to wait for a newer head after ROOT_NOT_ACCEPTED or INVALID_AS_OF. Default STALE_RETRY_MS, 0 turns the retry off. */
  staleRetryMs?: number;
  /** The VER-001 head. Every read runs at it. Without one, VER-002 reads the latest block itself. */
  head?: BlockHead;
  /**
   * VER-001 failures at `head`, empty when it passes. The stale retry calls it at the newer block it moved to, so
   * both checks decide at one block on one rpc url. With `head` and without this there is no retry.
   */
  authorizeAt?: (head: BlockHead) => Promise<string[]>;
  /** Unix seconds the proof request was created at. Without it a past `non_revoked` is not checked here, see `pastDateCredDefs`. */
  requestedAt?: number;
}

/** Why `head` is too old to verify against, or undefined when it is fresh enough. */
export function headLagFailure(
  head: BlockHead,
  maxLagSeconds: number = MAX_HEAD_LAG_SECONDS,
  nowSeconds: () => number = (): number => Math.floor(Date.now() / 1000),
): string | undefined {
  const age = nowSeconds() - head.timestamp;
  return age > maxLagSeconds ? `rpc head ${head.number} is ${age} s old, limit ${maxLagSeconds} s` : undefined;
}

class Ver002Failure extends Error {
  constructor(
    readonly reason: Ver002Reason | "ver001",
    readonly credDefId: string,
    message: string,
  ) {
    super(message);
  }
}

function fail(reason: Ver002Reason | "ver001", credDefId: string, message: string): never {
  throw new Ver002Failure(reason, credDefId, message);
}

async function rpc<T>(credDefId: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    fail("kanon_rev_rpc", credDefId, e instanceof Error ? e.message : String(e));
  }
}

export interface SubProofStatement {
  referents: string[];
  revealed: RevealedValue[];
  predicates: AnonCredsPredicate[];
}

/** Referents, revealed `encoded` values and predicates of sub-proof `i`, read from the CL presentation and request. */
export function subProofStatement(
  proofRequest: AnonCredsProofRequestLike,
  requestedProof: AnonCredsRequestedProofLike,
  subProofIndex: number,
): SubProofStatement {
  const revealed: RevealedValue[] = [];
  const predicates: AnonCredsPredicate[] = [];
  for (const [ref, v] of Object.entries(requestedProof.revealed_attrs ?? {})) {
    if (v.sub_proof_index !== subProofIndex) continue;
    const name = proofRequest.requested_attributes[ref]?.name;
    if (name === undefined) throw new KanonRevocationError("unbindable", `revealed referent ${ref} is not a single attribute in the request`);
    revealed.push({ name, encoded: v.encoded });
  }
  for (const group of Object.values(requestedProof.revealed_attr_groups ?? {})) {
    if (group.sub_proof_index !== subProofIndex) continue;
    for (const [name, v] of Object.entries(group.values)) revealed.push({ name, encoded: v.encoded });
  }
  for (const [ref, v] of Object.entries(requestedProof.predicates ?? {})) {
    if (v.sub_proof_index !== subProofIndex) continue;
    const p = proofRequest.requested_predicates?.[ref];
    if (p === undefined) throw new KanonRevocationError("unbindable", `predicate referent ${ref} is not in the request`);
    predicates.push({ name: p.name, p_type: p.p_type, p_value: p.p_value });
  }
  return { referents: subProofReferents(requestedProof, subProofIndex), revealed, predicates };
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  const sa = new Set(a);
  const sb = new Set(b);
  return sa.size === sb.size && [...sa].every((v) => sb.has(v));
}

function requestAsOf(proofRequest: AnonCredsProofRequestLike, credDefId: string): bigint | undefined {
  try {
    return nonRevocationAsOf(proofRequest);
  } catch (e) {
    fail("kanon_rev_request", credDefId, e instanceof Error ? e.message : String(e));
  }
}

function declaredRevoked(presentation: AnonCredsPresentationLike): string[] {
  try {
    const { entries } = decodeNonRevocationWire(presentation.requested_proof.self_attested_attrs?.[NONREV_REFERENT] ?? "");
    return entries.flatMap((e) => ("revoked" in e ? [e.credDefId] : []));
  } catch {
    return [];
  }
}

interface PendingCheck {
  credDefId: string;
  entry: NonRevocationProofEntry;
  revealDigest: bigint;
}

interface StaleCheck {
  credDefId: string;
  reason: "kanon_rev_stale" | "kanon_rev_as_of";
  message: string;
}

/**
 * VER-002 (CLIENT-SPEC, REVOCATION.md section 7). Runs for every did:kanon cred def with a revRegId, whatever the
 * request declared. Call it only after the AnonCreds verify and VER-001 passed, with the proof request the verifier
 * saved, because that is where the date comes from. `kanon_revoked` is returned only when everything else passed.
 */
export async function verifyNonRevocationPresentation(
  reader: KanonVerifierReader,
  poseidon: KanonPoseidon,
  proofRequest: AnonCredsProofRequestLike,
  presentation: AnonCredsPresentationLike,
  options: Ver002Options = {},
): Promise<Ver002Result> {
  const maxLag = options.maxHeadLagSeconds ?? MAX_HEAD_LAG_SECONDS;
  const now = options.nowSeconds ?? ((): number => Math.floor(Date.now() / 1000));
  const checks: PendingCheck[] = [];
  const revoked: string[] = [];
  let head = options.head;
  const headFor = async (credDefId: string): Promise<BlockHead> => {
    head ??= await rpc(credDefId, () => reader.getLatestBlock());
    return head;
  };
  try {
    const [pastDated] = options.requestedAt === undefined ? [] : pastDateCredDefs(proofRequest, presentation, options.requestedAt);
    if (pastDated !== undefined) fail("kanon_rev_past_date", pastDated, "the request asks for a past date with non_revoked");
    let wire: NonRevocationWire | undefined;
    let asOf = NOW;
    for (const [i, identifier] of presentation.identifiers.entries()) {
      const credDefId = identifier.cred_def_id;
      if (!credDefId.startsWith("did:kanon:")) continue;
      const parsed = parseObjectId(credDefId);
      if (parsed === null || parsed.type !== "CLAIM_DEF") fail("kanon_rev_unbindable", credDefId, "not a did:kanon CLAIM_DEF id");
      const at = await headFor(credDefId);
      const { revRegId } = await rpc(credDefId, () => reader.getRevocationOf(credDefId, at));
      if (revRegId === null) continue;

      if (wire === undefined) {
        const requested = requestAsOf(proofRequest, credDefId);
        const value = presentation.requested_proof.self_attested_attrs?.[NONREV_REFERENT];
        if (requested === undefined || typeof value !== "string") {
          fail("kanon_rev_missing", credDefId, "the request or the presentation has no kanon_nonrev value");
        }
        asOf = requested;
        try {
          wire = decodeNonRevocationWire(value);
        } catch (e) {
          fail("kanon_rev_missing", credDefId, e instanceof Error ? e.message : String(e));
        }
      }

      let statement: SubProofStatement;
      let revealDigest: bigint;
      try {
        statement = subProofStatement(proofRequest, presentation.requested_proof, i);
        const attrNames = await rpc(credDefId, () => reader.getCredDefAttrNames(credDefId, at));
        const s = revealStatement(attributeSlots(attrNames), statement.revealed, statement.predicates);
        revealDigest = poseidon.revealDigest(s.maskNum, s.masked, s.triples);
      } catch (e) {
        if (e instanceof Ver002Failure) throw e;
        fail("kanon_rev_unbindable", credDefId, e instanceof Error ? e.message : String(e));
      }

      const matches = wire.entries.filter((e) => e.credDefId === credDefId && sameSet(e.referents, statement.referents));
      if (matches.length !== 1) {
        fail("kanon_rev_missing", credDefId, `${matches.length} kanon_nonrev entries match sub-proof ${i}`);
      }
      const entry = matches[0];
      if ("revoked" in entry) {
        if (asOf !== NOW) fail("kanon_rev_missing", credDefId, "a dated request was answered with a revoked entry");
        revoked.push(credDefId);
        continue;
      }
      if (
        (entry.tagSalt !== undefined && entry.tagSalt !== wire.tagSalt) ||
        (entry.presentationTag !== undefined && entry.presentationTag !== wire.presentationTag)
      ) {
        fail("kanon_rev_binding", credDefId, "entry tag differs from the presentation tag");
      }
      checks.push({ credDefId, entry, revealDigest });
    }
    if (wire === undefined || head === undefined) {
      if ((requestAsOf(proofRequest, "-") ?? NOW) !== NOW) {
        fail("kanon_rev_missing", "-", "a dated request, and no revocable did:kanon credential in the presentation");
      }
      return { ok: true, checked: [] };
    }
    const presentationTag = BigInt(wire.presentationTag);
    const tagSalt = BigInt(wire.tagSalt);

    const first = checks[0]?.credDefId ?? revoked[0];
    const readHead = async (): Promise<BlockHead> => rpc(first, () => reader.getLatestBlock());
    const requireFresh = (h: BlockHead): void => {
      const stale = headLagFailure(h, maxLag, now);
      if (stale !== undefined) fail("kanon_rev_rpc", first, stale);
    };
    let current: BlockHead = head;
    requireFresh(current);
    let nonce: bigint;
    try {
      nonce = parseDecimal(String(proofRequest.nonce), "proof request nonce");
    } catch (e) {
      fail("kanon_rev_invalid", first, e instanceof Error ? e.message : String(e));
    }
    const staleAt = async (at: BlockHead): Promise<StaleCheck | null> => {
      for (const c of checks) {
        const proof: NonRevocationProofInput = {
          proof: c.entry.proof,
          root: BigInt(c.entry.root),
          nonce,
          revealDigest: c.revealDigest,
          presentationTag,
          tagSalt,
        };
        const result = await rpc(c.credDefId, () =>
          asOf === NOW ? reader.verifyNonRevocation(c.credDefId, proof, at) : reader.verifyNonRevocationAt(c.credDefId, asOf, proof, at),
        );
        if (result === "ROOT_NOT_ACCEPTED") {
          return { credDefId: c.credDefId, reason: "kanon_rev_stale", message: "the proof root is no longer accepted" };
        }
        if (result === "INVALID_AS_OF") {
          return { credDefId: c.credDefId, reason: "kanon_rev_as_of", message: `${asOf} is not before the block time of our rpc head` };
        }
        if (result !== "OK") fail("kanon_rev_invalid", c.credDefId, `the registry returned ${result}`);
      }
      return null;
    };
    let stale = await staleAt(current);
    // The holder may have synced on a node a few blocks ahead of ours, after an insert ours has not seen yet. The
    // contract still decides at a real, fresh and newer block, so this cannot widen the revoke window.
    const { authorizeAt } = options;
    const retryMs = options.head !== undefined && authorizeAt === undefined ? 0 : (options.staleRetryMs ?? STALE_RETRY_MS);
    const deadline = Date.now() + retryMs;
    while (stale !== null && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, Math.min(STALE_RETRY_POLL_MS, Math.max(0, deadline - Date.now()))));
      const next = await readHead();
      if (next.number <= current.number) continue;
      requireFresh(next);
      const retried = stale.credDefId;
      current = next;
      stale = await staleAt(current);
      if (stale === null && authorizeAt !== undefined) {
        let failures: string[];
        try {
          failures = await authorizeAt(current);
        } catch (e) {
          failures = [e instanceof Error ? e.message : String(e)];
        }
        if (failures.length > 0) fail("ver001", retried, `VER-001 failed at block ${current.number}: ${failures.join("; ")}`);
      }
    }
    if (stale !== null) fail(stale.reason, stale.credDefId, stale.message);
    if (revoked.length > 0) fail("kanon_revoked", revoked[0], `the holder shared a revoked credential: ${revoked.join(", ")}`);
    return { ok: true, checked: checks.map((c) => c.credDefId) };
  } catch (e) {
    if (e instanceof Ver002Failure) {
      return { ok: false, reason: e.reason, credDefId: e.credDefId, message: e.message, revoked: declaredRevoked(presentation) };
    }
    throw e;
  }
}
