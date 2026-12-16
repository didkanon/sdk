import { AbiCoder, keccak256 } from "ethers";

import {
  BN254_P,
  ENTROPY_PATTERN,
  ENTROPY_PREFIX,
  I32_OFFSET,
  KanonRevocationError,
  MAX_REVOCABLE_ATTRS,
  N_ATTR,
  N_PRED,
  PREDICATE_OP,
  U32_LIMIT,
} from "./constants";
import type { PredicateTriple } from "./poseidon";

const I32_RE = /^-?(0|[1-9][0-9]*)$/;
const DECIMAL_RE = /^(0|[1-9][0-9]*)$/;
const LIMB = 2n ** 128n;

/** REVOCATION.md section 4: lower case, then remove ASCII space, tab, LF and CR only. */
export function normalizeAttrName(name: string): string {
  return name.toLowerCase().replace(/[ \t\n\r]/g, "");
}

/** Unicode code point order, which is also Python's `sorted()` order. JS `<` compares UTF-16 code units. */
export function compareCodePoints(a: string, b: string): number {
  const x = Array.from(a, (c) => c.codePointAt(0) ?? 0);
  const y = Array.from(b, (c) => c.codePointAt(0) ?? 0);
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
}

/** Schema attrNames normalized the AnonCreds way and sorted ascending. Slot i is index i, padded to 16 with 0. */
export function attributeSlots(attrNames: readonly string[]): string[] {
  if (attrNames.length > MAX_REVOCABLE_ATTRS) {
    throw new KanonRevocationError("tooManyAttributes", `${attrNames.length} attributes, revocable cred defs allow ${MAX_REVOCABLE_ATTRS}`);
  }
  const slots = attrNames.map(normalizeAttrName).sort(compareCodePoints);
  for (let i = 1; i < slots.length; i++) {
    if (slots[i] === slots[i - 1]) throw new KanonRevocationError("duplicateAttribute", `attribute ${slots[i]} appears twice`);
  }
  return slots;
}

export function slotOf(slots: readonly string[], name: string): number {
  const i = slots.indexOf(normalizeAttrName(name));
  if (i < 0) throw new KanonRevocationError("unknownAttribute", `attribute ${name} is not in the schema`);
  return i;
}

/** REVOCATION.md section 4. Canonical decimals only, and a non-i32 value may not reduce into the i32 felt range. */
export function feltFromEncoded(encoded: string): bigint {
  if (!I32_RE.test(encoded) || encoded === "-0") {
    throw new KanonRevocationError("invalidEncoded", `encoded value ${encoded} is not a canonical decimal integer`);
  }
  const n = BigInt(encoded);
  if (n >= -I32_OFFSET && n < I32_OFFSET) return n + I32_OFFSET;
  const f = ((n % BN254_P) + BN254_P) % BN254_P;
  if (f < U32_LIMIT) throw new KanonRevocationError("invalidEncoded", `encoded value ${encoded} collides with the i32 range`);
  return f;
}

/** Felts in slot order from the credential's AnonCreds `encoded` values. Every schema attribute must be present. */
export function attributeFelts(slots: readonly string[], encodedByName: Readonly<Record<string, string>>): bigint[] {
  const attrs = new Array<bigint>(N_ATTR).fill(0n);
  const seen = new Set<number>();
  for (const [name, encoded] of Object.entries(encodedByName)) {
    const slot = slotOf(slots, name);
    if (seen.has(slot)) throw new KanonRevocationError("duplicateAttribute", `attribute ${name} given twice`);
    seen.add(slot);
    attrs[slot] = feltFromEncoded(encoded);
  }
  if (seen.size !== slots.length) {
    const missing = slots.filter((_, i) => !seen.has(i));
    throw new KanonRevocationError("missingAttribute", `credential values miss ${missing.join(", ")}`);
  }
  return attrs;
}

export type AnonCredsPredicateType = ">=" | ">" | "<=" | "<";

export function mapPredicate(pType: string, pValue: number | bigint | string): { op: number; thr: bigint } {
  if (typeof pValue === "number" ? !Number.isSafeInteger(pValue) : typeof pValue === "string" && !I32_RE.test(pValue)) {
    throw new KanonRevocationError("unbindable", `predicate value ${String(pValue)} is not an integer`);
  }
  const t = BigInt(pValue);
  let op: number;
  let thr: bigint;
  switch (pType) {
    case ">=":
      [op, thr] = [PREDICATE_OP.GE, t + I32_OFFSET];
      break;
    case ">":
      [op, thr] = [PREDICATE_OP.GE, t + 1n + I32_OFFSET];
      break;
    case "<=":
      [op, thr] = [PREDICATE_OP.LE, t + I32_OFFSET];
      break;
    case "<":
      [op, thr] = [PREDICATE_OP.LE, t - 1n + I32_OFFSET];
      break;
    default:
      throw new KanonRevocationError("unbindable", `predicate type ${pType} is not supported`);
  }
  if (thr < 0n || thr >= U32_LIMIT) throw new KanonRevocationError("unbindable", `predicate ${pType} ${String(pValue)} is out of range`);
  return { op, thr };
}

export function sortPredicateTriples(triples: readonly PredicateTriple[]): PredicateTriple[] {
  if (triples.length > N_PRED) {
    throw new KanonRevocationError("unbindable", `${triples.length} predicates on one credential, at most ${N_PRED} can be bound`);
  }
  const cmp = (a: bigint, b: bigint): number => (a < b ? -1 : a > b ? 1 : 0);
  const sorted = [...triples].sort(
    (x, y) => cmp(BigInt(x.slot), BigInt(y.slot)) || cmp(BigInt(x.op), BigInt(y.op)) || cmp(x.thr, y.thr),
  );
  while (sorted.length < N_PRED) sorted.push({ slot: 0, op: PREDICATE_OP.NONE, thr: 0n });
  return sorted;
}

export function maskNumOf(revealMask: readonly number[]): bigint {
  return revealMask.reduce((acc, bit, i) => acc | (BigInt(bit) << BigInt(i)), 0n);
}

export function splitLinkSecret(linkSecret: bigint | string): { lsLo: bigint; lsHi: bigint } {
  const ls = typeof linkSecret === "bigint" ? linkSecret : parseDecimal(linkSecret, "link secret");
  if (ls < 0n || ls >= 2n ** 256n) throw new KanonRevocationError("invalidLinkSecret", "link secret must be below 2^256");
  return { lsLo: ls % LIMB, lsHi: ls / LIMB };
}

export function parseDecimal(value: string, what: string): bigint {
  if (!DECIMAL_RE.test(value)) throw new KanonRevocationError("invalidInput", `${what} is not a decimal integer`);
  return BigInt(value);
}

export function commitmentToEntropy(commitment: bigint): string {
  if (commitment <= 0n || commitment >= BN254_P) throw new KanonRevocationError("invalidCommitment", "commitment out of field");
  return ENTROPY_PREFIX + commitment.toString(16).padStart(64, "0");
}

/** The holder commitment from a credential request `entropy`, or null when it is not a valid Kanon entropy. */
export function commitmentFromEntropy(entropy: string | undefined | null): bigint | null {
  if (typeof entropy !== "string" || !ENTROPY_PATTERN.test(entropy)) return null;
  const c = BigInt("0x" + entropy.slice(ENTROPY_PREFIX.length));
  return c > 0n && c < BN254_P ? c : null;
}

/** KanonTypes.key(issuerOrgId, credDefId), the registry key and the LeafInserted topic. */
export function credDefKey(issuerOrgId: string, credDefId: string): string {
  return keccak256(AbiCoder.defaultAbiCoder().encode(["bytes16", "bytes16"], [issuerOrgId, credDefId]));
}

export function credDefFelt(issuerOrgId: string, credDefId: string): bigint {
  return BigInt(credDefKey(issuerOrgId, credDefId)) % BN254_P;
}

export interface AnonCredsPredicate {
  name: string;
  p_type: string;
  p_value: number | string;
}

export interface RevealedValue {
  name: string;
  encoded: string;
}

/** What the SNARK binds for one credential: reveal mask, masked values and predicate triples (REVOCATION.md section 4). */
export interface RevealStatement {
  revealMask: number[];
  maskNum: bigint;
  masked: bigint[];
  triples: PredicateTriple[];
}

export function revealStatement(
  slots: readonly string[],
  revealed: readonly RevealedValue[],
  predicates: readonly AnonCredsPredicate[],
): RevealStatement {
  const revealMask = new Array<number>(N_ATTR).fill(0);
  const masked = new Array<bigint>(N_ATTR).fill(0n);
  for (const r of revealed) {
    const slot = slotOf(slots, r.name);
    const felt = feltFromEncoded(r.encoded);
    if (revealMask[slot] === 1 && masked[slot] !== felt) {
      throw new KanonRevocationError("unbindable", `attribute ${r.name} is revealed with two different values`);
    }
    revealMask[slot] = 1;
    masked[slot] = felt;
  }
  const triples = sortPredicateTriples(
    predicates.map((p) => {
      const { op, thr } = mapPredicate(p.p_type, p.p_value);
      return { slot: slotOf(slots, p.name), op, thr };
    }),
  );
  return { revealMask, maskNum: maskNumOf(revealMask), masked, triples };
}
