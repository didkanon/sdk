import {
  ENTRY_TAG,
  HOLDER_TAG,
  KanonRevocationError,
  LEAF_TAG,
  N_ATTR,
  N_PRED,
  NODE_TAG,
  PTAG_TAG,
  REVEAL_TAG,
} from "./constants";

export type PoseidonHash = (inputs: readonly bigint[]) => bigint;

export interface PredicateTriple {
  slot: number;
  op: number;
  thr: bigint;
}

export interface KanonPoseidon {
  hash: PoseidonHash;
  node(left: bigint, right: bigint): bigint;
  /** The level 0 tree value of a slot, 0 when nothing was inserted there. */
  entry(leaf: bigint, times: bigint): bigint;
  holderCommit(lsLo: bigint, lsHi: bigint, blind: bigint): bigint;
  attrHash(attrs: readonly bigint[]): bigint;
  leaf(credDefFelt: bigint, attrs: readonly bigint[], holderCommit: bigint): bigint;
  revealDigest(maskNum: bigint, masked: readonly bigint[], triples: readonly PredicateTriple[]): bigint;
  presentationTag(lsLo: bigint, lsHi: bigint, nonce: bigint, tagSalt: bigint): bigint;
}

function requireLength(name: string, values: readonly unknown[], n: number): void {
  if (values.length !== n) throw new KanonRevocationError("invalidInput", `${name} needs ${n} entries, got ${values.length}`);
}

export function kanonPoseidonFrom(hash: PoseidonHash): KanonPoseidon {
  const attrHash = (attrs: readonly bigint[]): bigint => {
    requireLength("attrs", attrs, N_ATTR);
    return hash(attrs);
  };
  return {
    hash,
    node: (left, right) => hash([NODE_TAG, left, right]),
    entry: (leaf, times) => (leaf === 0n ? 0n : hash([ENTRY_TAG, leaf, times])),
    holderCommit: (lsLo, lsHi, blind) => hash([HOLDER_TAG, lsLo, lsHi, blind]),
    attrHash,
    leaf: (credDefFelt, attrs, holderCommit) => hash([LEAF_TAG, credDefFelt, attrHash(attrs), holderCommit]),
    revealDigest: (maskNum, masked, triples) => {
      requireLength("masked", masked, N_ATTR);
      requireLength("predicate triples", triples, N_PRED);
      const predHash = hash(triples.flatMap((t) => [BigInt(t.slot), BigInt(t.op), t.thr]));
      return hash([REVEAL_TAG, maskNum, hash(masked), predHash]);
    },
    presentationTag: (lsLo, lsHi, nonce, tagSalt) => hash([PTAG_TAG, lsLo, lsHi, nonce, tagSalt]),
  };
}

interface CircomlibPoseidon {
  (inputs: bigint[]): Uint8Array;
  F: { toObject(v: Uint8Array): bigint };
}

let shared: Promise<KanonPoseidon> | undefined;

/** circomlibjs 0.1.7 Poseidon, the hash the circuit and the on-chain PoseidonT4 use. */
export function loadKanonPoseidon(): Promise<KanonPoseidon> {
  shared ??= (async (): Promise<KanonPoseidon> => {
    const { buildPoseidon } = (await import("circomlibjs")) as unknown as { buildPoseidon: () => Promise<CircomlibPoseidon> };
    const poseidon = await buildPoseidon();
    return kanonPoseidonFrom((inputs) => poseidon.F.toObject(poseidon(inputs.map((v) => BigInt(v)))));
  })().catch((e: unknown) => {
    shared = undefined;
    throw e;
  });
  return shared;
}
