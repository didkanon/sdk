import { CHUNK_BITS, CHUNK_SIZE, KanonRevocationError, TREE_DEPTH, UPPER_SIBLINGS } from "./constants";
import type { KanonPoseidon } from "./poseidon";

export interface RevocationChunk {
  chunkIndex: number;
  /** Raw leaves. A revoked slot keeps its leaf, 0 means nothing was inserted there. */
  leaves: bigint[];
  /** `issuedAt + revokedAt * 2^64` per slot, see `entryDates`. */
  times: bigint[];
  upperSiblings: bigint[];
  root: bigint;
  revEpoch: number;
  nextIndex: number;
}

export interface EntryDates {
  issuedAt: bigint;
  /** `LIVE` when the entry is not revoked. */
  revokedAt: bigint;
}

export interface RevocationEntry extends EntryDates {
  leaf: bigint;
}

export function entryDates(times: bigint): EntryDates {
  return { issuedAt: times & (2n ** 64n - 1n), revokedAt: times >> 64n };
}

export function zeroHashes(poseidon: KanonPoseidon): bigint[] {
  const zeros = [0n];
  for (let i = 1; i <= TREE_DEPTH; i++) zeros.push(poseidon.node(zeros[i - 1], zeros[i - 1]));
  return zeros;
}

export function chunkIndexOf(leafIndex: number): number {
  return leafIndex >>> CHUNK_BITS;
}

/** The 24 siblings of `leafIndex`: 8 rebuilt from the chunk's 256 entries, then the 16 the contract returns. */
export function pathFromChunk(poseidon: KanonPoseidon, leafIndex: number, chunk: RevocationChunk): bigint[] {
  if (chunkIndexOf(leafIndex) !== chunk.chunkIndex) {
    throw new KanonRevocationError("wrongChunk", `leaf ${leafIndex} is not in chunk ${chunk.chunkIndex}`);
  }
  if (chunk.leaves.length !== CHUNK_SIZE || chunk.times.length !== CHUNK_SIZE || chunk.upperSiblings.length !== UPPER_SIBLINGS) {
    throw new KanonRevocationError("invalidChunk", "chunk has the wrong shape");
  }
  let level = chunk.leaves.map((leaf, k) => poseidon.entry(leaf, chunk.times[k]));
  let i = leafIndex & (CHUNK_SIZE - 1);
  const path: bigint[] = [];
  for (let l = 0; l < CHUNK_BITS; l++) {
    path.push(level[i ^ 1]);
    level = Array.from({ length: level.length / 2 }, (_, k) => poseidon.node(level[2 * k], level[2 * k + 1]));
    i >>= 1;
  }
  return [...path, ...chunk.upperSiblings];
}

export function rootFromPath(poseidon: KanonPoseidon, leafIndex: number, entry: bigint, path: readonly bigint[]): bigint {
  if (path.length !== TREE_DEPTH) throw new KanonRevocationError("invalidPath", `path needs ${TREE_DEPTH} siblings`);
  return path.reduce((cur, sibling, l) => ((leafIndex >>> l) & 1 ? poseidon.node(sibling, cur) : poseidon.node(cur, sibling)), entry);
}

/** Path for `leafIndex` checked against the chunk's root, so a chunk that does not hash to its root never reaches the prover. */
export function verifiedPath(poseidon: KanonPoseidon, leafIndex: number, chunk: RevocationChunk): bigint[] {
  const path = pathFromChunk(poseidon, leafIndex, chunk);
  const slot = leafIndex & (CHUNK_SIZE - 1);
  if (rootFromPath(poseidon, leafIndex, poseidon.entry(chunk.leaves[slot], chunk.times[slot]), path) !== chunk.root) {
    throw new KanonRevocationError("pathMismatch", `chunk ${chunk.chunkIndex} does not hash to root ${chunk.root}`);
  }
  return path;
}
