/// <reference path="./circomlibjs.d.ts" />
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { buildPoseidon } from "circomlibjs";
import { AbiCoder, keccak256 } from "ethers";
import { beforeAll, describe, expect, it } from "vitest";

import vectors from "../vectors/revocation-v2.json";

const SDK_ROOT = fileURLToPath(new URL("../../", import.meta.url));
const VECTOR_FILE = fileURLToPath(new URL("../vectors/revocation-v2.json", import.meta.url));
const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const SPEC_ZERO_ROOT = "4246502362692190979724870399051092888131299617337206362676313193849720805667";

let hash: (inputs: (bigint | number | string)[]) => bigint;

beforeAll(async (): Promise<void> => {
  const poseidon = await buildPoseidon();
  hash = (inputs): bigint => poseidon.F.toObject(poseidon(inputs.map((v) => BigInt(v))));
});

function pathFromChunk(index: number, { leaves, times, upperSiblings }: typeof vectors.tree.final.chunk0): bigint[] {
  let level: bigint[] = leaves.map((leaf, k) => (leaf === "0" ? 0n : hash([6, leaf, times[k]])));
  let i = index & 255;
  const path: bigint[] = [];
  for (let l = 0; l < 8; l++) {
    path.push(level[i ^ 1]);
    level = Array.from({ length: level.length / 2 }, (_, k) => hash([2, level[2 * k], level[2 * k + 1]]));
    i >>= 1;
  }
  return [...path, ...upperSiblings.map(BigInt)];
}

function foldPath(index: number, leaf: bigint, path: bigint[]): bigint {
  return path.reduce((cur, sibling, l) => ((index >> l) & 1 ? hash([2, sibling, cur]) : hash([2, cur, sibling])), leaf);
}

describe("revocation-v2 vectors", () => {
  it("match the generator output byte for byte", () => {
    const generated = execFileSync(process.execPath, ["scripts/gen-revocation-vectors.mjs", "--stdout"], {
      cwd: SDK_ROOT,
      encoding: "utf8",
    });
    expect(generated).toBe(readFileSync(VECTOR_FILE, "utf8"));
  });

  it("pin p, the zero hashes and the spec zeroRoot", () => {
    expect(vectors.constants.p).toBe(P.toString());
    expect(vectors.zeroRoot).toBe(SPEC_ZERO_ROOT);
    expect(vectors.zeros[0]).toBe("0");
    for (let i = 1; i <= 24; i++) expect(vectors.zeros[i]).toBe(hash([2, vectors.zeros[i - 1], vectors.zeros[i - 1]]).toString());
    expect(vectors.poseidonT4.hash).toBe(vectors.zeros[1]);
  });

  it("derive credDefFelt from KanonTypes.key", () => {
    expect(vectors.credDefFeltCases.map((c) => c.keyAtOrAboveP)).toEqual([false, true]);
    for (const c of vectors.credDefFeltCases) {
      const key = keccak256(AbiCoder.defaultAbiCoder().encode(["bytes16", "bytes16"], [c.issuerOrgId, c.credDefId]));
      expect(key).toBe(c.credDefKey);
      expect((BigInt(key) % P).toString()).toBe(c.credDefFelt);
    }
  });

  it("bind each holder commitment, entropy and leaf", () => {
    const credDefFelt = BigInt(vectors.credDefFelt.credDefFelt);
    for (const h of vectors.holders) {
      expect(BigInt(h.lsLo) + (BigInt(h.lsHi) << 128n)).toBe(BigInt(h.linkSecret));
      const commit = hash([3, h.lsLo, h.lsHi, h.blind]);
      expect(commit.toString()).toBe(h.holderCommit);
      expect(h.entropy).toMatch(new RegExp(vectors.constants.entropyPattern));
      expect(BigInt("0x" + h.entropy.slice("kanon:hc1:".length))).toBe(commit);
      expect(hash([1, credDefFelt, hash(h.attrs), commit]).toString()).toBe(h.leaf);
    }
  });

  it("hash every entry from its leaf and dates", () => {
    for (const e of [...vectors.entryHashes, ...vectors.tree.final.livePaths, ...vectors.tree.final.revokedPaths]) {
      expect((BigInt(e.issuedAt) + (BigInt(e.revokedAt) << 64n)).toString()).toBe(e.times);
      expect(hash([6, e.leaf, e.times]).toString()).toBe(e.entry);
    }
  });

  it("rebuild every live and revoked path and the final root from chunk 0", () => {
    const { final } = vectors.tree;
    for (const p of [...final.livePaths, ...final.revokedPaths]) {
      expect(final.chunk0.leaves[p.index]).toBe(p.leaf);
      const path = pathFromChunk(p.index, final.chunk0);
      expect(path.map(String)).toEqual(p.pathElements);
      expect(foldPath(p.index, BigInt(p.entry), path).toString()).toBe(final.root);
    }
    expect(final.revokedPaths.map((p) => p.index)).toEqual([1, 4]);
  });

  it("never recur a root, and keep the first revoke date of a slot revoked twice", () => {
    const { steps, final } = vectors.tree;
    expect(new Set(steps.map((s) => s.root)).size).toBe(steps.length);
    expect(steps[6].changed).toBe(1);
    expect(final.revokedPaths[1].revokedAt).toBe(steps[5].time.toString());
  });

  it("compute revealDigest and presentationTag from the presentation inputs", () => {
    for (const pr of [vectors.presentation, vectors.datedPresentation]) {
      const h = vectors.holders[pr.holderIndex];
      const masked = h.attrs.map((a, i) => (pr.revealMask[i] ? a : "0"));
      expect(masked).toEqual(pr.masked);
      const digest = hash([5, pr.maskNum, hash(masked), hash(pr.predicateTriples.flat())]);
      expect(digest.toString()).toBe(pr.revealDigest);
      expect(hash([4, h.lsLo, h.lsHi, pr.nonce, pr.tagSalt]).toString()).toBe(pr.presentationTag);
      expect(pr.publicSignals).toEqual([
        vectors.tree.final.root,
        vectors.credDefFelt.credDefFelt,
        pr.nonce,
        pr.revealDigest,
        pr.presentationTag,
        pr.tagSalt,
        pr.asOf,
      ]);
      expect(JSON.parse(Buffer.from(pr.wire.encoded, "base64url").toString("utf8"))).toEqual(pr.wire.object);
    }
  });
});
