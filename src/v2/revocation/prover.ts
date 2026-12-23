import { keccak256, sha256, toUtf8Bytes } from "ethers";

import { KANON_PINNED_CIRCUITS } from "./circuits";
import { KanonRevocationError, N_ATTR, N_PRED, TREE_DEPTH } from "./constants";

export interface KanonCircuitInput {
  root: bigint;
  credDefFelt: bigint;
  nonce: bigint;
  revealDigest: bigint;
  presentationTag: bigint;
  tagSalt: bigint;
  /** `NOW`, or the unix seconds of a dated request. */
  asOf: bigint;
  lsLo: bigint;
  lsHi: bigint;
  blind: bigint;
  issuedAt: bigint;
  revokedAt: bigint;
  attrs: bigint[];
  revealMask: number[];
  predIndex: number[];
  predOp: number[];
  predThr: bigint[];
  leafIndex: number;
  pathElements: bigint[];
}

export interface KanonProof {
  /** [a0, a1, b00, b01, b10, b11, c0, c1] in Solidity calldata order (b coordinates swapped). */
  proof: string[];
  publicSignals: string[];
}

export interface KanonProver {
  prove(input: KanonCircuitInput): Promise<KanonProof>;
}

export type KanonArtifact = "wasm" | "zkey";
export type KanonArtifactLoader = (artifact: KanonArtifact) => Promise<Uint8Array>;

/**
 * A circuit whose artifact hashes and vkey ship with this package (`circuits.ts`), so the artifact host cannot
 * choose them. REVOCATION.md section 4, trusted setup.
 */
export interface KanonPinnedCircuit {
  circuitId: number;
  dev: boolean;
  vkeyHash: string;
  zkeySha256: string;
  wasmSha256: string;
  files: Record<KanonArtifact, string>;
  /** The exact `vkey.json` text. keccak256 of its UTF-8 bytes is the verifier's `VKEY_HASH`. */
  vkey: string;
}

export interface SnarkjsProverOptions {
  load: KanonArtifactLoader;
  circuit: KanonPinnedCircuit;
}

export function publicSignalsOf(input: KanonCircuitInput): string[] {
  return [input.root, input.credDefFelt, input.nonce, input.revealDigest, input.presentationTag, input.tagSalt, input.asOf].map(String);
}

export function toSolidityProof(proof: SnarkjsProof): string[] {
  const [a, b, c] = [proof.pi_a, proof.pi_b, proof.pi_c];
  return [a[0], a[1], b[0][1], b[0][0], b[1][1], b[1][0], c[0], c[1]].map(String);
}

function witnessInput(input: KanonCircuitInput): Record<string, unknown> {
  if (input.attrs.length !== N_ATTR || input.revealMask.length !== N_ATTR) throw new KanonRevocationError("invalidInput", "attrs and revealMask need 16 entries");
  if (input.predIndex.length !== N_PRED || input.predOp.length !== N_PRED || input.predThr.length !== N_PRED) {
    throw new KanonRevocationError("invalidInput", "predicate inputs need 2 entries");
  }
  if (input.pathElements.length !== TREE_DEPTH) throw new KanonRevocationError("invalidInput", "pathElements needs 24 entries");
  const s = (v: bigint | number): string => String(v);
  return {
    root: s(input.root),
    credDefFelt: s(input.credDefFelt),
    nonce: s(input.nonce),
    revealDigest: s(input.revealDigest),
    presentationTag: s(input.presentationTag),
    tagSalt: s(input.tagSalt),
    asOf: s(input.asOf),
    lsLo: s(input.lsLo),
    lsHi: s(input.lsHi),
    blind: s(input.blind),
    issuedAt: s(input.issuedAt),
    revokedAt: s(input.revokedAt),
    attrs: input.attrs.map(s),
    revealMask: input.revealMask.map(s),
    predIndex: input.predIndex.map(s),
    predOp: input.predOp.map(s),
    predThr: input.predThr.map(s),
    leafIndex: s(input.leafIndex),
    pathElements: input.pathElements.map(s),
  };
}

interface SnarkjsProof {
  pi_a: string[];
  pi_b: string[][];
  pi_c: string[];
}

interface SnarkjsGroth16 {
  fullProve(input: Record<string, unknown>, wasm: Uint8Array, zkey: Uint8Array): Promise<{ proof: SnarkjsProof; publicSignals: string[] }>;
  verify(vkey: unknown, publicSignals: string[], proof: SnarkjsProof): Promise<boolean>;
}

function hexNoPrefix(digest: string): string {
  return digest.slice(2).toLowerCase();
}

function assertVkeyHash(circuit: KanonPinnedCircuit): void {
  if (keccak256(toUtf8Bytes(circuit.vkey)).toLowerCase() !== circuit.vkeyHash.toLowerCase()) {
    throw new KanonRevocationError("artifactMismatch", `the circuit vkey does not hash to ${circuit.vkeyHash}`);
  }
}

/**
 * Node prover. Artifacts are loaded once, checked against the pinned sha256 values, then kept in memory. Every proof
 * is checked against the pinned vkey before it leaves the wallet, because a hostile zkey can leak private inputs
 * through a proof that does not verify.
 */
export class SnarkjsKanonProver implements KanonProver {
  private artifacts?: Promise<{ wasm: Uint8Array; zkey: Uint8Array }>;
  private readonly vkey: unknown;

  constructor(private readonly options: SnarkjsProverOptions) {
    assertVkeyHash(options.circuit);
    this.vkey = JSON.parse(options.circuit.vkey);
  }

  get circuit(): KanonPinnedCircuit {
    return this.options.circuit;
  }

  private loadArtifacts(): Promise<{ wasm: Uint8Array; zkey: Uint8Array }> {
    this.artifacts ??= (async (): Promise<{ wasm: Uint8Array; zkey: Uint8Array }> => {
      const [wasm, zkey] = await Promise.all([this.options.load("wasm"), this.options.load("zkey")]);
      if (hexNoPrefix(sha256(wasm)) !== this.options.circuit.wasmSha256.toLowerCase()) {
        throw new KanonRevocationError("artifactMismatch", "wasm sha256 does not match the pinned circuit");
      }
      if (hexNoPrefix(sha256(zkey)) !== this.options.circuit.zkeySha256.toLowerCase()) {
        throw new KanonRevocationError("artifactMismatch", "zkey sha256 does not match the pinned circuit");
      }
      return { wasm, zkey };
    })().catch((e: unknown) => {
      this.artifacts = undefined;
      throw e;
    });
    return this.artifacts;
  }

  async prove(input: KanonCircuitInput): Promise<KanonProof> {
    const { wasm, zkey } = await this.loadArtifacts();
    const { groth16 } = (await import("snarkjs")) as unknown as { groth16: SnarkjsGroth16 };
    let out: { proof: SnarkjsProof; publicSignals: string[] };
    try {
      out = await groth16.fullProve(witnessInput(input), wasm, zkey);
    } catch (e) {
      throw new KanonRevocationError("witnessFailed", `the credential cannot satisfy the circuit: ${e instanceof Error ? e.message : String(e)}`);
    }
    const expected = publicSignalsOf(input);
    if (out.publicSignals.length !== expected.length || out.publicSignals.some((v, i) => v !== expected[i])) {
      throw new KanonRevocationError("publicSignalMismatch", "prover public signals differ from the inputs");
    }
    if (!(await groth16.verify(this.vkey, out.publicSignals, out.proof))) {
      throw new KanonRevocationError("proofInvalid", "the proof does not verify against the pinned vkey, so it is not sent");
    }
    return { proof: toSolidityProof(out.proof), publicSignals: out.publicSignals };
  }
}

/** The pinned circuit for an on-chain `VKEY_HASH`. Throws when this package pins no circuit with that hash. */
export function pinnedCircuit(onChainVkeyHash: string, pinned: readonly KanonPinnedCircuit[] = KANON_PINNED_CIRCUITS): KanonPinnedCircuit {
  const circuit = pinned.find((c) => c.vkeyHash.toLowerCase() === onChainVkeyHash.toLowerCase());
  if (circuit === undefined) throw new KanonRevocationError("artifactMismatch", `no pinned circuit has the on-chain vkeyHash ${onChainVkeyHash}`);
  assertVkeyHash(circuit);
  return circuit;
}

/** A circuit is trusted only when it is the pinned one for the tree's on-chain `VKEY_HASH`, hash for hash. */
export function assertCircuitMatchesVerifier(
  circuit: KanonPinnedCircuit,
  onChainVkeyHash: string,
  pinned: readonly KanonPinnedCircuit[] = KANON_PINNED_CIRCUITS,
): void {
  const want = pinnedCircuit(onChainVkeyHash, pinned);
  const same =
    circuit.vkeyHash.toLowerCase() === want.vkeyHash.toLowerCase() &&
    circuit.zkeySha256.toLowerCase() === want.zkeySha256.toLowerCase() &&
    circuit.wasmSha256.toLowerCase() === want.wasmSha256.toLowerCase() &&
    circuit.vkey === want.vkey;
  if (!same) throw new KanonRevocationError("artifactMismatch", `the circuit is not the pinned one for the on-chain vkeyHash ${onChainVkeyHash}`);
}

/** Node only. */
export function nodeFileLoader(paths: Record<KanonArtifact, string>): KanonArtifactLoader {
  return async (artifact) => {
    const { readFile } = await import("node:fs/promises");
    return new Uint8Array(await readFile(paths[artifact]));
  };
}

/** snarkjs keeps a bn128 worker pool on globalThis. Call this before a Node process should exit. */
export async function terminateSnarkjs(): Promise<void> {
  const g = globalThis as { curve_bn128?: { terminate(): Promise<void> } | null };
  const curve = g.curve_bn128;
  if (curve !== undefined && curve !== null) {
    g.curve_bn128 = null;
    await curve.terminate();
  }
}
