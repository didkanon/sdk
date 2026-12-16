import { KanonRevocationError, MAX_INSERT, MAX_REVOKE } from "./constants";
import { commitmentFromEntropy } from "./encoding";
import { credentialLeaf } from "./holder";
import type { KanonPoseidon } from "./poseidon";

export interface InsertLeavesResult {
  txHash: string;
  firstIndex: number;
  inserted: { index: number; leaf: bigint }[];
}

export interface RevokeIndicesResult {
  txHash: string;
  changed: number;
}

/** Issuer chain writes. `KanonV2Client` implements it. */
export interface KanonIssuerWriter {
  insertRevocationLeaves(credDefId: string, leaves: readonly bigint[]): Promise<InsertLeavesResult>;
  revokeRevocationIndices(credDefId: string, indices: readonly number[]): Promise<RevokeIndicesResult>;
}

export interface IssuerLeafInput {
  credDefId: string;
  attrNames: readonly string[];
  /** The issued credential's `values[*].encoded`. */
  encodedValues: Readonly<Record<string, string>>;
  /** `cred_request.entropy`. */
  entropy: string | undefined | null;
}

/** Null means the request had no Kanon commitment (a stock wallet): the credential is `unbound` and never gets a leaf. */
export function issuerLeaf(poseidon: KanonPoseidon, input: IssuerLeafInput): bigint | null {
  const commitment = commitmentFromEntropy(input.entropy);
  if (commitment === null) return null;
  return credentialLeaf(poseidon, { ...input, commitment });
}

interface Pending {
  leaf: bigint;
  done: Promise<number>;
  resolve: (index: number) => void;
  reject: (e: unknown) => void;
}

function duplicateIndex(e: unknown): { leaf: bigint; index: number } | null {
  const err = e as { contractError?: unknown; args?: unknown[] } | null;
  if (err?.contractError !== "DuplicateLeaf" || err.args === undefined) return null;
  return { leaf: BigInt(err.args[0] as bigint), index: Number(err.args[1] as bigint) };
}

/** Single writer insert queue and revoke chunking for one cred def (REVOCATION.md section 5 steps 4 and 5). */
export class KanonRevocationIssuer {
  private queue: Pending[] = [];
  private running: Promise<void> = Promise.resolve();
  private readonly maxBatch: number;

  constructor(
    private readonly writer: KanonIssuerWriter,
    readonly credDefId: string,
    options: { maxBatch?: number } = {},
  ) {
    this.maxBatch = options.maxBatch ?? MAX_INSERT;
    if (this.maxBatch < 1 || this.maxBatch > MAX_INSERT) {
      throw new KanonRevocationError("invalidInput", `maxBatch must be 1..${MAX_INSERT}`);
    }
  }

  get pending(): number {
    return this.queue.length;
  }

  /** Resolves with the leaf index once a flush lands it, or with the existing index when it is already on chain. */
  enqueue(leaf: bigint): Promise<number> {
    const queued = this.queue.find((p) => p.leaf === leaf);
    if (queued !== undefined) return queued.done;
    let resolve!: (index: number) => void;
    let reject!: (e: unknown) => void;
    const done = new Promise<number>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    this.queue.push({ leaf, done, resolve, reject });
    return done;
  }

  /** Sends every queued leaf in batches of at most maxBatch. Calls run one after another. */
  flush(): Promise<void> {
    const run = this.running.then(() => this.drain());
    this.running = run.catch(() => undefined);
    return run;
  }

  private async drain(): Promise<void> {
    while (this.queue.length > 0) {
      const batch = this.queue.splice(0, this.maxBatch);
      try {
        const result = await this.writer.insertRevocationLeaves(
          this.credDefId,
          batch.map((p) => p.leaf),
        );
        const byLeaf = new Map(result.inserted.map((x) => [x.leaf, x.index]));
        for (const p of batch) {
          const index = byLeaf.get(p.leaf);
          if (index === undefined) p.reject(new KanonRevocationError("missingEvent", `no LeafInserted for leaf ${p.leaf}`));
          else p.resolve(index);
        }
      } catch (e) {
        const dup = duplicateIndex(e);
        const hit = dup === null ? undefined : batch.find((p) => p.leaf === dup.leaf);
        if (dup === null || hit === undefined) {
          for (const p of batch) p.reject(e);
          throw e;
        }
        hit.resolve(dup.index);
        this.queue.unshift(...batch.filter((p) => p !== hit));
      }
    }
  }

  /** Revokes in chunks of MAX_REVOKE. Safe to retry, the contract skips revoked indices and keeps their first date. */
  async revoke(indices: readonly number[]): Promise<RevokeIndicesResult[]> {
    const unique = [...new Set(indices)];
    const out: RevokeIndicesResult[] = [];
    for (let i = 0; i < unique.length; i += MAX_REVOKE) {
      out.push(await this.writer.revokeRevocationIndices(this.credDefId, unique.slice(i, i + MAX_REVOKE)));
    }
    return out;
  }
}
