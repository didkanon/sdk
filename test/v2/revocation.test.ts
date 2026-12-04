import { existsSync, readFileSync } from "node:fs";

import { sha256 } from "ethers";
import { fileURLToPath } from "node:url";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  BN254_P,
  type BlockHead,
  type InsertLeavesResult,
  KANON_PINNED_CIRCUITS,
  type KanonPinnedCircuit,
  type KanonIssuerWriter,
  type KanonHolderReader,
  type KanonPoseidon,
  type KanonVerifierReader,
  KanonRevocationError,
  KanonRevocationIssuer,
  KanonV2Error,
  type LeafInsertedLog,
  type NonRevocationProofInput,
  type ReadAt,
  type RevocationChunk,
  SnarkjsKanonProver,
  assertCircuitMatchesVerifier,
  type Ver002Options,
  type VerifyResultName,
  attributeFelts,
  attributeSlots,
  commitmentFromEntropy,
  createHolderCommitment,
  createNonRevocationPresentation,
  credDefFelt,
  credDefFeltOf,
  decodeNonRevocationWire,
  encodeNonRevocationWire,
  feltFromEncoded,
  findLeafIndex,
  issuerLeaf,
  loadKanonPoseidon,
  mapPredicate,
  nodeFileLoader,
  normalizeAttrName,
  pathFromChunk,
  pinnedCircuit,
  revealStatement,
  rootFromPath,
  subProofStatement,
  syncCredential,
  terminateSnarkjs,
  verifiedPath,
  verifyNonRevocationPresentation,
  zeroHashes,
} from "../../src/v2";
import vectors from "../vectors/revocation-v2.json";

const BUILD_DIR = fileURLToPath(new URL("../../../contracts/build/circom/v2/", import.meta.url));
const MANIFEST_FILE = `${BUILD_DIR}manifest.json`;
const HAVE_ARTIFACTS = existsSync(MANIFEST_FILE) && existsSync(`${BUILD_DIR}kanon_nonrev_v2_DEV.zkey`);

const CRED_DEF_ID = vectors.ids.credDefId;
const ATTR_NAMES = vectors.slots.attrNames;

let poseidon: KanonPoseidon;

beforeAll(async () => {
  poseidon = await loadKanonPoseidon();
});

function encodedOf(holder: (typeof vectors.holders)[number]): Record<string, string> {
  return Object.fromEntries(Object.entries(holder.values).map(([k, v]) => [k, v.encoded]));
}

function chunkFrom(c: { leaves: string[]; upperSiblings: string[] }, root: string, revEpoch: number, nextIndex: number): RevocationChunk {
  const leaves = Array.from({ length: 256 }, (_, i) => BigInt(c.leaves[i] ?? "0"));
  return { chunkIndex: 0, leaves, upperSiblings: c.upperSiblings.map(BigInt), root: BigInt(root), revEpoch, nextIndex };
}

const finalChunk = (): RevocationChunk =>
  chunkFrom(vectors.tree.final.chunk0, vectors.tree.final.root, vectors.tree.final.revEpoch, vectors.tree.final.nextIndex);

function presentationFor(kanonNonrev: string | undefined): {
  proofRequest: typeof vectors.presentation.proofRequest;
  presentation: Parameters<typeof verifyNonRevocationPresentation>[3];
} {
  const pr = vectors.presentation;
  return {
    proofRequest: structuredClone(pr.proofRequest),
    presentation: {
      requested_proof: {
        ...structuredClone(pr.requestedProof),
        ...(kanonNonrev === undefined ? {} : { self_attested_attrs: { kanon_nonrev: kanonNonrev } }),
      },
      identifiers: [{ schema_id: vectors.ids.schemaId, cred_def_id: CRED_DEF_ID }],
    },
  };
}

class MockVerifierReader implements KanonVerifierReader {
  calls: NonRevocationProofInput[] = [];
  revRegId: string | null = vectors.ids.revRegDefId;
  head: BlockHead = { number: 100, timestamp: 1_000 };
  result: VerifyResultName | undefined;
  failHead = false;

  async getRevocationOf(): Promise<{ status: "APPROVED"; revRegId: string | null }> {
    return { status: "APPROVED", revRegId: this.revRegId };
  }

  async getCredDefAttrNames(): Promise<string[]> {
    return [...ATTR_NAMES];
  }

  async getLatestBlock(): Promise<BlockHead> {
    if (this.failHead) throw new KanonV2Error("rpcUnavailable", "down");
    return this.head;
  }

  /** Stands in for the circuit: OK only for exactly the vector statement. */
  async verifyNonRevocation(_credDefId: string, p: NonRevocationProofInput, at?: ReadAt): Promise<VerifyResultName> {
    this.calls.push(p);
    expect(at).toBe(this.head);
    if (this.result !== undefined) return this.result;
    const pr = vectors.presentation;
    const ok =
      p.root.toString() === vectors.tree.final.root &&
      p.nonce.toString() === pr.nonce &&
      p.revealDigest.toString() === pr.revealDigest &&
      p.presentationTag.toString() === pr.presentationTag &&
      p.tagSalt.toString() === pr.tagSalt;
    return ok ? "OK" : "PROOF_INVALID";
  }
}

const NOW = (): number => 1_010;

describe("KNR-2 encoding against the vectors", () => {
  it("rebuilds the zero hashes and pins p", () => {
    expect(BN254_P.toString()).toBe(vectors.constants.p);
    expect(zeroHashes(poseidon).map(String)).toEqual(vectors.zeros);
    expect(poseidon.node(0n, 0n).toString()).toBe(vectors.poseidonT4.hash);
  });

  it("derives credDefFelt from KanonTypes.key, including the mod p case", () => {
    for (const c of vectors.credDefFeltCases) {
      expect(credDefFelt(c.issuerOrgId, c.credDefId).toString()).toBe(c.credDefFelt);
    }
    expect(credDefFeltOf(CRED_DEF_ID).toString()).toBe(vectors.credDefFelt.credDefFelt);
    expect(() => credDefFeltOf(vectors.ids.revRegDefId)).toThrow(KanonRevocationError);
  });

  it("normalizes and sorts slots", () => {
    for (const c of vectors.slots.normalizationCases) expect(normalizeAttrName(c.input)).toBe(c.normalized);
    expect(attributeSlots(ATTR_NAMES)).toEqual(vectors.slots.sorted);
    expect(() => attributeSlots(Array.from({ length: 17 }, (_, i) => `a${i}`))).toThrow(/16/);
    expect(() => attributeSlots(["Name", "name"])).toThrow(KanonRevocationError);
  });

  it("crypto-4: sorts slots by code point and strips only ASCII space, tab, LF and CR", () => {
    for (const c of vectors.slots.orderCases) expect(attributeSlots(c.attrNames)).toEqual(c.sorted);
    expect(attributeSlots(["\uff21x", "\u{1F600}"])).toEqual(["\uff41x", "\u{1F600}"]);
    expect(normalizeAttrName("a\ufeffb")).toBe("a\ufeffb");
  });

  it("maps encoded values to felts", () => {
    for (const c of vectors.felt) expect(feltFromEncoded(c.encoded).toString()).toBe(c.felt);
    expect(() => feltFromEncoded("12a")).toThrow(KanonRevocationError);
  });

  it("crypto-3: refuses non-canonical decimals and values that collide with the i32 range", () => {
    expect(vectors.feltInvalid).toEqual(expect.arrayContaining(["007", "00", "-0", "+7", "2147483648"]));
    for (const e of vectors.feltInvalid) expect(() => feltFromEncoded(e), e).toThrow(KanonRevocationError);
  });

  it("maps all four predicate operators and refuses unbindable thresholds", () => {
    for (const c of vectors.predicates) {
      if (c.bindable) {
        expect(mapPredicate(c.pType, c.pValue)).toEqual({ op: c.op, thr: BigInt(c.thr as string) });
      } else {
        expect(() => mapPredicate(c.pType, c.pValue)).toThrow(expect.objectContaining({ code: "unbindable" }));
      }
    }
    expect(() => mapPredicate("!=", 1)).toThrow(expect.objectContaining({ code: "unbindable" }));
    expect(() => mapPredicate(">=", 1.5)).toThrow(expect.objectContaining({ code: "unbindable" }));
  });

  it("builds the holder commitment, entropy and the issuer leaf", () => {
    for (const h of vectors.holders) {
      const secret = createHolderCommitment(poseidon, h.linkSecret, BigInt(h.blind));
      expect([secret.lsLo, secret.lsHi].map(String)).toEqual([h.lsLo, h.lsHi]);
      expect(secret.commitment.toString()).toBe(h.holderCommit);
      expect(secret.entropy).toBe(h.entropy);
      expect(commitmentFromEntropy(h.entropy)).toBe(secret.commitment);
      expect(attributeFelts(attributeSlots(ATTR_NAMES), encodedOf(h)).map(String)).toEqual(h.attrs);
      const leaf = issuerLeaf(poseidon, { credDefId: CRED_DEF_ID, attrNames: ATTR_NAMES, encodedValues: encodedOf(h), entropy: h.entropy });
      expect(leaf?.toString()).toBe(h.leaf);
    }
  });

  it("treats a stock wallet entropy as unbound and rejects malformed commitments", () => {
    const h = vectors.holders[0];
    const base = { credDefId: CRED_DEF_ID, attrNames: ATTR_NAMES, encodedValues: encodedOf(h) };
    expect(issuerLeaf(poseidon, { ...base, entropy: "1234567890" })).toBeNull();
    expect(issuerLeaf(poseidon, { ...base, entropy: undefined })).toBeNull();
    expect(commitmentFromEntropy(h.entropy.toUpperCase())).toBeNull();
    expect(commitmentFromEntropy(`kanon:hc1:${"0".repeat(64)}`)).toBeNull();
    expect(commitmentFromEntropy(`kanon:hc1:${BN254_P.toString(16).padStart(64, "0")}`)).toBeNull();
    const missing = { ...encodedOf(h) };
    delete (missing as Record<string, string>).gpa;
    expect(() => issuerLeaf(poseidon, { ...base, encodedValues: missing, entropy: h.entropy })).toThrow(/gpa/);
  });

  it("rebuilds every live path from chunk 0 and rejects a chunk that does not hash to its root", () => {
    const chunk = finalChunk();
    for (const p of vectors.tree.final.livePaths) {
      const path = pathFromChunk(poseidon, p.index, chunk);
      expect(path.map(String)).toEqual(p.pathElements);
      expect(rootFromPath(poseidon, p.index, BigInt(p.leaf), path).toString()).toBe(vectors.tree.final.root);
      expect(verifiedPath(poseidon, p.index, chunk).map(String)).toEqual(p.pathElements);
    }
    const tampered = { ...chunk, leaves: [...chunk.leaves] };
    tampered.leaves[1] = 7n;
    expect(() => verifiedPath(poseidon, 0, tampered)).toThrow(expect.objectContaining({ code: "pathMismatch" }));
    expect(() => pathFromChunk(poseidon, 256, chunk)).toThrow(expect.objectContaining({ code: "wrongChunk" }));
  });

  it("matches the root after every scripted step, including the recurring root", () => {
    for (const st of vectors.tree.steps) {
      const chunk = chunkFrom(st.chunk0, st.root, st.revEpoch, st.nextIndex);
      expect(rootFromPath(poseidon, 0, chunk.leaves[0], pathFromChunk(poseidon, 0, chunk)).toString()).toBe(st.root);
    }
  });

  it("computes the statement, revealDigest and presentationTag from the CL presentation", () => {
    const pr = vectors.presentation;
    const st = subProofStatement(pr.proofRequest, pr.requestedProof, 0);
    expect(st.referents).toEqual(pr.wire.object.entries[0].referents);
    const s = revealStatement(attributeSlots(ATTR_NAMES), st.revealed, st.predicates);
    expect(s.revealMask).toEqual(pr.revealMask);
    expect(s.maskNum.toString()).toBe(pr.maskNum);
    expect(s.masked.map(String)).toEqual(pr.masked);
    expect(s.triples.map((t) => [t.slot, t.op, t.thr.toString()])).toEqual(pr.predicateTriples);
    expect(poseidon.revealDigest(s.maskNum, s.masked, s.triples).toString()).toBe(pr.revealDigest);
    const h = vectors.holders[pr.holderIndex];
    expect(poseidon.presentationTag(BigInt(h.lsLo), BigInt(h.lsHi), BigInt(pr.nonce), BigInt(pr.tagSalt)).toString()).toBe(
      pr.presentationTag,
    );
  });

  it("refuses more than 2 predicates, an unknown attribute and two values for one slot", () => {
    const slots = attributeSlots(ATTR_NAMES);
    const p = { name: "gpa", p_type: ">=", p_value: 1 };
    expect(() => revealStatement(slots, [], [p, p, p])).toThrow(expect.objectContaining({ code: "unbindable" }));
    expect(() => revealStatement(slots, [{ name: "nickname", encoded: "1" }], [])).toThrow(
      expect.objectContaining({ code: "unknownAttribute" }),
    );
    expect(() => revealStatement(slots, [{ name: "gpa", encoded: "1" }, { name: "GPA", encoded: "2" }], [])).toThrow(
      expect.objectContaining({ code: "unbindable" }),
    );
  });
});

describe("KNR-2 wire", () => {
  it("encodes the vector wire byte for byte and round trips", () => {
    const w = vectors.presentation.wire;
    expect(encodeNonRevocationWire(w.object as Parameters<typeof encodeNonRevocationWire>[0])).toBe(w.encoded);
    expect(decodeNonRevocationWire(w.encoded)).toEqual(w.object);
  });

  it("rejects malformed values", () => {
    const enc = (o: unknown): string => Buffer.from(JSON.stringify(o)).toString("base64url");
    const good = vectors.presentation.wire.object;
    const bad: unknown[] = [
      { ...good, v: 2 },
      { ...good, entries: [] },
      { ...good, tagSalt: 5 },
      { ...good, tagSalt: "01" },
      { ...good, entries: [{ ...good.entries[0], proof: ["1"] }] },
      { ...good, entries: [{ ...good.entries[0], revealDigest: "1" }] },
      { ...good, entries: [{ ...good.entries[0], root: "-1" }] },
      [good],
    ];
    for (const b of bad) expect(() => decodeNonRevocationWire(enc(b))).toThrow(expect.objectContaining({ code: "malformedWire" }));
    expect(() => decodeNonRevocationWire("not base64!")).toThrow(expect.objectContaining({ code: "malformedWire" }));
    expect(() => decodeNonRevocationWire(Buffer.from("{").toString("base64url"))).toThrow(
      expect.objectContaining({ code: "malformedWire" }),
    );
  });
});

describe("VER-002 reason mapping", () => {
  const wire = vectors.presentation.wire;

  it("accepts the vector presentation and passes the verifier's own digest at the head block", async () => {
    const reader = new MockVerifierReader();
    const { proofRequest, presentation } = presentationFor(wire.encoded);
    expect(await verifyNonRevocationPresentation(reader, poseidon, proofRequest, presentation, { nowSeconds: NOW })).toEqual({
      ok: true,
      checked: [CRED_DEF_ID],
    });
    expect(reader.calls[0].revealDigest.toString()).toBe(vectors.presentation.revealDigest);
    expect(reader.calls[0].proof).toEqual(wire.object.entries[0].proof);
  });

  it("skips non revocable and non Kanon cred defs", async () => {
    const reader = new MockVerifierReader();
    reader.revRegId = null;
    const { proofRequest, presentation } = presentationFor(undefined);
    expect(await verifyNonRevocationPresentation(reader, poseidon, proofRequest, presentation, { nowSeconds: NOW })).toEqual({
      ok: true,
      checked: [],
    });
    const other = presentationFor(undefined);
    other.presentation.identifiers = [{ schema_id: "s", cred_def_id: "did:indy:sovrin:abc/anoncreds/v0/CLAIM_DEF/1/t" }];
    expect((await verifyNonRevocationPresentation(new MockVerifierReader(), poseidon, other.proofRequest, other.presentation)).ok).toBe(true);
  });

  async function reasonOf(
    mutate: (x: ReturnType<typeof presentationFor>, reader: MockVerifierReader) => void,
    kanonNonrev: string | null = wire.encoded,
  ): Promise<string> {
    const reader = new MockVerifierReader();
    const x = presentationFor(kanonNonrev ?? undefined);
    mutate(x, reader);
    const r = await verifyNonRevocationPresentation(reader, poseidon, x.proofRequest, x.presentation, { nowSeconds: NOW, staleRetryMs: 0 });
    return r.ok ? "ok" : r.reason;
  }

  it("opt-in check: a request without the referent, a presentation without the value or the entry is kanon_rev_missing", async () => {
    expect(
      await reasonOf((x) => {
        delete (x.proofRequest.requested_attributes as Record<string, unknown>).kanon_nonrev;
      }),
    ).toBe("kanon_rev_missing");
    expect(await reasonOf(() => undefined, null)).toBe("kanon_rev_missing");
    expect(
      await reasonOf((x) => {
        (x.proofRequest.requested_attributes.kanon_nonrev as Record<string, unknown>).restrictions = [{ cred_def_id: "x" }];
      }),
    ).toBe("kanon_rev_missing");
    const noEntry = encodeNonRevocationWire({ ...wire.object, v: 1, entries: [{ ...wire.object.entries[0], referents: ["attr1_referent"] }] });
    expect(await reasonOf(() => undefined, noEntry)).toBe("kanon_rev_missing");
    const twice = encodeNonRevocationWire({ ...wire.object, v: 1, entries: [wire.object.entries[0], wire.object.entries[0]] });
    expect(await reasonOf(() => undefined, twice)).toBe("kanon_rev_missing");
    const otherCredDef = encodeNonRevocationWire({ ...wire.object, v: 1, entries: [{ ...wire.object.entries[0], credDefId: vectors.ids.credDefId.replace("62c1", "72c1") }] });
    expect(await reasonOf(() => undefined, otherCredDef)).toBe("kanon_rev_missing");
    expect(await reasonOf(() => undefined, "garbage")).toBe("kanon_rev_missing");
  });

  it("a second sub-proof with no entry is kanon_rev_missing", async () => {
    expect(
      await reasonOf((x) => {
        x.presentation.identifiers.push({ schema_id: vectors.ids.schemaId, cred_def_id: CRED_DEF_ID });
        x.presentation.requested_proof.predicates!.pred2_referent.sub_proof_index = 1;
      }),
    ).toBe("kanon_rev_missing");
  });

  it("unbindable statements are kanon_rev_unbindable", async () => {
    expect(
      await reasonOf((x) => {
        x.proofRequest.requested_predicates.pred2_referent.p_value = 2 ** 31;
        x.proofRequest.requested_predicates.pred2_referent.p_type = ">=";
      }),
    ).toBe("kanon_rev_unbindable");
    expect(
      await reasonOf((x) => {
        (x.proofRequest.requested_predicates as Record<string, unknown>).pred3_referent = { name: "gpa", p_type: "<=", p_value: 400 };
        (x.presentation.requested_proof.predicates as Record<string, unknown>).pred3_referent = { sub_proof_index: 0 };
      }),
    ).toBe("kanon_rev_unbindable");
    expect(
      await reasonOf((x) => {
        x.proofRequest.requested_attributes.attr1_referent.name = "nickname";
      }),
    ).toBe("kanon_rev_unbindable");
  });

  it("a per-entry tag that differs from the presentation tag is kanon_rev_binding", async () => {
    const mixed = Buffer.from(
      JSON.stringify({ ...wire.object, entries: [{ ...wire.object.entries[0], presentationTag: "1" }] }),
    ).toString("base64url");
    expect(await reasonOf(() => undefined, mixed)).toBe("kanon_rev_binding");
  });

  it("a stale or failing rpc is kanon_rev_rpc", async () => {
    expect(
      await reasonOf((_x, r) => {
        r.head = { number: 100, timestamp: 1_010 - 31 };
      }),
    ).toBe("kanon_rev_rpc");
    expect(
      await reasonOf((_x, r) => {
        r.head = { number: 100, timestamp: 1_010 - 30 };
      }),
    ).toBe("ok");
    expect(
      await reasonOf((_x, r) => {
        r.failHead = true;
      }),
    ).toBe("kanon_rev_rpc");
  });

  it("F5: an injected VER-001 head is used for every read, and the latest block is not read again", async () => {
    const head: BlockHead = { number: 77, timestamp: 1_005, endpoint: 1 };
    const seen: (ReadAt | undefined)[] = [];
    const reader = new MockVerifierReader();
    reader.head = head;
    reader.failHead = true;
    reader.getRevocationOf = async (_id, at) => (seen.push(at), { status: "APPROVED", revRegId: vectors.ids.revRegDefId });
    reader.getCredDefAttrNames = async (_id, at) => (seen.push(at), [...ATTR_NAMES]);
    const { proofRequest, presentation } = presentationFor(wire.encoded);
    expect(await verifyNonRevocationPresentation(reader, poseidon, proofRequest, presentation, { nowSeconds: NOW, head })).toEqual({
      ok: true,
      checked: [CRED_DEF_ID],
    });
    expect(seen).toEqual([head, head]);
    expect(reader.calls).toHaveLength(1);
  });

  it("F5: an injected head more than 30 s old is kanon_rev_rpc before verifyNonRevocation", async () => {
    const reader = new MockVerifierReader();
    const { proofRequest, presentation } = presentationFor(wire.encoded);
    const head: BlockHead = { number: 77, timestamp: 1_010 - 31, endpoint: 0 };
    expect(await verifyNonRevocationPresentation(reader, poseidon, proofRequest, presentation, { nowSeconds: NOW, head })).toMatchObject({
      ok: false,
      reason: "kanon_rev_rpc",
    });
    expect(reader.calls).toHaveLength(0);
  });

  it("F37: referents match as a set, so an attribute and a predicate sharing one key accept ['x'] and ['x', 'x']", async () => {
    const restrictions = [{ cred_def_id: CRED_DEF_ID }];
    const proofRequest = {
      nonce: vectors.presentation.nonce,
      requested_attributes: { x: { name: "degree", restrictions }, kanon_nonrev: { name: "kanon_nonrev" } },
      requested_predicates: { x: { name: "gpa", p_type: ">=" as const, p_value: 300, restrictions } },
    };
    const reveal = vectors.presentation.requestedProof.revealed_attrs.attr1_referent;
    const outcome = async (referents: string[]): Promise<string> => {
      const reader = new MockVerifierReader();
      reader.result = "OK";
      const value = encodeNonRevocationWire({
        v: 1,
        tagSalt: "5",
        presentationTag: "7",
        entries: [{ credDefId: CRED_DEF_ID, referents, root: "9", proof: ["1", "2", "3", "4", "5", "6", "7", "8"] }],
      });
      const r = await verifyNonRevocationPresentation(
        reader,
        poseidon,
        proofRequest,
        {
          requested_proof: { revealed_attrs: { x: reveal }, predicates: { x: { sub_proof_index: 0 } }, self_attested_attrs: { kanon_nonrev: value } },
          identifiers: [{ schema_id: vectors.ids.schemaId, cred_def_id: CRED_DEF_ID }],
        },
        { nowSeconds: NOW, staleRetryMs: 0 },
      );
      return r.ok ? "ok" : r.reason;
    };
    expect(subProofStatement(proofRequest, { revealed_attrs: { x: reveal }, predicates: { x: { sub_proof_index: 0 } } }, 0).referents).toEqual(["x"]);
    expect(await outcome(["x"])).toBe("ok");
    expect(await outcome(["x", "x"])).toBe("ok");
    expect(await outcome(["x", "y"])).toBe("kanon_rev_missing");
  });

  it("F37: the holder writes each referent once, sorted", async () => {
    const holder = vectors.holders[5];
    const fakeProver = { prove: async () => ({ proof: ["1", "2", "3", "4", "5", "6", "7", "8"], publicSignals: [] }) } as unknown as Parameters<
      typeof createNonRevocationPresentation
    >[0];
    const out = await createNonRevocationPresentation(fakeProver, poseidon, {
      nonce: vectors.presentation.nonce,
      credentials: [
        {
          credDefId: CRED_DEF_ID,
          attrNames: ATTR_NAMES,
          encodedValues: encodedOf(holder),
          secret: { lsLo: BigInt(holder.lsLo), lsHi: BigInt(holder.lsHi), blind: BigInt(holder.blind) },
          leafIndex: 5,
          root: BigInt(vectors.tree.final.root),
          path: (vectors.tree.final.livePaths.find((p) => p.index === 5)?.pathElements ?? []).map(BigInt),
          referents: ["x", "a", "x"],
          revealed: ["degree"],
          predicates: [{ name: "gpa", p_type: ">=", p_value: 300 }],
        },
      ],
    });
    expect(out.wire.entries[0].referents).toEqual(["a", "x"]);
  });

  it("ROOT_NOT_ACCEPTED is kanon_rev_stale and every other result is kanon_rev_invalid", async () => {
    expect(await reasonOf((_x, r) => void (r.result = "ROOT_NOT_ACCEPTED"))).toBe("kanon_rev_stale");
    for (const result of ["PROOF_INVALID", "NO_REGISTRY", "INPUT_OUT_OF_FIELD", "NO_VERIFIER", "NOT_REVOCABLE"] as const) {
      expect(await reasonOf((_x, r) => void (r.result = result))).toBe("kanon_rev_invalid");
    }
  });

  /** A verifier node that answers `heads` in turn (the last one repeats) and `results[blockTag]` from verifyNonRevocation. */
  class LaggingReader extends MockVerifierReader {
    blockTags: number[] = [];

    constructor(
      private readonly heads: BlockHead[],
      private readonly results: Record<number, VerifyResultName>,
    ) {
      super();
    }

    override async getLatestBlock(): Promise<BlockHead> {
      return this.heads.length > 1 ? (this.heads.shift() as BlockHead) : this.heads[0];
    }

    override async verifyNonRevocation(_credDefId: string, _p: NonRevocationProofInput, at?: ReadAt): Promise<VerifyResultName> {
      const blockTag = typeof at === "object" ? at.number : (at as number);
      this.blockTags.push(blockTag);
      return this.results[blockTag] ?? "PROOF_INVALID";
    }
  }

  async function lagging(
    reader: LaggingReader,
    staleRetryMs = 2_000,
    options: Ver002Options = {},
  ): Promise<Awaited<ReturnType<typeof verifyNonRevocationPresentation>>> {
    const { proofRequest, presentation } = presentationFor(wire.encoded);
    return verifyNonRevocationPresentation(reader, poseidon, proofRequest, presentation, { nowSeconds: NOW, staleRetryMs, ...options });
  }

  describe("VER-004: a stale retry with a VER-001 head re-runs VER-001 at the newer block", () => {
    const ver001Head: BlockHead = { number: 100, timestamp: 1_000, endpoint: 0 };
    const newer: BlockHead = { number: 101, timestamp: 1_005, endpoint: 1 };
    const rootAtNewer = (): LaggingReader => new LaggingReader([newer], { 100: "ROOT_NOT_ACCEPTED", 101: "OK" });

    it("rejects when the issuer is no longer authorized at the block that accepts the root", async () => {
      const reader = rootAtNewer();
      const at: BlockHead[] = [];
      const authorizeAt = async (h: BlockHead): Promise<string[]> => {
        at.push(h);
        return h.number === 100 ? [] : [`${CRED_DEF_ID}: not authorized (issuerOrg REVOKED)`];
      };
      expect(await lagging(reader, 2_000, { head: ver001Head, authorizeAt })).toMatchObject({
        ok: false,
        reason: "ver001",
        credDefId: CRED_DEF_ID,
        message: expect.stringContaining("block 101"),
      });
      expect(at).toEqual([newer]);
      expect(reader.blockTags).toEqual([100, 101]);
    });

    it("rejects when VER-001 cannot be read at the newer block", async () => {
      const authorizeAt = async (): Promise<string[]> => {
        throw new KanonV2Error("rpcUnavailable", "down");
      };
      expect(await lagging(rootAtNewer(), 2_000, { head: ver001Head, authorizeAt })).toMatchObject({ ok: false, reason: "ver001" });
    });

    it("accepts when both checks pass at the newer block", async () => {
      const at: BlockHead[] = [];
      const authorizeAt = async (h: BlockHead): Promise<string[]> => {
        at.push(h);
        return [];
      };
      expect(await lagging(rootAtNewer(), 2_000, { head: ver001Head, authorizeAt })).toEqual({ ok: true, checked: [CRED_DEF_ID] });
      expect(at).toEqual([newer]);
    });

    it("does not call it when the VER-001 head already decides, and does not retry without it", async () => {
      let calls = 0;
      const authorizeAt = async (): Promise<string[]> => {
        calls++;
        return ["unused"];
      };
      const atHead = new LaggingReader([newer], { 100: "OK" });
      expect(await lagging(atHead, 2_000, { head: ver001Head, authorizeAt })).toEqual({ ok: true, checked: [CRED_DEF_ID] });
      expect(calls).toBe(0);
      const noCallback = rootAtNewer();
      expect(await lagging(noCallback, 2_000, { head: ver001Head })).toMatchObject({ ok: false, reason: "kanon_rev_stale" });
      expect(noCallback.blockTags).toEqual([100]);
    });
  });

  it("F7: ROOT_NOT_ACCEPTED at a lagging head is checked once more at the next head and passes there", async () => {
    const reader = new LaggingReader(
      [
        { number: 100, timestamp: 1_000 },
        { number: 101, timestamp: 1_005 },
      ],
      { 100: "ROOT_NOT_ACCEPTED", 101: "OK" },
    );
    expect(await lagging(reader)).toEqual({ ok: true, checked: [CRED_DEF_ID] });
    expect(reader.blockTags).toEqual([100, 101]);
  });

  it("F7: still ROOT_NOT_ACCEPTED at the newer head is kanon_rev_stale, and a head that never moves gives up", async () => {
    const both = new LaggingReader(
      [
        { number: 100, timestamp: 1_000 },
        { number: 101, timestamp: 1_005 },
      ],
      { 100: "ROOT_NOT_ACCEPTED", 101: "ROOT_NOT_ACCEPTED" },
    );
    expect(await lagging(both, 300)).toMatchObject({ ok: false, reason: "kanon_rev_stale" });
    expect(both.blockTags).toEqual([100, 101]);
    const stuck = new LaggingReader([{ number: 100, timestamp: 1_000 }], { 100: "ROOT_NOT_ACCEPTED" });
    expect(await lagging(stuck, 300)).toMatchObject({ ok: false, reason: "kanon_rev_stale" });
    expect(stuck.blockTags).toEqual([100]);
  });

  it("F7: a newer head older than the lag limit is kanon_rev_rpc, and no other result is retried", async () => {
    const old = new LaggingReader(
      [
        { number: 100, timestamp: 1_000 },
        { number: 101, timestamp: 1_010 - 31 },
      ],
      { 100: "ROOT_NOT_ACCEPTED", 101: "OK" },
    );
    expect(await lagging(old)).toMatchObject({ ok: false, reason: "kanon_rev_rpc" });
    expect(old.blockTags).toEqual([100]);
    const invalid = new LaggingReader(
      [
        { number: 100, timestamp: 1_000 },
        { number: 101, timestamp: 1_005 },
      ],
      { 100: "PROOF_INVALID", 101: "OK" },
    );
    expect(await lagging(invalid)).toMatchObject({ ok: false, reason: "kanon_rev_invalid" });
    expect(invalid.blockTags).toEqual([100]);
  });

  it("F35: a did:kanon id that is not a canonical CLAIM_DEF id is kanon_rev_unbindable, other methods are skipped", async () => {
    const upper = CRED_DEF_ID.replace(/CLAIM_DEF\/(.+)$/, (_m, u: string) => `CLAIM_DEF/${u.toUpperCase()}`);
    const ids = [
      upper,
      `did:kanon:org:0x${"ab".repeat(32)}/anoncreds/v0/CLAIM_DEF/1`,
      CRED_DEF_ID.replace("CLAIM_DEF", "REV_REG_DEF"),
      CRED_DEF_ID.replace("CLAIM_DEF", "SCHEMA"),
      `${CRED_DEF_ID}/`,
    ];
    for (const id of ids) {
      expect(id).not.toBe(CRED_DEF_ID);
      const reader = new MockVerifierReader();
      const x = presentationFor(undefined);
      x.presentation.identifiers = [{ schema_id: "s", cred_def_id: id }];
      expect(await verifyNonRevocationPresentation(reader, poseidon, x.proofRequest, x.presentation, { nowSeconds: NOW })).toMatchObject({
        ok: false,
        reason: "kanon_rev_unbindable",
        credDefId: id,
      });
    }
    for (const id of ["did:indy:sovrin:abc/anoncreds/v0/CLAIM_DEF/1/t", "did:web:example.com/CLAIM_DEF/1", "did:kanonx:a"]) {
      const reader = new MockVerifierReader();
      let reads = 0;
      reader.getRevocationOf = async () => {
        reads++;
        return { status: "APPROVED", revRegId: "x" };
      };
      const x = presentationFor(undefined);
      x.presentation.identifiers = [{ schema_id: "s", cred_def_id: id }];
      expect(await verifyNonRevocationPresentation(reader, poseidon, x.proofRequest, x.presentation, { nowSeconds: NOW })).toEqual({ ok: true, checked: [] });
      expect(reads).toBe(0);
    }
  });

  it("a different revealed value or nonce changes the digest the contract sees", async () => {
    expect(
      await reasonOf((x) => {
        x.presentation.requested_proof.revealed_attrs!.attr1_referent.encoded = vectors.holders[0].values.degree.encoded;
      }),
    ).toBe("kanon_rev_invalid");
    expect(
      await reasonOf((x) => {
        x.proofRequest.nonce = "1234567890123456789013";
      }),
    ).toBe("kanon_rev_invalid");
  });
});

describe("issuer queue", () => {
  class MockWriter implements KanonIssuerWriter {
    onChain = new Map<bigint, number>();
    batches: bigint[][] = [];
    revokes: number[][] = [];

    async insertRevocationLeaves(_credDefId: string, leaves: readonly bigint[]): Promise<InsertLeavesResult> {
      this.batches.push([...leaves]);
      for (const leaf of leaves) {
        const prior = this.onChain.get(leaf);
        if (prior !== undefined) throw new KanonV2Error("duplicateLeaf", "DuplicateLeaf", "DuplicateLeaf", [leaf, BigInt(prior)]);
      }
      const first = this.onChain.size;
      leaves.forEach((leaf, i) => this.onChain.set(leaf, first + i));
      return { txHash: "0x", firstIndex: first, inserted: leaves.map((leaf, i) => ({ leaf, index: first + i })) };
    }

    async revokeRevocationIndices(_credDefId: string, indices: readonly number[]): Promise<{ txHash: string; changed: number }> {
      this.revokes.push([...indices]);
      return { txHash: "0x", changed: indices.length };
    }
  }

  it("batches, dedupes and recovers the index on DuplicateLeaf after a lost receipt", async () => {
    const w = new MockWriter();
    w.onChain.set(42n, 0);
    const issuer = new KanonRevocationIssuer(w, CRED_DEF_ID, { maxBatch: 2 });
    const a = issuer.enqueue(10n);
    const again = issuer.enqueue(10n);
    const dup = issuer.enqueue(42n);
    const b = issuer.enqueue(11n);
    expect(issuer.pending).toBe(3);
    await issuer.flush();
    expect(await Promise.all([a, again, dup, b])).toEqual([1, 1, 0, 2]);
    expect(w.batches).toEqual([
      [10n, 42n],
      [10n, 11n],
    ]);
    expect(issuer.pending).toBe(0);
  });

  it("rejects the batch on any other error", async () => {
    const issuer = new KanonRevocationIssuer(
      {
        insertRevocationLeaves: async () => {
          throw new KanonV2Error("credDefNotApproved", "CredDefNotApproved", "CredDefNotApproved", []);
        },
        revokeRevocationIndices: async () => ({ txHash: "0x", changed: 0 }),
      },
      CRED_DEF_ID,
    );
    const p = issuer.enqueue(1n);
    await expect(issuer.flush()).rejects.toMatchObject({ code: "credDefNotApproved" });
    await expect(p).rejects.toMatchObject({ code: "credDefNotApproved" });
  });

  it("revokes in chunks of MAX_REVOKE without duplicates", async () => {
    const w = new MockWriter();
    const issuer = new KanonRevocationIssuer(w, CRED_DEF_ID);
    await issuer.revoke([...Array.from({ length: 70 }, (_, i) => i), 3, 4]);
    expect(w.revokes.map((r) => r.length)).toEqual([32, 32, 6]);
  });
});

describe("holder activation and sync", () => {
  const leaf = BigInt(vectors.holders[5].leaf);

  class MockHolderReader implements KanonHolderReader {
    pages: [number, number][] = [];
    logBlock = 11_000;
    chunk = finalChunk();
    async getLatestBlock(): Promise<BlockHead> {
      return { number: 12_000, timestamp: Math.floor(Date.now() / 1000) };
    }

    async findLeafInserted(_c: string, from: number, to: number): Promise<LeafInsertedLog[]> {
      this.pages.push([from, to]);
      return from <= this.logBlock && this.logBlock <= to ? [{ index: 5, leaf, blockNumber: this.logBlock, txHash: "0x" }] : [];
    }

    async getRevocationLeaf(): Promise<bigint> {
      return this.chunk.leaves[5];
    }

    async getRevocationRegistryState(): Promise<{
      exists: boolean;
      circuit: number;
      nextIndex: number;
      revokedCount: number;
      revEpoch: number;
      revEpochStartedAt: number;
      createdAt: number;
      root: bigint;
    }> {
      return { exists: true, circuit: 1, nextIndex: 6, revokedCount: 2, revEpoch: this.chunk.revEpoch, revEpochStartedAt: 0, createdAt: 0, root: this.chunk.root };
    }

    async getRevocationChunk(): Promise<RevocationChunk> {
      return this.chunk;
    }
  }

  it("scans LeafInserted in 5000 block pages and checks leafAt", async () => {
    const r = new MockHolderReader();
    expect(await findLeafIndex(r, { credDefId: CRED_DEF_ID, leaf, startBlock: 0 })).toEqual({ index: 5, blockNumber: 11_000 });
    expect(r.pages).toEqual([
      [0, 4999],
      [5000, 9999],
      [10000, 12000],
    ]);
    r.logBlock = 99_999;
    expect(await findLeafIndex(r, { credDefId: CRED_DEF_ID, leaf, startBlock: 11_990 })).toBeNull();
    r.logBlock = 11_000;
    r.chunk.leaves[5] = 123n;
    await expect(findLeafIndex(r, { credDefId: CRED_DEF_ID, leaf, startBlock: 0 })).rejects.toMatchObject({ code: "leafMismatch" });
  });

  it("syncs the path at one block and reports a zero leaf as revoked", async () => {
    const r = new MockHolderReader();
    const synced = await syncCredential(r, poseidon, { credDefId: CRED_DEF_ID, leafIndex: 5, leaf });
    expect(synced.revoked).toBe(false);
    expect(synced.path.map(String)).toEqual(vectors.tree.final.livePaths.find((p) => p.index === 5)?.pathElements);
    const revoked = await syncCredential(r, poseidon, { credDefId: CRED_DEF_ID, leafIndex: 1, leaf: BigInt(vectors.holders[1].leaf) });
    expect(revoked.revoked).toBe(true);
    const realState = r.getRevocationRegistryState.bind(r);
    r.getRevocationRegistryState = async () => ({ ...(await realState()), revEpoch: 99 });
    await expect(syncCredential(r, poseidon, { credDefId: CRED_DEF_ID, leafIndex: 5, leaf })).rejects.toMatchObject({
      code: "inconsistentRead",
    });
    r.getRevocationRegistryState = realState;
    r.chunk = { ...r.chunk, root: r.chunk.root + 1n };
    await expect(syncCredential(r, poseidon, { credDefId: CRED_DEF_ID, leafIndex: 5, leaf })).rejects.toMatchObject({
      code: "pathMismatch",
    });
  });
});

describe("holder sync head lag (F32)", () => {
  const leaf = BigInt(vectors.holders[5].leaf);
  const now = 1_000_000;

  function reader(headTimestamp: number): KanonHolderReader & { reads: number } {
    const chunk = finalChunk();
    const r = {
      reads: 0,
      getLatestBlock: async (): Promise<BlockHead> => ({ number: 42, timestamp: headTimestamp }),
      findLeafInserted: async (): Promise<LeafInsertedLog[]> => [],
      getRevocationLeaf: async (): Promise<bigint> => chunk.leaves[5],
      getRevocationRegistryState: async () => {
        r.reads++;
        return { exists: true, circuit: 1, nextIndex: 6, revokedCount: 2, revEpoch: chunk.revEpoch, revEpochStartedAt: 0, createdAt: 0, root: chunk.root };
      },
      getRevocationChunk: async (): Promise<RevocationChunk> => {
        r.reads++;
        return chunk;
      },
    };
    return r;
  }

  it("refuses a head older than MAX_HEAD_LAG_SECONDS before reading any state, and accepts one inside it", async () => {
    const day = reader(now - 86_400);
    await expect(syncCredential(day, poseidon, { credDefId: CRED_DEF_ID, leafIndex: 5, leaf }, { nowSeconds: () => now })).rejects.toMatchObject({
      code: "staleHead",
    });
    expect(day.reads).toBe(0);
    await expect(syncCredential(reader(now - 31), poseidon, { credDefId: CRED_DEF_ID, leafIndex: 5, leaf }, { nowSeconds: () => now })).rejects.toMatchObject({
      code: "staleHead",
    });
    const fresh = await syncCredential(reader(now - 10), poseidon, { credDefId: CRED_DEF_ID, leafIndex: 5, leaf }, { nowSeconds: () => now });
    expect(fresh).toMatchObject({ blockNumber: 42, revoked: false });
    const relaxed = await syncCredential(reader(now - 86_400), poseidon, { credDefId: CRED_DEF_ID, leafIndex: 5, leaf }, {
      nowSeconds: () => now,
      maxHeadLagSeconds: 100_000,
    });
    expect(relaxed.blockNumber).toBe(42);
  });
});

describe.skipIf(!HAVE_ARTIFACTS)("snarkjs prover with the dev zkey", () => {
  let prover: SnarkjsKanonProver;
  let vkey: unknown;
  let groth16: { verify(vk: unknown, pub: string[], proof: unknown): Promise<boolean> };
  const pr = vectors.presentation;
  const holderB = vectors.holders[5];
  const holderA = vectors.holders[0];

  let circuit: KanonPinnedCircuit;

  beforeAll(async () => {
    const manifest = JSON.parse(readFileSync(MANIFEST_FILE, "utf8")) as { vkeyHash: string; files: { vkey: string } };
    circuit = pinnedCircuit(manifest.vkeyHash);
    prover = new SnarkjsKanonProver({
      circuit,
      load: nodeFileLoader({ wasm: BUILD_DIR + circuit.files.wasm, zkey: BUILD_DIR + circuit.files.zkey }),
    });
    vkey = JSON.parse(readFileSync(BUILD_DIR + manifest.files.vkey, "utf8"));
    groth16 = ((await import("snarkjs")) as unknown as { groth16: typeof groth16 }).groth16;
  });

  afterAll(async () => {
    await terminateSnarkjs();
  });

  function credentialFor(h: typeof holderA, leafIndex: number, secret: typeof holderA = h): Parameters<typeof createNonRevocationPresentation>[2]["credentials"][number] {
    const st = subProofStatement(pr.proofRequest, pr.requestedProof, 0);
    const path = vectors.tree.final.livePaths.find((p) => p.index === leafIndex)?.pathElements ?? [];
    return {
      credDefId: CRED_DEF_ID,
      attrNames: ATTR_NAMES,
      encodedValues: encodedOf(h),
      secret: { lsLo: BigInt(secret.lsLo), lsHi: BigInt(secret.lsHi), blind: BigInt(secret.blind) },
      leafIndex,
      root: BigInt(vectors.tree.final.root),
      path: path.map(BigInt),
      referents: st.referents,
      revealed: st.revealed.map((r) => r.name),
      predicates: st.predicates,
    };
  }

  it("proves the vector presentation with the vector public signals and devProof's vkey", async () => {
    expect(vectors.devProof.vkeyHash).toBe(prover.circuit.vkeyHash);
    const out = await createNonRevocationPresentation(prover, poseidon, {
      nonce: pr.nonce,
      tagSalt: BigInt(pr.tagSalt),
      credentials: [credentialFor(holderB, 5)],
    });
    expect(out.wire.presentationTag).toBe(pr.presentationTag);
    expect(out.wire.entries[0].referents).toEqual(pr.wire.object.entries[0].referents);
    const reader = new MockVerifierReader();
    const { proofRequest, presentation } = presentationFor(out.encoded);
    expect((await verifyNonRevocationPresentation(reader, poseidon, proofRequest, presentation, { nowSeconds: NOW })).ok).toBe(true);
    const proof = out.wire.entries[0].proof;
    const snark = { pi_a: [proof[0], proof[1], "1"], pi_b: [[proof[3], proof[2]], [proof[5], proof[4]], ["1", "0"]], pi_c: [proof[6], proof[7], "1"], protocol: "groth16", curve: "bn128" };
    expect(await groth16.verify(vkey, vectors.devProof.publicSignals, snark)).toBe(true);
    const otherDigest = [...vectors.devProof.publicSignals];
    otherDigest[3] = (BigInt(otherDigest[3]) + 1n).toString();
    expect(await groth16.verify(vkey, otherDigest, snark)).toBe(false);
  });

  it("binding attack: B's leaf and path with A's link secret cannot be proven", async () => {
    await expect(
      createNonRevocationPresentation(prover, poseidon, {
        nonce: pr.nonce,
        credentials: [credentialFor(holderB, 5, holderA)],
      }),
    ).rejects.toMatchObject({ code: "witnessFailed" });
  });

  it("binding attack: B's SNARK does not fit a CL statement with different revealed values", async () => {
    const out = await createNonRevocationPresentation(prover, poseidon, { nonce: pr.nonce, credentials: [credentialFor(holderB, 5)] });
    const st = subProofStatement(pr.proofRequest, pr.requestedProof, 0);
    const slots = attributeSlots(ATTR_NAMES);
    const aliceRevealed = st.revealed.map((r) => ({ name: r.name, encoded: encodedOf(holderA)[r.name] }));
    const s = revealStatement(slots, aliceRevealed, st.predicates);
    const pub = [
      vectors.tree.final.root,
      vectors.credDefFelt.credDefFelt,
      pr.nonce,
      poseidon.revealDigest(s.maskNum, s.masked, s.triples).toString(),
      out.wire.presentationTag,
      out.wire.tagSalt,
    ];
    const p = out.wire.entries[0].proof;
    const snark = { pi_a: [p[0], p[1], "1"], pi_b: [[p[3], p[2]], [p[5], p[4]], ["1", "0"]], pi_c: [p[6], p[7], "1"], protocol: "groth16", curve: "bn128" };
    expect(await groth16.verify(vkey, pub, snark)).toBe(false);
    pub[3] = pr.revealDigest;
    expect(await groth16.verify(vkey, pub, snark)).toBe(true);
  });

  it("a revoked leaf cannot be proven against the current root", async () => {
    const h = vectors.holders[1];
    const chunk = finalChunk();
    await expect(
      createNonRevocationPresentation(prover, poseidon, {
        nonce: pr.nonce,
        credentials: [{ ...credentialFor(h, 5), leafIndex: 1, path: pathFromChunk(poseidon, 1, chunk) }],
      }),
    ).rejects.toMatchObject({ code: "witnessFailed" });
  });

  it("refuses artifacts whose sha256 differs from the pinned circuit", async () => {
    const bad = new SnarkjsKanonProver({ circuit, load: async () => new Uint8Array([1]) });
    await expect(bad.prove({} as never)).rejects.toMatchObject({ code: "artifactMismatch" });
  });

  it("crypto-1: a zkey with zeroed delta_1 behind a matching manifest never yields a sendable proof", async () => {
    const evil = new Uint8Array(readFileSync(BUILD_DIR + circuit.files.zkey));
    zeroDelta1(evil);
    const wasm = new Uint8Array(readFileSync(BUILD_DIR + circuit.files.wasm));
    const hostileManifest = { ...circuit, zkeySha256: sha256(evil).slice(2) };
    const hostile = new SnarkjsKanonProver({ circuit: hostileManifest, load: async (a) => (a === "zkey" ? evil : wasm) });
    await expect(
      createNonRevocationPresentation(hostile, poseidon, { nonce: pr.nonce, credentials: [credentialFor(holderB, 5)] }),
    ).rejects.toMatchObject({ code: "proofInvalid" });
    expect(() => assertCircuitMatchesVerifier(hostileManifest, circuit.vkeyHash)).toThrow(/not the pinned one/);
  });
});

function zeroDelta1(zkey: Uint8Array): void {
  const dv = new DataView(zkey.buffer, zkey.byteOffset, zkey.byteLength);
  let p = 12;
  for (let i = 0; i < dv.getUint32(8, true); i++) {
    const type = dv.getUint32(p, true);
    const size = Number(dv.getBigUint64(p + 4, true));
    if (type === 2) {
      const delta1 = p + 12 + 84 + 64 + 64 + 128 + 128;
      zkey.fill(0, delta1, delta1 + 64);
      return;
    }
    p += 12 + size;
  }
  throw new Error("zkey has no groth16 header section");
}

describe("pinned circuits", () => {
  it("every pinned vkey hashes to its vkeyHash, and an unknown on-chain hash is refused", () => {
    expect(KANON_PINNED_CIRCUITS.length).toBeGreaterThan(0);
    for (const c of KANON_PINNED_CIRCUITS) expect(pinnedCircuit(c.vkeyHash.toUpperCase().replace("0X", "0x"))).toBe(c);
    expect(() => pinnedCircuit(`0x${"ab".repeat(32)}`)).toThrow(/no pinned circuit/);
    const c = KANON_PINNED_CIRCUITS[0];
    expect(() => new SnarkjsKanonProver({ circuit: { ...c, vkey: c.vkey.replace("groth16", "groth17") }, load: async () => new Uint8Array() })).toThrow(
      /does not hash/,
    );
  });

  it.skipIf(!HAVE_ARTIFACTS)("the sdk pins the circuit that contracts/circom/v2/build.sh last built", () => {
    const manifest = JSON.parse(readFileSync(MANIFEST_FILE, "utf8")) as { vkeyHash: string; zkeySha256: string; wasmSha256: string };
    const c = pinnedCircuit(manifest.vkeyHash);
    expect([c.zkeySha256, c.wasmSha256]).toEqual([manifest.zkeySha256, manifest.wasmSha256]);
  });
});
