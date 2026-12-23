// KNR-2 test vectors, contracts/docs/v2/REVOCATION.md section 11 step 0.
// node scripts/gen-revocation-vectors.mjs           writes test/vectors/revocation-v2.json
// node scripts/gen-revocation-vectors.mjs --stdout  prints it
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { buildPoseidon } from "circomlibjs";
import { AbiCoder, keccak256 } from "ethers";

const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const DEPTH = 24;
const CHUNK_BITS = 8;
const N_ATTR = 16;
const N_PRED = 2;
const TAGS = { LEAF_TAG: 1n, NODE_TAG: 2n, HOLDER_TAG: 3n, PTAG_TAG: 4n, REVEAL_TAG: 5n, ENTRY_TAG: 6n };
const OPS = { NONE: 0, GE: 1, LE: 2 };
const I32_OFFSET = 2n ** 31n;
const U32_LIMIT = 2n ** 32n;
const ENTROPY_PREFIX = "kanon:hc1:";
const LIVE = 2n ** 64n - 1n;
const NOW = 2n ** 64n - 2n;
const CIRCUIT_ID = 2;
const WIRE_VERSION = 2;
// Block times of the tree steps. Far enough ahead that a local chain can always be moved to them.
const T0 = 2_000_000_000;
const EXPECTED_ZERO_ROOT = 4246502362692190979724870399051092888131299617337206362676313193849720805667n;

const VDR = "ncedu";
const ORG_UUID = "17c4485e-033f-42db-8a1d-2c8934f1b07d";
const CRED_DEF_UUID = "62c1c4a9-b4d8-4060-a878-181bbc9382d2";
const REV_REG_UUID = "c35aeefa-f65a-4b3c-8e19-07ff30062d0c";
const SCHEMA_UUID = "5bd8fe35-05e3-4b8d-aa34-0f20ca8fe842";
const REDUCED_CRED_DEF_UUID = "4f7fd60b-6b4b-45f0-be0a-de10ad09339e";
const ISSUER_DID = `did:kanon:${VDR}:org:${ORG_UUID}`;
const CRED_DEF_ID = `${ISSUER_DID}/anoncreds/v0/CLAIM_DEF/${CRED_DEF_UUID}`;
const REV_REG_DEF_ID = `${ISSUER_DID}/anoncreds/v0/REV_REG_DEF/${REV_REG_UUID}`;
const SCHEMA_ID = `${ISSUER_DID}/anoncreds/v0/SCHEMA/${SCHEMA_UUID}`;
const SCHEMA_ATTR_NAMES = ["First Name", "last_name", "degree", "gpa", "graduation_year", "Student ID"];

const s = (v) => v.toString();
const bytes16 = (uuid) => "0x" + uuid.replaceAll("-", "");

// Deterministic stand-in for randomness so the file is reproducible.
function det(label, nBytes) {
  const digest = createHash("sha256").update(`kanon-knr2-vectors:${label}`).digest();
  return BigInt("0x" + digest.subarray(0, nBytes).toString("hex"));
}

function assert(cond, msg) {
  if (!cond) throw new Error(`vector self-check failed: ${msg}`);
}

const I32_RE = /^-?(0|[1-9][0-9]*)$/;

function anonCredsEncode(raw) {
  if (I32_RE.test(raw)) {
    const n = BigInt(raw);
    if (n >= -I32_OFFSET && n < I32_OFFSET) return raw;
  }
  return BigInt("0x" + createHash("sha256").update(raw, "utf8").digest("hex")).toString();
}

// Canonical decimals only, and a non-i32 value may not land in the i32 felt range, so felt is injective there.
function felt(encoded) {
  if (!I32_RE.test(encoded) || encoded === "-0") return undefined;
  const n = BigInt(encoded);
  if (n >= -I32_OFFSET && n < I32_OFFSET) return n + I32_OFFSET;
  const f = ((n % P) + P) % P;
  return f < U32_LIMIT ? undefined : f;
}

const normalize = (name) => name.toLowerCase().replace(/[ \t\n\r]/g, "");
const codePoints = (x) => Array.from(x, (c) => c.codePointAt(0));
function compareCodePoints(a, b) {
  const [x, y] = [codePoints(a), codePoints(b)];
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
}
const sortAsc = (names) => [...names].sort(compareCodePoints);

function mapPredicate(pType, pValue) {
  const t = BigInt(pValue);
  const [op, thr] = {
    ">=": [OPS.GE, t + I32_OFFSET],
    ">": [OPS.GE, t + 1n + I32_OFFSET],
    "<=": [OPS.LE, t + I32_OFFSET],
    "<": [OPS.LE, t - 1n + I32_OFFSET],
  }[pType];
  const bindable = thr >= 0n && thr < U32_LIMIT;
  return { op, thr: bindable ? thr : null, bindable };
}

function sortTriples(triples) {
  const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const sorted = [...triples].sort((x, y) => cmp(BigInt(x[0]), BigInt(y[0])) || cmp(BigInt(x[1]), BigInt(y[1])) || cmp(x[2], y[2]));
  while (sorted.length < N_PRED) sorted.push([0, 0, 0n]);
  return sorted;
}

function splitLinkSecret(ls) {
  assert(ls < 2n ** 256n, "link secret below 2^256");
  return { lsLo: ls & (2n ** 128n - 1n), lsHi: ls >> 128n };
}

const base64url = (str) => Buffer.from(str, "utf8").toString("base64url");

class SparseTree {
  constructor(H, zeros) {
    this.H = H;
    this.zeros = zeros;
    this.levels = Array.from({ length: DEPTH + 1 }, () => new Map());
  }
  node(level, index) {
    return this.levels[level].get(index) ?? this.zeros[level];
  }
  set(index, leaf) {
    this.levels[0].set(index, leaf);
    let i = index;
    for (let l = 0; l < DEPTH; l++) {
      const left = this.node(l, i & ~1);
      const right = this.node(l, i | 1);
      i >>= 1;
      this.levels[l + 1].set(i, this.H([TAGS.NODE_TAG, left, right]));
    }
  }
  root() {
    return this.node(DEPTH, 0);
  }
  path(index) {
    return Array.from({ length: DEPTH }, (_, l) => this.node(l, (index >> l) ^ 1));
  }
  chunk(chunkIndex) {
    const base = chunkIndex << CHUNK_BITS;
    const leaves = Array.from({ length: 1 << CHUNK_BITS }, (_, k) => this.node(0, base + k));
    const upperSiblings = Array.from({ length: DEPTH - CHUNK_BITS }, (_, k) => {
      const level = CHUNK_BITS + k;
      return this.node(level, (chunkIndex >> k) ^ 1);
    });
    return { leaves, upperSiblings };
  }
}

export async function generate() {
  const poseidon = await buildPoseidon();
  const H = (inputs) => poseidon.F.toObject(poseidon(inputs.map((v) => BigInt(v))));

  const zeros = [0n];
  for (let i = 1; i <= DEPTH; i++) zeros.push(H([TAGS.NODE_TAG, zeros[i - 1], zeros[i - 1]]));
  assert(zeros[DEPTH] === EXPECTED_ZERO_ROOT, "zeroRoot matches REVOCATION.md section 2.3");

  const credDefFeltCase = (orgUuid, credDefUuid) => {
    const credDefKey = keccak256(AbiCoder.defaultAbiCoder().encode(["bytes16", "bytes16"], [bytes16(orgUuid), bytes16(credDefUuid)]));
    return { issuerOrgId: bytes16(orgUuid), credDefId: bytes16(credDefUuid), credDefKey, keyAtOrAboveP: BigInt(credDefKey) >= P, credDefFelt: s(BigInt(credDefKey) % P) };
  };
  const mainCredDef = credDefFeltCase(ORG_UUID, CRED_DEF_UUID);
  const reducedCredDef = credDefFeltCase(ORG_UUID, REDUCED_CRED_DEF_UUID);
  assert(reducedCredDef.keyAtOrAboveP, "second credDefFelt case exercises mod p");
  const credDefFelt = BigInt(mainCredDef.credDefFelt);

  const slotsNormalized = SCHEMA_ATTR_NAMES.map(normalize);
  const slots = sortAsc(slotsNormalized);
  const slotOf = (name) => {
    const i = slots.indexOf(normalize(name));
    assert(i >= 0, `unknown attribute ${name}`);
    return i;
  };

  const feltCases = [
    { kind: "i32", encoded: "0" },
    { kind: "i32", encoded: "350" },
    { kind: "i32", encoded: "2147483647" },
    { kind: "negativeI32", encoded: "-1" },
    { kind: "negativeI32", encoded: "-2147483648" },
    { kind: "outsideI32", encoded: "4294967296" },
    { kind: "outsideI32", encoded: "-2147483649" },
    { kind: "hashedBelowP", raw: "Bachelor of Science" },
    { kind: "hashedAtOrAboveP", raw: "Ada" },
  ].map((c) => {
    const encoded = c.encoded ?? anonCredsEncode(c.raw);
    const f = felt(encoded);
    assert(f !== undefined && f >= 0n && f < P, "felt in field");
    if (c.kind === "i32" || c.kind === "negativeI32") assert(f < U32_LIMIT, "i32 felt below 2^32");
    if (c.kind === "hashedAtOrAboveP") assert(BigInt(encoded) >= P, "hashed case exercises mod p");
    return { kind: c.kind, ...(c.raw !== undefined ? { raw: c.raw } : {}), encoded, felt: s(f) };
  });

  const predicateCases = [
    [">=", 300],
    [">", 300],
    ["<=", 300],
    ["<", 300],
    [">=", -5],
    [">=", -2147483648],
    ["<=", 2147483647],
    [">", 2147483647],
    ["<", -2147483648],
  ].map(([pType, pValue]) => {
    const m = mapPredicate(pType, pValue);
    return { pType, pValue, op: m.op, thr: m.thr === null ? null : s(m.thr), bindable: m.bindable };
  });

  const credential = (i) => ({
    "First Name": ["Ada", "Alan", "Grace", "Edsger", "Barbara", "Donald"][i],
    last_name: ["Lovelace", "Turing", "Hopper", "Dijkstra", "Liskov", "Knuth"][i],
    degree: i % 2 === 0 ? "Bachelor of Science" : "Master of Arts",
    gpa: String(300 + 10 * i),
    graduation_year: String(2021 + i),
    "Student ID": `S-000${i}`,
  });

  const holders = [];
  for (let i = 0; i < 6; i++) {
    const linkSecret = det(`linkSecret/${i}`, 32);
    const { lsLo, lsHi } = splitLinkSecret(linkSecret);
    const blind = det(`blind/${i}`, 31);
    const holderCommit = H([TAGS.HOLDER_TAG, lsLo, lsHi, blind]);
    assert(holderCommit > 0n && holderCommit < P, "commitment in range");
    const entropy = ENTROPY_PREFIX + holderCommit.toString(16).padStart(64, "0");
    assert(/^kanon:hc1:[0-9a-f]{64}$/.test(entropy), "entropy grammar");
    const rawValues = credential(i);
    const values = Object.fromEntries(Object.entries(rawValues).map(([k, raw]) => [k, { raw, encoded: anonCredsEncode(raw) }]));
    const attrs = Array(N_ATTR).fill(0n);
    for (const [name, v] of Object.entries(values)) attrs[slotOf(name)] = felt(v.encoded);
    const attrHash = H(attrs);
    const leaf = H([TAGS.LEAF_TAG, credDefFelt, attrHash, holderCommit]);
    holders.push({ linkSecret, lsLo, lsHi, blind, holderCommit, entropy, values, attrs, attrHash, leaf });
  }

  const timesWord = (e) => BigInt(e.issuedAt) + (BigInt(e.revokedAt) << 64n);
  const entryHash = (e) => H([TAGS.ENTRY_TAG, e.leaf, timesWord(e)]);
  const entryCase = (e) => ({ leaf: s(e.leaf), issuedAt: s(e.issuedAt), revokedAt: s(e.revokedAt), times: s(timesWord(e)), entry: s(entryHash(e)) });

  const tree = new SparseTree(H, zeros);
  const entries = [];
  const state = { nextIndex: 0, revEpoch: 0, revokedCount: 0 };
  const rootEpoch = new Map();
  const tag = (root) => rootEpoch.set(s(root), state.revEpoch);
  tag(tree.root());

  const script = [
    { op: "insert", leaves: [0] },
    { op: "insert", leaves: [1] },
    { op: "insert", leaves: [2] },
    { op: "insert", leaves: [3] },
    { op: "insert", leaves: [4] },
    { op: "revoke", indices: [4] },
    { op: "revoke", indices: [1, 4] },
    { op: "insert", leaves: [5] },
  ].map((st, i) => ({ ...st, time: T0 + 100 * (i + 1) }));
  const rootsAfterStep = [];
  const steps = script.map((st, stepNo) => {
    let extra;
    if (st.op === "insert") {
      const firstIndex = state.nextIndex;
      for (const h of st.leaves) {
        entries.push({ leaf: holders[h].leaf, issuedAt: st.time, revokedAt: LIVE });
        tree.set(state.nextIndex, entryHash(entries[state.nextIndex]));
        state.nextIndex++;
      }
      extra = { leaves: st.leaves.map((h) => s(holders[h].leaf)), firstIndex };
    } else {
      let changed = 0;
      for (const idx of st.indices) {
        if (entries[idx].revokedAt !== LIVE) continue;
        entries[idx].revokedAt = st.time;
        tree.set(idx, entryHash(entries[idx]));
        changed++;
      }
      if (changed > 0) {
        state.revEpoch++;
        state.revokedCount += changed;
      }
      extra = { indices: st.indices, changed };
    }
    const root = tree.root();
    tag(root);
    rootsAfterStep.push(root);
    const { upperSiblings } = tree.chunk(0);
    return {
      step: stepNo + 1,
      op: st.op,
      time: st.time,
      ...extra,
      root: s(root),
      revEpoch: state.revEpoch,
      nextIndex: state.nextIndex,
      revokedCount: state.revokedCount,
      chunk0: { leaves: entries.map((e) => s(e.leaf)), times: entries.map((e) => s(timesWord(e))), upperSiblings: upperSiblings.map(s) },
    };
  });

  assert(new Set(rootsAfterStep.map(s)).size === script.length, "no root recurs");

  const slots256 = Array.from({ length: 1 << CHUNK_BITS }, (_, i) => entries[i]);
  const finalChunk = {
    leaves: slots256.map((e) => e?.leaf ?? 0n),
    times: slots256.map((e) => (e ? timesWord(e) : 0n)),
    upperSiblings: tree.chunk(0).upperSiblings,
  };
  const pathOf = (index) => ({ index, ...entryCase(entries[index]), pathElements: tree.path(index).map(s) });
  const livePaths = [0, 2, 3, 5].map(pathOf);
  const revokedPaths = [1, 4].map(pathOf);

  const roots = [...rootEpoch.entries()].map(([root, epoch]) => ({
    root,
    epoch,
    current: epoch === state.revEpoch,
    previousEpoch: epoch + 1 === state.revEpoch,
  }));

  const finalRoot = tree.root();
  const placeholderProof = ["1", "2", "3", "4", "5", "6", "7", "8"];
  const wireCase = (object) => {
    const json = JSON.stringify(object);
    return { object, json, encoded: base64url(json) };
  };

  const present = (holderIndex, asOf, saltLabel) => {
    const presenter = holders[holderIndex];
    const nonce = "1234567890123456789012";
    const proofRequest = {
      name: "knr2-vector",
      version: "1.0",
      nonce,
      requested_attributes: {
        attr1_referent: { name: "degree", restrictions: [{ cred_def_id: CRED_DEF_ID }] },
        attr2_referent: { names: ["First Name", "last_name"], restrictions: [{ cred_def_id: CRED_DEF_ID }] },
        kanon_nonrev: { name: asOf === NOW ? "kanon_nonrev" : `kanon_nonrev_at:${asOf}` },
      },
      requested_predicates: {
        pred1_referent: { name: "gpa", p_type: ">=", p_value: 300, restrictions: [{ cred_def_id: CRED_DEF_ID }] },
        pred2_referent: { name: "graduation_year", p_type: "<", p_value: 2030, restrictions: [{ cred_def_id: CRED_DEF_ID }] },
      },
    };
    const requestedProof = {
      revealed_attrs: { attr1_referent: { sub_proof_index: 0, ...presenter.values.degree } },
      revealed_attr_groups: {
        attr2_referent: {
          sub_proof_index: 0,
          values: { "First Name": presenter.values["First Name"], last_name: presenter.values.last_name },
        },
      },
      predicates: { pred1_referent: { sub_proof_index: 0 }, pred2_referent: { sub_proof_index: 0 } },
    };

    const revealMask = Array(N_ATTR).fill(0);
    revealMask[slotOf("degree")] = 1;
    revealMask[slotOf("First Name")] = 1;
    revealMask[slotOf("last_name")] = 1;
    const maskNum = revealMask.reduce((acc, bit, i) => acc + (BigInt(bit) << BigInt(i)), 0n);
    const masked = presenter.attrs.map((v, i) => (revealMask[i] ? v : 0n));
    const triples = sortTriples(
      Object.values(proofRequest.requested_predicates).map((p) => {
        const m = mapPredicate(p.p_type, p.p_value);
        assert(m.bindable, "presentation predicates bindable");
        return [slotOf(p.name), m.op, m.thr];
      }),
    );
    for (const [slot, op, thr] of triples) {
      if (op === OPS.GE) assert(presenter.attrs[slot] >= thr, "GE holds");
      if (op === OPS.LE) assert(presenter.attrs[slot] <= thr, "LE holds");
    }
    const maskedHash = H(masked);
    const predHash = H(triples.flat());
    const revealDigest = H([TAGS.REVEAL_TAG, maskNum, maskedHash, predHash]);
    const tagSalt = det(saltLabel, 31);
    const presentationTag = H([TAGS.PTAG_TAG, presenter.lsLo, presenter.lsHi, BigInt(nonce), tagSalt]);
    const referents = Object.entries({ ...requestedProof.revealed_attrs, ...requestedProof.revealed_attr_groups, ...requestedProof.predicates })
      .filter(([, v]) => v.sub_proof_index === 0)
      .map(([k]) => k)
      .sort();
    const wireObject = {
      v: WIRE_VERSION,
      tagSalt: s(tagSalt),
      presentationTag: s(presentationTag),
      entries: [{ credDefId: CRED_DEF_ID, referents, root: s(finalRoot), proof: placeholderProof }],
    };
    return {
      holderIndex,
      leafIndex: holderIndex,
      asOf: s(asOf),
      proofRequest,
      requestedProof,
      revealMask,
      maskNum: s(maskNum),
      masked: masked.map(s),
      maskedHash: s(maskedHash),
      predicateTriples: triples.map(([slot, op, thr]) => [slot, op, s(thr)]),
      predicateHash: s(predHash),
      revealDigest: s(revealDigest),
      nonce,
      tagSalt: s(tagSalt),
      presentationTag: s(presentationTag),
      publicSignals: [finalRoot, credDefFelt, BigInt(nonce), revealDigest, presentationTag, tagSalt, asOf].map(s),
      wire: { placeholderProof: true, ...wireCase(wireObject) },
    };
  };
  const presentation = present(5, NOW, "tagSalt");
  const datedAsOf = BigInt(T0 + 650);
  assert(entries[1].issuedAt <= datedAsOf && datedAsOf < entries[1].revokedAt, "holder 1 was live at datedAsOf and is revoked now");
  const datedPresentation = present(1, datedAsOf, "tagSalt/dated");

  const { tagSalt, presentationTag, entries: [liveEntry] } = presentation.wire.object;
  const { root: _root, proof: _proof, ...bareEntry } = liveEntry;
  const wireWith = (...wireEntries) => ({ v: WIRE_VERSION, tagSalt, presentationTag, entries: wireEntries });
  const revokedEntry = { ...bareEntry, revoked: true };
  const wireCases = {
    revoked: wireCase(wireWith(revokedEntry)),
    invalid: [
      ["version 1", { ...presentation.wire.object, v: 1 }],
      ["no entries", wireWith()],
      ["neither proof nor revoked", wireWith(bareEntry)],
      ["revoked with a proof", wireWith({ ...liveEntry, revoked: true })],
      ["revoked false", wireWith({ ...bareEntry, revoked: false })],
      ["revoked as text", wireWith({ ...bareEntry, revoked: "true" })],
      ["revoked with a root", wireWith({ ...revokedEntry, root: liveEntry.root })],
      ["root without a proof", wireWith({ ...bareEntry, root: liveEntry.root })],
      ["unknown entry key", wireWith({ ...liveEntry, asOf: s(datedAsOf) })],
      ["unknown top level key", { ...presentation.wire.object, asOf: s(datedAsOf) }],
    ].map(([why, object]) => ({ why, ...wireCase(object) })),
  };

  const requestCases = {
    valid: [
      { name: "kanon_nonrev", asOf: null },
      { name: "kanon_nonrev_at:1", asOf: "1" },
      { name: `kanon_nonrev_at:${datedAsOf}`, asOf: s(datedAsOf) },
      { name: "kanon_nonrev_at:999999999999", asOf: "999999999999" },
    ],
    invalidNames: [
      "kanon_nonrev_at", "kanon_nonrev_at:", "kanon_nonrev_at:0", "kanon_nonrev_at:01", "kanon_nonrev_at:-1", "kanon_nonrev_at:+1",
      "kanon_nonrev_at:1.5", "kanon_nonrev_at:1e9", "kanon_nonrev_at:0x10", "kanon_nonrev_at: 1", "kanon_nonrev_at:1 ",
      "kanon_nonrev_at:1\n", "kanon_nonrev_at:\u0661", "kanon_nonrev_at:1000000000000", "Kanon_nonrev", "kanon nonrev", "kanon_nonrev_at:now",
      "kanon_nonrev:1", `kanon_nonrev_at:${NOW}`,
    ],
  };

  return {
    description: "KNR-2 vectors, contracts/docs/v2/REVOCATION.md section 11 step 0. Generated by sdk/scripts/gen-revocation-vectors.mjs with circomlibjs 0.1.7 Poseidon. Bigints are decimal strings.",
    generator: { script: "sdk/scripts/gen-revocation-vectors.mjs", circomlibjs: "0.1.7" },
    constants: {
      p: s(P),
      depth: DEPTH,
      chunkBits: CHUNK_BITS,
      nAttr: N_ATTR,
      maxInsert: 128,
      circuitId: CIRCUIT_ID,
      wireVersion: WIRE_VERSION,
      live: s(LIVE),
      now: s(NOW),
      nPred: N_PRED,
      tags: Object.fromEntries(Object.entries(TAGS).map(([k, v]) => [k, Number(v)])),
      predicateOps: OPS,
      i32Offset: s(I32_OFFSET),
      entropyPrefix: ENTROPY_PREFIX,
      entropyPattern: "^kanon:hc1:[0-9a-f]{64}$",
      revocDefType: "KANON_NONREV_V2",
    },
    poseidonT4: { inputs: ["2", "0", "0"], hash: s(H([2n, 0n, 0n])) },
    entryHashes: [
      { leaf: 1n, issuedAt: 1n, revokedAt: LIVE },
      { leaf: holders[0].leaf, issuedAt: BigInt(T0), revokedAt: LIVE },
      { leaf: holders[0].leaf, issuedAt: BigInt(T0), revokedAt: BigInt(T0 + 1) },
      { leaf: holders[1].leaf, issuedAt: BigInt(T0 + 5), revokedAt: BigInt(T0 + 5) },
      { leaf: P - 1n, issuedAt: 2n ** 64n - 3n, revokedAt: 2n ** 64n - 2n },
    ].map(entryCase),
    zeros: zeros.map(s),
    zeroRoot: s(zeros[DEPTH]),
    ids: {
      vdr: VDR,
      issuerDid: ISSUER_DID,
      schemaId: SCHEMA_ID,
      credDefId: CRED_DEF_ID,
      revRegDefId: REV_REG_DEF_ID,
      issuerOrgId: bytes16(ORG_UUID),
      credDefUuid: bytes16(CRED_DEF_UUID),
      revRegUuid: bytes16(REV_REG_UUID),
    },
    credDefFelt: mainCredDef,
    credDefFeltCases: [mainCredDef, reducedCredDef],
    slots: {
      attrNames: SCHEMA_ATTR_NAMES,
      normalized: slotsNormalized,
      sorted: slots,
      normalizationCases: [
        "First Name",
        " Last\tName\n",
        "GPA",
        "graduation_year",
        "a\r\nb",
        "a\ufeffb",
        "a\u001cb",
        "a\u0085b",
        "a\u00a0b",
        "a\u3000b",
        "a\u000bb",
      ].map((input) => ({ input, normalized: normalize(input) })),
      orderCases: [
        ["\uff21x", "\u{1F600}"],
        ["\u{1F600}", "\uffff", "z"],
        ["ab", "a", "B"],
      ].map((attrNames) => ({ attrNames, sorted: sortAsc(attrNames.map(normalize)) })),
    },
    felt: feltCases,
    feltInvalid: ["007", "00", "-0", "+7", " 7", "7 ", "1e3", "0x10", "", "2147483648", "4294967295"].map((encoded) => {
      assert(felt(encoded) === undefined, `${JSON.stringify(encoded)} is unbindable`);
      return encoded;
    }),
    predicates: predicateCases,
    holders: holders.map((h, i) => ({
      index: i,
      linkSecret: s(h.linkSecret),
      lsLo: s(h.lsLo),
      lsHi: s(h.lsHi),
      blind: s(h.blind),
      holderCommit: s(h.holderCommit),
      entropy: h.entropy,
      values: h.values,
      attrs: h.attrs.map(s),
      attrHash: s(h.attrHash),
      leaf: s(h.leaf),
    })),
    tree: {
      steps,
      final: {
        root: s(finalRoot),
        revEpoch: state.revEpoch,
        nextIndex: state.nextIndex,
        revokedCount: state.revokedCount,
        chunk0: { leaves: finalChunk.leaves.map(s), times: finalChunk.times.map(s), upperSiblings: finalChunk.upperSiblings.map(s) },
        livePaths,
        revokedPaths,
        roots,
      },
    },
    presentation,
    datedPresentation,
    wireCases,
    requestCases,
  };
}

const VECTOR_FILE = new URL("../test/vectors/revocation-v2.json", import.meta.url);

// devProof needs the dev zkey, so contracts/circom/v2/build.sh writes both proofs and this script carries them over.
function existingDevProofs() {
  if (!existsSync(VECTOR_FILE)) return {};
  const { devProof, datedDevProof } = JSON.parse(readFileSync(VECTOR_FILE, "utf8"));
  return { ...(devProof ? { devProof } : {}), ...(datedDevProof ? { datedDevProof } : {}) };
}

export async function render() {
  const vectors = await generate();
  return JSON.stringify({ ...vectors, ...existingDevProofs() }, null, 2) + "\n";
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const out = await render();
  if (process.argv.includes("--stdout")) process.stdout.write(out);
  else writeFileSync(VECTOR_FILE, out);
}
