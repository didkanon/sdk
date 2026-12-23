import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { Contract, JsonRpcProvider, Network, Wallet, randomBytes, toQuantity } from "ethers";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  type AnonCredsPresentationLike,
  type AnonCredsProofRequestLike,
  type HolderSecret,
  type KanonPoseidon,
  LIVE,
  NOW,
  KanonRevocationIssuer,
  KanonV2Client,
  KanonV2Error,
  type NonRevocationPresentation,
  type SyncedCredential,
  SnarkjsKanonProver,
  activationStartBlock,
  assertCircuitMatchesVerifier,
  buildOrgDid,
  createHolderCommitment,
  createNonRevocationPresentation,
  findLeafIndex,
  isKanonReadError,
  issuerLeaf,
  loadKanonPoseidon,
  nodeFileLoader,
  pinnedCircuit,
  prepareNonRevocationRequest,
  subProofStatement,
  syncCredential,
  terminateSnarkjs,
  uuidV4,
  verifyNonRevocationPresentation,
} from "../../src/v2";
import vectors from "../vectors/revocation-v2.json";
import { STATUS, type VdrGovernance, approveDidCalls, govern, increaseTime, registerOrgCall, setOrgStatusCall, vdrGovernance } from "./governance.ts";

const deploymentPath = process.env.KANON_V2_DEPLOYMENT;
const rpcUrl = process.env.KANON_V2_RPC_URL ?? "http://127.0.0.1:8545";
const BUILD_DIR = fileURLToPath(new URL("../../../contracts/build/circom/v2/", import.meta.url));
const HAVE_ARTIFACTS = existsSync(`${BUILD_DIR}manifest.json`);
const PAUSER_ACCOUNT = 4;
const PAUSE_ABI = ["function pause()", "function unpause()"];

interface Deployment {
  chainId: string;
  resolverRegistry: string;
  vdrs: Record<string, unknown>;
}

type VectorHolder = (typeof vectors.holders)[number];

interface Holder {
  vector: VectorHolder;
  secret: HolderSecret;
  encoded: Record<string, string>;
  leaf: bigint;
  index: number;
}

describe.skipIf(deploymentPath === undefined || !HAVE_ARTIFACTS)("KNR-2 end to end on a local chain", () => {
  let deployment: Deployment;
  let vdr: string;
  let chainId: number;
  let provider: JsonRpcProvider;
  let g: VdrGovernance;
  let poseidon: KanonPoseidon;
  let prover: SnarkjsKanonProver;
  let issuerClient: KanonV2Client;
  let reader: KanonV2Client;
  let credDefId: string;
  let schemaId: string;
  const admin = Wallet.createRandom();
  const orgUuid = uuidV4();
  const holders: Record<"A" | "B" | "C", Holder> = {} as Record<"A" | "B" | "C", Holder>;
  const clients: KanonV2Client[] = [];

  async function connect(signer?: { privateKey: string }): Promise<KanonV2Client> {
    const c = await KanonV2Client.connect({
      chainId,
      rpcUrls: [rpcUrl],
      resolverRegistryAddress: deployment.resolverRegistry,
      vdr,
      signer: signer === undefined ? undefined : new Wallet(signer.privateKey),
    });
    clients.push(c);
    return c;
  }

  async function mine(): Promise<void> {
    await provider.send("evm_mine", []);
  }

  function proofRequest(nonce: string, asOf: bigint = NOW): AnonCredsProofRequestLike {
    const pr = structuredClone(vectors.presentation.proofRequest) as AnonCredsProofRequestLike;
    pr.nonce = nonce;
    const all: { restrictions?: unknown[] }[] = [...Object.values(pr.requested_attributes), ...Object.values(pr.requested_predicates ?? {})];
    for (const r of all) if (r.restrictions !== undefined) r.restrictions = [{ cred_def_id: credDefId }];
    delete (pr.requested_attributes as Record<string, unknown>).kanon_nonrev;
    return prepareNonRevocationRequest(pr, { asOf, nowSeconds: () => Number.MAX_SAFE_INTEGER });
  }

  /** The requested_proof a CL presentation of `h` would carry for the vector proof request. */
  function clPresentation(h: VectorHolder, kanonNonrev: string): AnonCredsPresentationLike {
    return {
      requested_proof: {
        revealed_attrs: { attr1_referent: { sub_proof_index: 0, ...h.values.degree } },
        revealed_attr_groups: {
          attr2_referent: { sub_proof_index: 0, values: { "First Name": h.values["First Name"], last_name: h.values.last_name } },
        },
        predicates: { pred1_referent: { sub_proof_index: 0 }, pred2_referent: { sub_proof_index: 0 } },
        self_attested_attrs: { kanon_nonrev: kanonNonrev },
      },
      identifiers: [{ schema_id: schemaId, cred_def_id: credDefId }],
    };
  }

  interface ProveOptions {
    asOf?: bigint;
    secretOf?: Holder;
    indexOf?: Holder;
    /** Tree state to prove from, changed or kept back by a dishonest holder. Default is a fresh sync. */
    from?: SyncedCredential;
    allowRevoked?: boolean;
  }

  const sync = (h: Holder): Promise<SyncedCredential> => syncCredential(reader, poseidon, { credDefId, leafIndex: h.index, leaf: h.leaf });

  async function prove(
    h: Holder,
    nonce: string,
    { asOf = NOW, secretOf = h, indexOf = h, from, allowRevoked }: ProveOptions = {},
  ): Promise<NonRevocationPresentation> {
    const synced = from ?? (await sync(indexOf));
    const st = subProofStatement(proofRequest(nonce), clPresentation(h.vector, "").requested_proof, 0);
    return createNonRevocationPresentation(prover, poseidon, {
      nonce,
      asOf,
      credentials: [
        {
          credDefId,
          attrNames: vectors.slots.attrNames,
          encodedValues: indexOf.encoded,
          secret: secretOf.secret,
          leafIndex: indexOf.index,
          root: synced.root,
          path: synced.path,
          issuedAt: synced.issuedAt,
          revokedAt: synced.revokedAt,
          blockTimestamp: synced.blockTimestamp,
          allowRevoked,
          referents: st.referents,
          revealed: st.revealed.map((r) => r.name),
          predicates: st.predicates,
        },
      ],
    });
  }

  async function verify(nonce: string, presenter: VectorHolder, encoded: string, nowSeconds?: () => number, asOf: bigint = NOW): Promise<string> {
    if (nowSeconds === undefined) await mine();
    const r = await verifyNonRevocationPresentation(reader, poseidon, proofRequest(nonce, asOf), clPresentation(presenter, encoded), {
      nowSeconds,
    });
    return r.ok ? "OK" : r.reason;
  }

  const nonce = (): string => BigInt(`0x${Buffer.from(randomBytes(10)).toString("hex")}`).toString();

  beforeAll(async () => {
    deployment = JSON.parse(readFileSync(deploymentPath as string, "utf8")) as Deployment;
    vdr = Object.keys(deployment.vdrs)[0];
    chainId = Number(deployment.chainId);
    provider = new JsonRpcProvider(rpcUrl, undefined, { staticNetwork: Network.from(chainId) });
    await provider.send("hardhat_setBalance", [admin.address, toQuantity(10n ** 21n)]);
    g = await vdrGovernance(provider, deployment.resolverRegistry, vdr, await Promise.all([1, 2, 3].map((i) => provider.getSigner(i))));
    poseidon = await loadKanonPoseidon();
    const manifest = JSON.parse(readFileSync(`${BUILD_DIR}manifest.json`, "utf8")) as { vkeyHash: string };
    const circuit = pinnedCircuit(manifest.vkeyHash);
    prover = new SnarkjsKanonProver({
      circuit,
      load: nodeFileLoader({ wasm: BUILD_DIR + circuit.files.wasm, zkey: BUILD_DIR + circuit.files.zkey }),
    });
    issuerClient = await connect(admin);
    reader = await connect();
  });

  afterAll(async () => {
    for (const c of clients) c.destroy();
    provider?.destroy();
    await terminateSnarkjs();
  });

  it("registers an issuer whose DID governance approves, and a revocable cred def", async () => {
    await govern(g, [registerOrgCall(g, orgUuid, admin.address, "KNR-2 issuer", { canRegisterDid: true, canCreateOwnSchemas: true, canIssue: true })], `KNR-2 issuer ${orgUuid}`);
    const did = buildOrgDid(vdr, orgUuid);
    expect((await issuerClient.registerDid(orgUuid, { keys: [{ fragment: "key-1", type: "Ed25519VerificationKey2020", publicKey: randomBytes(32) }] })).status).toBe("PENDING");
    schemaId = (await issuerClient.registerOrgSchema({ issuerId: did, name: "knr2", version: "1.0", attrNames: vectors.slots.attrNames })).schemaId;
    const input = { issuerId: did, schemaId, tag: "knr2", value: { primary: { n: "1" } }, revocable: true };
    await expect(issuerClient.registerCredentialDefinition(input)).rejects.toMatchObject({ code: "didNotApproved" });
    await govern(g, approveDidCalls(g, [orgUuid]), `Approve KNR-2 issuer DID ${orgUuid}`);
    credDefId = (await issuerClient.registerCredentialDefinition(input)).credentialDefinitionId;

    const resolved = await reader.getCredentialDefinition(credDefId);
    if (isKanonReadError(resolved)) throw new Error(resolved.message);
    const revocation = resolved.credentialDefinitionMetadata.kanon.revocation;
    expect(revocation?.type).toBe("KANON_NONREV_V2");
    const verifier = await reader.getRevocationVerifier(revocation?.circuit ?? 0);
    expect(verifier.isDev).toBe(true);
    assertCircuitMatchesVerifier(prover.circuit, verifier.vkeyHash);
  });

  it("inserts one leaf per credential from the request entropy and the holders activate", async () => {
    const startBlock = await activationStartBlock(reader);
    const issuer = new KanonRevocationIssuer(issuerClient, credDefId);
    const picks = { A: vectors.holders[0], B: vectors.holders[5], C: vectors.holders[1] };
    const pending: Promise<number>[] = [];
    for (const [name, vector] of Object.entries(picks) as ["A" | "B" | "C", VectorHolder][]) {
      const secret = createHolderCommitment(poseidon, vector.linkSecret);
      const encoded = Object.fromEntries(Object.entries(vector.values).map(([k, v]) => [k, v.encoded]));
      const leaf = issuerLeaf(poseidon, { credDefId, attrNames: vectors.slots.attrNames, encodedValues: encoded, entropy: secret.entropy });
      if (leaf === null) throw new Error("no leaf");
      holders[name] = { vector, secret, encoded, leaf, index: -1 };
      pending.push(issuer.enqueue(leaf));
    }
    await issuer.flush();
    const indices = await Promise.all(pending);
    expect(indices).toEqual([0, 1, 2]);

    for (const h of Object.values(holders)) {
      const found = await findLeafIndex(reader, { credDefId, leaf: h.leaf, startBlock });
      expect(found).not.toBeNull();
      h.index = (found as { index: number }).index;
    }
    expect(holders.B.index).toBe(1);
    const state = await reader.getRevocationRegistryState(credDefId);
    expect(state).toMatchObject({ exists: true, nextIndex: 3, revEpoch: 0, circuit: 2 });
  });

  let aProof: NonRevocationPresentation;
  let bProof: NonRevocationPresentation;
  let aNonce: string;
  let bNonce: string;

  it("proves with the dev zkey and VER-002 accepts through verifyNonRevocation", async () => {
    aNonce = nonce();
    bNonce = nonce();
    aProof = await prove(holders.A, aNonce);
    bProof = await prove(holders.B, bNonce);
    expect(await verify(aNonce, holders.A.vector, aProof.encoded)).toBe("OK");
    expect(await verify(bNonce, holders.B.vector, bProof.encoded)).toBe("OK");
  });

  it("binding attack: B's SNARK does not fit A's CL statement, and a proof does not replay to a new nonce", async () => {
    expect(await verify(bNonce, holders.A.vector, bProof.encoded)).toBe("kanon_rev_invalid");
    expect(await verify(nonce(), holders.B.vector, bProof.encoded)).toBe("kanon_rev_invalid");
  });

  let aBeforeRevoke: SyncedCredential;

  it("dated: a live credential proves a past moment, and the proof fits no other moment and no request for now", async () => {
    await mine();
    const synced = await sync(holders.A);
    aBeforeRevoke = synced;
    expect(synced.revokedAt).toBe(LIVE);
    const n = nonce();
    const asOf = synced.issuedAt;
    const dated = await prove(holders.A, n, { asOf });
    const result = (at: bigint): Promise<string> => verify(n, holders.A.vector, dated.encoded, undefined, at);
    expect(await result(asOf)).toBe("OK");
    expect(await result(asOf + 1n)).toBe("kanon_rev_invalid");
    expect(await result(NOW)).toBe("kanon_rev_invalid");
    expect(await verify(aNonce, holders.A.vector, aProof.encoded, undefined, asOf)).toBe("kanon_rev_invalid");
  });

  it("dated: refuses a moment before the issue and one that is not before the synced block", async () => {
    const synced = await sync(holders.A);
    await expect(prove(holders.A, nonce(), { asOf: synced.issuedAt - 1n })).rejects.toMatchObject({ code: "not_issued_yet" });
    await expect(prove(holders.A, nonce(), { from: synced, asOf: BigInt(synced.blockTimestamp) })).rejects.toMatchObject({ code: "as_of_in_future" });
    const asOf = synced.issuedAt - 1n;
    await expect(prove(holders.A, nonce(), { asOf, from: { ...synced, issuedAt: asOf } })).rejects.toMatchObject({ code: "witnessFailed" });
  });

  it("dated: the registry refuses a moment that is not before its block", async () => {
    const n = nonce();
    const asOf = (await sync(holders.A)).issuedAt;
    const dated = await prove(holders.A, n, { asOf });
    const later = BigInt((await reader.getLatestBlock()).timestamp) + 100_000n;
    const r = await verifyNonRevocationPresentation(reader, poseidon, proofRequest(n, later), clPresentation(holders.A.vector, dated.encoded), { staleRetryMs: 0 });
    expect(r).toMatchObject({ ok: false, reason: "kanon_rev_as_of" });
  });

  it("refuses an rpc head older than 30 s", async () => {
    await mine();
    const head = await reader.getLatestBlock();
    expect(await verify(bNonce, holders.B.vector, bProof.encoded, () => head.timestamp + 31)).toBe("kanon_rev_rpc");
    expect(await verify(bNonce, holders.B.vector, bProof.encoded, () => head.timestamp + 30)).toBe("OK");
  });

  it("revoke: A stays OK inside grace, then ROOT_NOT_ACCEPTED, and B proves again on the new root", async () => {
    const issuer = new KanonRevocationIssuer(issuerClient, credDefId);
    const [result] = await issuer.revoke([holders.A.index]);
    expect(result.changed).toBe(1);
    const entry = await reader.getRevocationEntry(credDefId, holders.A.index);
    expect(entry).toMatchObject({ leaf: holders.A.leaf, issuedAt: aBeforeRevoke.issuedAt });
    expect(entry.revokedAt).toBe(BigInt((await reader.getRevocationRegistryState(credDefId)).revEpochStartedAt));

    expect(await verify(aNonce, holders.A.vector, aProof.encoded)).toBe("OK");
    expect(await verify(bNonce, holders.B.vector, bProof.encoded)).toBe("OK");

    const synced = await sync(holders.A);
    expect(synced).toMatchObject({ revoked: true, revokedAt: entry.revokedAt });
    await expect(prove(holders.A, nonce())).rejects.toMatchObject({ code: "credential_revoked", revokedAt: entry.revokedAt });
    await expect(prove(holders.A, nonce(), { from: { ...synced, revokedAt: LIVE } })).rejects.toMatchObject({ code: "witnessFailed" });

    // A holder that keeps the root from before the revoke can't use the grace for a moment at or after the revoke.
    for (const asOf of [entry.revokedAt, entry.revokedAt + 1n]) {
      const n = nonce();
      const forged = await prove(holders.A, n, { asOf, from: { ...aBeforeRevoke, blockTimestamp: Number(asOf) + 1 } });
      await increaseTime(provider, 2);
      await mine();
      const r = await verifyNonRevocationPresentation(reader, poseidon, proofRequest(n, asOf), clPresentation(holders.A.vector, forged.encoded), { staleRetryMs: 0 });
      expect(r).toMatchObject({ ok: false, reason: "kanon_rev_stale" });
    }

    const { value } = await (async () => {
      const r = await reader.getCredentialDefinition(credDefId);
      if (isKanonReadError(r)) throw new Error(r.message);
      const rr = await reader.getKanonRevocationRegistry(r.credentialDefinitionMetadata.kanon.revocation?.revRegId ?? "");
      if (isKanonReadError(rr)) throw new Error(rr.message);
      return rr;
    })();
    await increaseTime(provider, value.graceSeconds + 1);
    expect(await verify(aNonce, holders.A.vector, aProof.encoded)).toBe("kanon_rev_stale");
    expect(await verify(bNonce, holders.B.vector, bProof.encoded)).toBe("kanon_rev_stale");

    const fresh = nonce();
    const again = await prove(holders.B, fresh);
    expect(await verify(fresh, holders.B.vector, again.encoded)).toBe("OK");
  });

  it("dated: a revoked credential still proves every moment before its revoke, and none at or after it", async () => {
    const { issuedAt, revokedAt } = await sync(holders.A);
    for (const asOf of [issuedAt, revokedAt - 1n]) {
      const n = nonce();
      const dated = await prove(holders.A, n, { asOf });
      expect(await verify(n, holders.A.vector, dated.encoded, undefined, asOf)).toBe("OK");
      expect(await verify(n, holders.A.vector, dated.encoded, undefined, revokedAt)).toBe("kanon_rev_invalid");
      expect(await verify(n, holders.A.vector, dated.encoded)).toBe("kanon_rev_invalid");
    }
    for (const asOf of [revokedAt, revokedAt + 1n]) {
      await expect(prove(holders.A, nonce(), { asOf })).rejects.toMatchObject({ code: "credential_revoked", revokedAt });
      await expect(prove(holders.A, nonce(), { asOf, from: { ...(await sync(holders.A)), revokedAt: LIVE } })).rejects.toMatchObject({ code: "witnessFailed" });
    }
  });

  it("sharing a revoked credential on purpose is kanon_revoked", async () => {
    const n = nonce();
    const shared = await prove(holders.A, n, { allowRevoked: true });
    expect(shared.wire.entries[0]).toMatchObject({ credDefId, revoked: true });
    expect(await verify(n, holders.A.vector, shared.encoded)).toBe("kanon_revoked");
  });

  it("binding attack: revoked A cannot prove with B's leaf and path, and B's material passes only as B", async () => {
    await expect(prove(holders.A, nonce(), { indexOf: holders.B })).rejects.toMatchObject({ code: "witnessFailed" });
    const n = nonce();
    const borrowed = await prove(holders.B, n);
    expect(await verify(n, holders.A.vector, borrowed.encoded)).toBe("kanon_rev_invalid");
  });

  const randomLeaf = (): bigint => BigInt(`0x${Buffer.from(randomBytes(30)).toString("hex")}`);

  it("F33: an insert flush and a revoke from one client, and a second client on the same key, run at once", async () => {
    const issuer = new KanonRevocationIssuer(issuerClient, credDefId);
    const sameKey = await connect(admin);
    for (let round = 0; round < 3; round++) {
      const live = issuer.enqueue(randomLeaf());
      await issuer.flush();
      const index = await live;
      const next = issuer.enqueue(randomLeaf());
      const results = await Promise.allSettled([issuer.flush(), issuer.revoke([index]), sameKey.insertRevocationLeaves(credDefId, [randomLeaf()])]);
      expect(results.map((r) => (r.status === "rejected" ? String(r.reason) : r.status))).toEqual(["fulfilled", "fulfilled", "fulfilled"]);
      expect((await reader.getRevocationEntry(credDefId, index)).revokedAt).not.toBe(LIVE);
      expect((await reader.getRevocationEntry(credDefId, await next)).revokedAt).toBe(LIVE);
    }
  });

  it("F7: a verifier node one block behind the holder retries at the next head, and the retry never outlives grace", async () => {
    await mine();
    const behind = await reader.getLatestBlock();
    const issuer = new KanonRevocationIssuer(issuerClient, credDefId);
    const unrelated = issuer.enqueue(randomLeaf());
    await issuer.flush();
    const n = nonce();
    const proof = await prove(holders.B, n);
    const blockTags: number[] = [];
    let pinned = true;
    const lagging = {
      getRevocationOf: (id: string) => reader.getRevocationOf(id),
      getCredDefAttrNames: (id: string) => reader.getCredDefAttrNames(id),
      getLatestBlock: async () => {
        if (pinned) {
          pinned = false;
          return behind;
        }
        return reader.getLatestBlock();
      },
      verifyNonRevocationAt: (id: string, asOf: bigint, p: Parameters<KanonV2Client["verifyNonRevocation"]>[1]) => reader.verifyNonRevocationAt(id, asOf, p),
      verifyNonRevocation: (id: string, p: Parameters<KanonV2Client["verifyNonRevocation"]>[1], at?: Parameters<KanonV2Client["verifyNonRevocation"]>[2]) => {
        blockTags.push(typeof at === "object" ? at.number : (at as number));
        return reader.verifyNonRevocation(id, p, at);
      },
    };
    const run = async (staleRetryMs?: number): Promise<string> => {
      const r = await verifyNonRevocationPresentation(lagging, poseidon, proofRequest(n), clPresentation(holders.B.vector, proof.encoded), { staleRetryMs });
      return r.ok ? "OK" : r.reason;
    };
    expect(await run(0)).toBe("kanon_rev_stale");
    pinned = true;
    blockTags.length = 0;
    expect(await run()).toBe("OK");
    expect(blockTags[0]).toBe(behind.number);
    expect(blockTags[1]).toBeGreaterThan(behind.number);

    await issuer.revoke([await unrelated]);
    const resolved = await reader.getCredentialDefinition(credDefId);
    if (isKanonReadError(resolved)) throw new Error(resolved.message);
    await increaseTime(provider, (resolved.credentialDefinitionMetadata.kanon.revocation?.graceSeconds ?? 600) + 1);
    await mine();
    blockTags.length = 0;
    lagging.getLatestBlock = async () => {
      if (blockTags.length > 0) await mine();
      return reader.getLatestBlock();
    };
    expect(await run()).toBe("kanon_rev_stale");
    expect(new Set(blockTags).size).toBeGreaterThan(1);
  });

  it("the issuer still revokes while its org is SUSPENDED and the registry is paused, and inserts are blocked", async () => {
    await govern(g, [setOrgStatusCall(g, orgUuid, STATUS.SUSPENDED)], `Suspend KNR-2 issuer ${orgUuid}`);
    const registries = await reader.getRegistries();
    const pauser = new Contract(registries.revocationRegistry, PAUSE_ABI, await provider.getSigner(PAUSER_ACCOUNT));
    await (await pauser.pause()).wait();
    try {
      const err = await issuerClient.insertRevocationLeaves(credDefId, [123n]).then(
        () => undefined,
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(KanonV2Error);
      expect((err as KanonV2Error).code).toBe("enforcedPause");
      expect((await issuerClient.revokeRevocationIndices(credDefId, [holders.C.index])).changed).toBe(1);
      expect((await reader.getRevocationEntry(credDefId, holders.C.index)).revokedAt).not.toBe(LIVE);
    } finally {
      await (await pauser.unpause()).wait();
    }
  });
});
