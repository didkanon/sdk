import { readFileSync } from "node:fs";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";

import { Contract, JsonRpcProvider, Network, Wallet, ZeroHash, hexlify, randomBytes, toQuantity } from "ethers";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import {
  KANON_V2_ABIS,
  KanonV2Client,
  KanonV2Error,
  type KanonReadResult,
  LIVE,
  buildObjectId,
  buildOrgDid,
  entryDates,
  isKanonReadError,
  nextAdminDigest,
  schemaBindingFailures,
  uuidToBytes16,
  uuidV4,
} from "../../src/v2";
import {
  STATUS,
  type VdrGovernance,
  approveDidCalls,
  govern,
  registerGovernedSchemaCall,
  registerOrgCall,
  setDidApprovalRequiredCall,
  setDidStatusCall,
  setGrantCall,
  setOrgStatusCall,
  setSchemaStatusCall,
  vdrGovernance,
} from "./governance.ts";

const deploymentPath = process.env.KANON_V2_DEPLOYMENT;
const rpcUrl = process.env.KANON_V2_RPC_URL ?? "http://127.0.0.1:8545";
const DEAD_RPC = "http://127.0.0.1:1";

interface Deployment {
  chainId: string;
  resolverRegistry: string;
  vdrs: Record<string, { orgRegistry: string }>;
}

function ok<T>(r: KanonReadResult<T>): T {
  if (isKanonReadError(r)) throw new Error(`${r.error}: ${r.message}`);
  return r;
}

async function expectCode(p: Promise<unknown>, code: string): Promise<void> {
  const err = await p.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(KanonV2Error);
  expect((err as KanonV2Error).code).toBe(code);
}

const CRED_DEF_VALUE = {
  primary: { n: "1", s: "2", r: { master_secret: "3", name: "4" }, rctxt: "5", z: "6" },
};
const CL_ACCUM_VALUE = { ...CRED_DEF_VALUE, revocation: { g: "1 1", g_dash: "1 1", h: "1 1", h0: "1 1", pk: "1 1", y: "1 1" } };
const ZERO_ROOT = "4246502362692190979724870399051092888131299617337206362676313193849720805667";
const CAPS = { canRegisterDid: true, canCreateOwnSchemas: true, canIssue: true };

function didDoc(): Parameters<KanonV2Client["registerDid"]>[1] {
  return { keys: [{ fragment: "key-1", type: "Ed25519VerificationKey2020", publicKey: randomBytes(32) }] };
}

describe.skipIf(deploymentPath === undefined)("KanonV2Client against a local chain", () => {
  let deployment: Deployment;
  let vdr: string;
  let chainId: number;
  let provider: JsonRpcProvider;
  let g: VdrGovernance;
  let reader: KanonV2Client;
  const wallets = {
    adminA: Wallet.createRandom(),
    adminB: Wallet.createRandom(),
    adminC: Wallet.createRandom(),
    adminD: Wallet.createRandom(),
    adminE: Wallet.createRandom(),
    memberB: Wallet.createRandom(),
  };
  const clients: KanonV2Client[] = [];
  const orgA = uuidV4();
  const orgB = uuidV4();
  const orgC = uuidV4();
  const orgD = uuidV4();
  let didA: string;
  let didB: string;
  let credDefA: string;
  let credDefB: string;
  let governedSchema: string;

  async function clientFor(wallet: { privateKey: string } | undefined, extra: { orgUuid?: string; rpcUrls?: string[] } = {}): Promise<KanonV2Client> {
    const c = await KanonV2Client.connect({
      chainId,
      rpcUrls: extra.rpcUrls ?? [rpcUrl],
      resolverRegistryAddress: deployment.resolverRegistry,
      vdr,
      signer: wallet === undefined ? undefined : new Wallet(wallet.privateKey),
      orgUuid: extra.orgUuid,
    });
    clients.push(c);
    return c;
  }

  beforeAll(async () => {
    deployment = JSON.parse(readFileSync(deploymentPath as string, "utf8")) as Deployment;
    vdr = Object.keys(deployment.vdrs)[0];
    chainId = Number(deployment.chainId);
    provider = new JsonRpcProvider(rpcUrl, undefined, { staticNetwork: Network.from(chainId) });
    for (const w of Object.values(wallets)) {
      await provider.send("hardhat_setBalance", [w.address, toQuantity(10n ** 21n)]);
    }
    const voters = await Promise.all([1, 2, 3].map((i) => provider.getSigner(i)));
    g = await vdrGovernance(provider, deployment.resolverRegistry, vdr, voters);
    reader = await clientFor(undefined);
    didA = buildOrgDid(vdr, orgA);
    didB = buildOrgDid(vdr, orgB);
  });

  afterAll(() => {
    for (const c of clients) c.destroy();
    provider?.destroy();
  });

  it("registers orgs through VDR governance", async () => {
    await govern(
      g,
      [
        registerOrgCall(g, orgA, wallets.adminA.address, "Org A", CAPS),
        registerOrgCall(g, orgB, wallets.adminB.address, "Org B", { ...CAPS, canCreateOwnSchemas: false }),
        registerOrgCall(g, orgC, wallets.adminC.address, "Org C", CAPS),
        registerOrgCall(g, orgD, wallets.adminD.address, "Org D", CAPS),
      ],
      `Register orgs ${orgA} ${orgB} ${orgC} ${orgD}`,
    );
    const orgs = new Contract(deployment.vdrs[vdr].orgRegistry, KANON_V2_ABIS.orgRegistry, provider);
    const a = await orgs.getOrg(uuidToBytes16(orgA));
    expect(a.admin).toBe(wallets.adminA.address);
    expect(Number(a.status)).toBe(STATUS.APPROVED);
    expect(await (await clientFor(wallets.adminA)).getSignerOrgUuid()).toBe(orgA);
    expect(await reader.isVdrActive(vdr)).toBe(true);
    expect(await reader.isVdrActive("nosuchvdr")).toBe(false);
  });

  it("registers DIDs as PENDING, rotates keys while PENDING, and governance approves them in one proposal", async () => {
    expect(await reader.getDidApprovalRequired()).toBe(true);
    const adminA = await clientFor(wallets.adminA);
    const key = randomBytes(32);
    const registered = await adminA.registerDid(orgA, {
      keys: [{ fragment: "key-1", type: "Ed25519VerificationKey2020", publicKey: key }],
      services: [{ fragment: "didcomm", type: "DIDCommMessaging", serviceEndpoint: "https://a.example/didcomm" }],
      relationships: { authentication: ["key-1"], assertionMethod: ["key-1"] },
    });
    expect(registered).toMatchObject({ did: didA, status: "PENDING" });

    const pending = ok(await reader.resolveDid(didA));
    expect(pending.didDocument.id).toBe(didA);
    expect(pending.didDocument.verificationMethod[0].id).toBe(`${didA}#key-1`);
    expect(pending.didDocument.verificationMethod[0].publicKeyMultibase?.startsWith("z6Mk")).toBe(true);
    expect(pending.didDocument.authentication).toEqual([`${didA}#key-1`]);
    expect(pending.didDocument.service?.[0].serviceEndpoint).toBe("https://a.example/didcomm");
    expect(pending.didDocumentMetadata.deactivated).toBe(false);
    expect(pending.didDocumentMetadata.kanon).toEqual({ vdr, vdrActive: true, didStatus: "PENDING", orgStatus: "APPROVED" });
    expect(pending.didDocumentMetadata.versionId).toBe("1");

    await adminA.updateDid(orgA, {
      keys: [
        { fragment: "key-1", type: "Ed25519VerificationKey2020", publicKey: key },
        { fragment: "key-2", type: "EcdsaSecp256k1VerificationKey2019", publicKey: hexlify(new Uint8Array([2, ...randomBytes(32)])) },
      ],
      relationships: { authentication: ["key-1", "key-2"] },
    });
    const updated = ok(await reader.resolveDid(didA));
    expect(updated.didDocument.verificationMethod).toHaveLength(2);
    expect(updated.didDocument.service).toBeUndefined();
    expect(updated.didDocumentMetadata.versionId).toBe("2");

    await (await clientFor(wallets.adminB)).registerDid(orgB, didDoc());
    await (await clientFor(wallets.adminC)).registerDid(orgC, didDoc());
    await govern(g, approveDidCalls(g, [orgA, orgB, orgC]), `Approve DIDs ${orgA} ${orgB} ${orgC}`);
    for (const did of [didA, didB, buildOrgDid(vdr, orgC)]) {
      expect(ok(await reader.resolveDid(did)).didDocumentMetadata.kanon.didStatus).toBe("APPROVED");
    }
    expect(ok(await reader.resolveDid(didA)).didDocumentMetadata.versionId).toBe("2");

    const missing = await reader.resolveDid(buildOrgDid(vdr, uuidV4()));
    expect(isKanonReadError(missing) && missing.error).toBe("notFound");
    const noVdr = await reader.resolveDid(buildOrgDid("nosuchvdr", uuidV4()));
    expect(isKanonReadError(noVdr) && noVdr.error).toBe("notFound");
    const invalid = await reader.resolveDid("did:kanon:org:0x1234");
    expect(isKanonReadError(invalid) && invalid.error).toBe("invalidDid");
  });

  it("setAlsoKnownAs replaces and clears the list as new versions, and updateDid keeps it", async () => {
    const adminA = await clientFor(wallets.adminA);
    const before = ok(await reader.resolveDid(didA));
    expect(before.didDocument).not.toHaveProperty("alsoKnownAs");

    expect((await adminA.setAlsoKnownAs(orgA, ["did:web:a.example", "https://a.example/"])).did).toBe(didA);
    const set = ok(await reader.resolveDid(didA));
    expect(set.didDocument).toEqual({ ...before.didDocument, alsoKnownAs: ["did:web:a.example", "https://a.example/"] });
    expect(set.didDocumentMetadata.versionId).toBe("3");

    await adminA.updateDid(orgA, didDoc());
    const rotated = ok(await reader.resolveDid(didA));
    expect(rotated.didDocument.alsoKnownAs).toEqual(["did:web:a.example", "https://a.example/"]);
    expect(rotated.didDocumentMetadata.versionId).toBe("4");

    await expectCode(adminA.setAlsoKnownAs(orgA, ["did:web:a.example", "did:web:a.example"]), "duplicateAlsoKnownAs");
    await expectCode(adminA.setAlsoKnownAs(orgA, Array.from({ length: 17 }, (_, i) => `did:web:a${i}.example`)), "tooManyEntries");
    await expectCode(adminA.setAlsoKnownAs(orgA, [`did:web:${"a".repeat(505)}`]), "fieldTooLarge");
    await expectCode((await clientFor(wallets.adminB)).setAlsoKnownAs(orgA, []), "notOrgAdmin");

    await adminA.setAlsoKnownAs(orgA, []);
    const cleared = ok(await reader.resolveDid(didA));
    expect(cleared.didDocument).not.toHaveProperty("alsoKnownAs");
    expect(cleared.didDocumentMetadata.versionId).toBe("5");
  });

  it("changes DID status only through governance and has no org admin deactivate", async () => {
    const adminC = await clientFor(wallets.adminC);
    expect((adminC as unknown as Record<string, unknown>).deactivateDid).toBeUndefined();
    await govern(g, [setDidStatusCall(g, orgC, STATUS.ARCHIVED)], `Archive DID ${orgC}`);
    const archived = ok(await reader.resolveDid(buildOrgDid(vdr, orgC)));
    expect(archived.didDocumentMetadata.deactivated).toBe(true);
    expect(archived.didDocumentMetadata.kanon.didStatus).toBe("ARCHIVED");
    await expectCode(adminC.updateDid(orgC, didDoc()), "didNotActive");
    await expectCode(adminC.setAlsoKnownAs(orgC, ["did:web:c.example"]), "didNotActive");
  });

  it("registers a new DID as APPROVED at once when governance turns didApprovalRequired off", async () => {
    await govern(g, [setDidApprovalRequiredCall(g, false)], `DIDs need no approval ${orgD}`);
    expect(await reader.getDidApprovalRequired()).toBe(false);
    expect((await (await clientFor(wallets.adminD)).registerDid(orgD, didDoc())).status).toBe("APPROVED");
    await govern(g, [setDidApprovalRequiredCall(g, true)], `DIDs need approval again ${orgD}`);
    expect(await reader.getDidApprovalRequired()).toBe(true);
  });

  it("publishes an org-owned schema and a KNR-2 revocable cred def that points to its registry", async () => {
    const adminA = await clientFor(wallets.adminA);
    const governanceDid = buildOrgDid(vdr, g.governanceOrgUuid);
    await expectCode(
      adminA.registerOrgSchema({ issuerId: governanceDid, name: "x", version: "1.0", attrNames: ["a"] }),
      "governedSchema",
    );
    await expectCode(
      adminA.registerOrgSchema({ issuerId: didB, name: "x", version: "1.0", attrNames: ["a"] }),
      "issuerMismatch",
    );

    const { schemaId } = await adminA.registerOrgSchema({ issuerId: didA, name: "diploma", version: "1.0", attrNames: ["name", "degree"] });
    expect(schemaId.startsWith(`${didA}/anoncreds/v0/SCHEMA/`)).toBe(true);
    const schema = ok(await reader.getSchema(schemaId));
    expect(schema.schema).toEqual({ issuerId: didA, name: "diploma", version: "1.0", attrNames: ["name", "degree"] });
    expect(schema.schemaMetadata.kanon).toEqual({ vdr, vdrActive: true, kind: "ORG_OWNED", status: "APPROVED", ownerOrgStatus: "APPROVED" });

    for (const revocable of [false, true]) {
      await expectCode(
        adminA.registerCredentialDefinition({ issuerId: didA, schemaId, tag: "accum", value: CL_ACCUM_VALUE, revocable }),
        "revocationKeyNotAllowed",
      );
    }

    const registered = await adminA.registerCredentialDefinition({
      issuerId: didA,
      schemaId,
      tag: "default",
      type: "CL",
      value: CRED_DEF_VALUE,
      revocable: true,
    });
    credDefA = registered.credentialDefinitionId;
    const revRegDefId = registered.revocationRegistryDefinitionId as string;
    expect(revRegDefId.startsWith(`${didA}/anoncreds/v0/REV_REG_DEF/`)).toBe(true);

    const credDef = ok(await reader.getCredentialDefinition(credDefA));
    expect(credDef.credentialDefinition).toEqual({ issuerId: didA, schemaId, type: "CL", tag: "default", value: CRED_DEF_VALUE });
    expect(credDef.credentialDefinitionMetadata.kanon.authorization).toEqual({
      credDef: "APPROVED",
      issuerOrg: "APPROVED",
      did: "APPROVED",
      schema: "APPROVED",
      grant: "APPROVED",
      schemaOwnerOrg: "APPROVED",
      schemaKind: "ORG_OWNED",
      authorized: true,
    });
    const registries = await reader.getRegistries();
    expect(credDef.credentialDefinitionMetadata.kanon.revocation).toEqual({
      revRegId: revRegDefId,
      type: "KANON_NONREV_V2",
      registry: registries.revocationRegistry,
      circuit: 2,
      depth: 24,
      graceSeconds: 60,
    });
    expect(await reader.getRevocationOf(credDefA)).toEqual({ status: "APPROVED", revRegId: revRegDefId });

    expect(ok(await reader.getKanonRevocationRegistry(revRegDefId))).toEqual({
      revocationRegistryDefinitionId: revRegDefId,
      issuerId: didA,
      credDefId: credDefA,
      revocDefType: "KANON_NONREV_V2",
      value: { root: ZERO_ROOT, revEpoch: 0, revEpochStartedAt: 0, nextIndex: 0, revokedCount: 0, graceSeconds: 60, circuit: 2 },
    });
    const unknownRevReg = await reader.getKanonRevocationRegistry(buildObjectId(didA, "REV_REG_DEF", uuidV4()));
    expect(isKanonReadError(unknownRevReg) && unknownRevReg.error).toBe("notFound");

    const plain = await adminA.registerCredentialDefinition({ issuerId: didA, schemaId, tag: "plain", value: CRED_DEF_VALUE });
    expect(plain.revocationRegistryDefinitionId).toBeUndefined();
    expect(ok(await reader.getCredentialDefinition(plain.credentialDefinitionId)).credentialDefinitionMetadata.kanon.revocation).toBeUndefined();
    expect((await reader.getRevocationOf(plain.credentialDefinitionId)).revRegId).toBeNull();

    const wide = await adminA.registerOrgSchema({
      issuerId: didA,
      name: "wide",
      version: "1.0",
      attrNames: Array.from({ length: 17 }, (_, i) => `a${i}`),
    });
    await expectCode(
      adminA.registerCredentialDefinition({ issuerId: didA, schemaId: wide.schemaId, tag: "wide", value: CRED_DEF_VALUE, revocable: true }),
      "tooManyAttributesForRevocation",
    );

    const wrongType = await reader.getSchema(credDefA);
    expect(isKanonReadError(wrongType) && wrongType.error).toBe("invalid");
    const missing = await reader.getCredentialDefinition(buildObjectId(didA, "CLAIM_DEF", uuidV4()));
    expect(isKanonReadError(missing) && missing.error).toBe("notFound");
  });

  it("puts the issuer DID in authorization, keeps it authorized while SUSPENDED and needs it APPROVED to register a cred def", async () => {
    await govern(g, [setDidStatusCall(g, orgA, STATUS.SUSPENDED)], `Suspend DID ${orgA}`);
    const auth = ok(await reader.getCredDefAuthorization(credDefA));
    expect(auth.did).toBe("SUSPENDED");
    expect(auth.authorized).toBe(true);
    const adminA = await clientFor(wallets.adminA);
    const schemaId = ok(await reader.getCredentialDefinition(credDefA)).credentialDefinition.schemaId;
    await expectCode(
      adminA.registerCredentialDefinition({ issuerId: didA, schemaId, tag: "blocked", value: CRED_DEF_VALUE }),
      "didNotApproved",
    );
    await expectCode(adminA.insertRevocationLeaves(credDefA, [1n]), "didNotApproved");
    await govern(g, [setDidStatusCall(g, orgA, STATUS.APPROVED)], `Restore DID ${orgA}`);
    expect(ok(await reader.getCredDefAuthorization(credDefA)).authorized).toBe(true);
  });

  it("registers a governed schema by governance, grants it and lets a second org issue", async () => {
    const schemaUuid = uuidV4();
    await govern(g, [registerGovernedSchemaCall(g, schemaUuid, "state-diploma", "2.0", ["name", "school", "year"])], `Governed schema ${schemaUuid}`);
    governedSchema = buildObjectId(buildOrgDid(vdr, g.governanceOrgUuid), "SCHEMA", schemaUuid);
    const schema = ok(await reader.getSchema(governedSchema));
    expect(schema.schemaMetadata.kanon.kind).toBe("GOVERNED");
    expect(schema.schema.issuerId).toBe(buildOrgDid(vdr, g.governanceOrgUuid));

    const adminB = await clientFor(wallets.adminB);
    const input = { issuerId: didB, schemaId: governedSchema, tag: "state", value: CRED_DEF_VALUE, revocable: true };
    await expectCode(adminB.registerCredentialDefinition(input), "grantNotApproved");

    await govern(g, [setGrantCall(g, g.governanceOrgUuid, schemaUuid, orgB, STATUS.APPROVED)], `Grant ${schemaUuid} to ${orgB}`);
    credDefB = (await adminB.registerCredentialDefinition(input)).credentialDefinitionId;
    expect(ok(await reader.getCredDefAuthorization(credDefB))).toEqual({
      credDef: "APPROVED",
      issuerOrg: "APPROVED",
      did: "APPROVED",
      schema: "APPROVED",
      grant: "APPROVED",
      schemaOwnerOrg: "APPROVED",
      schemaKind: "GOVERNED",
      authorized: true,
      vdrActive: true,
    });
    const head = await reader.getLatestBlock();
    expect(await reader.getCredDefSchemaId(credDefB, head)).toBe(governedSchema);
    expect(await schemaBindingFailures(reader, [{ credDefId: credDefB, schemaId: governedSchema }], head)).toEqual([]);
    const orgOwned = (await reader.getCredentialDefinition(credDefA)) as { credentialDefinition: { schemaId: string } };
    expect(await schemaBindingFailures(reader, [{ credDefId: credDefA, schemaId: governedSchema }], head)).toEqual([
      `${credDefA}: schema_id "${governedSchema}" is not the cred def's schema ${orgOwned.credentialDefinition.schemaId}`,
    ]);
    expect(ok(await reader.getCredDefAuthorization(credDefB, head)).authorized).toBe(true);
    expect((await reader.getRevocationOf(credDefB, head)).revRegId).not.toBeNull();

    await adminB.addMember(orgB, wallets.memberB.address);
    const memberB = await clientFor(wallets.memberB);
    await memberB.acceptMembership(orgB);
    expect(await memberB.getSignerOrgUuid()).toBe(orgB);
    const inserted = await memberB.insertRevocationLeaves(credDefB, [11n, 12n]);
    expect(inserted.firstIndex).toBe(0);
    expect(inserted.inserted).toEqual([
      { index: 0, leaf: 11n },
      { index: 1, leaf: 12n },
    ]);
    await expectCode(memberB.insertRevocationLeaves(credDefB, [12n]), "duplicateLeaf");
  });

  it("keeps a cred def authorized after its schema grant is suspended or revoked, and only blocks new cred defs", async () => {
    const schemaUuid = uuidV4();
    await govern(g, [registerGovernedSchemaCall(g, schemaUuid, "state-transcript", "1.0", ["name", "gpa"])], `Governed schema ${schemaUuid}`);
    const schemaId = buildObjectId(buildOrgDid(vdr, g.governanceOrgUuid), "SCHEMA", schemaUuid);
    await govern(g, [setGrantCall(g, g.governanceOrgUuid, schemaUuid, orgB, STATUS.APPROVED)], `Grant ${schemaUuid} to ${orgB}`);
    const adminB = await clientFor(wallets.adminB);
    const input = { issuerId: didB, schemaId, tag: "transcript", value: CRED_DEF_VALUE, revocable: true };
    const credDef = (await adminB.registerCredentialDefinition(input)).credentialDefinitionId;

    await govern(g, [setGrantCall(g, g.governanceOrgUuid, schemaUuid, orgB, STATUS.SUSPENDED)], `Suspend grant ${schemaUuid} for ${orgB}`);
    const suspended = ok(await reader.getCredDefAuthorization(credDef));
    expect(suspended.grant).toBe("SUSPENDED");
    expect(suspended.authorized).toBe(true);
    await expectCode(adminB.registerCredentialDefinition({ ...input, tag: "after-suspend" }), "grantNotApproved");

    await govern(g, [setGrantCall(g, g.governanceOrgUuid, schemaUuid, orgB, STATUS.REVOKED)], `Revoke grant ${schemaUuid} for ${orgB}`);
    const auth = ok(await reader.getCredDefAuthorization(credDef));
    expect(auth.grant).toBe("REVOKED");
    expect(auth.authorized).toBe(true);
    expect(ok(await reader.getCredentialDefinition(credDef)).credentialDefinitionMetadata.kanon.authorization.authorized).toBe(true);
    await expectCode(adminB.registerCredentialDefinition({ ...input, tag: "after-revoke" }), "grantNotApproved");
    const memberB = await clientFor(wallets.memberB);
    expect((await memberB.insertRevocationLeaves(credDef, [21n])).firstIndex).toBe(0);
  });

  it("lists APPROVED and ARCHIVED governed schemas for verifiers and drops suspended and revoked ones (GOV-017, VER-009)", async () => {
    const latest = async (): Promise<number> => (await reader.getLatestBlock()).number;
    const from = await latest();
    const kept = uuidV4();
    const archived = uuidV4();
    const suspended = uuidV4();
    const revoked = uuidV4();
    await govern(
      g,
      [
        registerGovernedSchemaCall(g, kept, "state-id", "1.0", ["name"]),
        registerGovernedSchemaCall(g, archived, "state-id", "0.9", ["name"]),
        registerGovernedSchemaCall(g, suspended, "state-old", "1.0", ["name"]),
        registerGovernedSchemaCall(g, revoked, "state-bad", "1.0", ["name"]),
      ],
      `Governed schemas ${kept} ${archived} ${suspended} ${revoked}`,
    );
    const owner = buildOrgDid(vdr, g.governanceOrgUuid);
    const id = (uuid: string): string => buildObjectId(owner, "SCHEMA", uuid);
    const page = async (fromBlock: number): Promise<string[]> =>
      (await reader.listGovernedSchemas(fromBlock, await latest())).map((e) => e.schemaId);
    expect(await page(from)).toEqual([id(kept), id(archived), id(suspended), id(revoked)]);

    await govern(
      g,
      [
        setSchemaStatusCall(g, g.governanceOrgUuid, archived, STATUS.ARCHIVED),
        setSchemaStatusCall(g, g.governanceOrgUuid, suspended, STATUS.SUSPENDED),
        setSchemaStatusCall(g, g.governanceOrgUuid, revoked, STATUS.REVOKED),
      ],
      `Archive ${archived}, suspend ${suspended}, revoke ${revoked}`,
    );
    const list = await reader.listGovernedSchemas(from, await latest());
    expect(list).toEqual([
      { schemaId: id(kept), schema: { issuerId: owner, name: "state-id", version: "1.0", attrNames: ["name"] }, status: "APPROVED", blockNumber: expect.any(Number), txHash: expect.any(String) },
      { schemaId: id(archived), schema: { issuerId: owner, name: "state-id", version: "0.9", attrNames: ["name"] }, status: "ARCHIVED", blockNumber: expect.any(Number), txHash: expect.any(String) },
    ]);
    const all = await page(0);
    expect(all).toContain(governedSchema);
    expect(all).not.toContain(id(suspended));
    expect(all).not.toContain(id(revoked));
    expect(all.every((schemaId) => schemaId.startsWith(`${owner}/`))).toBe(true);
  });

  it("keeps past credentials authorized when governance suspends the issuer, which can still revoke but not issue", async () => {
    await govern(g, [setOrgStatusCall(g, orgB, STATUS.SUSPENDED)], `Suspend ${orgB}`);
    const auth = ok(await reader.getCredDefAuthorization(credDefB));
    expect(auth.authorized).toBe(true);
    expect(auth.issuerOrg).toBe("SUSPENDED");
    expect(auth.vdrActive).toBe(true);

    const memberB = await clientFor(wallets.memberB);
    await expectCode(memberB.insertRevocationLeaves(credDefB, [13n]), "orgNotApproved");
    expect((await memberB.revokeRevocationIndices(credDefB, [1])).changed).toBe(1);
    expect((await memberB.revokeRevocationIndices(credDefB, [1])).changed).toBe(0);
    const state = await reader.getRevocationRegistryState(credDefB);
    expect(state).toMatchObject({ exists: true, revEpoch: 1, revokedCount: 1, nextIndex: 2 });
    const revokedAt = BigInt(state.revEpochStartedAt);
    const live = await reader.getRevocationEntry(credDefB, 0);
    expect(live).toMatchObject({ leaf: 11n, revokedAt: LIVE });
    expect(await reader.getRevocationEntry(credDefB, 1)).toEqual({ leaf: 12n, issuedAt: live.issuedAt, revokedAt });
    const chunk = await reader.getRevocationChunk(credDefB, 0);
    expect(chunk.leaves.slice(0, 3)).toEqual([11n, 12n, 0n]);
    expect(chunk.times.slice(0, 3).map(entryDates)).toEqual([
      { issuedAt: live.issuedAt, revokedAt: LIVE },
      { issuedAt: live.issuedAt, revokedAt },
      { issuedAt: 0n, revokedAt: 0n },
    ]);

    await expectCode(
      memberB.registerCredentialDefinition({ issuerId: didB, schemaId: governedSchema, tag: "again", value: CRED_DEF_VALUE }),
      "orgNotApproved",
    );
  });

  it("stops a member of org B from writing for org A", async () => {
    const memberB = await clientFor(wallets.memberB);
    await expectCode(memberB.revokeRevocationIndices(credDefA, [0]), "notOrgMember");
    await expectCode(memberB.addMember(orgA, Wallet.createRandom().address), "notOrgAdmin");
    await expectCode(memberB.updateDid(orgA, didDoc()), "notOrgAdmin");
    const spoofing = await clientFor(wallets.memberB, { orgUuid: orgA });
    await expectCode(spoofing.registerOrgSchema({ issuerId: didA, name: "evil", version: "1.0", attrNames: ["a"] }), "notOrgMember");
  });

  it("falls back to the next rpc url on a network error", async () => {
    const fallback = await clientFor(undefined, { rpcUrls: [DEAD_RPC, rpcUrl] });
    expect(ok(await fallback.resolveDid(didA)).didDocument.id).toBe(didA);
    const adminA = await clientFor(wallets.adminA, { rpcUrls: [DEAD_RPC, rpcUrl] });
    const { schemaId } = await adminA.registerOrgSchema({ issuerId: didA, name: "fallback", version: "1.0", attrNames: ["a"] });
    expect(ok(await fallback.getSchema(schemaId)).schema.name).toBe("fallback");
    await expect(
      KanonV2Client.connect({ chainId, rpcUrls: [DEAD_RPC], resolverRegistryAddress: deployment.resolverRegistry, vdr }),
    ).rejects.toMatchObject({ code: "rpcUnavailable" });
  });

  it("CLI-2: a receipt lost on the first rpc url never sends the write a second time", async () => {
    let dropped = 0;
    const proxy: Server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        if (dropped < 2 && body.includes("eth_getTransactionReceipt")) {
          dropped++;
          req.socket.destroy();
          return;
        }
        fetch(rpcUrl, { method: "POST", headers: { "content-type": "application/json" }, body })
          .then(async (r) => res.writeHead(r.status, { "content-type": "application/json" }).end(await r.text()))
          .catch(() => req.socket.destroy());
      });
    });
    await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", () => r()));
    try {
      const flaky = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
      const adminA = await clientFor(wallets.adminA, { rpcUrls: [flaky, rpcUrl] });
      const nonce = await provider.getTransactionCount(wallets.adminA.address);
      const leaf = BigInt(hexlify(randomBytes(30)));
      const inserted = await adminA.insertRevocationLeaves(credDefA, [leaf]);
      expect(inserted.inserted.map((x) => x.leaf)).toEqual([leaf]);
      const revoker = await clientFor(wallets.adminA, { rpcUrls: [flaky, rpcUrl] });
      const revoked = await revoker.revokeRevocationIndices(credDefA, [inserted.firstIndex]);
      expect(revoked.changed).toBe(1);
      expect(dropped).toBe(2);
      expect(await provider.getTransactionCount(wallets.adminA.address)).toBe(nonce + 2);
    } finally {
      await new Promise((r) => proxy.close(r));
    }
  });

  it("F74: transferAdmin only offers the role, the offer can be withdrawn, and acceptAdmin takes it", async () => {
    const next = Wallet.createRandom();
    await provider.send("hardhat_setBalance", [next.address, toQuantity(10n ** 21n)]);
    const adminD = await clientFor(wallets.adminD);
    const orgs = new Contract(deployment.vdrs[vdr].orgRegistry, KANON_V2_ABIS.orgRegistry, provider);
    await adminD.transferAdmin(orgD, next.address);
    expect(await reader.getPendingAdmin(orgD)).toBe(next.address);
    expect((await orgs.getOrg(uuidToBytes16(orgD))).admin).toBe(wallets.adminD.address);
    await adminD.cancelAdminTransfer(orgD);
    expect(await reader.getPendingAdmin(orgD)).toBeNull();
    await adminD.transferAdmin(orgD, next.address);
    await (await clientFor(next, { orgUuid: orgD })).acceptAdmin(orgD);
    expect((await orgs.getOrg(uuidToBytes16(orgD))).admin).toBe(next.address);
    expect(await reader.getPendingAdmin(orgD)).toBeNull();
  });

  it("admin pre-rotation: only the committed cold key rotates, with its salt, and transferAdmin waits", async () => {
    const orgE = uuidV4();
    const cold = Wallet.createRandom();
    const nextCold = Wallet.createRandom();
    await provider.send("hardhat_setBalance", [cold.address, toQuantity(10n ** 21n)]);
    await govern(g, [registerOrgCall(g, orgE, wallets.adminE.address, "Org E", CAPS)], `Register org ${orgE}`);
    const { orgRegistry } = await reader.getRegistries();
    const salt = hexlify(randomBytes(32));
    const digest = nextAdminDigest({ chainId, orgRegistry, orgUuid: orgE, nextAdmin: cold.address, salt });
    const adminE = await clientFor(wallets.adminE);

    expect(await reader.getNextAdminDigest(orgE)).toBeNull();
    await expectCode(adminE.commitNextAdmin(g.governanceOrgUuid, digest), "notOrgAdmin");
    await expectCode(adminE.commitNextAdmin(orgE, ZeroHash), "zeroDigest");
    await adminE.commitNextAdmin(orgE, digest);
    expect(await reader.getNextAdminDigest(orgE)).toBe(digest);
    await expectCode(adminE.commitNextAdmin(orgE, digest), "nextAdminAlreadyCommitted");
    await expectCode(adminE.transferAdmin(orgE, nextCold.address), "preRotationActive");

    const nextSalt = hexlify(randomBytes(32));
    const nextDigest = nextAdminDigest({ chainId, orgRegistry, orgUuid: orgE, nextAdmin: nextCold.address, salt: nextSalt });
    const coldE = await clientFor(cold);
    await expectCode(adminE.rotateAdmin(orgE, salt, nextDigest), "nextAdminMismatch");
    await expectCode(coldE.rotateAdmin(orgE, nextSalt, nextDigest), "nextAdminMismatch");
    await coldE.rotateAdmin(orgE, salt, nextDigest);

    const orgs = new Contract(orgRegistry, KANON_V2_ABIS.orgRegistry, provider);
    expect((await orgs.getOrg(uuidToBytes16(orgE))).admin).toBe(cold.address);
    expect(await reader.getNextAdminDigest(orgE)).toBe(nextDigest);
    await expectCode(adminE.addMember(orgE, Wallet.createRandom().address), "notOrgAdmin");
  });

  it("rejects a wrong chain id", async () => {
    await expect(
      KanonV2Client.connect({ chainId: 1947, rpcUrls: [rpcUrl], resolverRegistryAddress: deployment.resolverRegistry, vdr }),
    ).rejects.toMatchObject({ code: "chainIdMismatch" });
  });
});
