import {
  Interface,
  type JsonRpcError,
  JsonRpcProvider,
  type JsonRpcPayload,
  type JsonRpcResult,
  type TransactionDescription,
  Wallet,
  ZeroHash,
  toQuantity,
} from "ethers";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  type DidResolution,
  KanonConversionError,
  KANON_V2_ABIS,
  type KanonReadResult,
  KanonV2Client,
  KanonV2Error,
  buildChainDidDocument,
  bytes16ToUuid,
  isKanonReadError,
  nextAdminDigest,
  toKanonV2Error,
  uuidToBytes16,
} from "../../src/v2";
import vector from "../vectors/pre-rotation-v2.json";

describe("admin pre-rotation", () => {
  it("computes the digest pinned in pre-rotation-v2.json", () => {
    expect(
      nextAdminDigest({
        chainId: BigInt(vector.chainId),
        orgRegistry: vector.orgRegistry,
        orgUuid: bytes16ToUuid(vector.orgId),
        nextAdmin: vector.nextAdmin,
        salt: vector.salt,
      }),
    ).toBe(vector.digest);
  });

  it.each([
    ["NextAdminAlreadyCommitted", "0x2a1f294a", "nextAdminAlreadyCommitted", [vector.orgId]],
    ["NextAdminMismatch", "0x15a1bfe3", "nextAdminMismatch", [vector.orgId, vector.nextAdmin]],
    ["ZeroDigest", "0x506f3a1b", "zeroDigest", []],
    ["PreRotationActive", "0x9c49f8d5", "preRotationActive", [vector.orgId]],
    ["GovernanceOrgNoPreRotation", "0x6e9bf226", "governanceOrgNoPreRotation", [vector.orgId]],
  ])("maps %s (%s) to %s", (name, selector, code, args) => {
    const data = new Interface(KANON_V2_ABIS.orgRegistry).encodeErrorResult(name, args);
    expect(data.slice(0, 10)).toBe(selector);
    const err = toKanonV2Error({ code: "CALL_EXCEPTION", data, message: "execution reverted" });
    expect(err.code).toBe(code);
    expect(err.contractError).toBe(name);
    expect(err.args).toEqual(args);
  });
});

const VDR = "wyedu";
const ORG = "17c4485e-033f-42db-8a1d-2c8934f1b07d";
const GOVERNANCE_ORG = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";
const RESOLVER = `0x${"88".repeat(20)}`;
const INFO = `0x${"99".repeat(20)}`;
const ORGS = `0x${"0e".repeat(20)}`;
const DIDS = `0x${"0d".repeat(20)}`;
const UNUSED = `0x${"0f".repeat(20)}`;
const HEAD = 4_242;
const SIGNER = new Wallet(`0x${"44".repeat(32)}`);
const ORG_IFACE = new Interface(KANON_V2_ABIS.orgRegistry);
const CONTRACTS = new Map([
  [RESOLVER, new Interface(KANON_V2_ABIS.resolverRegistry)],
  [INFO, new Interface(KANON_V2_ABIS.vdrInfo)],
  [ORGS, ORG_IFACE],
  [DIDS, new Interface(KANON_V2_ABIS.didRegistry)],
]);

interface NodeError {
  code: number;
  message: string;
  data?: unknown;
}

const revert = (data: string): NodeError => ({ code: 3, message: "execution reverted", data });

/** Every JsonRpcProvider answers eth_call by function name from `answers`, and eth_estimateGas with `estimateError`. */
function mockNode(answers: Record<string, unknown[] | NodeError> = {}, estimateError?: NodeError): string[] {
  const doc = buildChainDidDocument({ keys: [{ fragment: "key-1", type: "Ed25519VerificationKey2020", publicKey: new Uint8Array(32).fill(7) }] });
  const all: Record<string, unknown[] | NodeError> = {
    infoOf: [INFO],
    isActive: [true],
    registries: [[ORGS, DIDS, UNUSED, UNUSED, UNUSED]],
    getDid: [{ doc, status: 2, createdAt: 1_700_000_000, updatedAt: 1_700_000_100 }],
    stateOf: [2, 2],
    versionOf: [3, 41],
    alsoKnownAsOf: [[]],
    nextAdminDigestOf: [ZeroHash],
    ...answers,
  };
  const called: string[] = [];
  const answer = ({ id, method, params }: JsonRpcPayload): JsonRpcResult | JsonRpcError => {
    if (method === "eth_chainId") return { id, result: toQuantity(31337) };
    if (method === "eth_blockNumber") return { id, result: toQuantity(HEAD) };
    if (method === "eth_getTransactionCount") return { id, result: "0x0" };
    if (method === "eth_estimateGas" && estimateError !== undefined) return { id, error: estimateError };
    if (method !== "eth_call") return { id, error: { code: -32601, message: `${method} is not mocked` } };
    const { to, data } = (params as [{ to: string; data: string }])[0];
    const iface = CONTRACTS.get(to.toLowerCase()) as Interface;
    const fn = iface.parseTransaction({ data }) as TransactionDescription;
    called.push(fn.name);
    const out = all[fn.name] ?? { code: -32000, message: `${fn.name} is not mocked` };
    return Array.isArray(out) ? { id, result: iface.encodeFunctionResult(fn.fragment, out) } : { id, error: out };
  };
  vi.spyOn(JsonRpcProvider.prototype, "_send").mockImplementation(async (payload) => [payload].flat().map(answer) as JsonRpcResult[]);
  return called;
}

const clients: KanonV2Client[] = [];

async function connect(): Promise<KanonV2Client> {
  const c = await KanonV2Client.connect({ chainId: 31337, rpcUrls: ["http://127.0.0.1:1"], resolverRegistryAddress: RESOLVER, vdr: VDR, signer: SIGNER });
  clients.push(c);
  return c;
}

function ok(r: KanonReadResult<DidResolution>): DidResolution {
  if (isKanonReadError(r)) throw new Error(`${r.error}: ${r.message}`);
  return r;
}

describe("pre-rotation release against a mocked node", () => {
  const did = `did:kanon:${VDR}:org:${ORG}`;

  afterEach(() => {
    for (const c of clients.splice(0)) c.destroy();
    vi.restoreAllMocks();
  });

  it("reports versionOf as versionId", async () => {
    mockNode();
    const resolved = ok(await (await connect()).resolveDid(did));
    expect(resolved.didDocumentMetadata.versionId).toBe("3");
    expect(resolved.didDocument.verificationMethod?.[0].id).toBe(`${did}#key-1`);
  });

  it("leaves versionId out while versionOf is 0", async () => {
    mockNode({ versionOf: [0, 0] });
    const resolved = ok(await (await connect()).resolveDid(did));
    expect(resolved.didDocumentMetadata).not.toHaveProperty("versionId");
    expect(resolved.didDocumentMetadata.kanon).toEqual({ vdr: VDR, vdrActive: true, didStatus: "APPROVED", orgStatus: "APPROVED" });
  });

  const sentRequests = (): JsonRpcPayload[] => vi.mocked(JsonRpcProvider.prototype._send).mock.calls.flatMap(([payload]) => [payload].flat());

  it("reads the record, the version, the states and alsoKnownAs at one block", async () => {
    mockNode({ alsoKnownAsOf: [["did:web:school.example"]] });
    const resolved = ok(await (await connect()).resolveDid(did));
    expect(resolved.didDocument.alsoKnownAs).toEqual(["did:web:school.example"]);
    const tags = Object.fromEntries(
      sentRequests()
        .filter((p) => p.method === "eth_call")
        .map((p) => {
          const [{ to, data }, tag] = p.params as [{ to: string; data: string }, string];
          return [CONTRACTS.get(to.toLowerCase())?.parseTransaction({ data })?.name, tag];
        }),
    );
    const head = toQuantity(HEAD);
    expect(tags).toMatchObject({ getDid: head, stateOf: head, versionOf: head, alsoKnownAsOf: head, isActive: head });
  });

  it("leaves alsoKnownAs out when the list is empty", async () => {
    mockNode();
    expect(ok(await (await connect()).resolveDid(did)).didDocument).not.toHaveProperty("alsoKnownAs");
  });

  it.each([
    ["Besu", { code: 3, message: "Execution reverted", data: "0x" }],
    ["anvil", { code: 3, message: "execution reverted", data: "0x" }],
    ["hardhat", { code: -32603, message: "Error: Transaction reverted without a reason string", data: { message: "Error: Transaction reverted without a reason string", data: "0x" } }],
  ])("resolves on a registry from before alsoKnownAsOf (empty revert from %s)", async (_node, error) => {
    mockNode({ alsoKnownAsOf: error });
    const resolved = ok(await (await connect()).resolveDid(did));
    expect(resolved.didDocument).not.toHaveProperty("alsoKnownAs");
    expect(resolved.didDocumentMetadata.versionId).toBe("3");
  });

  it.each([
    ["a revert with data", revert(ORG_IFACE.encodeErrorResult("ZeroDigest", []))],
    ["a revert whose data the node left out", { code: -32000, message: "execution reverted" }],
    ["out of gas", { code: -32000, message: "Transaction processing could not be completed due to an exception (Out of gas)" }],
    ["a node error", { code: -32603, message: "Internal error" }],
    ["a rate limit", { code: -32005, message: "limit exceeded" }],
  ])("fails with internalError when alsoKnownAsOf answers %s", async (_name, error) => {
    mockNode({ alsoKnownAsOf: error });
    expect(await (await connect()).resolveDid(did)).toMatchObject({ error: "internalError" });
  });

  it("still fails when getDid itself reverts with empty data", async () => {
    mockNode({ getDid: revert("0x"), alsoKnownAsOf: revert("0x") });
    expect(await (await connect()).resolveDid(did)).toMatchObject({ error: "internalError" });
  });

  it("setAlsoKnownAs sends the org id and the full list", async () => {
    const uris = ["did:web:school.example", "https://school.example/"];
    const iface = new Interface(KANON_V2_ABIS.didRegistry);
    mockNode({}, revert(iface.encodeErrorResult("DuplicateAlsoKnownAs", [uris[0]])));
    const err = await (await connect()).setAlsoKnownAs(ORG, uris).catch((e: unknown) => e);
    expect(err).toMatchObject({ code: "duplicateAlsoKnownAs", args: [uris[0]] });
    const data = iface.encodeFunctionData("setAlsoKnownAs", [uuidToBytes16(ORG), uris]);
    expect(sentRequests().find((p) => p.method === "eth_estimateGas")?.params).toEqual([expect.objectContaining({ data })]);
  });

  it("setAlsoKnownAs refuses an entry that is not an absolute URI before any call", async () => {
    const called = mockNode();
    const client = await connect();
    const err = await client.setAlsoKnownAs(ORG, ["did:web:school.example", "school.example"]).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KanonConversionError);
    expect((err as Error).message).toMatch(/^alsoKnownAs\[1\] must be an absolute URI/);
    expect(called).toEqual([]);
  });

  it.each([
    ["GovernanceOrgNoPreRotation", [uuidToBytes16(GOVERNANCE_ORG)], vector.digest, "governanceOrgNoPreRotation"],
    ["NotOrgAdmin", [uuidToBytes16(GOVERNANCE_ORG), SIGNER.address], vector.digest, "notOrgAdmin"],
    ["ZeroDigest", [], ZeroHash, "zeroDigest"],
  ])("commitNextAdmin leaves the checks to the chain and surfaces %s", async (name, args, digest, code) => {
    const called = mockNode({}, revert(ORG_IFACE.encodeErrorResult(name, args)));
    const err = await (await connect()).commitNextAdmin(GOVERNANCE_ORG, digest).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(KanonV2Error);
    expect((err as KanonV2Error).code).toBe(code);
    expect(called).not.toContain("governanceOrgId");
  });

  it("rotateAdmin sends the org id, then the salt, then the new digest", async () => {
    mockNode({}, revert(ORG_IFACE.encodeErrorResult("ZeroDigest", [])));
    await expect((await connect()).rotateAdmin(ORG, vector.salt, vector.digest)).rejects.toThrow(KanonV2Error);
    const sent = vi.mocked(JsonRpcProvider.prototype._send).mock.calls.flatMap(([payload]) => [payload].flat());
    const data = ORG_IFACE.encodeFunctionData("rotateAdmin", [uuidToBytes16(ORG), vector.salt, vector.digest]);
    expect(sent.find((p) => p.method === "eth_estimateGas")?.params).toEqual([expect.objectContaining({ data })]);
  });

  it("getNextAdminDigest is null until a digest is committed", async () => {
    mockNode();
    const client = await connect();
    expect(await client.getNextAdminDigest(ORG)).toBeNull();
    vi.restoreAllMocks();
    mockNode({ nextAdminDigestOf: [vector.digest] });
    expect(await client.getNextAdminDigest(ORG)).toBe(vector.digest);
  });
});
