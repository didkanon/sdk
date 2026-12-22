import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";

import { Interface, Transaction, type TransactionRequest, type TransactionResponse, Wallet, keccak256, makeError, toQuantity } from "ethers";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import {
  KANON_V2_ABIS,
  type KanonPoseidon,
  KanonRevocationIssuer,
  KanonV2Client,
  VERIFY_GAS,
  loadKanonPoseidon,
  verifyNonRevocationPresentation,
} from "../../src/v2";
import vectors from "../vectors/revocation-v2.json";

const CHAIN_ID = 31337;
const RESOLVER = `0x${"88".repeat(20)}`;
const INFO = `0x${"99".repeat(20)}`;
const REVOCATION = `0x${"aa".repeat(20)}`;
const VDR = vectors.ids.vdr;
const CRED_DEF_ID = vectors.ids.credDefId;

const resolverIface = new Interface(KANON_V2_ABIS.resolverRegistry);
const infoIface = new Interface(KANON_V2_ABIS.vdrInfo);
const revocationIface = new Interface(KANON_V2_ABIS.revocationRegistry);
const credDefIface = new Interface(KANON_V2_ABIS.credDefRegistry);
const orgIface = new Interface(KANON_V2_ABIS.orgRegistry);
const REGISTRY = `0x${"ab".repeat(20)}`;
const SCHEMA_OWNER = "0x0123456789ab4def8123456789abcdef";
const SCHEMA_UUID = "0x9b2f6c1e8d4a4f0ba1c23d4e5f60718a";

interface RpcRequest {
  id: number;
  method: string;
  params: unknown[];
}

/** A JSON-RPC node with a head `lagSeconds` old. It can drop requests and fake the few contract calls the sdk makes. */
class MockNode {
  hits = 0;
  dropNext = 0;
  dropSendReply = false;
  sent: Transaction[] = [];
  ethCalls: { to: string; data: string; gas?: string; blockTag?: unknown }[] = [];
  rejectReusedNonce = true;
  stuckNonceCount = false;
  callErrors: Record<string, unknown>[] = [];
  replayError?: Record<string, unknown>;
  receiptStatus = "0x1";
  private server?: Server;

  constructor(
    private readonly lagSeconds: number,
    private readonly blockNumber = 1_000,
  ) {}

  get url(): string {
    return `http://127.0.0.1:${(this.server?.address() as AddressInfo).port}`;
  }

  async start(): Promise<void> {
    this.server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        this.hits++;
        if (this.dropNext > 0) {
          this.dropNext--;
          req.socket.destroy();
          return;
        }
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as RpcRequest | RpcRequest[];
        const out = Array.isArray(body) ? body.map((m) => this.answer(m)) : this.answer(body);
        if (this.dropSendReply && [body].flat().some((m) => m.method === "eth_sendRawTransaction")) {
          req.socket.destroy();
          return;
        }
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(out));
      });
    });
    await new Promise<void>((r) => this.server?.listen(0, "127.0.0.1", () => r()));
  }

  async stop(): Promise<void> {
    await new Promise((r) => this.server?.close(r));
  }

  private block(): Record<string, unknown> {
    return {
      number: toQuantity(this.blockNumber),
      hash: `0x${"11".repeat(32)}`,
      parentHash: `0x${"22".repeat(32)}`,
      nonce: "0x0000000000000000",
      sha3Uncles: `0x${"33".repeat(32)}`,
      logsBloom: `0x${"00".repeat(256)}`,
      transactionsRoot: `0x${"44".repeat(32)}`,
      stateRoot: `0x${"55".repeat(32)}`,
      receiptsRoot: `0x${"66".repeat(32)}`,
      miner: `0x${"77".repeat(20)}`,
      difficulty: "0x0",
      totalDifficulty: "0x0",
      extraData: "0x",
      size: "0x1",
      gasLimit: "0x5f5e100",
      gasUsed: "0x0",
      timestamp: toQuantity(Math.floor(Date.now() / 1000) - this.lagSeconds),
      transactions: [],
      uncles: [],
      baseFeePerGas: "0x0",
      mixHash: `0x${"00".repeat(32)}`,
    };
  }

  private call(tx: { to: string; data: string; gas?: string }): string {
    this.ethCalls.push(tx);
    const to = tx.to.toLowerCase();
    if (to === RESOLVER) {
      const f = resolverIface.parseTransaction({ data: tx.data });
      if (f?.name === "infoOf") return resolverIface.encodeFunctionResult("infoOf", [INFO]);
      if (f?.name === "isActive") return resolverIface.encodeFunctionResult("isActive", [true]);
    }
    if (to === INFO) {
      const r = `0x${"ab".repeat(20)}`;
      return infoIface.encodeFunctionResult("registries", [[r, r, r, r, REVOCATION]]);
    }
    if (to === REGISTRY) {
      const f = credDefIface.parseTransaction({ data: tx.data });
      if (f?.name === "getCredDef") {
        const z16 = `0x${"00".repeat(16)}`;
        return credDefIface.encodeFunctionResult("getCredDef", [[f.args[0], SCHEMA_OWNER, SCHEMA_UUID, 1, z16, "t", "0x7b7d", keccak256("0x7b7d"), 1, 1]]);
      }
      const o = orgIface.parseTransaction({ data: tx.data });
      if (o?.name === "capabilitiesOf") {
        return orgIface.encodeFunctionResult("capabilitiesOf", [[true, false, String(o.args[0]) === SCHEMA_OWNER]]);
      }
    }
    if (to === REVOCATION) {
      const f = revocationIface.parseTransaction({ data: tx.data });
      if (f?.name === "verifyNonRevocation") return revocationIface.encodeFunctionResult("verifyNonRevocation", [0]);
      if (f?.name === "registryOf") return revocationIface.encodeFunctionResult("registryOf", [[true, 2, 0, 0, 0, 0, 0, 0]]);
    }
    throw new Error(`unexpected eth_call to ${to}`);
  }

  private receipt(tx: Transaction): Record<string, unknown> {
    return {
      transactionHash: tx.hash,
      transactionIndex: "0x0",
      blockHash: `0x${"11".repeat(32)}`,
      blockNumber: toQuantity(this.blockNumber),
      from: tx.from,
      to: tx.to,
      cumulativeGasUsed: "0x5208",
      gasUsed: "0x5208",
      effectiveGasPrice: "0x0",
      contractAddress: null,
      logs: [],
      logsBloom: `0x${"00".repeat(256)}`,
      status: this.receiptStatus,
      type: toQuantity(tx.type ?? 0),
    };
  }

  private answer(m: RpcRequest): Record<string, unknown> {
    const ok = (result: unknown): Record<string, unknown> => ({ jsonrpc: "2.0", id: m.id, result });
    const err = (message: string): Record<string, unknown> => ({ jsonrpc: "2.0", id: m.id, error: { code: -32000, message } });
    switch (m.method) {
      case "eth_chainId":
        return ok(toQuantity(CHAIN_ID));
      case "eth_blockNumber":
        return ok(toQuantity(this.blockNumber));
      case "eth_getBlockByNumber":
        return ok(this.block());
      case "eth_call": {
        const replay = (m.params[0] as { from?: string }).from !== undefined;
        const callError = replay && this.replayError !== undefined ? this.replayError : this.callErrors.shift();
        if (callError !== undefined) {
          this.ethCalls.push(m.params[0] as { to: string; data: string });
          return { jsonrpc: "2.0", id: m.id, error: callError };
        }
        try {
          return ok(this.call({ ...(m.params[0] as { to: string; data: string; gas?: string }), blockTag: m.params[1] }));
        } catch (e) {
          return err((e as Error).message);
        }
      }
      case "eth_getTransactionCount":
        return ok(toQuantity(this.stuckNonceCount ? 0 : this.sent.length));
      case "eth_estimateGas":
        return ok("0x30000");
      case "eth_gasPrice":
      case "eth_maxPriorityFeePerGas":
        return ok("0x0");
      case "eth_sendRawTransaction": {
        const tx = Transaction.from(m.params[0] as string);
        if (this.rejectReusedNonce && tx.nonce !== this.sent.length) return err(`nonce too low: next nonce ${this.sent.length}, tx nonce ${tx.nonce}`);
        this.sent.push(tx);
        return ok(keccak256(m.params[0] as string));
      }
      case "eth_getTransactionReceipt": {
        const tx = this.sent.find((t) => t.hash === m.params[0]);
        return ok(tx === undefined ? null : this.receipt(tx));
      }
      case "eth_getTransactionByHash":
        return ok(null);
      default:
        return err(`method ${m.method} not mocked`);
    }
  }
}

const nodes: MockNode[] = [];
const clients: KanonV2Client[] = [];

async function node(lagSeconds: number): Promise<MockNode> {
  const n = new MockNode(lagSeconds);
  await n.start();
  nodes.push(n);
  return n;
}

async function connect(urls: string[], signer?: Wallet): Promise<KanonV2Client> {
  const c = await KanonV2Client.connect({ chainId: CHAIN_ID, rpcUrls: urls, resolverRegistryAddress: RESOLVER, vdr: VDR, signer });
  clients.push(c);
  return c;
}

const nowSeconds = (): number => Math.floor(Date.now() / 1000);
const ageOf = async (c: KanonV2Client): Promise<number> => {
  const { timestamp } = await c.getLatestBlock();
  return nowSeconds() - timestamp;
};

let poseidon: KanonPoseidon;

beforeAll(async () => {
  poseidon = await loadKanonPoseidon();
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const c of clients.splice(0)) c.destroy();
  for (const n of nodes.splice(0)) await n.stop();
});

/** VER-002 on the vector presentation with the client's head and a contract stub that always answers OK. */
async function ver002(client: KanonV2Client): Promise<string> {
  const pr = vectors.presentation;
  const r = await verifyNonRevocationPresentation(
    {
      getRevocationOf: async () => ({ status: "APPROVED", revRegId: vectors.ids.revRegDefId }),
      getCredDefAttrNames: async () => [...vectors.slots.attrNames],
      getLatestBlock: () => client.getLatestBlock(),
      verifyNonRevocation: async () => "OK",
    },
    poseidon,
    structuredClone(pr.proofRequest),
    {
      requested_proof: { ...structuredClone(pr.requestedProof), self_attested_attrs: { kanon_nonrev: pr.wire.encoded } },
      identifiers: [{ schema_id: vectors.ids.schemaId, cred_def_id: CRED_DEF_ID }],
    },
  );
  return r.ok ? "ok" : r.reason;
}

describe("RpcPool failover (F31)", () => {
  it("goes back to a recovered fresh primary instead of staying on a lagging fallback", async () => {
    const fresh = await node(0);
    const lagging = await node(3600);
    const client = await connect([fresh.url, lagging.url]);
    expect(await ageOf(client)).toBeLessThan(30);
    fresh.dropNext = 1;
    expect(await ageOf(client)).toBeGreaterThan(30);
    const hits = fresh.hits;
    const after = [await ageOf(client), await ageOf(client), await ageOf(client)];
    expect(after.every((a) => a < 30)).toBe(true);
    expect(fresh.hits).toBeGreaterThan(hits);
    expect(await ver002(client)).toBe("ok");
  });

  it("skips a lagging first url when a later one is fresh", async () => {
    const lagging = await node(3600);
    const fresh = await node(0);
    const client = await connect([lagging.url, fresh.url]);
    expect(await ageOf(client)).toBeLessThan(30);
    expect(await ver002(client)).toBe("ok");
  });

  it("still fails VER-002 closed with kanon_rev_rpc when every url lags", async () => {
    const a = await node(3600);
    const b = await node(600);
    const client = await connect([a.url, b.url]);
    const age = await ageOf(client);
    expect(age).toBeGreaterThanOrEqual(600);
    expect(age).toBeLessThan(3600);
    expect(await ver002(client)).toBe("kanon_rev_rpc");
  });

  it("moves a url that dropped a request to the back for 30 s, then tries it first again", async () => {
    const primary = await node(0);
    const fallback = await node(0);
    const client = await connect([primary.url, fallback.url]);
    await client.isVdrActive(VDR);
    primary.dropNext = 1;
    await client.isVdrActive(VDR);
    const hits = primary.hits;
    await client.isVdrActive(VDR);
    await client.getLatestBlock();
    expect(primary.hits).toBe(hits);
    const t = Date.now();
    vi.spyOn(Date, "now").mockReturnValue(t + 31_000);
    await client.isVdrActive(VDR);
    expect(primary.hits).toBe(hits + 1);
  });
});

describe("transient network errors on a single url", () => {
  it("retries a dropped connection with backoff and then answers", async () => {
    const n = await node(0);
    const client = await connect([n.url]);
    n.dropNext = 2;
    const hits = n.hits;
    expect(await client.isVdrActive(VDR)).toBe(true);
    expect(n.hits).toBe(hits + 3);
  });

  it("gives up with rpcUnavailable after three tries", async () => {
    const n = await node(0);
    const client = await connect([n.url]);
    n.dropNext = 1_000;
    const hits = n.hits;
    await expect(client.isVdrActive(VDR)).rejects.toMatchObject({ code: "rpcUnavailable" });
    expect(n.hits).toBe(hits + 3);
  });

  it("never retries a revert", async () => {
    const n = await node(0);
    const client = await connect([n.url]);
    n.callErrors.push({ code: 3, message: "execution reverted", data: "0x" });
    const hits = n.hits;
    await expect(client.isVdrActive(VDR)).rejects.toMatchObject({ code: "CALL_EXCEPTION" });
    expect(n.hits).toBe(hits + 1);
  });

  it("never retries an http 4xx", async () => {
    let hits = 0;
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (c: Buffer) => (body += c.toString()));
      req.on("end", () => {
        const { id, method } = JSON.parse(body) as { id: number; method: string };
        if (method === "eth_chainId") {
          res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id, result: toQuantity(CHAIN_ID) }));
          return;
        }
        hits++;
        res.writeHead(403, { "content-type": "application/json" }).end(JSON.stringify({ error: "forbidden" }));
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    try {
      const client = await connect([`http://127.0.0.1:${(server.address() as AddressInfo).port}`]);
      await expect(client.getLatestBlock()).rejects.toMatchObject({ code: "rpcUnavailable" });
      expect(hits).toBe(1);
    } finally {
      await new Promise((r) => server.close(r));
    }
  });
});

describe("node errors on eth_call", () => {
  const nodeError = { code: -32000, message: "Internal error" };
  const resolverCalls = (n: MockNode): number => n.ethCalls.filter((c) => c.to.toLowerCase() === RESOLVER).length;
  const proof = { proof: Array.from({ length: 8 }, () => "1"), root: 1n, nonce: 1n, revealDigest: 1n, presentationTag: 1n, tagSalt: 1n };

  it("fails over to the next url when a view call gets a JSON-RPC error with no revert data", async () => {
    const a = await node(0);
    const b = await node(0);
    const client = await connect([a.url, b.url]);
    a.callErrors.push(nodeError);
    expect(await client.isVdrActive(VDR)).toBe(true);
    expect(resolverCalls(a)).toBe(1);
    expect(resolverCalls(b)).toBe(1);
  });

  it("retries a single url once, then reports rpcUnavailable with the node's message", async () => {
    const n = await node(0);
    const client = await connect([n.url]);
    n.callErrors.push(nodeError);
    expect(await client.isVdrActive(VDR)).toBe(true);
    expect(resolverCalls(n)).toBe(2);
    n.callErrors.push(nodeError, nodeError);
    await expect(client.isVdrActive(VDR)).rejects.toMatchObject({
      code: "rpcUnavailable",
      message: expect.stringContaining("node said: Internal error"),
    });
    expect(resolverCalls(n)).toBe(4);
  });

  it("never fails over a read pinned to a head", async () => {
    const a = await node(0);
    const b = await node(0);
    const client = await connect([a.url, b.url]);
    const head = await client.getLatestBlock();
    expect(head.endpoint).toBe(0);
    a.callErrors.push(nodeError);
    await expect(client.verifyNonRevocation(CRED_DEF_ID, proof, head)).rejects.toBeDefined();
    expect(b.ethCalls.length).toBe(0);
  });

  it("still reports a mined revert as reverted when the replay for its reason gets a node error", async () => {
    const n = await node(0);
    const client = await connect([n.url], Wallet.createRandom());
    n.receiptStatus = "0x0";
    n.replayError = nodeError;
    await expect(client.revokeRevocationIndices(CRED_DEF_ID, [0])).rejects.toMatchObject({ code: "reverted" });
    expect(n.sent.length).toBe(1);
  });

  it("keeps a real revert final, with or without revert data", async () => {
    for (const revert of [
      { code: 3, message: "execution reverted", data: "0x" },
      { code: -32000, message: "Execution reverted" },
    ]) {
      const a = await node(0);
      const b = await node(0);
      const client = await connect([a.url, b.url]);
      a.callErrors.push(revert);
      await expect(client.isVdrActive(VDR)).rejects.toMatchObject({ code: "CALL_EXCEPTION" });
      expect(resolverCalls(a)).toBe(1);
      expect(b.ethCalls.length).toBe(0);
    }
  });
});

/** A signer that can only send, like a JsonRpcSigner on a node-managed account. */
class SendOnlyWallet extends Wallet {
  override connect(provider: Parameters<Wallet["connect"]>[0]): SendOnlyWallet {
    return new SendOnlyWallet(this.signingKey, provider);
  }

  override async signTransaction(): Promise<string> {
    throw makeError("cannot sign", "UNSUPPORTED_OPERATION", { operation: "signTransaction" });
  }

  override async sendTransaction(tx: TransactionRequest): Promise<TransactionResponse> {
    const provider = this.provider;
    if (provider === null) throw new Error("no provider");
    return provider.broadcastTransaction(await super.signTransaction(await this.populateTransaction(tx)));
  }
}

describe("writes from one key (F33)", () => {
  it("never resends a write through a send-only signer when the reply is lost", async () => {
    const n = await node(0);
    const client = await connect([n.url], new SendOnlyWallet(Wallet.createRandom().privateKey));
    n.dropSendReply = true;
    await expect(client.revokeRevocationIndices(CRED_DEF_ID, [0])).rejects.toBeDefined();
    expect(n.sent.length).toBe(1);
  });


  it("two concurrent writes from one client get consecutive nonces", async () => {
    const n = await node(0);
    const client = await connect([n.url], Wallet.createRandom());
    const results = await Promise.allSettled([
      client.revokeRevocationIndices(CRED_DEF_ID, [0]),
      client.revokeRevocationIndices(CRED_DEF_ID, [1]),
    ]);
    expect(results.map((r) => r.status)).toEqual(["fulfilled", "fulfilled"]);
    expect(n.sent.map((t) => t.nonce)).toEqual([0, 1]);
  });

  it("an issuer flush and a revoke at once, and two clients sharing a key, do not clash", async () => {
    const n = await node(0);
    const key = Wallet.createRandom();
    const client = await connect([n.url], key);
    const other = await connect([n.url], new Wallet(key.privateKey));
    const issuer = new KanonRevocationIssuer(client, CRED_DEF_ID);
    const leaf = issuer.enqueue(5n);
    const results = await Promise.allSettled([issuer.flush(), issuer.revoke([0]), other.revokeRevocationIndices(CRED_DEF_ID, [1])]);
    // The mock receipt has no LeafInserted log, so only the insert's own result check fails, after it was sent.
    expect(results.map((r) => r.status)).toEqual(["rejected", "fulfilled", "fulfilled"]);
    expect((results[0] as PromiseRejectedResult).reason).toMatchObject({ message: "LeafInserted events missing from receipt" });
    await expect(leaf).rejects.toBeDefined();
    expect(n.sent.map((t) => t.nonce)).toEqual([0, 1, 2]);
  });

  it("maps a nonce clash to the retryable nonceConflict code", async () => {
    const n = await node(0);
    const client = await connect([n.url], Wallet.createRandom());
    await client.revokeRevocationIndices(CRED_DEF_ID, [0]);
    n.stuckNonceCount = true;
    await expect(client.revokeRevocationIndices(CRED_DEF_ID, [0])).rejects.toMatchObject({ code: "nonceConflict" });
  });
});

describe("verifyNonRevocation gas (VER-002 step 6)", () => {
  it("sends an explicit gas of at least 1,000,000 with the eth_call", async () => {
    const n = await node(0);
    const client = await connect([n.url]);
    const result = await client.verifyNonRevocation(
      CRED_DEF_ID,
      { proof: Array.from({ length: 8 }, () => "1"), root: 1n, nonce: 1n, revealDigest: 1n, presentationTag: 1n, tagSalt: 1n },
      1_000,
    );
    expect(result).toBe("OK");
    const call = n.ethCalls.find((c) => c.to.toLowerCase() === REVOCATION);
    expect(BigInt(call?.gas ?? "0")).toBe(VERIFY_GAS);
    expect(VERIFY_GAS).toBeGreaterThanOrEqual(1_000_000n);
  });
});

describe("reads pinned to a head (F5, CLIENT-SPEC VER-001 rule 2)", () => {
  const proof = { proof: Array.from({ length: 8 }, () => "1"), root: 1n, nonce: 1n, revealDigest: 1n, presentationTag: 1n, tagSalt: 1n };

  it("a read at a head runs on the url that served it, at its block, and never fails over", async () => {
    const a = await node(0);
    const b = await node(0);
    const client = await connect([a.url, b.url]);
    const head = await client.getLatestBlock();
    expect(head.endpoint).toBe(0);
    expect(await client.verifyNonRevocation(CRED_DEF_ID, proof, head)).toBe("OK");
    expect(a.ethCalls.find((c) => c.to.toLowerCase() === REVOCATION)?.blockTag).toBe(toQuantity(head.number));
    a.ethCalls.length = 0;
    expect(await client.getRevocationRegistryState(CRED_DEF_ID, head)).toMatchObject({ exists: true, circuit: 2 });
    expect(a.ethCalls.find((c) => c.to.toLowerCase() === REVOCATION)?.blockTag).toBe(toQuantity(head.number));
    a.dropNext = 1_000;
    await expect(client.verifyNonRevocation(CRED_DEF_ID, proof, head)).rejects.toMatchObject({ code: "rpcUnavailable" });
    await expect(client.getRevocationRegistryState(CRED_DEF_ID, head)).rejects.toMatchObject({ code: "rpcUnavailable" });
    await expect(client.getRevocationChunk(CRED_DEF_ID, 0, head)).rejects.toMatchObject({ code: "rpcUnavailable" });
    await expect(client.getRevocationOf(CRED_DEF_ID, head)).rejects.toMatchObject({ code: "rpcUnavailable" });
    expect(await client.getCredDefAuthorization(CRED_DEF_ID, head)).toMatchObject({ error: "internalError" });
    expect(b.hits).toBe(0);
    expect(await client.verifyNonRevocation(CRED_DEF_ID, proof, head.number)).toBe("OK");
    expect(b.hits).toBeGreaterThan(0);
  });

  it("a head the second url served pins reads to that url", async () => {
    const a = await node(60);
    const b = await node(0);
    const client = await connect([a.url, b.url]);
    const head = await client.getLatestBlock();
    expect(head.endpoint).toBe(1);
    const before = a.ethCalls.length;
    expect(await client.getCredDefSchemaId(CRED_DEF_ID, head)).toBe(`did:kanon:${VDR}:org:01234567-89ab-4def-8123-456789abcdef/anoncreds/v0/SCHEMA/9b2f6c1e-8d4a-4f0b-a1c2-3d4e5f60718a`);
    expect(a.ethCalls.length).toBe(before);
    expect(b.ethCalls.find((c) => c.to.toLowerCase() === REGISTRY)?.blockTag).toBe(toQuantity(head.number));
  });
});

describe("getOrgCapabilities", () => {
  it("reads canIssue from the org registry of the DID's VDR", async () => {
    const client = await connect([(await node(0)).url]);
    const issuer = `did:kanon:${VDR}:org:01234567-89ab-4def-8123-456789abcdef`;
    expect(await client.getOrgCapabilities(issuer)).toEqual({ canRegisterDid: true, canCreateOwnSchemas: false, canIssue: true });
    expect(await client.getOrgCapabilities(`did:kanon:${VDR}:org:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa`)).toMatchObject({ canIssue: false });
  });

  it("returns invalidDid for a non-org DID without a chain read", async () => {
    const n = await node(0);
    const client = await connect([n.url]);
    const before = n.ethCalls.length;
    expect(await client.getOrgCapabilities(CRED_DEF_ID)).toMatchObject({ error: "invalidDid" });
    expect(n.ethCalls.length).toBe(before);
  });
});

describe("rpc urls in sdk errors and config (F79, F54)", () => {
  it("a 403 from a hosted rpc never puts the secret path, query or user info into an error", async () => {
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (c: Buffer) => (body += c.toString()));
      req.on("end", () => {
        const { id, method } = JSON.parse(body) as { id: number; method: string };
        if (method === "eth_chainId") {
          res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id, result: toQuantity(CHAIN_ID) }));
          return;
        }
        res.writeHead(403, { "content-type": "application/json" }).end(JSON.stringify({ error: "invalid project id" }));
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const port = (server.address() as AddressInfo).port;
    try {
      const urls = [`http://127.0.0.1:${port}/v3/SECRET-PATH-KEY`, `http://u:SECRET-PW@127.0.0.1:${port}/rpc?apikey=SECRET-QUERY-KEY`];
      for (const url of urls) {
        const client = await connect([url]);
        const thrown = await client.getLatestBlock().then(
          () => undefined,
          (e: unknown) => e as Error,
        );
        const read = await client.getCredDefAuthorization(CRED_DEF_ID);
        const text = `${thrown?.message} ${thrown?.stack} ${JSON.stringify(read)}`;
        expect(thrown?.message).toContain(`http://127.0.0.1:${port}`);
        for (const secret of ["SECRET-PATH-KEY", "SECRET-PW", "SECRET-QUERY-KEY"]) expect(text).not.toContain(secret);
      }
    } finally {
      await new Promise((r) => server.close(r));
    }
  });

  it("connect refuses plain http to a non-loopback host unless allowInsecureRpc, and never names the url", async () => {
    const base = { chainId: CHAIN_ID, resolverRegistryAddress: RESOLVER, vdr: VDR };
    await expect(KanonV2Client.connect({ ...base, rpcUrls: ["http://10.0.0.5:8545/key/SECRET"] })).rejects.toMatchObject({
      code: "invalidConfig",
      message: expect.not.stringContaining("SECRET"),
    });
    await expect(KanonV2Client.connect({ ...base, rpcUrls: ["ftp://127.0.0.1"] })).rejects.toMatchObject({ code: "invalidConfig" });
    const n = await node(0);
    const insecure = n.url.replace("127.0.0.1", "0.0.0.0");
    await expect(KanonV2Client.connect({ ...base, rpcUrls: [insecure] })).rejects.toMatchObject({ code: "invalidConfig" });
    clients.push(await KanonV2Client.connect({ ...base, rpcUrls: [insecure], allowInsecureRpc: true }));
    clients.push(await KanonV2Client.connect({ ...base, rpcUrls: [n.url.replace("127.0.0.1", "localhost")] }));
  });
});
