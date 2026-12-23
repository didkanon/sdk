import { spawn, spawnSync } from "node:child_process";
import { closeSync, mkdirSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { JsonRpcProvider, Network, randomBytes, hexlify } from "ethers";

import { govern, registerOrgCall, vdrGovernance } from "./governance.ts";

export interface LocalStack {
  rpcUrl: string;
  deploymentPath: string;
  nodePid?: number;
}

export interface SetupOptions {
  contractsDir: string;
  port: number;
  startNode: boolean;
  demoOrgs: boolean;
}

function uuidV4(): string {
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = hexlify(b).slice(2);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

async function rpcUp(rpcUrl: string): Promise<boolean> {
  try {
    const res = await fetch(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function waitForRpc(rpcUrl: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!(await rpcUp(rpcUrl))) {
    if (Date.now() > deadline) throw new Error(`no rpc at ${rpcUrl} after ${timeoutMs} ms`);
    await new Promise((r) => setTimeout(r, 500));
  }
}

export async function setupLocal(opts: SetupOptions): Promise<LocalStack> {
  const rpcUrl = `http://127.0.0.1:${opts.port}`;
  const outDir = join(opts.contractsDir, "deployments", "v2");
  mkdirSync(outDir, { recursive: true });
  let nodePid: number | undefined;

  if (opts.startNode) {
    const log = openSync(join(outDir, `node-${opts.port}.log`), "w");
    const node = spawn("npx", ["hardhat", "node", "--port", String(opts.port)], {
      cwd: opts.contractsDir,
      detached: true,
      stdio: ["ignore", log, log],
    });
    node.unref();
    closeSync(log);
    nodePid = node.pid;
  }
  await waitForRpc(rpcUrl, 60_000);

  // The stock hardhat.config.ts points localhost at 8545. Other ports need its localhost url to read KANON_LOCAL_RPC_URL.
  const deploy = spawnSync("npx", ["hardhat", "run", "scripts/v2/deploy-local.ts", "--network", "localhost"], {
    cwd: opts.contractsDir,
    env: { ...process.env, KANON_LOCAL_RPC_URL: rpcUrl },
    stdio: "inherit",
  });
  if (deploy.status !== 0) throw new Error(`deploy-local failed with status ${String(deploy.status)}`);

  const provider = new JsonRpcProvider(rpcUrl, undefined, { staticNetwork: Network.from(31337) });
  const chainId = (await provider.getNetwork()).chainId.toString();
  const deploymentPath = join(outDir, `${chainId}.json`);

  if (opts.demoOrgs) {
    const deployment = JSON.parse(readFileSync(deploymentPath, "utf8")) as { resolverRegistry: string; vdrs: Record<string, unknown> };
    const vdr = Object.keys(deployment.vdrs)[0];
    const voters = await Promise.all([1, 2, 3].map((i) => provider.getSigner(i)));
    const g = await vdrGovernance(provider, deployment.resolverRegistry, vdr, voters);
    const admins = await Promise.all([5, 6].map(async (i) => (await provider.getSigner(i)).getAddress()));
    const orgs = admins.map((admin, i) => ({ orgUuid: uuidV4(), admin, adminAccountIndex: 5 + i, name: `Demo Org ${i + 1}` }));
    const caps = { canRegisterDid: true, canCreateOwnSchemas: true, canIssue: true };
    await govern(g, orgs.map((o) => registerOrgCall(g, o.orgUuid, o.admin, o.name, caps)), `Register demo orgs ${orgs[0].orgUuid}`);
    writeFileSync(join(outDir, `${chainId}.orgs.json`), JSON.stringify({ vdr, orgs }, null, 2) + "\n");
  }
  provider.destroy();
  return { rpcUrl, deploymentPath, nodePid };
}

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const here = dirname(fileURLToPath(import.meta.url));
  const stack = await setupLocal({
    contractsDir: resolve(arg("--contracts") ?? process.env.KANON_CONTRACTS_DIR ?? join(here, "..", "..", "..", "contracts")),
    port: Number(arg("--port") ?? 8545),
    startNode: !process.argv.includes("--no-node"),
    demoOrgs: process.argv.includes("--demo-orgs"),
  });
  if (stack.nodePid !== undefined) console.log(`hardhat node pid ${stack.nodePid}`);
  console.log(`export KANON_V2_DEPLOYMENT=${stack.deploymentPath}`);
  console.log(`export KANON_V2_RPC_URL=${stack.rpcUrl}`);
}
