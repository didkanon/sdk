#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const CONTRACTS = {
  KanonResolverRegistry: "resolver",
  KanonVdrInfo: "resolver",
  KanonOrgRegistry: "registries",
  KanonDidRegistry: "registries",
  KanonSchemaRegistry: "registries",
  KanonCredDefRegistry: "registries",
  KanonRevocationRegistry: "registries",
  KanonGovernor: "governance",
  KanonMembership: "governance",
  KanonNrVerifierV2: "verifiers",
};

const here = dirname(fileURLToPath(import.meta.url));
const contractsDir = resolve(process.argv[2] ?? process.env.KANON_CONTRACTS_DIR ?? join(here, "..", "..", "contracts"));
const outDir = join(here, "..", "src", "v2", "abi");
mkdirSync(outDir, { recursive: true });

for (const [name, folder] of Object.entries(CONTRACTS)) {
  const artifact = join(contractsDir, "artifacts", "contracts", "v2", folder, `${name}.sol`, `${name}.json`);
  if (!existsSync(artifact)) {
    console.error(`missing ${artifact}, run npx hardhat compile in ${contractsDir}`);
    process.exit(1);
  }
  const { abi } = JSON.parse(readFileSync(artifact, "utf8"));
  writeFileSync(join(outDir, `${name}.json`), JSON.stringify(abi, null, 2) + "\n");
  console.log(`${name}: ${abi.length} entries`);
}
