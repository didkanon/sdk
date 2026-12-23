#!/usr/bin/env node
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const contractsDir = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "contracts");
if (!existsSync(join(contractsDir, "typechain-types", "index.ts"))) {
  console.error(`missing ${join(contractsDir, "typechain-types")}`);
  console.error(`src/core/contracts.ts needs didkanon/contracts at ${contractsDir}. Clone it there, then run npm ci and npx hardhat compile in it.`);
  process.exit(1);
}
