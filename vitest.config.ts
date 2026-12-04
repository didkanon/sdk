import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    exclude: ["test/SDK.integration.test.ts", "node_modules/**"],
    testTimeout: 120_000,
    hookTimeout: 120_000,
    // The chain tests share one node and drive governance proposals, so they must not interleave.
    fileParallelism: process.env.KANON_V2_DEPLOYMENT === undefined,
  },
});
