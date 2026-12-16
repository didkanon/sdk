import { describe, expect, it, vi } from "vitest";

import { type BlockHead, headLagFailure, kanonCredentialIds, schemaBindingFailures } from "../../src/v2";

const ORG = "did:kanon:wyedu:org:3f2504e0-4f89-41d3-9a0c-0305e82c3301";
const GOV = "did:kanon:wyedu:org:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const SCHEMA = `${ORG}/anoncreds/v0/SCHEMA/22222222-2222-4222-8222-222222222222`;
const GOVERNED = `${GOV}/anoncreds/v0/SCHEMA/11111111-1111-4111-8111-111111111111`;
const CRED_DEF = `${ORG}/anoncreds/v0/CLAIM_DEF/33333333-3333-4333-8333-333333333333`;
const INDY_CRED_DEF = "did:indy:sovrin:Th7MpTaRZVRYnPiabds81Y/anoncreds/v0/CLAIM_DEF/1/default";
const INDY_SCHEMA = "did:indy:sovrin:Th7MpTaRZVRYnPiabds81Y/anoncreds/v0/SCHEMA/Diploma/1.0";

describe("VER-001 schema binding (F50, CLIENT-SPEC VER-001 rule 4)", () => {
  const head: BlockHead = { number: 9, timestamp: 0, endpoint: 1 };

  it("accepts the chain schema and reads it once per cred def at the given head", async () => {
    const reader = { getCredDefSchemaId: vi.fn().mockResolvedValue(SCHEMA) };
    const pairs = [{ credDefId: CRED_DEF, schemaId: SCHEMA }, { credDefId: CRED_DEF, schemaId: SCHEMA }, { credDefId: CRED_DEF }];
    expect(await schemaBindingFailures(reader, pairs, head)).toEqual([]);
    expect(reader.getCredDefSchemaId).toHaveBeenCalledTimes(1);
    expect(reader.getCredDefSchemaId).toHaveBeenCalledWith(CRED_DEF, head);
  });

  it.each([
    ["a governed schema the holder wrote in", { credDefId: CRED_DEF, schemaId: GOVERNED }, "is not the cred def's schema"],
    ["a schema of another method", { credDefId: CRED_DEF, schemaId: INDY_SCHEMA }, "is not the cred def's schema"],
    ["a missing schema id", { credDefId: CRED_DEF, schemaId: null }, "is not the cred def's schema"],
    ["a did:kanon schema on a cred def of another method", { credDefId: INDY_CRED_DEF, schemaId: GOVERNED }, "needs a did:kanon cred_def_id"],
  ])("refuses %s", async (_name, pair, text) => {
    const reader = { getCredDefSchemaId: vi.fn().mockResolvedValue(SCHEMA) };
    const failures = await schemaBindingFailures(reader, [pair], head);
    expect(failures).toHaveLength(1);
    expect(failures[0]).toContain(text);
  });

  it("refuses when the chain read fails, and leaves other methods alone", async () => {
    const reader = { getCredDefSchemaId: vi.fn().mockRejectedValue(new Error("down")) };
    expect(await schemaBindingFailures(reader, [{ credDefId: CRED_DEF, schemaId: SCHEMA }])).toEqual([
      `${CRED_DEF}: schema reference could not be read: down`,
    ]);
    expect(await schemaBindingFailures(reader, [{ credDefId: INDY_CRED_DEF, schemaId: INDY_SCHEMA }])).toEqual([]);
    expect(kanonCredentialIds([{ credDefId: INDY_CRED_DEF, schemaId: INDY_SCHEMA }])).toEqual([]);
  });

  it("headLagFailure allows 30 s and refuses 31 s", () => {
    expect(headLagFailure({ number: 1, timestamp: 70 }, 30, () => 100)).toBeUndefined();
    expect(headLagFailure({ number: 1, timestamp: 69 }, 30, () => 100)).toBe("rpc head 1 is 31 s old, limit 30 s");
  });
});
