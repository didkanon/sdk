import { describe, expect, it } from "vitest";

import vectors from "../vectors/identifiers.json";
import {
  KanonIdError,
  type KanonIdErrorCode,
  type KanonObjectType,
  buildObjectId,
  buildOrgDid,
  bytes16ToUuid,
  bytes32ToFragment,
  fragmentToBytes32,
  isReservedVdrName,
  isUuidV4,
  isValidVdrName,
  parseDid,
  parseDidUrl,
  parseKanonId,
  parseObjectId,
  uuidToBytes16,
} from "../../src/v2";

interface ValidVector {
  input: string;
  kind: "did" | "object" | "didUrl";
  vdr: string;
  orgUuid: string;
  orgBytes16: string;
  did: string;
  type?: string;
  objectUuid?: string;
  objectBytes16?: string;
  fragment?: string;
  fragmentBytes32?: string;
}

const valid = vectors.valid as ValidVector[];
const invalid = vectors.invalid as { input: string; reason: string }[];

function expectCode(fn: () => unknown, code: KanonIdErrorCode): void {
  try {
    fn();
  } catch (e) {
    expect(e).toBeInstanceOf(KanonIdError);
    expect((e as KanonIdError).code).toBe(code);
    return;
  }
  throw new Error(`expected KanonIdError ${code}`);
}

describe("vector file", () => {
  it("has the required coverage", () => {
    expect(valid.length).toBeGreaterThanOrEqual(25);
    expect(invalid.length).toBeGreaterThanOrEqual(50);
    expect(new Set(valid.map((v) => v.kind))).toEqual(new Set(["did", "object", "didUrl"]));
  });
});

describe("valid vectors", () => {
  it.each(valid.map((v) => [v.input, v] as const))("%s", (_input, v) => {
    const parsed = parseKanonId(v.input);
    expect(parsed).not.toBeNull();
    expect(parsed!.kind).toBe(v.kind);
    expect(parsed!.vdr).toBe(v.vdr);
    expect(parsed!.orgUuid).toBe(v.orgUuid);
    expect(parsed!.did).toBe(v.did);
    expect(uuidToBytes16(v.orgUuid)).toBe(v.orgBytes16);
    expect(bytes16ToUuid(v.orgBytes16)).toBe(v.orgUuid);
    expect(buildOrgDid(v.vdr, v.orgUuid)).toBe(v.did);
    expect(parseDid(v.did)).toEqual({ did: v.did, vdr: v.vdr, orgUuid: v.orgUuid });

    if (v.kind === "did") {
      expect(parsed).toEqual({ kind: "did", did: v.did, vdr: v.vdr, orgUuid: v.orgUuid });
      expect(parseObjectId(v.input)).toBeNull();
      expect(parseDidUrl(v.input)).toEqual({ didUrl: v.input, did: v.did, vdr: v.vdr, orgUuid: v.orgUuid });
    }

    if (v.kind === "object") {
      const type = v.type as KanonObjectType;
      expect(parsed).toEqual({
        kind: "object",
        id: v.input,
        did: v.did,
        vdr: v.vdr,
        orgUuid: v.orgUuid,
        type,
        objectUuid: v.objectUuid,
      });
      expect(parseDid(v.input)).toBeNull();
      expect(parseDidUrl(v.input)).toBeNull();
      expect(uuidToBytes16(v.objectUuid!)).toBe(v.objectBytes16);
      expect(bytes16ToUuid(v.objectBytes16!)).toBe(v.objectUuid);
      expect(buildObjectId(v.did, type, v.objectUuid!)).toBe(v.input);
    }

    if (v.kind === "didUrl") {
      expect(parsed).toEqual({
        kind: "didUrl",
        didUrl: v.input,
        did: v.did,
        vdr: v.vdr,
        orgUuid: v.orgUuid,
        fragment: v.fragment,
      });
      expect(parseDid(v.input)).toBeNull();
      expect(parseObjectId(v.input)).toBeNull();
      expect(fragmentToBytes32(v.fragment!)).toBe(v.fragmentBytes32);
      expect(bytes32ToFragment(v.fragmentBytes32!)).toBe(v.fragment);
    }
  });
});

describe("invalid vectors", () => {
  it.each(invalid.map((v) => [v.reason, v.input] as const))("%s: %j", (_reason, input) => {
    expect(parseKanonId(input)).toBeNull();
    expect(parseDid(input)).toBeNull();
    expect(parseObjectId(input)).toBeNull();
    expect(parseDidUrl(input)).toBeNull();
  });
});

describe("vdr names", () => {
  it.each(vectors.vdrNames.valid)("valid %j", (name) => {
    expect(isValidVdrName(name)).toBe(true);
    expect(isReservedVdrName(name)).toBe(false);
  });

  it.each(vectors.vdrNames.invalid)("invalid %j", (name) => {
    expect(isValidVdrName(name)).toBe(false);
    expectCode(() => buildOrgDid(name, valid[0].orgUuid), "invalidVdrName");
  });

  it.each(vectors.vdrNames.reserved)("reserved %j", (name) => {
    expect(isValidVdrName(name)).toBe(false);
    expect(isReservedVdrName(name)).toBe(true);
    expectCode(() => buildOrgDid(name, valid[0].orgUuid), "reservedVdrName");
  });
});

describe("uuid <-> bytes16", () => {
  it("round trips random v4 uuids", () => {
    for (let i = 0; i < 200; i++) {
      const uuid = crypto.randomUUID();
      expect(isUuidV4(uuid)).toBe(true);
      const b = uuidToBytes16(uuid);
      expect(b).toMatch(/^0x[0-9a-f]{32}$/);
      expect(bytes16ToUuid(b)).toBe(uuid);
    }
  });

  it("returns canonical lowercase from upper case hex", () => {
    const v = valid[0];
    expect(bytes16ToUuid(v.orgBytes16.toUpperCase().replace("0X", "0x"))).toBe(v.orgUuid);
  });

  it("rejects non v4 uuid text", () => {
    expectCode(() => uuidToBytes16("6ba7b810-9dad-11d1-80b4-00c04fd430c8"), "invalidUuid");
    expectCode(() => uuidToBytes16(valid[0].orgUuid.toUpperCase()), "invalidUuid");
  });

  it("rejects bytes16 that is not a v4 uuid or not bytes16", () => {
    expectCode(() => bytes16ToUuid("0x6ba7b8109dad11d180b400c04fd430c8"), "invalidUuid");
    expectCode(() => bytes16ToUuid("0x17c4485e033f42dbca1d2c8934f1b07d"), "invalidUuid");
    expectCode(() => bytes16ToUuid("0x00000000000000000000000000000000"), "invalidUuid");
    expectCode(() => bytes16ToUuid("17c4485e033f42db8a1d2c8934f1b07d"), "invalidUuid");
    expectCode(() => bytes16ToUuid("0x17c4485e033f42db8a1d2c8934f1b0"), "invalidUuid");
  });
});

describe("fragment <-> bytes32", () => {
  it("round trips", () => {
    for (const f of ["a", "key-1", "x".repeat(32), "A.b_C-9"]) {
      const b = fragmentToBytes32(f);
      expect(b).toMatch(/^0x[0-9a-f]{64}$/);
      expect(bytes32ToFragment(b)).toBe(f);
    }
  });

  it("rejects bad fragments", () => {
    for (const f of ["", "x".repeat(33), "a b", "a/b", "a#b", "kеy"]) {
      expectCode(() => fragmentToBytes32(f), "invalidFragment");
    }
  });

  it("rejects bad bytes32", () => {
    expectCode(() => bytes32ToFragment(`0x${"0".repeat(64)}`), "invalidFragment");
    expectCode(() => bytes32ToFragment(`0x61006200${"0".repeat(56)}`), "invalidFragment");
    expectCode(() => bytes32ToFragment(`0x2f${"0".repeat(62)}`), "invalidFragment");
    expectCode(() => bytes32ToFragment(`0x61${"0".repeat(60)}`), "invalidFragment");
  });
});

describe("builders", () => {
  const vdr = "ncedu";

  it("build then parse round trips", () => {
    const org = crypto.randomUUID();
    const did = buildOrgDid(vdr, org);
    expect(parseKanonId(did)).toEqual({ kind: "did", did, vdr, orgUuid: org });
    for (const type of ["SCHEMA", "CLAIM_DEF", "REV_REG_DEF"] as const) {
      const objectUuid = crypto.randomUUID();
      const id = buildObjectId(did, type, objectUuid);
      expect(parseKanonId(id)).toEqual({ kind: "object", id, did, vdr, orgUuid: org, type, objectUuid });
    }
  });

  it("rejects bad input", () => {
    const org = valid[0].orgUuid;
    const did = buildOrgDid(vdr, org);
    expectCode(() => buildOrgDid(vdr, org.toUpperCase()), "invalidUuid");
    expectCode(() => buildObjectId(`${did}#key-1`, "SCHEMA", org), "invalidDid");
    expectCode(() => buildObjectId("did:kanon:org:org:" + org, "SCHEMA", org), "invalidDid");
    expectCode(() => buildObjectId(did, "CREDDEF" as KanonObjectType, org), "invalidObjectId");
    expectCode(() => buildObjectId(did, "SCHEMA", "6ba7b810-9dad-11d1-80b4-00c04fd430c8"), "invalidUuid");
  });
});
