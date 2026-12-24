import { Interface, getBytes, hexlify, keccak256, toUtf8Bytes, toUtf8String } from "ethers";
import { describe, expect, it } from "vitest";

import {
  type ChainDidDocument,
  type DidKeyInput,
  KANON_V2_ABIS,
  KanonConversionError,
  KanonV2Client,
  bls12381G2PublicKeyMultibase,
  buildChainDidDocument,
  buildDidDocument,
  credDefFromChain,
  decodeJsonValue,
  ed25519PublicKeyMultibase,
  encodeJsonValue,
  isUuidV4,
  isZeroBytes16,
  schemaFromChain,
  toKanonReadError,
  toKanonV2Error,
  uuidV4,
} from "../../src/v2";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function referenceBase58(bytes: Uint8Array): string {
  let n = 0n;
  for (const b of bytes) n = n * 256n + BigInt(b);
  let out = "";
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = "1" + out;
  }
  return out;
}

function seq(len: number, start: number): Uint8Array {
  return Uint8Array.from({ length: len }, (_, i) => (start + i) & 0xff);
}

const VDR = "wyedu";
const ORG = "17c4485e-033f-42db-8a1d-2c8934f1b07d";
const ORG_HEX = "0x17c4485e033f42db8a1d2c8934f1b07d";
const OTHER_HEX = "0x62c1c4a9b4d84060a878181bbc9382d2";
const OBJ_HEX = "0x5bd8fe3505e34b8daa340f20ca8fe842";
const DID = `did:kanon:${VDR}:org:${ORG}`;

describe("value bytes", () => {
  it("round trips JSON and checks the hash", () => {
    const value = { primary: { n: "1", s: "2" }, revocation: { g: "3" } };
    const bytes = encodeJsonValue(value);
    expect(decodeJsonValue(bytes, keccak256(bytes))).toEqual(value);
  });

  it("throws on hash mismatch and the client reports internalError", () => {
    const bytes = encodeJsonValue({ a: 1 });
    let caught: unknown;
    try {
      decodeJsonValue(bytes, keccak256(toUtf8Bytes("other")));
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(KanonConversionError);
    expect(toKanonReadError(caught).error).toBe("internalError");
  });

  it("cred def conversion fails on a tampered value", () => {
    const value = hexlify(encodeJsonValue({ primary: {} }));
    const record = {
      issuerOrgId: ORG_HEX,
      schemaOwnerOrgId: OTHER_HEX,
      schemaId: OBJ_HEX,
      status: 2,
      revRegId: `0x${"0".repeat(32)}`,
      tag: "t",
      value,
      valueHash: keccak256(toUtf8Bytes("tampered")),
      createdAt: 1,
      changedAt: 1,
    };
    expect(() => credDefFromChain(VDR, record)).toThrow(KanonConversionError);
    const ok = credDefFromChain(VDR, { ...record, valueHash: keccak256(value) });
    expect(ok).toEqual({
      issuerId: DID,
      schemaId: `did:kanon:${VDR}:org:62c1c4a9-b4d8-4060-a878-181bbc9382d2/anoncreds/v0/SCHEMA/5bd8fe35-05e3-4b8d-aa34-0f20ca8fe842`,
      type: "CL",
      tag: "t",
      value: { primary: {} },
    });
  });
});

describe("multibase", () => {
  it("encodes Ed25519 as z + base58btc(0xed01 + key)", () => {
    for (const key of [new Uint8Array(32), seq(32, 1), seq(32, 200)]) {
      const expected = "z" + referenceBase58(Uint8Array.from([0xed, 0x01, ...key]));
      expect(ed25519PublicKeyMultibase(key)).toBe(expected);
      expect(expected.startsWith("z6Mk")).toBe(true);
    }
  });

  it("encodes BLS12-381 G2 as z + base58btc(0xeb01 + key)", () => {
    for (const key of [new Uint8Array(96), seq(96, 7)]) {
      const expected = "z" + referenceBase58(Uint8Array.from([0xeb, 0x01, ...key]));
      expect(bls12381G2PublicKeyMultibase(key)).toBe(expected);
      expect(expected.startsWith("zUC")).toBe(true);
    }
  });

  it("reference base58 keeps leading zero bytes", () => {
    expect(referenceBase58(Uint8Array.from([0, 0, 1]))).toBe("112");
  });
});

describe("DID document", () => {
  const ed = seq(32, 1);
  const secp = Uint8Array.from([0x02, ...seq(32, 9)]);
  const bls = seq(96, 3);
  const jwk = { kty: "OKP", crv: "Ed25519", x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };
  const multikey = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

  const chain = buildChainDidDocument({
    keys: [
      { fragment: "key-1", type: "Ed25519VerificationKey2020", publicKey: ed },
      { fragment: "key-2", type: "EcdsaSecp256k1VerificationKey2019", publicKey: hexlify(secp) },
      { fragment: "key-3", type: "Bls12381G2Key2020", publicKey: bls },
      { fragment: "key-4", type: "JsonWebKey2020", publicKey: jwk },
      { fragment: "key-5", type: "Multikey", publicKey: multikey },
    ],
    services: [{ fragment: "didcomm", type: "DIDCommMessaging", serviceEndpoint: "https://agent.example/didcomm" }],
    relationships: { authentication: ["key-1"], assertionMethod: ["key-1", "key-3"] },
  });

  it("encodes the friendly input for the contract", () => {
    expect(chain.verificationMethods[0]).toEqual({
      id: "0x6b65792d31000000000000000000000000000000000000000000000000000000",
      vmType: 0,
      publicKey: hexlify(ed),
    });
    expect(getBytes(chain.verificationMethods[3].publicKey)).toEqual(toUtf8Bytes(JSON.stringify(jwk)));
    expect(chain.authentication).toEqual(["0x6b65792d31000000000000000000000000000000000000000000000000000000"]);
    expect(chain.keyAgreement).toEqual([]);
    expect(chain.services[0].serviceType).toBe("DIDCommMessaging");
  });

  it("builds the W3C document per CLIENT-SPEC", () => {
    const doc = buildDidDocument(DID, chain);
    expect(doc["@context"]).toEqual([
      "https://www.w3.org/ns/did/v1",
      "https://w3id.org/security/suites/ed25519-2020/v1",
      "https://w3id.org/security/suites/secp256k1-2019/v1",
      "https://w3id.org/security/suites/bls12381-2020/v1",
      "https://w3id.org/security/suites/jws-2020/v1",
      "https://w3id.org/security/multikey/v1",
    ]);
    expect(doc.id).toBe(DID);
    expect(doc.controller).toBe(DID);
    expect(doc.verificationMethod).toEqual([
      {
        id: `${DID}#key-1`,
        type: "Ed25519VerificationKey2020",
        controller: DID,
        publicKeyMultibase: "z" + referenceBase58(Uint8Array.from([0xed, 0x01, ...ed])),
      },
      {
        id: `${DID}#key-2`,
        type: "EcdsaSecp256k1VerificationKey2019",
        controller: DID,
        publicKeyHex: Buffer.from(secp).toString("hex"),
      },
      {
        id: `${DID}#key-3`,
        type: "Bls12381G2Key2020",
        controller: DID,
        publicKeyMultibase: "z" + referenceBase58(Uint8Array.from([0xeb, 0x01, ...bls])),
      },
      { id: `${DID}#key-4`, type: "JsonWebKey2020", controller: DID, publicKeyJwk: jwk },
      { id: `${DID}#key-5`, type: "Multikey", controller: DID, publicKeyMultibase: multikey },
    ]);
    expect(doc.authentication).toEqual([`${DID}#key-1`]);
    expect(doc.assertionMethod).toEqual([`${DID}#key-1`, `${DID}#key-3`]);
    expect(doc.keyAgreement).toBeUndefined();
    expect(doc.service).toEqual([
      { id: `${DID}#didcomm`, type: "DIDCommMessaging", serviceEndpoint: "https://agent.example/didcomm" },
    ]);
  });

  it("shows alsoKnownAs in stored order and leaves it out when the list is empty", () => {
    const uris = ["did:web:school.example", "https://school.example/"];
    expect(buildDidDocument(DID, chain, uris).alsoKnownAs).toEqual(uris);
    expect(buildDidDocument(DID, chain, [])).not.toHaveProperty("alsoKnownAs");
    expect(buildDidDocument(DID, chain)).not.toHaveProperty("alsoKnownAs");
  });

  const endpointOf = (serviceEndpoint: string): string =>
    buildChainDidDocument({ keys: [], services: [{ fragment: "svc", type: "T", serviceEndpoint }] }).services[0].endpoint;

  it.each([
    "https://agent.example/didcomm",
    "https://user@agent.example:8443/a/b;c=1?x=1&y=%20#frag",
    "ws://127.0.0.1:3001",
    "http://[2001:db8::1]:80/",
    "did:web:school.example%3A3000:org",
    "did:kanon:wyedu:org:17c4485e-033f-42db-8a1d-2c8934f1b07d#didcomm",
    "didcomm:transport/queue",
    "urn:uuid:17c4485e-033f-42db-8a1d-2c8934f1b07d",
    "mailto:office@school.example",
    "file:///etc/hosts",
    "https:///a.example",
    "https://a.example:/",
    "https://a.example:65535/",
    "https://1.2.3.4./",
    "https://0x7f.1/",
    "https://[::ffff:1.2.3.4]/",
    "https://1.2.3.4.example/",
  ])("stores the service endpoint %s unchanged", (uri) => {
    expect(endpointOf(uri)).toBe(uri);
  });

  it.each([
    "",
    "not a uri",
    "agent.example/didcomm",
    "//agent.example",
    "/didcomm",
    "#didcomm",
    "https://",
    "https://agent.example/a b",
    " https://agent.example",
    "https://agent.example\n",
    "https://agent.example/%zz",
    "https://agent.example/#a#b",
    "https://agent.example/<x>",
    "https://agent.example\\didcomm",
    "https://schöol.example",
    "https://[::::]/",
    "https://agent.example:99999",
    "1http://agent.example",
    "https://a:99999/",
    "https://:80/",
    "wss://user@/",
    "https:?a",
    "https://[1.2]/",
    "https://256.1.1.1/",
    "https://1.2.3.999/",
    "https://1.2.3.4.5/",
    "https://a.1/",
    "https://a%2Fb/",
  ])("refuses the service endpoint %j", (uri) => {
    expect(() => endpointOf(uri)).toThrow(KanonConversionError);
    expect(() => endpointOf(uri)).toThrow(/^service svc serviceEndpoint must be an absolute URI/);
  });

  it("rejects a bad fragment", () => {
    expect(() =>
      buildChainDidDocument({ keys: [{ fragment: "bad frag", type: "Ed25519VerificationKey2020", publicKey: ed }] }),
    ).toThrow();
  });

  const jwkBytes = (publicKey: DidKeyInput["publicKey"]): string =>
    toUtf8String(
      buildChainDidDocument({ keys: [{ fragment: "key-1", type: "JsonWebKey2020", publicKey }] }).verificationMethods[0]
        .publicKey,
    );

  it("refuses a JWK with private key members", () => {
    const rfc8037 = { ...jwk, d: "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A" };
    expect(() => jwkBytes(rfc8037)).toThrow(KanonConversionError);
    expect(() => jwkBytes(rfc8037)).toThrow(/private key members d, rotate/);
    expect(() => jwkBytes(JSON.stringify(rfc8037))).toThrow(KanonConversionError);
    expect(() => jwkBytes({ kty: "oct", k: "c2VjcmV0" })).toThrow(/private key members k/);
    expect(() => jwkBytes({ kty: "RSA", n: "n", e: "AQAB", p: "p", q: "q" })).toThrow(/private key members p, q/);
  });

  it("refuses a JWK that is not a public EC, OKP or RSA key", () => {
    expect(() => jwkBytes({ kty: "oct" })).toThrow(/kty must be one of/);
    expect(() => jwkBytes({ kty: "EC", crv: "P-256", x: "x" })).toThrow(/EC needs y/);
    expect(() => jwkBytes({ kty: "OKP", crv: "Ed25519", x: "" })).toThrow(/OKP needs x/);
    expect(() => jwkBytes("[]")).toThrow(/needs a JWK object/);
    expect(() => jwkBytes("{not json")).toThrow(/not valid JSON/);
  });

  it("keeps only public JWK members, in the bytes ACA-Py writes", () => {
    const withExtras = { kty: "EC", crv: "P-256", x: "AQ", y: "Ag", kid: "k1", use: "sig", ext: true, x5c: ["abc"] };
    expect(jwkBytes(withExtras)).toBe('{"kty":"EC","crv":"P-256","x":"AQ","y":"Ag","kid":"k1","use":"sig"}');
    expect(jwkBytes(jwk)).toBe(
      '{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}',
    );
  });

  // varint of multicodec 0x1210 (mldsa-44-pub), then a 1312 byte key
  const mldsa44 = `u${Buffer.from([0x90, 0x24, ...seq(1312, 5)]).toString("base64url")}`;
  const multikeyDoc = (publicKey: DidKeyInput["publicKey"]): ChainDidDocument =>
    buildChainDidDocument({ keys: [{ fragment: "key-1", type: "Multikey", publicKey }] });

  it.each([
    ["z base58btc", multikey],
    ["u base64url ML-DSA-44", mldsa44],
  ] as const)("stores a %s Multikey as its utf8 bytes and resolves it unchanged", (_name, publicKeyMultibase) => {
    const chainDoc = multikeyDoc(publicKeyMultibase);
    expect(chainDoc.verificationMethods[0].publicKey).toBe(hexlify(toUtf8Bytes(publicKeyMultibase)));
    expect(buildDidDocument(DID, chainDoc).verificationMethod).toEqual([
      { id: `${DID}#key-1`, type: "Multikey", controller: DID, publicKeyMultibase },
    ]);
  });

  it("refuses a Multikey that is not a z base58btc or u base64url multibase string", () => {
    const badAlphabet = ["z", "z0OIl", `${multikey}=`, "u", "u!!!!", "u====", "uAAAA=", "u+/+/", "u has spaces", "u\u0000\u0001", ` ${mldsa44}`, `${mldsa44}\n`, "uA", "uAAAAA"];
    for (const junk of ["", multikey.slice(1), `U${mldsa44.slice(1)}`, `m${mldsa44.slice(1)}`, hexlify(ed), ed, jwk, ...badAlphabet]) {
      expect(() => multikeyDoc(junk)).toThrow(KanonConversionError);
      expect(() => multikeyDoc(junk)).toThrow(/^Multikey key-1 needs a multibase string$/);
    }
  });
});

describe("AnonCreds records", () => {
  it("builds a schema from the chain record", () => {
    expect(
      schemaFromChain(VDR, {
        ownerOrgId: ORG_HEX,
        kind: 1,
        status: 2,
        name: "diploma",
        version: "1.0",
        attrNames: ["name", "degree"],
        createdAt: 1,
        changedAt: 1,
      }),
    ).toEqual({ issuerId: DID, name: "diploma", version: "1.0", attrNames: ["name", "degree"] });
  });

  it("treats only the zero bytes16 as no rev reg", () => {
    expect(isZeroBytes16(`0x${"0".repeat(32)}`)).toBe(true);
    expect(isZeroBytes16(OBJ_HEX)).toBe(false);
  });

  it("ships no CL_ACCUM rev reg def or status list code or ABI", async () => {
    const v2 = (await import("../../src/v2")) as Record<string, unknown>;
    for (const name of ["revRegDefFromChain", "statusListFromChain", "revocationListToBitfield", "bitfieldToRevocationList", "zeroBitfield"]) {
      expect(v2[name]).toBeUndefined();
    }
    const iface = new Interface(KANON_V2_ABIS.revocationRegistry);
    for (const fn of ["registerRevRegDef", "publishStatusList", "statusListAtOrBefore", "getRevRegDef"]) {
      expect(iface.getFunction(fn)).toBeNull();
    }
    expect(new Interface(KANON_V2_ABIS.didRegistry).getFunction("deactivateDid")).toBeNull();
    expect(new Interface(KANON_V2_ABIS.credDefRegistry).getFunction("revocationOf")).not.toBeNull();
    expect(Object.getOwnPropertyNames(KanonV2Client.prototype)).not.toContain("deactivateDid");
  });
});

describe("errors and ids", () => {
  it("decodes custom errors raised by any v2 contract", () => {
    const data = new Interface(KANON_V2_ABIS.credDefRegistry).encodeErrorResult("NotOrgMember", [
      ORG_HEX,
      "0x0000000000000000000000000000000000000001",
    ]);
    const err = toKanonV2Error({ code: "CALL_EXCEPTION", data, message: "reverted" });
    expect(err.code).toBe("notOrgMember");
    expect(err.contractError).toBe("NotOrgMember");
    expect(err.message).toContain(ORG);

    const notFound = new Interface(KANON_V2_ABIS.credDefRegistry).encodeErrorResult("CredDefNotFound", [ORG_HEX, OBJ_HEX]);
    expect(toKanonReadError({ code: "CALL_EXCEPTION", data: notFound }).error).toBe("notFound");
    expect(toKanonReadError({ code: "ECONNREFUSED", message: "down" }).error).toBe("internalError");
  });

  it("generates lowercase v4 uuids", () => {
    for (let i = 0; i < 50; i++) expect(isUuidV4(uuidV4())).toBe(true);
  });
});
