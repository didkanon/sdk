import { decodeBase64, encodeBase64, toUtf8Bytes, toUtf8String } from "ethers";

import { KanonRevocationError, WIRE_VERSION } from "./constants";

export interface NonRevocationProofEntry {
  credDefId: string;
  referents: string[];
  root: string;
  proof: string[];
  tagSalt?: string;
  presentationTag?: string;
}

/** The holder shared a credential it knows is revoked. Only valid on a request for now. */
export interface NonRevocationRevokedEntry {
  credDefId: string;
  referents: string[];
  revoked: true;
}

export type NonRevocationWireEntry = NonRevocationProofEntry | NonRevocationRevokedEntry;

export interface NonRevocationWire {
  v: typeof WIRE_VERSION;
  tagSalt: string;
  presentationTag: string;
  entries: NonRevocationWireEntry[];
}

const DECIMAL_RE = /^(0|[1-9][0-9]{0,77})$/;
const WIRE_KEYS = new Set(["v", "tagSalt", "presentationTag", "entries"]);
const PROOF_ENTRY_KEYS = new Set(["credDefId", "referents", "root", "proof", "tagSalt", "presentationTag"]);
const REVOKED_ENTRY_KEYS = new Set(["credDefId", "referents", "revoked"]);

function malformed(message: string): KanonRevocationError {
  return new KanonRevocationError("malformedWire", message);
}

function base64urlEncode(bytes: Uint8Array): string {
  return encodeBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64urlDecode(text: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw malformed("not base64url");
  const b64 = text.replace(/-/g, "+").replace(/_/g, "/");
  return decodeBase64(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
}

function decimal(value: unknown, what: string): string {
  if (typeof value !== "string" || !DECIMAL_RE.test(value)) throw malformed(`${what} is not a decimal string`);
  return value;
}

export function encodeNonRevocationWire(wire: NonRevocationWire): string {
  const ordered = {
    v: wire.v,
    tagSalt: wire.tagSalt,
    presentationTag: wire.presentationTag,
    entries: wire.entries.map((e) =>
      "revoked" in e
        ? { credDefId: e.credDefId, referents: e.referents, revoked: e.revoked }
        : { credDefId: e.credDefId, referents: e.referents, root: e.root, proof: e.proof },
    ),
  };
  return base64urlEncode(toUtf8Bytes(JSON.stringify(ordered)));
}

/** Strict parse of the `kanon_nonrev` value. Throws `malformedWire`. */
export function decodeNonRevocationWire(encoded: string): NonRevocationWire {
  let parsed: unknown;
  try {
    parsed = JSON.parse(toUtf8String(base64urlDecode(encoded)));
  } catch (e) {
    if (e instanceof KanonRevocationError) throw e;
    throw malformed("not base64url JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw malformed("not an object");
  const o = parsed as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!WIRE_KEYS.has(k)) throw malformed(`unknown key ${k}`);
  if (o.v !== WIRE_VERSION) throw malformed(`unsupported version ${String(o.v)}`);
  if (!Array.isArray(o.entries) || o.entries.length === 0) throw malformed("entries is empty");
  const entries = o.entries.map((raw: unknown, i: number): NonRevocationWireEntry => {
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw malformed(`entry ${i} is not an object`);
    const e = raw as Record<string, unknown>;
    const keys = "revoked" in e ? REVOKED_ENTRY_KEYS : PROOF_ENTRY_KEYS;
    for (const k of Object.keys(e)) if (!keys.has(k)) throw malformed(`entry ${i} has unknown key ${k}`);
    if (typeof e.credDefId !== "string") throw malformed(`entry ${i} credDefId`);
    if (!Array.isArray(e.referents) || !e.referents.every((r: unknown) => typeof r === "string")) {
      throw malformed(`entry ${i} referents`);
    }
    const referents = [...(e.referents as string[])];
    if ("revoked" in e) {
      if (e.revoked !== true) throw malformed(`entry ${i} revoked is not true`);
      return { credDefId: e.credDefId, referents, revoked: true };
    }
    if (!Array.isArray(e.proof) || e.proof.length !== 8) throw malformed(`entry ${i} proof needs 8 words`);
    const entry: NonRevocationProofEntry = {
      credDefId: e.credDefId,
      referents,
      root: decimal(e.root, `entry ${i} root`),
      proof: e.proof.map((w: unknown, k: number) => decimal(w, `entry ${i} proof[${k}]`)),
    };
    if (e.tagSalt !== undefined) entry.tagSalt = decimal(e.tagSalt, `entry ${i} tagSalt`);
    if (e.presentationTag !== undefined) entry.presentationTag = decimal(e.presentationTag, `entry ${i} presentationTag`);
    return entry;
  });
  return {
    v: WIRE_VERSION,
    tagSalt: decimal(o.tagSalt, "tagSalt"),
    presentationTag: decimal(o.presentationTag, "presentationTag"),
    entries,
  };
}
