import type { ReadAt } from "./revocation/holder";

/** A credential's ids as the holder presented them. `schemaId` undefined means the format carries no schema claim. */
export interface PresentedCredentialIds {
  credDefId: unknown;
  schemaId?: unknown;
}

/** Chain read the VER-001 schema binding needs. `KanonV2Client` implements it. */
export interface KanonSchemaBindingReader {
  getCredDefSchemaId(credDefId: string, at?: ReadAt): Promise<string>;
}

function isKanonId(value: unknown): value is string {
  return typeof value === "string" && value.startsWith("did:kanon:");
}

/** Pairs where the cred def or the schema is did:kanon. VER-001 runs only for these. */
export function kanonCredentialIds(pairs: readonly PresentedCredentialIds[]): PresentedCredentialIds[] {
  return pairs.filter((p) => isKanonId(p.credDefId) || isKanonId(p.schemaId));
}

/**
 * CLIENT-SPEC VER-001 rule 4. anoncreds-rs checks `schema_id`, `schema_name` and `schema_version` restrictions
 * against the holder's `schema_id`, which the CL signature does not cover, so it must be the schema the cred def's
 * chain record names. Returns one failure per bad pair, empty when every pair binds.
 */
export async function schemaBindingFailures(
  reader: KanonSchemaBindingReader,
  pairs: readonly PresentedCredentialIds[],
  at?: ReadAt,
): Promise<string[]> {
  const failures: string[] = [];
  const chain = new Map<string, Promise<string>>();
  for (const { credDefId, schemaId } of kanonCredentialIds(pairs)) {
    if (!isKanonId(credDefId)) {
      failures.push(`${String(schemaId)}: a did:kanon schema_id needs a did:kanon cred_def_id, got ${JSON.stringify(credDefId)}`);
      continue;
    }
    if (schemaId === undefined) continue;
    let expected: string;
    try {
      if (!chain.has(credDefId)) chain.set(credDefId, reader.getCredDefSchemaId(credDefId, at));
      expected = await (chain.get(credDefId) as Promise<string>);
    } catch (e) {
      failures.push(`${credDefId}: schema reference could not be read: ${e instanceof Error ? e.message : String(e)}`);
      continue;
    }
    if (schemaId !== expected) failures.push(`${credDefId}: schema_id ${JSON.stringify(schemaId)} is not the cred def's schema ${expected}`);
  }
  return failures;
}
