import { parseDid } from "../identifiers";
import { KanonRevocationError, NONREV_REFERENT, NOW } from "./constants";
import { type AnonCredsPredicate, normalizeAttrName } from "./encoding";
import type { AnonCredsPresentationLike, AnonCredsRequestedProofLike } from "./verifier";

const DATED_NAME_RE = /^kanon_nonrev_at:([1-9][0-9]{0,11})$/;
const PAST_DATE_GRACE_SECONDS = 60;
const REQUEST_SECTIONS = ["requested_attributes", "requested_predicates"] as const;
const PROOF_SECTIONS = ["revealed_attrs", "revealed_attr_groups", "unrevealed_attrs", "predicates"] as const;

interface RequestedItemLike {
  restrictions?: unknown[];
  non_revoked?: { from?: number; to?: number };
}

export interface RequestedAttributeLike extends RequestedItemLike {
  name?: string;
  names?: string[];
}

/** The parts of an AnonCreds proof request the Kanon rules read. */
export interface NonRevocationRequestLike {
  requested_attributes?: Record<string, RequestedAttributeLike>;
  requested_predicates?: Record<string, AnonCredsPredicate & RequestedItemLike>;
  non_revoked?: { from?: number; to?: number };
}

function systemSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

function invalidRequest(message: string): KanonRevocationError {
  return new KanonRevocationError("invalidRequest", message);
}

function asOfFromName(name: string | undefined): bigint | undefined {
  if (name === NONREV_REFERENT) return NOW;
  const date = DATED_NAME_RE.exec(name ?? "")?.[1];
  return date === undefined ? undefined : BigInt(date);
}

/**
 * The moment the request's `kanon_nonrev` referent asks about: `NOW`, unix seconds, or undefined without the referent.
 * Throws `invalidRequest` for any other shape, and when a `kanon_nonrev` name shows up anywhere else.
 */
export function nonRevocationAsOf(request: NonRevocationRequestLike): bigint | undefined {
  let asOf: bigint | undefined;
  for (const section of REQUEST_SECTIONS) {
    for (const [referent, item] of Object.entries<RequestedAttributeLike>(request[section] ?? {})) {
      if (section === "requested_attributes" && referent === NONREV_REFERENT) {
        const { name, restrictions, ...rest } = item;
        asOf = asOfFromName(name);
        if (asOf === undefined || (restrictions ?? []).length > 0 || Object.values(rest).some((v) => v !== undefined)) {
          throw invalidRequest('kanon_nonrev must be { name: "kanon_nonrev" } or { name: "kanon_nonrev_at:<unix seconds>" } and nothing else');
        }
      } else if ([item.name, ...(item.names ?? [])].some((n) => n !== undefined && normalizeAttrName(n).startsWith(NONREV_REFERENT))) {
        throw invalidRequest(`${section}.${referent} asks for a kanon_nonrev name, which belongs only in requested_attributes.kanon_nonrev`);
      }
    }
  }
  return asOf;
}

/**
 * Adds the `kanon_nonrev` referent a Kanon verifier needs (REVOCATION.md section 7). `asOf` is whole unix seconds
 * before now, left out it asks about now. A referent that asks about another moment is refused, never replaced.
 */
export function prepareNonRevocationRequest<T extends NonRevocationRequestLike>(
  request: T,
  options: { asOf?: bigint; nowSeconds?: () => number } = {},
): T {
  const now = (options.nowSeconds ?? systemSeconds)();
  const asOf = options.asOf ?? NOW;
  refusePastDate(request, now);
  const name = asOf === NOW ? NONREV_REFERENT : `${NONREV_REFERENT}_at:${asOf}`;
  if (asOfFromName(name) === undefined) throw invalidRequest(`${asOf} is not a date in unix seconds`);
  if (asOf !== NOW && asOf >= BigInt(now)) throw new KanonRevocationError("as_of_in_future", `${asOf} is not before now (${now})`);
  if ((nonRevocationAsOf(request) ?? asOf) !== asOf) throw invalidRequest("the request already has a kanon_nonrev for another moment");
  return { ...request, requested_attributes: { ...request.requested_attributes, [NONREV_REFERENT]: { name } } };
}

function namesKanon(item: RequestedItemLike): boolean {
  return (item.restrictions ?? []).some((restriction) =>
    Object.entries(restriction as object).some(
      ([key, value]) => !key.startsWith("attr::") && typeof value === "string" && parseDid(value.split("/")[0]) !== null,
    ),
  );
}

/** The `to` that applies to `item` when it is before the request. The item's own `non_revoked` wins. */
function pastDate(request: NonRevocationRequestLike, item: RequestedItemLike, requestedAt: number): number | undefined {
  const to = (item.non_revoked ?? request.non_revoked)?.to;
  return typeof to === "number" && to < requestedAt - PAST_DATE_GRACE_SECONDS ? to : undefined;
}

/** Refuses a past `non_revoked` on an item restricted to did:kanon. AnonCreds ignores it there. Times are unix seconds. */
export function refusePastDate(request: NonRevocationRequestLike, requestedAt: number = systemSeconds()): void {
  for (const section of REQUEST_SECTIONS) {
    for (const [referent, item] of Object.entries<RequestedItemLike>(request[section] ?? {})) {
      const to = namesKanon(item) ? pastDate(request, item, requestedAt) : undefined;
      if (to === undefined) continue;
      throw invalidRequest(
        `${section}.${referent} has a past non_revoked.to ${to}. Leave non_revoked out and ask a did:kanon credential about a past date with kanon_nonrev_at`,
      );
    }
  }
}

/** Every referent sub-proof `subProofIndex` answers, each once and sorted. */
export function subProofReferents(requestedProof: AnonCredsRequestedProofLike, subProofIndex: number): string[] {
  const referents = PROOF_SECTIONS.flatMap((section) =>
    Object.entries(requestedProof[section] ?? {}).flatMap(([ref, v]) => (v.sub_proof_index === subProofIndex ? [ref] : [])),
  );
  return [...new Set(referents)].sort();
}

/** Presented did:kanon cred defs the request asked about with a past `non_revoked`, whatever its restrictions named. */
export function pastDateCredDefs(request: NonRevocationRequestLike, presentation: AnonCredsPresentationLike, requestedAt: number): string[] {
  const asked = (referent: string): boolean =>
    REQUEST_SECTIONS.some((section) => {
      const item = request[section]?.[referent];
      return item !== undefined && pastDate(request, item, requestedAt) !== undefined;
    });
  return presentation.identifiers
    .map((identifier) => identifier.cred_def_id)
    .filter((id, i) => id.startsWith("did:kanon:") && subProofReferents(presentation.requested_proof, i).some(asked));
}
