export const BN254_P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export const TREE_DEPTH = 24;
export const CHUNK_BITS = 8;
export const CHUNK_SIZE = 1 << CHUNK_BITS;
export const UPPER_SIBLINGS = TREE_DEPTH - CHUNK_BITS;
export const N_ATTR = 16;
export const N_PRED = 2;

export const LEAF_TAG = 1n;
export const NODE_TAG = 2n;
export const HOLDER_TAG = 3n;
export const PTAG_TAG = 4n;
export const REVEAL_TAG = 5n;
export const ENTRY_TAG = 6n;

/** `revokedAt` of an entry that is not revoked. */
export const LIVE = 2n ** 64n - 1n;
/** `asOf` of a check for now. */
export const NOW = 2n ** 64n - 2n;

export const PREDICATE_OP = { NONE: 0, GE: 1, LE: 2 } as const;
export type PredicateOp = (typeof PREDICATE_OP)[keyof typeof PREDICATE_OP];

export const I32_OFFSET = 2n ** 31n;
export const U32_LIMIT = 2n ** 32n;

export const ENTROPY_PREFIX = "kanon:hc1:";
export const ENTROPY_PATTERN = /^kanon:hc1:[0-9a-f]{64}$/;

export const KANON_REVOC_DEF_TYPE = "KANON_NONREV_V2";
export const NONREV_REFERENT = "kanon_nonrev";
export const WIRE_VERSION = 2;

export const MAX_INSERT = 128;
export const MAX_REVOKE = 32;
export const MAX_REVOCABLE_ATTRS = 16;
export const MAX_HEAD_LAG_SECONDS = 30;
export const STALE_RETRY_MS = 6_000;
export const STALE_RETRY_POLL_MS = 500;
/** eth_call gas for verifyNonRevocation and verifyNonRevocationAt, CLIENT-SPEC VER-002 step 6. The contract reverts below MIN_VERIFY_GAS left. */
export const VERIFY_GAS = 1_000_000n;
export const LOG_PAGE_BLOCKS = 5000;
export const ACTIVATION_START_BLOCK_OFFSET = 10;

export const VERIFY_RESULTS = [
  "OK",
  "NOT_REVOCABLE",
  "NO_REGISTRY",
  "INPUT_OUT_OF_FIELD",
  "ROOT_NOT_ACCEPTED",
  "NO_VERIFIER",
  "PROOF_INVALID",
  "INVALID_AS_OF",
] as const;
export type VerifyResultName = (typeof VERIFY_RESULTS)[number];

export const VER002_REASONS = [
  "kanon_rev_missing",
  "kanon_rev_request",
  "kanon_rev_past_date",
  "kanon_rev_unbindable",
  "kanon_rev_binding",
  "kanon_rev_rpc",
  "kanon_rev_stale",
  "kanon_rev_as_of",
  "kanon_rev_invalid",
  "kanon_revoked",
] as const;
export type Ver002Reason = (typeof VER002_REASONS)[number];

export class KanonRevocationError extends Error {
  readonly code: string;
  /** Unix seconds, set with code `credential_revoked`. */
  readonly revokedAt?: bigint;

  constructor(code: string, message: string, revokedAt?: bigint) {
    super(message);
    this.name = "KanonRevocationError";
    this.code = code;
    this.revokedAt = revokedAt;
  }
}
