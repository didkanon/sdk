# @ajna-inc/kanon-sdk

TypeScript SDK for the **Kanon AnonCreds VDR** — a W3C-compliant decentralised identity protocol that runs on any EVM-compatible chain.

If you're building a Credo agent, install `@ajna-inc/kanon` instead — it depends on this SDK and wires it into Credo for you. The SDK alone is for back-end issuer services, custom verifiers, or low-level contract interactions.

```bash
npm install @ajna-inc/kanon-sdk ethers
```

`ethers` v6 is a peer dependency. `snarkjs` and `circomlibjs` are optional — only required if you use the Mode B (Kanon ZK) prover.

## What's in the box

| Subpath | Purpose |
|---|---|
| `@ajna-inc/kanon-sdk` | Convenience top-level re-exports (KanonClient, IssuerService, VerifierService, HolderWallet, kanonCredIdHash) |
| `kanon/core` | Types, deployment loader, contract handles, Merkle tree, tier constants |
| `kanon/issuer` | EdDSA-BabyJubjub keys, IssuerService (mint, revoke, batchUpdate) |
| `kanon/holder` | HolderWallet + IHolderStorage + InMemoryHolderStorage |
| `kanon/verifier` | VerifierService (Tier-1 + Tier-2 verification helpers) |
| `kanon/orchestrator` | KanonClient — high-level facade across the seven registries |
| `kanon/anoncreds` | `kanonCredIdHash`, `KANON_CRED_ID_ATTRIBUTE` — minimal helpers consumed by the Credo plugin |
| `kanon/zk` | Mode B Groth16 prover — needs `snarkjs` + `circomlibjs` |

## Mode A vs Mode B

- **Mode A (default).** Use the `anoncreds` subpath plus `core` ABIs. No SNARK math required. This is what `@ajna-inc/kanon` (Credo plugin) uses to add on-chain revocation status to standard AnonCreds.
- **Mode B (optional).** Use the `zk` subpath. Generates Groth16 proofs against the Poseidon Merkle tree for unlinkable presentations.

## Build

The build and the type check need a compiled `didkanon/contracts` checkout next to this one, at `../contracts` (`npm ci` and `npx hardhat compile` there).

```bash
npm install
npm run build     # tsup → dist/{index,core/...,zk/...}.{js,cjs,d.ts}
npm test          # currently a no-op; the contracts tests cover the on-chain layer
```

## License

Apache-2.0. See `LICENSE`.

## v2 client

`@ajna-inc/kanon-sdk/v2` talks to the Kanon v2 contracts (one Besu chain, many VDRs). It follows `contracts/docs/v2/CLIENT-SPEC.md`.

```ts
import { KanonV2Client, isKanonReadError } from "@ajna-inc/kanon-sdk/v2";

const client = await KanonV2Client.connect({
  chainId: 1947,
  rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
  resolverRegistryAddress: "0x...",
  vdr: "wyedu",
  signer, // optional, reads need no key
});

const did = await client.resolveDid("did:kanon:wyedu:org:<uuid>");
if (isKanonReadError(did)) console.log(did.error); // invalidDid | notFound | internalError
```

Reads return the object or `{ error, message }`. Writes throw `KanonV2Error` whose `code` is the contract custom error in camelCase (`notOrgMember`, `grantNotApproved`, ...) or a client code (`issuerMismatch`, `governedSchema`, `vdrInactive`, `chainIdMismatch`, `rpcUnavailable`, `nonceConflict`). `nonceConflict` means another process wrote with the same key at the same time, and the write is safe to retry. Writes from one key are serialized inside the process.

Every call tries `rpcUrls` in order. A url that had a network error, or whose head is more than 30 s old, goes to the back for 30 s. A view call the node answers with a JSON-RPC error that is not a revert counts as a network error, and with a single url it is retried once. A read given a head from `getLatestBlock` (the VER-001, VER-002 and `syncCredential` reads take one) runs at that block on the url that served it, with no failover. `rpcUrls` must be `https`, or `http` to a loopback host unless `allowInsecureRpc`, and errors show only scheme, host and port of a url. Every check trusts what the RPC answers, so a verifier should use its own node or one it trusts.

`transferAdmin` only offers the admin role. The new admin calls `acceptAdmin`, and the old one can withdraw with `cancelAdminTransfer`.

`getOrgCapabilities(orgDid)` reads the org's `canRegisterDid`, `canCreateOwnSchemas` and `canIssue` flags, all false for an org that does not exist.

`listGovernedSchemas(fromBlock, toBlock)` is the governed schema list VDR governance publishes for verifiers (GOV-017, VER-009). It pages `SchemaRegistered` events of the governance org, like `findLeafInserted`, and returns the schemas that are `APPROVED` or `ARCHIVED` on chain now, each with its `status`. Verifiers accept both, since an `ARCHIVED` schema stays trusted for credentials already issued (VER-001). Issuers pick only `APPROVED` ones for new cred defs, because the contract refuses a cred def on any other schema status.

DIDs start `PENDING` and VDR governance approves them (`setDidStatus`). There is no `deactivateDid`, only governance changes DID status. `registerDid` returns the status the DID landed in. `registerDid` and `updateDid` refuse a `serviceEndpoint` that is not an absolute RFC 3986 URI with `KanonConversionError`, before anything is sent.

`setAlsoKnownAs(orgUuid, uris)` replaces the org's `alsoKnownAs` list, and `[]` clears it. The rules are the same as `updateDid`, and each call is a new document version (`versionId`). `updateDid` keeps the list. Entries must be absolute RFC 3986 URIs (`KanonConversionError`), and the contract allows at most 16 distinct ones of up to 512 bytes. `resolveDid` reads everything at one block and shows the list as `alsoKnownAs`, left out when it is empty. Treat a `did:web` and a `did:kanon` as the same organization only when you resolved both and each document names the other. The SDK does not check that for you.

A DID registry from before `alsoKnownAsOf` still resolves, with no `alsoKnownAs`. The SDK sees it only by a revert with empty data (`0x`), because the new getter never reverts. A timeout, any other node error or a revert with data or with none reported stays `internalError`. `setAlsoKnownAs` reverts there.

### Revocation (KNR-2)

`contracts/docs/v2/REVOCATION.md` is the spec. There are no `CL_ACCUM` rev reg defs, status lists or tails files.

- Issuer: `registerCredentialDefinition({ ..., revocable: true })` gives the cred def its `revRegId`. `issuerLeaf` builds the leaf from the issued `encoded` values and the request `entropy`, `KanonRevocationIssuer` queues inserts (at most 128 per call) and chunks revokes (at most 32). The registry stores the block time of both as the issue and revoke date. `getRevocationEntry` reads them by index, for issuers only.
- Holder: `createHolderCommitment` (entropy `kanon:hc1:<hex64>`), `findLeafIndex`, `syncCredential`, `createNonRevocationPresentation` with a `KanonProver` (`SnarkjsKanonProver` in Node). `syncCredential` throws `staleHead` when the RPC head is more than 30 s old, and returns `issuedAt` and `revokedAt` (`LIVE` when not revoked). A revoked credential keeps its leaf and path, so keep syncing it: it can still prove a moment before its revoke.
- Request: `prepareNonRevocationRequest(request)` asks "not revoked now", `prepareNonRevocationRequest(request, { asOf })` asks "no revocation recorded as of" that moment (unix seconds, a bigint, before now). `nonRevocationAsOf(request)` reads it back on both sides: `NOW`, the date, or undefined. It throws `invalidRequest` for any other shape.
- Dates in a proof: `createNonRevocationPresentation` takes that `asOf` and refuses before proving with `as_of_in_future`, `not_issued_yet` or `credential_revoked` (with `revokedAt`). `allowRevoked` on one credential writes a revoked entry instead of a proof, only on a request for now and only after the person chose it. The verifier answers it with `kanon_revoked`.
- Verifier: VER-001 reads `getLatestBlock` once, refuses it with `headLagFailure` when it is more than 30 s old, then checks `getCredDefAuthorization(id, head)` and `schemaBindingFailures(client, pairs, head)` (the presented `schema_id` must be the cred def's schema on chain). `verifyNonRevocationPresentation` (VER-002) takes that head as `{ head }` and returns `{ ok }` or a `kanon_rev_*` reason. Pass the proof request the verifier saved, because the date is read from it and never from the presentation. With `requestedAt` a past `non_revoked` is `kanon_rev_past_date`. A failure also lists in `revoked` the cred defs the holder declared revoked, and a caller that tolerates other reasons must still refuse those. On `ROOT_NOT_ACCEPTED` or `INVALID_AS_OF` it waits up to 6 s for a newer head and checks once more there. A failed head read during that wait counts as no newer head yet. With a `head`, that retry runs only when `authorizeAt` is given: it gets the newer head, returns the VER-001 failures there, and any failure is reason `ver001`, so both checks decide at one block on one url (VER-004). It refuses any `did:kanon:` id that is not a canonical `CLAIM_DEF` id with `kanon_rev_unbindable`.

`KanonV2Client` implements the reader and writer interfaces these take.

ABIs live in `src/v2/abi` and are generated from compiled contracts:

```bash
npm run sync:v2-abis -- ../contracts   # after npx hardhat compile in ../contracts
```

### Tests

`npm test` runs the unit tests and the KNR-2 vectors. The prover tests read the dev zkey and wasm from `../contracts/build/circom/v2` (run `contracts/circom/v2/build.sh` first) and skip without them. The integration and KNR-2 e2e tests run too when `KANON_V2_DEPLOYMENT` is set.

```bash
# starts a hardhat node, runs scripts/v2/deploy-local.ts, prints the env to export
npm run setup:v2-local -- --contracts ../contracts --port 8545
export KANON_V2_DEPLOYMENT=../contracts/deployments/v2/31337.json
export KANON_V2_RPC_URL=http://127.0.0.1:8545
npm test
```

`--demo-orgs` also registers two orgs through VDR governance (admins are hardhat accounts 5 and 6) and writes `deployments/v2/31337.orgs.json`. `--no-node` reuses a running node. For a port other than 8545 the contracts `hardhat.config.ts` needs `localhost: { url: process.env.KANON_LOCAL_RPC_URL }`. The governance helpers in `test/v2/governance.ts` can be reused to drive VDR proposals on a local node.
