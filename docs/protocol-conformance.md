# Cred Protocol Conformance (Reference Implementation)

> Status: **first-pass map**, maintained alongside [`cred-ninja/protocol`](https://github.com/cred-ninja/protocol).
> This SDK is named as the protocol's reference implementation. This document maps
> what the SDK implements against the protocol's capabilities and the RFCs it
> profiles. The spec is at
> [`draft-sweeney-wimse-credential-delegation-02`](https://datatracker.ietf.org/doc/html/draft-sweeney-wimse-credential-delegation-02)
> (posted 2026-10-30; individual I-D). Its offline companion is
> `draft-asor-wimse-agent-delegation-chain`, and the WIMSE WG has since adopted
> `draft-ietf-wimse-aims` (AI Identity Management System, formerly
> draft-klrc-aiagent-auth), whose Section 10.3 claim conventions this document
> now tracks.

## How to read this

- **Implemented** — the capability exists in this repo, grounded in the cited code.
- **Adjacent** — the capability exists, but via a mechanism *other than* the RFC the
  spec profiles (e.g. PoP via HTTP Message Signatures instead of DPoP). Functionally
  equivalent, not wire-compatible with the profiled RFC.
- **Gap** — not implemented yet.
- **Divergent** — the daemon (`cred-ninja/daemon`) and this SDK make different
  choices here; needs an explicit decision to converge.

## Capability conformance

The protocol README advertises these capabilities. Against the SDK:

| Protocol capability | Status | Where in this repo |
|---|---|---|
| Ephemeral agent identity via `did:key` | **Implemented**, with one deviation | `packages/sdk/src/identity.ts` (`generateAgentIdentity`, Ed25519 → `did:key:z…` multicodec). Deviation: the protocol's `CONFORMANCE.md` says a server MUST NOT reject a did:key it has not seen before. Since 2.1.0 this server issues nothing to a did:key that holds no Permission (`403 permission_required`), so an operator grants each agent first (`POST /admin/permissions`). The deprecated `CRED_ALLOW_AGENTS_WITHOUT_PERMISSION=true` restores the old behavior. |
| Multi-hop delegation with attenuation | **Implemented** | `packages/attenuation/src/delegation-chain.ts` (`validateSubDelegation`, re-exported by `@credninja/vault`), server `/api/v1/subdelegate`. Attenuation is enforced end-to-end at chain depth ≥ 1: `/api/v1/subdelegate` always returns a brokered handle (never the raw provider token), regardless of the requested `token_format`, so scope attenuation can't be bypassed by exfiltrating a raw token. |
| Credential wrapping (agents never handle raw secrets) | **Implemented** | Brokered `cred_use` keeps the token server-side: `packages/mcp/src/tools/use.ts`, server `/api/v1/use`. A deployment that sets `allowRawTokens` (off by default) can hand a provider token to an agent that asks for `token_format: "raw"`; such a token is outside this guarantee. |
| Proof of possession | **Partial** | DPoP (RFC 9449) binds every brokered Delegation Token to the agent's key: `Authorization: DPoP <token>` plus a proof whose `ath` is the SHA-256 of the token and whose `cred_req` covers the request body, see the RFC 9449 row; also TOFU payload signing (`packages/tofu`, `cred.tofuDelegate`) + Web Bot Auth / HTTP Message Signatures (`packages/sdk/src/web-bot-auth.ts`). See RFC 9449 row. |
| Fine-grained capability tokens (not broad grants) | **Partial** | Scope-filter + max-ttl + url-allowlist policies (`packages/guard/src/policies`). Receipts now also carry per-delegation `constraints` ceilings covering all six asor-01 §4.2 types (`max`, `min`, `one_of`, `not_one_of`, `prefix`, `rank` with numeric or label values; fail-closed, monotonic down the chain per §4.3: `packages/attenuation/src/constraints.ts`), plus the -02 cumulative types `max_lifetime` and `max_subtree`. A label `rank` carrying an on-wire `order` (asor-02 §4.2) compares through that order; a legacy label without `order` compares through a per-key ordering (`DEFAULT_RANK_ORDERINGS` seeds the draft's `egress` none < internal < any; callers add their own via `rankOrderings`). Delegation Tokens carry RFC 9396 `authorization_details` of type `cred_delegation`: granted scopes, or catalogue operations with resources for GitHub and Google Drive (`packages/server/src/capabilities.ts`), checked at issuance, at every hop (subset) and at exercise. |
| Fast revocation (<5s propagation) | **Implemented** (one server process over one vault database) | Cascading revocation: every issued delegation is recorded with its parent (`vault_delegations`), and `DELETE /api/v1/delegations/:delegationId` or an agent revocation revokes the whole subtree in one SQLite transaction (iterative, cycle-safe, bounded walk in `packages/vault/src/delegation-revocation.ts`). `/api/v1/use` answers `401 delegation_revoked` for a revoked handle, including one already in flight, and one `revoke` audit event per delegation names the revoked ancestor. Tests assert 1,111 descendants revoke in under 5 s (measured around 12 ms). Raw tokens already handed out and delegations issued before this release are not reached. Before that: revoke endpoints exist (`/api/v1/agents/:agentId/revoke-all`, `DELETE /api/token/:provider`, `DELETE /api/v1/connections/:provider`). `/api/v1/subdelegate` checks the status of *every* ancestor agent in the delegation chain — not just the immediate parent — before minting a child receipt. The check walks a `lineage` claim (ancestor DIDs, root first) that each receipt carries and that is extended and re-signed by the trusted issuer at every hop; a requesting agent cannot forge or truncate it. This closes the "revoke a grandparent, an still-active parent keeps minting new descendants" gap, *as long as every receipt in that chain was minted after this claim was introduced* — receipts minted before it carry no lineage and degrade to a parent-only check for that hop, until they age out under `RECEIPT_TTL_SECONDS`. Repeated loopback fixtures record acknowledgement and post-revocation refusal separately for root, descendant, and Link delegations. The fixtures exercise bounded concurrent calls. Sustained production and multi-replica latency remain unmeasured. See the [HTTP matrix](conformance/http-02-matrix.md). Limits: a revocation is checked when a call arrives and again before the upstream call, and a call already dispatched is not recalled. Running more than one server process is not supported: processes with separate databases do not share revocation, and processes sharing one database still keep replay caches, single-use grants and pending approvals each in their own memory. A restart forgets that in-memory state, so a proof or assertion already seen can be accepted once more until it expires. Ancestor receipts' signatures are re-verified only when the caller sends them. A cascade that reaches its depth bound stops and reports `truncated`. The file storage backend keeps no delegation records and has no cascade. A Cred Link client can revoke a single Delegation Token and its descendants with `DELETE /link/v1/connections/:id/delegations/:jti`. The connection and unrelated delegations remain active. |
| Tamper-evident audit log | **Implemented** (SQLite storage) | Each audit row carries an HMAC-SHA256 over the previous row's hash and its own stored fields, under a key derived from the vault passphrase and never stored (`packages/vault/src/storage/sqlite.ts`, `auditChainHash` in `audit.ts`). `CredVault.verifyAuditChain()` and `GET /admin/audit/verify` report the first missing, edited or reordered entry; a copy of the database cannot be re-chained without the passphrase. Truncating the newest entries is detected only against a head recorded earlier outside the host (`auditChainHead()`). Rows written before this release are reported as unchained; their number is bound into the first chained entry, so an unchained row added later is reported as a break. The file storage backend keeps no audit log. |
| Cumulative constraints with a single writer (`max_lifetime`, `max_subtree`) | **Implemented** | `packages/vault/src/cumulative-ledger.ts` (`SqliteCumulativeLedger`). `/api/v1/use` debits the delegation's own `max_lifetime` and every `max_subtree` held by it or an ancestor in one transaction before the upstream call; quantities are measured by the server (`packages/server/src/metering.ts`), never declared by the agent; response-side totals are debited after the response, which is withheld past a bound; a delegation whose ancestors the ledger does not hold is refused. |
| Per-exercise ceilings (`max`, `min`, `one_of`, `not_one_of`, `prefix`, `rank`) | **Implemented** | Decided at `/api/v1/use` from server measurements (`packages/server/src/metering.ts`, `exerciseConstraintViolation` in `packages/attenuation/src/constraints.ts`): request-side keys before the upstream call, response-side keys after it (an over-limit response is withheld); a supported catalogue listing can clamp page size before dispatch. A key with no meter is denied (`unmetered_constraint`). Withholding a response does not undo an upstream write, cost or read the provider already accepted; see the [per-key metering table](conformance/http-02-matrix.md#exercise-meters) and remaining coverage in [#111](https://github.com/cred-ninja/sdk/issues/111). |
| Signed receipts behind a signer interface | **Implemented** | `packages/attenuation/src/jws.ts` (`JwsSigner`, EdDSA default, ES256 by key, `kid` in the header), `packages/server/src/receipt-signing.ts`. Verifiers hold an accepted-algorithm list; the header `alg` must equal the resolved key's algorithm. |
| Principal in `sub`, agent in `client_id` and `act.sub` | **Implemented** | Receipt claim layout `draft-02` (default): `sub` = principal, `client_id` = `act.sub` = agent, ancestors as nested `act`, `jti`, `cnf.jkt` from the agent's did:key (`packages/attenuation/src/receipt-claims.ts`, `did-key.ts`). Old-layout receipts are still read. |
| Sub-Delegation Exchange (single-use grant) | **Partial** | `exchange: "grant"` on `/api/v1/subdelegate`, then `POST /api/v1/token` (RFC 8693) with the grant as `subject_token` and an RFC 7523 `actor_token` signed by the receiving agent's did:key (`packages/server/src/delegation-grants.ts`). Second redemption and wrong actor are rejected. The SDKs send recipient DPoP for the token endpoint. Cred validates every supplied proof before grant redemption. Deployments can require one with `CRED_REQUIRE_EXCHANGE_DPOP=true` after upgrading their clients. [Exchange proof rollout](https://github.com/cred-ninja/sdk/issues/115). |
| Chain-Verifiable Profile | **Implemented** | `token_profile: "agent_delegation"` on `/api/v1/delegate` and `/api/v1/subdelegate` mints an asor -02 token unchanged (`mintAgentDelegationToken`); `verifyAgentDelegationChain` checks one offline. The receipt records the token's `jti` and the scope mapping. Not yet accepted at `/api/v1/use`. |
| Cross-provider interoperability | **Implemented** | OAuth provider adapters in `packages/oauth/src/adapters` (Google, GitHub, Slack, Notion, Salesforce, Linear, HubSpot, …) |
| Protocol-version handshake | **Implemented** | `packages/sdk/src/protocol.ts` (`CRED_PROTOCOL_VERSION`, `CRED_PROTOCOL_VERSION_HEADER`, supported-version set); TypeScript and Python SDK clients advertise on HTTP requests. The server advertises before parsing and rejects unsupported versions after parsing. See section below. |

## RFC profile conformance

The spec profiles six standards. The SDK currently realizes the *intent* of several
through adjacent mechanisms rather than the profiled RFC itself:

| Profiled standard | Status | Notes |
|---|---|---|
| **RFC 8693** — Token Exchange | **Partial** | The Sub-Delegation Exchange issuance step is an RFC 8693 token exchange at `POST /api/v1/token`. Root delegation still uses the custom `POST /api/v1/delegate` flow. Every flow issues a DPoP-bound JWT Delegation Token (`packages/attenuation/src/delegation-token.ts`), the exchange with `issued_token_type` `access_token`. |
| **RFC 9449** — DPoP | **Partial** | Delegation Tokens, including those from Cred Link, are bound to the agent's did:key (`cnf.jkt`). `/api/v1/delegate` requires a proof by that key. `/api/v1/use` binds the proof to the token (`ath`) and the exact body (`cred_req`). The [opt-in single-process profile](../packages/server/README.md#resource-server-dpop-nonce) challenges on `/api/v1/use` and the SDKs retry once. Authorization-server nonces and multi-replica replay state remain open. |
| **RFC 9396** — Rich Authorization Requests | **Partial** | Chain-Verifiable Profile tokens carry one `agent_delegation` detail. Receipts still carry scope strings plus `constraints`, not a `cred_delegation` detail. |
| **RFC 7523** — JWT Bearer | **Partial** | `/api/v1/subdelegate` and delegation grant redemption at `/api/v1/token` verify a signed `actor_token`. `/api/v1/delegate` and `/bc-authorize` verify supplied endpoint-specific DID assertions alongside deployment authentication and DPoP. Deployments can require the [root assertion profile](../packages/server/README.md#root-agent-assertion) after upgrading clients. |
| **OIDC-CIBA** — Backchannel consent | **Partial** (poll mode) | A delegation under a Permission that requires approval is asked for at `POST /bc-authorize` (agent DPoP-bound) and redeemed at the token endpoint with `grant_type=urn:openid:params:grant-type:ciba` (`authorization_pending`, `slow_down`, `access_denied`, `expired_token`). The approver is per Permission (subject, admin, or both); the subject is asked through the built-in signed-link page announced by webhook (the page checks the signed, single-use link, not who opens it, so whoever holds the link decides), or through an external OpenID Provider's CIBA endpoints as its client (`packages/server/src/ciba.ts`). Requests are held in process memory (at most 10,000 live at once; 20 per agent, 50 per subject, 5 per agent for one subject); Guard policy applies at `/bc-authorize`. Ping and push modes are not implemented. Deviations from CIBA Core: the request names the Cred `service`, the `agent_did` and `scopes` (an array) instead of `scope`, and the agent authenticates as on `/api/v1/delegate` (deployment authentication and a DPoP proof, plus an endpoint-specific actor assertion where required); only `login_hint` is accepted (no `id_token_hint` or `login_hint_token`), resolved like `user_id` (a principal bound to another user gets `403 user_id_mismatch`); a subject with no connection gets `403 consent_required` rather than `unknown_user_id`, and a delegation that needs no approval gets `invalid_request` rather than `unauthorized_client`. Cred requires a signed ID token from the configured OpenID Provider for external subject approval. It checks the issuer, client audience, subject, and token times against the pending request. Agent discovery at `GET /api/v1/providers` advertises the named [Cred CIBA poll profile](../packages/server/README.md#cred-ciba-poll-profile) and its process-local approval lifetime. |
| Consent records (Section 8.2) | **Implemented** | Immutable records (`vault_consents`, update trigger) named by every token's `consent_id`; retained `CONSENT_RETENTION_DAYS` (at least 90) after the later of grant and expiry, then purged daily with an audited count. |
| Re-consent triggers (Section 8.3) | **Partial** | Broader capabilities than a reusable CIBA consent covers, an expired consent, a request with looser ceilings or another app client, a Permission whose approver now needs a role that did not approve, and a security event (`POST /admin/consents/revoke`, refused at exercise as `consent_revoked`; it also ends approvals not yet redeemed) all require asking again. A security event matches consents by the agent that holds them, the root of a chain; a sub-agent's tokens fall with their root's consent, and a sub-agent alone is cut off with delegation revocation. Operator-triggered re-consent [#112](https://github.com/cred-ninja/sdk/issues/112) requires a trusted operator binding and migration rules for existing consents. The assertion's `agent_operator` label is self-asserted. |
| **W3C did:key** — Decentralized identifiers | **Implemented** | `did:key` generation + resolution (`packages/sdk/src/identity.ts`). |

## Divergence from the daemon

`cred-ninja/daemon` (Rust, M0) and this SDK overlap heavily (its `vault` / `Guard` /
`OAuth manager` mirror `@credninja/vault` / `guard` / `oauth`), but diverge on the
delegation token format:

| Concern | SDK (this repo) | Daemon | Action |
|---|---|---|---|
| Delegation token / attenuation proof | Ed25519 audit receipts + signed TOFU payloads | **biscuit** tokens | **Divergent** — decide whether the reference impl adopts biscuit, or the protocol admits both token profiles. |
| Identity document | `did:key` + agent records | SVID minting | Map `did:key` ↔ SVID claims. |
| Authorization enforcement | `@credninja/guard` (scope attenuation). Policy errors deny by default. `onError` can change error handling, and a Guard with no policies allows. See [Guard policy chain behavior](../packages/guard/README.md#policy-chain-behavior) and [configuration](../packages/guard/README.md#guardconfig). | Guard component (fail-closed, monotonic attenuation) | Converge the attenuation algebra. |

## Protocol-version handshake — Implemented

A protocol-version identifier is now exchanged between the SDK client and server
via the `Cred-Protocol-Version` HTTP header. The protocol repo now fixes
`0.1.0` as the canonical initial wire version and defines a
`protocol_version_unsupported` error for explicit unsupported versions.

- **Version constant:** `CRED_PROTOCOL_VERSION = '0.1.0'`, exported from
  `@credninja/sdk` (`packages/sdk/src/protocol.ts`).
- **Supported set / floor:** `CRED_PROTOCOL_SUPPORTED_VERSIONS = ['0.1.0']` and
  `CRED_PROTOCOL_VERSION_MINIMUM = '0.1.0'`.
- **Advertise (SDK client):** `@credninja/sdk` and the Python SDK's `Cred` and
  `AsyncCred` send `Cred-Protocol-Version: 0.1.0` on outbound requests.
- **Select (server):** `@credninja/server` sets `Cred-Protocol-Version: 0.1.0`
  before JSON parsing, so parser errors carry the header. The server checks
  the requested version after parsing and before route authorization.
- **Reject explicit unsupported versions:** the server returns HTTP 426 with
  `error: protocol_version_unsupported`, `requested_version`,
  `supported_versions`, `minimum_version`, and `current_version` when a request
  explicitly advertises a version outside the supported set. Missing request
  headers are still accepted during the `0.1.0` compatibility window because
  there is no earlier wire version to downgrade to.
- **Client selected-version check:** TypeScript and Python report
  `protocol_version_unsupported` when a JSON response selects an unsupported
  version. Python also checks 204 responses. Headerless responses remain
  compatible.
- **Future daemon path:** the daemon's ACRP server can advertise the same header,
  giving one negotiation path across all three implementations.

## Open questions / next steps

- [x] Compare the [protocol conformance snapshot](https://github.com/cred-ninja/protocol/blob/a32a03187d60a31cc3d745ab8ac4de36adfdade2/CONFORMANCE.md)
  with the draft and the SDK's [HTTP evidence](conformance/http-02-matrix.md).
- [ ] Complete the [draft -02 HTTP requirement-to-test matrix](conformance/http-02-matrix.md) and its verification tracked in [#118](https://github.com/cred-ninja/sdk/issues/118).
- [ ] Decide biscuit vs Ed25519-receipt token profile (SDK ↔ daemon convergence).
- [x] Fix the canonical `CRED_PROTOCOL_VERSION` string and wire the handshake. *(Done — `0.1.0` with explicit unsupported-version rejection.)*
- [x] Decide whether RAR (`authorization_details`) replaces or augments scope strings. *(Augments: a Delegation Token carries `authorization_details` of type `cred_delegation`, whose operations are the granted scopes or catalogue operations; scopes stay on the stored connection.)*
- [x] Add a revocation-propagation latency test to back the "<5s" claim. *(Done: cascading revocation tests in `packages/vault` and `packages/server`.)*
- [x] Align the acting-agent identifier with adopted WG framing (done in
  the draft-02 receipt layout: principal in `sub`, agent in `client_id` and
  `act.sub`; history below):
  `draft-ietf-wimse-aims-00` Section 10.3 puts the acting agent in `client_id` and
  the delegating principal in `sub` (per RFC 9068). Receipts now mint a `client_id`
  claim naming the agent DID alongside `sub`. Remaining (breaking, next wire
  version): move the delegating principal into `sub` and stop duplicating the agent
  there; mirror the split in audit records.
- [x] Strict JSON for receipt payloads (Oct 7, 2026): `parseStrictJson` in
  `packages/attenuation/src/strict-json.ts` (formerly in vault) rejects duplicate member names and
  integers outside the binary64 exact range (RFC 7493 2.2/2.3, RFC 8785);
  `/api/v1/subdelegate` receipt decoding and `receipt-chain.ts` use it. The
  asor runner decodes the same way, closing `reject_duplicate_member` and
  `reject_unsafe_integer`: 20 of 20.
- [x] *(vocabulary done)* Converge the constraint vocabulary with
  `draft-asor-wimse-agent-delegation-chain-01` §4.2 / §10: all six registered
  constraint types parse and subsume (Oct 6, 2026). The asor interop runner
  now passes `constraints` through; `reject_exceeded_ceiling` moves from GAP
  to PASS (18 of 20, then 20 of 20 with strict JSON below). See `docs/design/delegation-constraints.md`.
- [ ] Remaining convergence: wrap scopes + constraints in an RFC 9396
  `authorization_details` entry of type `agent_delegation` so offline-minted
  chains and server-issued receipts read the same (next wire version).
- [x] Raised with Asor for -02: `rank` labels had no on-wire ordering.
  Resolved in `draft-asor-wimse-agent-delegation-chain-02` §4.2 (2026-10-15):
  a label-valued `rank` carries an `order` array, least to most permissive,
  and a child's `order` must equal its parent's. Cred still resolves labels
  through `DEFAULT_RANK_ORDERINGS`; reading `order` from the token is a
  follow-up below.
- [x] asor-02 vector set (35 files, attenu-guard v0.20.0, byte-identical
  in attenu-guard-ts v0.14.0): 35 of 35, scored natively rather than
  through the hop-model mapping. `verifyAgentDelegationChain()` in
  `packages/attenuation/src/agent-delegation.ts` implements Section 6
  steps 1 to 5 and the audience half of step 8 over the -02 token format
  unchanged, with the parse-time rules of Sections 3, 4, 4.2 and 4.4:
  required `client_id`, `cnf` (`jkt`, `jwk` or `x5t#S256`), `aud` as a
  string or non-empty array, a non-empty Principal in `sub` identical at
  every hop, exactly one closed `agent_delegation` detail, every scope
  literal, wildcard or opaque (an invalid scope is `malformed`), `rank`
  with an `order`, unknown constraint types kept and subsumed only by an
  identical constraint, per-hop `del_max_depth` (rule 5), and RFC 8785 JCS
  bytes. Step 1 takes the algorithm from the verifier's own accepted list
  and key, never from the header. The vectors are vendored under
  `packages/attenuation/src/__tests__/fixtures/asor-02/` and run in CI
  (`asor-02-vectors.test.ts`), with the hop and rule each reject vector
  isolates pinned so a rejection for an unrelated reason fails. The -01
  twenty stay byte-stable and Cred's 20 of 20 on them stands (they are not
  -02 tokens: no `client_id`, no `cnf`).

## WIMSE composition tracking

[AIMS -00](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-00)
describes a protected agent (§10.4.3), reduced authority for a transaction
(§10.5), and a tool calling a service (§10.8). In a single trust domain, a
protected agent can request a Cred brokered delegation for a verified user and
then use that delegation to read a file through Cred. The server checks the
workload proof on each request. A required Txn-Token further limits the user,
operation and scope of the brokered request. The audit record carries the
verified workload and transaction when present.

The [transaction enforcement](../packages/server/src/__tests__/txn-token-enforcement.test.ts)
and [audit attribution](../packages/server/src/__tests__/audit-attribution.test.ts)
fixtures cover these boundaries. For SDK receipt handoffs, each child must
preserve the subject, narrow or retain authority, and record the new actor
under a signed parent commitment. An RFC 8693 `act` claim supplies attribution.
Verified proof and standing supply authority.

- [ ] Verify the §10.6 cross-domain handoff and §11 evidence reconstruction
  across independently operated authorization servers.
- [ ] Reconcile the Oct 1 `instance_bound` test-vector note. The original
  Oct 1 sweep text was not recovered; this item is reconstructed from the
  Oct 6 report's one-line summary and records only that a note about an
  `instance_bound` vector was requested. No SDK code, vendored vector, or
  design doc currently defines such a constraint.

## asor -02 constraint alignment (non-breaking) - Implemented Oct 18, 2026

Against `draft-asor-wimse-agent-delegation-chain-02` sections 4.2, 4.3 and
6 step 8. Details and rationale: `docs/design/delegation-constraints.md`.

- [x] Uniqueness per (key, type), not per key; a range (`min` plus `max` on one
  key) parses and is evaluated independently.
- [x] Closed constraint objects: `key`, one type member, and the members that
  type defines (`order` for a label `rank`). Anything else fails closed.
- [x] `rank` with on-wire `order`: label must be in `order`; a child's `order`
  must equal its parent's. Label ranks without `order` keep resolving through
  `DEFAULT_RANK_ORDERINGS` for legacy receipts (a divergence from -02, which
  calls them malformed).
- [x] `max_lifetime` and `max_subtree` parse and subsume; no inference across
  types.
- [x] Cumulative constraints at exercise: `POST /api/v1/use` debits them
  through `SqliteCumulativeLedger` and refuses with `403
  cumulative_constraint_unenforceable` when the ledger does not hold the
  delegation's ancestors. `token_format: "raw"` is refused under one.
- [x] Producer rule: `max` is per action only; issuance refuses a new `max` on
  a running-count key (`max_calls`).
- [x] DS-side atomic check-and-debit for cumulative constraints.
- [x] Per-action constraint evaluation at `/api/v1/use` for delegations that carry ceilings. See the [metering table](conformance/http-02-matrix.md#exercise-meters) for enforcement points and the remaining coverage tracked in [#111](https://github.com/cred-ninja/sdk/issues/111).
- [ ] Breaking, next wire version: mandatory `cnf` and
  `client_id`; one closed `agent_delegation` detail; reject legacy malformed
  scopes and label `rank` without `order`.
