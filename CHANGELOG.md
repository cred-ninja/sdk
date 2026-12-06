# Changelog

## [Unreleased]

## [2.4.0] - 2026-12-05

The [release and upgrade notes](docs/releases/npm-2.4.0.md) cover the opt-in profiles and deployment recovery.

- Add opt-in OIDC subject verification to the built-in browser approval flow. The deployment maps the verified issuer and subject to the pending account. Recording the decision requires the bound session and CSRF token. (#225)
- Add an opt-in SQLite-backed gateway for bounded GitHub issue pages and typed TypeScript and Python SDK calls. Durable admission fences dispatch, preserves unresolved outcomes, and reclaims expired unclaimed reservations. Observation mode supports outcome lookup and ordinary broker dispatch. (#224)
- Recheck consent before dispatching brokered calls, issuing child delegations,
  and redeeming delegation grants. Strict subject-scoped children also inherit
  the recorded parent and applicable Permission deadlines. (#226)
- Carry original provider reach through gateway grants and approval reuse,
  enforce applicable deadlines at dispatch, and keep authorized Link listing
  on the broker. Record strict browser and dual-control decisions after the
  required audit write. (#227)
- Fix finite approval consents for deployments that set `cibaConsentTtlSeconds`
  (`CRED_CIBA_CONSENT_TTL_SECONDS`, default one day). Nothing issued under a CIBA
  approval now outlives its consent: the root token and receipt, a token issued
  under the reused approval, a sub-delegated child and every later generation,
  and a delegation grant and the token redeemed for it all end at the consent's
  expiry. A token redeemed for a delegation grant under such a consent also ends
  when the grant's own window does (`delegationGrantTtlSeconds`, default 60
  seconds). From the consent's expiry on, sub-delegation answers `403
  consent_expired`, grant redemption `invalid_grant` ("The consent behind this
  grant has expired"), and brokered use at `/api/v1/use` and `/exercise` `401
  consent_expired`, including for tokens issued before this fix.
- A child delegated under such a consent gets its own consent record, which
  carries the expiry and names its parent's consent; the child's `consent_id`
  names that record. Revoking any consent up the chain, for example with
  `POST /admin/consents/revoke` and the root agent's `agent_did`, ends every
  descendant. Consents without an expiry, and consents recorded from a
  Permission, behave as before: children keep their parent's `consent_id`.
- Brokered use answers `consent_revoked` and `consent_expired` only once the
  request carries the DPoP proof the token is bound to; without it the answer
  is the DPoP refusal, or the generic `invalid_token` for an expired token.
  Redemption names the consent only to the grant's own agent, proven as a
  redemption requires.
- A consent that cannot be read refuses (a server error, and nothing is issued
  or sent upstream), and so does a consent record missing from SQLite, which
  keeps every consent a token names. On the file backend, which keeps consent
  records in memory, a token whose consent was lost on restart keeps its own
  expiry, as before. A revoked consent whose record was purged still answers
  as revoked.
- With `requireSubjectScopedPermissions: true`, the server and local TypeScript
  SDK refuse and audit sub-delegation when the grantor lacks a Permission for the
  subject and service. The default recipient Permission fallback now logs a
  deprecation warning and an audit event on each use. (#223, originally #216)

## [2.3.0] - 2026-12-05

npm and PyPI 2.3.0 align the SDK and integrations. Read the
[release and upgrade notes](docs/releases/npm-2.3.0.md) before enabling the
strict subject profile or changing a proof algorithm policy.

- Add opt-in XAA requesting-client support for OAuth ID-JAG -06 through the existing server broker. (#218)
- Require an authenticated user binding and exact subject-scoped Permissions when the corresponding server options are enabled. Reissue older ordinary handles and receipts before enabling strict Permissions. (#201, #208, #217)
- Require a bound Transaction Token for opted-in Cred Link agents. Issuance and brokered use check the workload, user, and effective grant. (#199)
- Add an opt-in server DPoP algorithm policy and explicit EdDSA settings for the TypeScript and Python receipt readers. (#215, #219)
- Publish the Cred CIBA polling profile and verify external approval ID tokens and signed root assertions. (#191, #194, #198)
- Support recipient DPoP on applicable grant exchanges, broker DPoP nonce challenges, and per-capability expiry. (#192, #193, #196)
- Add typed GitHub issue reads through the broker and send integral provider page limits. (#195, #197)
- Support Notion refresh-token rotation and distinguish confirmed provider revocation from local Cred Link disconnect cleanup. (#209, #210)
- Deprecate both legacy token routes and document the generated app's raw-token opt-in. (#188, #189)
- Refresh dependencies and CI. Building the private workspace on the Node 22 line requires Node 22.13 or later. (#165, #211, #212, #213)

## [2.2.0] - 2026-12-04

npm 2.2.0 for every `@credninja` package. This section also records the Python
changes in the release cut. PyPI 2.2.0 publication is pending. Read the
[release and upgrade notes](docs/releases/npm-2.2.0.md) before upgrading a running
deployment.

### GraphQL compatibility

- Align the workspace, guard, server, MCP and generated server Node engine ranges
  with GraphQL 17: `^22.0.0 || ^24.0.0 || >=26.0.0`. Node 23 and 25 are no longer
  advertised for these consumers; packages without that runtime dependency keep
  their existing declarations.
- Adopt GraphQL 17's empty-selection grammar. Empty queries still require a query
  grant, Linear empty mutations still require `write`, and GitHub empty mutations
  remain unmapped. Provider schema validation is not performed by the classifier.
  Add classifier and broker-route regressions for the grammar and grant boundaries.

### CI security

- Run Python checks on every main-target PR, add explicit workspace typechecking,
  pin external Actions, restrict checkout credentials and workflow permissions,
  and add actionlint, offline zizmor and redacted Gitleaks checks.
- Remove automated Claude review and interactive agent workflows rather than
  introducing a custom review-gate service. Retain CodeRabbit with formal review
  verdicts and document current-head independent review, focused security review
  for sensitive changes and manual squash-merging. Live protection and required
  check changes need a separately authorized migration; no dummy review check
  or automatic merge is introduced.
- Repair planning-artifact detection and fail-closed leak-guard error handling;
  use NUL-delimited Git inventories throughout to handle Unicode, tabs, newlines
  and leading-dash filenames, and refuse marker scanner errors. Remove tracked
  planning artifacts without rewriting history.
- Refresh the npm lockfile to `cross-spawn` 7.1.2 for GHSA-ghv9-86vm-4v8m.

### CrewAI integration

- Require CrewAI 0.95.0 or later and authorize each uncached credential tool call
  with Cred. Credential tools skip result-cache writes. Use `Agent(cache=False)`
  when supplying or reusing a cache handler for an agent with credential tools.

### Installation

- Preserve the SQLite dependency's native build opt-out in the npm lockfile so
  Windows installs can use its bundled prebuild without invoking node-gyp.

### Added: external identity for agents (opt-in)

- `@credninja/server`: `externalIdentity` in `ServerConfig` lets an agent authenticate
  with an identity Cred verifies but does not issue, instead of the agent token. Each
  verified subject maps by exact string to an agent DID already in the vault; nothing
  is created from an unknown identity, and a body `agent_did` naming another agent is
  refused (`403 agent_mismatch`). Off when unset; existing auth paths are unchanged.
- WIMSE source (`createWimseIdentitySource`, `loadTrustBundle`): implements WIT
  validation from draft-ietf-wimse-workload-creds-03, the WPT from
  draft-ietf-wimse-wpt-02 and identifier checks from draft-ietf-wimse-identifier-04,
  as covered by the tests. Trust anchors are configured per trust domain (JWKS or
  SPIFFE trust bundle), audience is bound to the configured base URI and path, and
  each WPT `jti` is accepted once (per-process cache).
- Tailscale source (`startTailscaleListener`): node identity from the local
  tailscaled's WhoIs, behind `tailscale serve` on a unix socket whose ownership and
  mode are checked at startup. Every request also needs a DPoP proof by the mapped
  agent. Linux only.
- `@credninja/guard`: optional `externalIdentity` on `GuardContext` and
  `VerifiedGuardIdentity`, set only from server-verified state. `identitySource` is
  unchanged (`'did'` for a mapped agent).
- `@credninja/sdk`: `CredExternalIdentityCloudConfig` with `authenticateRequest`, an
  alternative to `agentToken` that supplies per-request authentication headers.

### Added: WIMSE HTTP signatures and Transaction Tokens (opt-in)

- `@credninja/server`: implements draft-ietf-wimse-http-signature-08 (an RFC 9421
  profile) as a proof of possession for a WIT, as covered by the tests and by the
  #419 test vectors (`conformance/wimse-419`, 28 of 28 pass). WIT + HTTP signature is
  accepted wherever WIT + WPT is, and on `POST /api/v1/use` the signature must
  cover the Delegation Token in `Authorization`. Every failure is the same `400`
  `wimse-signature-invalid` problem. With `externalIdentity.responseSigning`
  (Cred's own WIT and key) a request carrying `wimse-sign-response` gets a signed
  response (§3.4-3.5: `@status`, the WIT, Content-Type, Content-Digest and the
  request components, with `wimse-req-nonce`); without it, `501`. The event
  stream answers `400 wimse-signed-response-unavailable`. Includes an RFC 8941
  structured-field parser.
- `@credninja/server`: delegation receipts minted inside a verified transaction
  carry `txn`. The SDK's and the Python SDK's receipt verifiers accept them.
- `@credninja/sdk`: `signRequest` on `CredExternalIdentityCloudConfig`, called
  last with the final headers and exact body, and `createWimseHttpSigner`
  (http-signature-08 request signing, optional bound Txn-Token). With it,
  `authenticateRequest` is optional. No new dependencies. A refusal with an
  RFC 9457 problem body (the WIMSE failures) now throws `CredError` with the
  problem type as `code` (for example `wimse-signature-invalid`) instead of
  `unknown`. New read-only `Cred.serverUrl`. `createWimseHttpSigner` refuses a
  `lifetimeSec` above 300, which Cred would refuse on every request.
- `cred-auth` (Python SDK): `sign_request` on `Cred` and `AsyncCred` and
  `create_wimse_http_signer`, the same signing as the TypeScript SDK, applied by
  an httpx request hook to the request as sent. `agent_token` is optional when a
  signer is given, and the two together are refused. Errors with an RFC 9457
  problem body (the WIMSE failures) now carry the problem type as `code`.
  `Cred.base_url` is public. No new dependencies.
- `@credninja/mcp`: cloud mode signs as a WIMSE workload when
  `CRED_WIMSE_WIT_FILE`, `CRED_WIMSE_KEY_FILE` and `CRED_WIMSE_ALG` (and
  optionally `CRED_TXN_TOKEN_FILE`) are set, instead of `CRED_AGENT_TOKEN`. The
  WIT and Txn-Token files are read on every request.
- `@credninja/server`: an optional `sharedReplay` store on the WIMSE source
  (`SharedReplayStore`, `createInMemorySharedReplayStore`) lets replicas refuse
  a WPT `jti` or signature nonce another replica accepted; a store error
  refuses, as does no answer within `sharedReplayTimeoutMs`. A Cred Link
  delegation is no longer issued inside a transaction or bound to a did:key
  whose trust domain requires Txn-Tokens, and any Txn-Token on `/api/v1/use`
  refuses one. `createServer` warns when external identity runs
  with `webBotAuthMode: 'require'`. The Txn-Token decisions moved to
  `identity/txn-policy.ts` with no behaviour change.
- `@credninja/mcp`: `cred_capabilities` and `cred_whoami` report how the
  instance authenticates (`authentication`: mode, `txnToken`, `webBotAuth`).
- Framework integrations (LangChain, CrewAI, AutoGen, OpenAI Agents, Semantic
  Kernel, Vercel AI): accept a caller-built client (`cred=` / `cred`), for
  example one with a WIMSE signer. Construction from an agent token is unchanged.
- `@credninja/server`: implements Txn-Token validation from
  draft-ietf-oauth-transaction-tokens-11 (§9, §12.2) on the final hop, as covered by
  the tests. `externalIdentity.txnTokens` configures trust per WIMSE trust domain.
  A Txn-Token must be bound to the WPT (`tth`) or covered by the HTTP signature; it
  narrows a brokered call's scopes through a configured scope map, and must name
  the delegation's user.
- `@credninja/server`: audit events of a WIMSE-authenticated request carry
  `metadata.workload`, and, once a Txn-Token verifies, `metadata.txn`.
- `@credninja/server`: a fresh check just before each brokered provider call,
  for every caller: an agent with a vault record must still be active, and for
  delegations other than Cred Link ones the Permission must still cover the
  scopes the call was classified under (Link calls are re-checked by Link).
- Conformance tooling: `npm run conformance:wimse-419`, and recorded interop runs
  in `conformance/interop` (SPIRE main WIT-SVIDs, go-spiffe v2.7.0, wimsey,
  Cofide's PoC and minispire, authgent Txn-Tokens). The scripts that produced the
  runs are in the repository history at `ab86141`.

### Fixed: WIMSE replay and signature windows

- `@credninja/server`: `POST /api/v1/use` checks the verified Txn-Token again
  immediately before provider dispatch, after asynchronous Guard and storage work.
  At `exp + clockSkewSec` it refuses with `txn_token_expired`, refunds the
  unperformed call's cumulative debit and does not repeat Guard admission.
- `@credninja/server`: WIMSE local replay keys are scoped to the verified workload
  and trust domain, so one workload cannot consume another's WPT `jti` or HTTP
  request/response signature nonce. Replays by the same workload remain refused.
- `@credninja/server`: WIMSE source startup requires either `sharedReplay` or an
  explicit `replayMode: 'single-process'` choice; process-local protection is no
  longer silently selected for replicas.
- `@credninja/server`: HTTP request and response signatures are refused at the
  instant `now == expires`, not just afterwards.

### Changed

- `@credninja/server`: `extra_headers` on `POST /api/v1/use` can no longer forward
  `Txn-Token`, `Workload-Identity-Token`, `DPoP`, `Content-Digest` or
  `Accept-Signature` to a provider.
- `@credninja/server`: an authenticated Link client can revoke a bound delegation
  and its descendants while keeping the connection and sibling tokens available.
- `@credninja/ai`: show how to configure the same agent identity for delegation
  and exercise in the default handle-mode quick start.

### Fixed

Two of these refuse requests 2.1.0 accepted: a Web Bot Auth signature living longer
than 300 seconds (raise the limit with `webBotAuthMaxSignatureLifetimeSeconds`), and a
TOFU proof sent a second time (sign a new one for each request).

- `@credninja/server`: `externalIdentity.txnTokens` trust-domain keys match
  case-insensitively, as the WIMSE source's `trustDomains` do. A key written with an
  upper-case letter previously never matched, so the `required` default silently did
  not apply to the domain it named. Duplicate keys that canonicalize to the same
  domain now refuse startup rather than silently overwrite a stricter policy.
- `@credninja/server`: turning `requiresApproval` on for a Permission
  (`PATCH /admin/permissions/:id`) now revokes the delegations already issued under
  it, so a live token stops working instead of lasting until it expires.
- `@credninja/vault`: keep consent evidence past the retention cutoff while an
  active stored delegation grant still depends on it.
- `cred-auth`: ship the PEP 561 marker so type checkers read the installed SDK's
  annotations.
- `@credninja/server`: Guard on `POST /api/v1/use` now receives the Delegation
  Token's DPoP-proven `agentDid`.
- `@credninja/mcp`: cover HTTPS-only cloud startup, token-free diagnostics, and
  redirect target validation in regression tests.
- `@credninja/server`: Web Bot Auth records a nonce only after the signature
  verifies, and refuses a signature whose lifetime (`expires - created`) exceeds
  `webBotAuthMaxSignatureLifetimeSeconds` (default 300).
- `@credninja/server`: a TOFU proof is accepted once on `POST /api/v1/delegate`
  (per-process cache); presenting it again is refused.
- `@credninja/server`: include `Cred-Protocol-Version` on body parser errors
  and declare the JSON request limit of 100 KiB explicitly.
- `cred-auth`: both Python clients advertise Cred Protocol 0.1.0 and report
  `protocol_version_unsupported` for incompatible server selections. Responses
  without a version header remain compatible.
- `@credninja/attenuation`: `verifyAgentDelegationChain` refuses a token at the instant
  it expires (`nbf <= now < exp`, draft-asor-wimse-agent-delegation-chain-03 step 5).
  It accepted `now = exp`, the -02 rule. Configured clock skew still extends the window.
- `@credninja/attenuation`: `verifyDelegationChain` applies the same rule to receipt
  chains: with zero clock skew, a hop is refused at the instant it expires, where it
  was accepted at `now = exp`. Configured clock skew extends the window; the exclusive
  expiry boundary is `exp + clockSkewSeconds`.
- `@credninja/attenuation`: `exerciseConstraintViolation` no longer throws a `TypeError`
  for a `rank` label without an `order` whose key names an `Object.prototype` member
  (`constructor`, `toString`, `__proto__`). The registered ordering was read through
  the prototype chain; it is now an own-property lookup, as in `constraintsSubsume`,
  so such a constraint is a violation like any other label with no ordering registered
  for its key. A `rankOrderings` entry that is not an array counts as not registered.
- `@credninja/attenuation`: `exerciseConstraintViolation` no longer throws a `TypeError`
  when it refuses a measured value whose own `toString` cannot run (`{"toString": false}`,
  an object with no prototype). The refusal message formatted the value with `String`;
  such a value is now described by its object tag, and the check returns the violation.
- `@credninja/vault`: the audit chain hashes each row as SQLite stores it. A text column
  holding a lone UTF-16 surrogate (a `user_id` of `"\ud800"` on a refused
  `POST /api/v1/delegate`, for example) was hashed as given but stored as U+FFFD, so the
  row never matched its own hash and `GET /admin/audit/verify` answered
  `409 audit_chain_broken` from that entry on, though nothing had been altered. Hashes of
  well-formed rows are unchanged and existing chains keep verifying. A row written with a
  lone surrogate before this change stays broken.
- `@credninja/sdk`: local child receipts expire by their parent's verified deadline.
- `@credninja/vault`: the `StorageBackend` comment no longer suggests that custom
  backends can be plugged into `CredVault`.
- TypeScript SDK tests: make the identity key-copy regression deterministic.
- Document Guard error handling, broker exercise meters, and draft -02 HTTP
  conformance coverage.
- Verify both allowed and refused HTTP methods on root delegation membership
  constraints, including whether the request reached the provider.

## [2.1.0] - 2026-11-13

npm 2.1.0 for every `@credninja` package, PyPI 2.0.1 for the Python packages. Read the
[release and upgrade notes](docs/releases/npm-2.1.0.md) before upgrading a running
deployment.

No export, type or route is removed, and code written against 2.0.0 compiles. The
server does refuse calls that 2.0.0 allowed, which is what the sections marked
"refuses calls 2.0.0 allowed" describe: an agent with no Permission, a brokered call
the delegation's scopes do not cover, and a Salesforce call to a host other than the
connection's own. The first two have a deprecated opt-out for a transition. The third
has none, and Salesforce connections must be reconnected.

### Changed, refuses calls 2.0.0 allowed: agents need a Permission, and a revocation holds

- `@credninja/server`: `POST /api/v1/delegate` and `POST /bc-authorize` refuse
  an agent named by `agent_did` that holds no Permission for the service
  (`403 permission_required`, naming the fix). Before this, an agent with no
  Permission was issued the whole connection, so any new did:key presented with
  the agent token got every stored scope. Grant one at `POST /admin/permissions`.
  A file vault cannot store Permissions, so every agent is refused there, and the
  server warns at startup: use `VAULT_STORAGE=sqlite`. There is no migration command;
  connect providers again on the new vault.
- Revoking a Permission no longer widens the agent to the whole connection. It
  used to delete the row, and the agent then counted as having no limit. The
  revocation is now recorded, the agent's live delegations on that service are
  revoked, and it is refused (`403 agent_access_revoked`) until it is granted
  again.
- Revoking a delegation holds out each agent the cascade reached, for that user
  and service, instead of letting it ask again at once. This also applies at
  `/api/v1/subdelegate`, `/bc-authorize` and `/api/v1/token`, and to a Cred Link
  agent as well as its key. Holds and consent revocations commit with the
  revocation, so a retry stays correct. Disconnecting a connection holds no agent out.
- A revocation also ends the agent's consents on that service (for that user, when
  it was one delegation), so a re-grant asks for approval again.
- New `POST /admin/permissions/:id/restore` ends a hold and leaves the Permission as
  it is, for one user with `user_id` or all. New `GET /admin/agent-holds` lists holds.
- `POST /admin/permissions` ends every hold at the limits it names, and now refuses
  with `409 permission_limits_would_drop` rather than silently drop an approval gate,
  rate limit, expiry, TTL override or `admin` or `both` approver on the row it replaces.
  A re-grant is a new row, so live delegations under the old one must ask again.
- Replaying a revocation changes nothing, so it cannot undo a restore or re-grant.
- Narrowing a Permission with `PATCH` reaches live delegations: each `/api/v1/use` is
  held to the Permission as it stands. Delegations record which Permission authorized
  them, and one whose Permission has gone or expired can do nothing.
- An agent with a Permission under both its DID and record id gets the limits of both.
- Raw tokens: a request naming no agent now also needs
  `CRED_ALLOW_AGENTS_WITHOUT_PERMISSION=true`, including at `GET /api/token/:provider`.
  One whose Permission covers nothing on the connection is refused
  (`403 no_scopes_granted`). Issued ones are marked `raw_tokens` in
  `enforcementOptOuts`. A raw token does not honor read-only labels.
- `POST /api/v1/delegate` now honours a Permission stored under the agent's
  record id, as `/api/v1/subdelegate` already did. It used to look only under
  the DID and otherwise issue the whole connection.
- `@credninja/vault`: `revokePermission` returns the Permission removed and
  records an agent revocation (a custom `StorageBackend` written for 2.0.0, whose
  `revokePermission` returns nothing, still compiles and works, and `CredVault` then
  returns null); `createPermission` ends one. New
  `recordAgentRevocations`, `getAgentRevocation`, `listAgentRevocations`,
  `clearAgentRevocations` and `getPermissionById`, a `hold` option on revocations,
  and a `vault_agent_revocations` table created on start. Existing rows are not
  changed, and a Permission revoked before this version left no record.
- Deprecated opt-outs, each logging a warning at startup and marking affected
  audit events in `metadata.enforcementOptOuts`:
  `CRED_ALLOW_AGENTS_WITHOUT_PERMISSION` and
  `CRED_ALLOW_REDELEGATION_AFTER_REVOCATION`. Setting both restores the old
  behavior, widening included. With only the first set, a did:key with no agent record
  is still refused on a service and user with any hold. They will be removed.

### Changed, refuses calls 2.0.0 allowed: a brokered call must be covered by the delegation's scopes

- `@credninja/guard`: new operation classifier (`evaluateOperation`,
  `canonicalBrokerUrl`, `methodOverrideChannel`, `contentTypeMismatch`), with
  tables for Google, Slack, Linear, GitHub, HubSpot, Notion and Salesforce and a
  new dependency on `graphql`.
- `@credninja/server`: `/api/v1/use` used to check only a URL allowlist and, for
  Google, an API family, so `gmail.readonly` could send mail, `calendar.readonly`
  could create events, a Slack read scope could post and Linear's `read` could run
  mutations. Each call is now classified on the exact URL, method and body
  forwarded. An unmapped call or scope gets `403 operation_not_mapped`, and a call
  the grant does not cover gets `403 scope_insufficient`. Both are audited.
- Calls that worked and are now refused: any provider API the tables do not map,
  HubSpot `/cms/`, `/content/` and `/automation/`, Salesforce composite, tooling
  and Apex REST, Google uploads and batch, GitHub GraphQL over GET, every GitHub
  GraphQL mutation except `createIssue`, `closeIssue` and `addComment`, GitHub
  GraphQL queries under only an identity scope, and any call
  whose scope does not cover it. A token whose scopes do not match a call's now
  fails here instead of at the provider. See the README for what is mapped.
- A method override in a header or JSON body is refused with `400 invalid_request`
  where a header used to be dropped silently. A `Content-Type` other than JSON in
  `extra_headers` is refused.
- New delegation-only read scopes `github.read`, `salesforce.read` and
  `notion.read`, derived from stored consent through one helper used by every
  grant path: stored scopes, Permissions, ceilings, sub-delegation and
  capabilities. A derived scope is never issued as a raw token. A Notion
  connection with no stored scopes now covers `content`, so a Permission naming
  `content` or `notion.read` can be delegated.
- Cred Link: narrowing now answers `enforcement: "broker"`, and a call only the
  removed scopes covered is refused, also through a handle issued before the
  narrow. GitHub still answers `record`, because its table does not separate every
  scope (a removed `workflow` under a remaining `repo`), though its calls are
  classified too.
- `@credninja/mcp` local mode applies the same refusals, forwards the canonical
  URL and no longer follows upstream redirects. Refusals are audited through the
  new `Cred.recordLocalRefusal`.
- `github.read` covers code, issues, pull requests and search, not a repository's
  secrets, hooks, keys, collaborators, protection or alerts, or account and org
  settings, and not GraphQL, whose queries can reach deploy keys and collaborators.
  `repo` still reaches those.
- A semicolon-separated method override in a query is refused. Percent-encoded
  non-ASCII in a path is refused, except on GitHub repository paths and branches and
  Sheets ranges, where real names use it; even there an encoding that normalizes into
  something else, or holds a control or format character, is refused.
- An identity scope reads a GitHub user's public profile and nothing below it.
- Salesforce REST resources also map with a trailing slash, forwarded as asked.
- `drive.googleapis.com` is mapped like the Drive API, and HubSpot's legacy
  `tickets` scope covers ticket reads, writes and properties.
- A consent link asks the provider for the real scope a derived one depends on
  (`repo`, `api`), never a Cred name, and asks Notion for none.
- `/connect` offers `notion.read` and `content` for Notion, in place of names the
  tables did not know. Rows stored under the old names keep what they said:
  `read_content` reads, `insert_content` creates and appends, and `update_content`
  changes what exists. Only `content` deletes, or sends `archived` or `in_trash`.
- A Permission, ceiling or parent covers the read scope its scopes derive: Permission
  `[repo]` plus a request for `github.read` returns `github.read`. Over a token holding
  `repo`, `public_repo` derives nothing, so it cannot read private repositories. The receipt chain
  verifier uses the same helper. Wildcard Permissions now reach matching stored
  scopes at `/api/v1/delegate`, as they did at `/api/v1/subdelegate`.
- Only a stored connection has a whole-connection rule. A Permission, ceiling, parent
  or capability list that is empty stays empty. In local mode, a request or Permission
  that narrows to nothing is refused with `invalid_scope`.
- Under a Guard, a request naming no scope shows Guard what the agent's Permission
  allows rather than the whole connection.
- Cred Link: a narrow answers `record` when a remaining scope narrows by resource
  (`drive.file`, `drive.metadata*`, Slack `channels:*`, `groups:*`, `im:*`, `mpim:*`)
  and the provider token still holds a wider or sibling scope.
- Deprecated opt-out: `CRED_ALLOW_UNCLASSIFIED_BROKER_CALLS`, which warns at
  startup and marks every affected audit event. The URL allowlist still applies.

### Changed, refuses calls 2.0.0 allowed: a Salesforce token goes only to its connection's instance

- `@credninja/server`: outside Cred Link, `/api/v1/use` forwarded a Salesforce
  connection's bearer token to any `*.salesforce.com` or `*.force.com` host the
  caller named, and such a host can belong to anyone. The token now goes only to
  the instance stored for the connection, which each delegation also records at
  issuance: `400 salesforce_instance_mismatch` for any other host or when the two
  differ, `400 salesforce_instance_unknown` when none is stored. There is no opt-out.
  Salesforce connections made before this version store no instance and must be
  reconnected: `/api/v1/delegate` answers `consent_required` with a `consent_url`, and
  a refusal at `/api/v1/use` carries one. Reconnecting to another org revokes the
  delegations and approvals given for the old one.
- `@credninja/vault`: `store` takes `instanceUrl`, and entries return it, kept
  across a refresh. New `instance_url` column, added on start; existing rows are
  not changed. The OAuth callback stores Salesforce's `instance_url` and stores
  nothing when it is outside the host grammar.
- `@credninja/sdk` and `@credninja/mcp` local mode apply the same rule through
  `authorizeLocalUse`'s new `targetUrl`. Store local Salesforce connections with
  `instanceUrl`, or their calls are refused.

### Fixed: permission rate limits, user binding and provider tables

- `@credninja/vault`: a Permission's rate limit counts a true trailing window. A
  clock-aligned window refilled at each boundary, so one per minute could admit two
  requests milliseconds apart. Rows that leave the window are pruned.
- `@credninja/server`: a caller an `agentRequestVerifier` binds to one user can only
  poll for that user's CIBA approvals (`403 user_id_mismatch`), like every other route.
- `@credninja/guard`: GitHub `/user`, `/orgs` and gist routes follow the scopes GitHub
  documents. Calls that worked and are now refused: `/user/**` and `/orgs/**` outside
  the routes the README lists, SSH, GPG and signing keys under `user`, org writes other
  than membership under `write:org`, and gists under `repo` or `public_repo`. Creating,
  changing or deleting a team, and changing a team's repositories, need `admin:org`.
  New `listOperationRows()` lists every row the classifier maps.
- `@credninja/guard`: under a repository, writes go only to named sub-trees, so `repo` no longer
  reaches deploy keys, collaborators, webhooks, transfers or Actions secrets. Org reads need an
  org scope. `gmail.metadata` and `drive.metadata` no longer read content, and calendar partition
  scopes are unmapped, since the broker can't tell which events they cover.
- `@credninja/server`: `public_repo` is never exercised over a token that holds `repo`, including
  after a reconnect widens it. A suspended agent's live tokens stop. A rate limit that isn't made of
  positive whole numbers gets `400 invalid_rate_limit`. A sub-delegation also needs the parent's
  Permission to be delegatable. Link's delegate honors a verifier's user binding. The audit route
  matches a user id exactly, and two Permission rows for one agent both count toward rate limits.
- `@credninja/server`, deprecated raw-token opt-in: a raw token is refused unless the Permission
  covers every scope on the connection (`403 raw_token_wider_than_grant`), and an agent revoked
  under its record id stays revoked when named by that id.
- `@credninja/guard`: Google metadata grants cannot download Drive content through
  `$alt` (including `%24alt`) or search Gmail's messages, threads or drafts with `q`. Repeated or
  ambiguous `alt`, `format` and `q` spellings fail closed for every scope; ordinary
  broad-scope downloads, full message reads and searches remain supported.
  `gmail.metadata` no longer lists or reads drafts, which Gmail gives it no method for,
  and `userinfo.email` and `userinfo.profile` read `people/me` only, not another contact
  by id.
- `@credninja/server`, deprecated raw-token opt-in: requests naming a did:key now
  prove possession with the existing DPoP verifier before credential retrieval,
  refresh or issuance. Missing, invalid, wrong-key and replayed proofs are refused
  with `401 invalid_dpop_proof`. The same proof is required when the request names the
  agent by a record id whose record holds a did:key. An agent with no key on record has
  nothing to prove and is known only by the name the caller gives. The returned provider
  token remains a bearer token.
- `@credninja/server` and `@credninja/sdk` (local mode): a sub-delegation now holds to the
  delegating agent's own Permission as well as the receiving agent's. A grantor whose row is
  not `delegatable`, that already sits at its `maxDelegationDepth`, whose `expiresAt` has
  passed, or whose `allowedScopes` no longer cover every scope the hop would grant, is refused
  with `403 delegation_not_allowed` / `403 depth_exceeded` / `403 permission_expired` /
  `403 scope_insufficient` (SDK local mode: `invalid_scope`) before a credential is released
  or a child recorded. A child holds only the intersection of the parent
  receipt's scopes and the grantor's current scopes, so a scope an admin removed after the
  receipt was minted is refused rather than quietly handed on; the record-id row and the DID
  row are merged tightest-first, so neither widens the other. A grantor the vault holds no row
  for keeps the previous recipient-only behaviour, and the receiving agent's gates are unchanged.
- A derived read scope is judged over what the stored connection covers, not over what a
  receipt happens to name: `public_repo` cannot hand on `github.read` over a token holding
  `repo`, `api` cannot hand on `salesforce.read` over a token holding `full`, and
  `read_content` cannot hand on `notion.read` over a token holding `content`, since the read
  would reach past what the row names. A Notion connection with no stored scopes is the whole
  connection — its token carries none, because the capabilities are set on the integration —
  so it counts as `content` here too, and `read_content` reaches no `notion.read` through it.
  The rule is applied everywhere a stored connection is judged: the direct delegation, the
  delegating agent's own Permission, and the receiving Permission and scope ceiling.
  Naming the read itself, or the wider scope, still allows it, and a token holding only
  `public_repo` under a `public_repo` grantor row still derives `github.read`.
  Deciding this reads the stored row through `getStored` on the built-in file and SQLite
  backends: it decrypts the row's stored credential fields, never refreshes them and makes no
  provider call, and only the scope list is used — no token value is logged or returned. That
  no-provider-call, no-token-logged statement holds for those backends and for any accessor
  whose read and error behaviour is known, not for an arbitrary custom `StorageBackend`: one
  without `getForRefresh()` is served through its own `get()`, which may refresh a token or
  hide an expired row, and an error it throws reaches the route's outer catch, which logs the
  error object. A vault that cannot report what a connection holds at all is treated as
  holding every scope a derived read could come from, so no read is assumed on its behalf —
  a refusal to assume, which is not the same as an existing entry with an empty list. A hop
  refused on this basis still releases no credential and records no child delegation.
- `@credninja/sdk` (local mode): a scope a wildcard parent receipt covers (`crm.*` covering
  `crm.read`) is carried into the child's delegation by name. An exact-membership filter used
  to drop it, which left the credential selection unspecified and could record stored scopes
  the receipt does not describe; a selection left empty by the receiving agent's
  `scopeCeiling` is now `403 scope_ceiling_exceeded` rather than an unspecified request. A
  partial intersection — a ceiling narrower than the validated grant — now governs the child's
  receipt, its returned scopes and the hop's audit record, so a receipt names exactly the
  selection that was made and cannot anchor a later hop to a scope it never selected. The
  server already applied its ceiling before minting; this makes the local path agree.
- `cred-crewai` declares `requires-python = ">=3.10,<3.14"`, since every current CrewAI
  release does. On 3.14 pip used to backtrack into very old CrewAI releases and fail.
- `npm run test:python` installs every Python package together from
  `scripts/python-test-constraints.txt`, and runs in CI on 3.10, 3.12, 3.13 and 3.14.
  On 3.14 it says it skipped `cred-crewai`. It refuses Python 3.9, which the framework
  integrations do not support.

### Fixed: a token refresh no longer restores a deleted connection

- `@credninja/vault`: `CredVault.get()` refreshes an expired token through the provider
  and then stores the result. The write-back is now a compare-and-set on the row the
  refresh read. If the connection was deleted while the refresh was in flight, nothing
  is written and `get()` returns `null`, where it used to store the row again. If
  another write replaced the row, the stored row wins. In `@credninja/server` this
  covers every delete route, and a request that started the refresh no longer returns
  a token after the delete answered `204`.
- `StorageBackend` gains an optional `replaceIfUnchanged()`, atomic in the SQLite and
  file backends. A custom backend without it gets a re-read before the write, which
  narrows the window but does not close it.

### Fixed: Guard policies judge verified identity, not what the request body names

- `@credninja/server`: `webBotAuthPolicy` and `receiptClaimsPolicy` were shown
  `web_bot_auth_key_id`, `key_id`, `signature_agent`, `receipt_claims` and
  `metadata.receiptClaims` from the request body, so a caller could name them and pass,
  with no signature or over a signature under another key. Guard now sees only the Web
  Bot Auth signature the server checked, the parent receipt it verified, or claims an
  `agentRequestVerifier` attached to the caller. A request that passed such a policy
  only by naming them is now refused with `403`.
- `@credninja/server` also verifies a root delegation's TOFU proof before exposing
  `identitySource: 'tofu'` or `tofuFingerprint` to Guard. `/bc-authorize`,
  `/api/v1/subdelegate` and the compatibility token route do not verify TOFU proofs
  and cannot claim that source by naming body fields.
- `@credninja/guard`: with `resolveVerifiedIdentity`, `agentDid`, `tofuFingerprint`
  and identity-source inference now also come only from the resolver, never the
  request body. The resolver accepts optional verified DID and TOFU fields.
- `@credninja/server` shows Guard an `agentDid` (source `did`) when the request carries
  a DPoP proof for the route by the key of the `agent_did` it names
  (`/api/v1/delegate`, `/bc-authorize`), and on `/api/v1/subdelegate` the receiving
  agent's did:key, which the issued token is bound to. A policy that allows or denies by
  DID or by the `did` source keeps working for those requests. A DID that is only
  named is not shown.
  Without it the adapter reads the body as before, which is safe only behind middleware
  that verified those fields. The MCP adapter has no verified channel and reads them
  from the tool call's `metadata`. The README says where identity comes from in each.

### Changed: newly generated apps are multi-user, with an agent to grant

- `@credninja/create-app`: a generated app sets `SINGLE_USER_MODE=false`, so every
  request names `user_id`. It also generates an agent identity in `agent.env` (mode
  0600, not read by the server) and a `grant-agent.mjs` script, run as
  `npm run grant -- github github.read`, which creates the Permission an agent now
  needs. It reads the admin token and server address only from the `.env` beside
  it, and sends the token only over loopback or https, following no redirect. Apps
  generated earlier keep their settings, but their agents need a Permission once
  they upgrade.
- A generated `.env` and README state that `user_id` is not an authorization
  boundary for the static agent token, and that a Permission is per agent and
  service, not per user.

### Added: `actor` and `details` in the audit feed

- `GET /api/v1/audit` and `getAuditLog()` return `actor`, except on a failed DPoP proof.
  An event's own fields are under the new `metadata.details`. `metadata.webBotAuth` is
  deprecated: as in 2.0.0 it still holds every stored field, signed or not, so existing
  readers keep working, and a Web Bot Auth signature was checked only when it carries
  `webBotAuthKeyId`. Stored rows and the hash chain are not affected.

### Fixed: the audit log names the agent behind a brokered call

- `@credninja/server`: a successful `/api/v1/use` call and a cumulative-constraint
  denial were recorded as the shared `server-agent` whichever agent made them.
  Every `/api/v1/use` event now resolves its actor through one helper: the agent
  DID, then the Link agent, then `server-agent`, with the key thumbprint as
  `fingerprint`. A Link call's actor is therefore now the DID, with the Link
  agent in `metadata.linkAgentId`.
- Those events also carry `delegationId`, `origin` and a `route` with identifiers
  redacted (`/repos/{id}/{id}/issues/{id}`), capped at 256 characters. A route
  keeps only known API path words and listed Slack method names, and never holds
  a query string. `origin` is recorded only for a known provider host or the
  instance stored for a Salesforce connection, else as `refused`. Only Cred Link
  connections store an instance, so other Salesforce calls record `refused`.
- New events: Guard denials (`guard_denied`, on `/api/v1/use` and on routes under
  the Guard middleware, where an unproven `agent_did` or `user_id` is recorded as
  `claimedAgentDid` or `claimedUserId` under a resource in no user's feed; admins
  find those by service at `/admin/audit`), Guard failures at `/api/v1/use` (`guard_failed`), refused URLs
  (`url_refused`), method overrides (`method_override_refused`) and unreachable
  upstreams (`upstream_unreachable`). Repeats of one refusal within a minute (same
  agent, delegation, method, origin, route and policy) are one event and then one
  summary (`aggregated`, `repeats`, and `distinctClaims` counting the claimed
  values, of which the first is kept). Past 20 distinct refusals by one agent in
  a window, the rest collapse into one summary marked `overflow`. `cred-server`
  writes held summaries on SIGTERM and SIGINT. Capability denials are written each time. The running count is in
  process memory, so a crash can lose a window's count, though not its first
  event.
- Existing audit rows are not changed, so rows written earlier still say
  `server-agent`. The hash chain verifies across old and new rows.

### Fixed: the TypeScript SDK accepts `http://[::1]` for local development

- `@credninja/sdk`: `new Cred({ baseUrl: 'http://[::1]:3456' })` no longer throws.
  The loopback check compared the hostname with `::1`, but a parsed URL keeps the
  brackets. The Python SDK already accepted it.

### Fixed: a raw token for a TOFU agent needs that agent's proof

- `@credninja/server`, deprecated raw-token opt-in: a request naming a TOFU principal
  (`agent_did: "tofu:<agentId>"`) used to skip the proof check, because the name is not
  a did:key and no agent record holds one. Anyone holding the agent token could then take
  a raw provider token under that principal's Permission, even after the TOFU agent was
  revoked. Naming a TOFU principal in `agent_did` on a raw request is now refused with
  `401 agent_key_required`. A TOFU agent is identified by its signed TOFU request.

### Known limitation: one static agent token serves every user

- `@credninja/server`: the static `AGENT_TOKEN` carries no user, so on the legacy routes
  the user comes from the request's `user_id`, and whoever holds the token can name any
  connected user. The server now warns at startup when one static token serves more than
  one user (`SINGLE_USER_MODE` off and no `agentRequestVerifier`). A single-user
  deployment is not affected. To bind each caller to one user, configure an
  `agentRequestVerifier` that returns `userId`.
- `@credninja/server`: whoever holds the agent token can also revoke any delegation of a
  user it names, and that revocation now holds the agent out until an admin restores it.
  Treat the agent token as an operator credential.
- `@credninja/sdk`: `tofuDelegate()` names no `agent_did`, so a 2.1.0 server refuses it
  with `403 permission_required` unless `CRED_ALLOW_AGENTS_WITHOUT_PERMISSION=true` is set.
  Move TOFU clients to did:key agents with a Permission.

### Fixed: a restored handle proves its key before its token is refreshed

- `@credninja/server`: on `/api/v1/use`, a delegation this process has not
  cached (another replica, or after a restart) used to be rebuilt before the
  request's DPoP proof was checked, and rebuilding reads the stored provider
  token, refreshing an expired one at the provider. A Delegation Token sent
  without the key it is bound to, or with no proof at all, could therefore make
  the server decrypt the row and rotate its tokens before being refused. The
  proof is now checked first, against the delegation's recorded agent and key,
  and nothing is read from the vault until it passes. An unproven request for
  a revoked delegation now answers `401 invalid_dpop_proof` rather than
  `401 delegation_revoked`, a token whose agent or key does not match the
  delegation's record answers `401 invalid_token`, and the other refusals of an
  uncached delegation (`403 cumulative_constraint_unenforceable` among them)
  now follow the proof.
- `@credninja/server`: a proven agent that is suspended, or whose Permission is
  gone or has expired, used to be refused only after the handle was rebuilt, so
  it could still make the server refresh an expired row once per delegation. It
  is now refused before the token is read (`403 agent_suspended`,
  `403 scope_insufficient`).

### Fixed: local mode refreshes expired tokens, and refreshes keep the stated scope

- `@credninja/sdk` (local mode): an expired credential could never be
  refreshed. The native OAuth adapter takes one params object and answers in
  the provider's snake_case shape, but it was handed to the vault, which calls
  `refreshAccessToken(refreshToken, clientId, clientSecret)` and reads
  camelCase, so the provider received `refresh_token=undefined` and the
  delegation failed with "No credentials found". Local mode now wraps the
  adapter with `toVaultRefreshAdapter`. With an `@credninja/oauth` that does not
  export it, unexpired credentials are still served and a refresh is refused.
- `@credninja/oauth`: new `toVaultRefreshAdapter(adapter)`, which wraps a
  native adapter into the vault's refresh contract. It carries a scope the
  provider states for the refreshed token (space- or comma-separated), leaves
  the scope unstated when the provider omits it or sends it empty, and refuses
  a refresh that returns no access token. The Zoom and Asana adapters now
  finish a refresh the way the other adapters do, so their stated scope is
  carried and a `200` body carrying an OAuth error is refused.
- `@credninja/server`: a refresh now stores the scope the provider states,
  through the same adapter. It used to keep the stored list whatever the
  provider said, so a narrowed grant stayed recorded under the wider list. A
  refresh that states no scope keeps the stored list, as RFC 6749 section 5.1
  allows.

### Fixed: a live brokered handle decides over the credential it forwards

- `@credninja/server`: a handle now records the stored scopes of the connection
  row its provider token came from, and `/api/v1/use` decides over those rather
  than over a row that replaced them. A row replaced narrower after issuance
  (`repo` to `public_repo`, or a Notion connection narrowed to `read_content`)
  used to make the decision read the narrow row while the handle still forwarded
  the wider token it was issued, so a call the row no longer covered was served
  with a credential that reached past it, and the widened-token check read the
  narrow row and reported no wider token. That call is now refused with
  `403 scope_insufficient` and nothing is forwarded. A row reconnected wider
  behaves as before, and a cached handle carrying no recorded provenance is
  refused rather than assumed to match the current row.

### Changed: docs match the code

- README, SDK and MCP samples use Delegation Tokens and `use()`, with the agent's
  key, in place of provider tokens. The MCP sample's `CRED_AGENT_DID` is a did:key,
  which the server requires. Linear and HubSpot are listed beside the other five
  brokered services, and the Notion row no longer lists scopes Notion does not have.
- `SECURITY-AUDITS.md` is now titled Security Review Notes and dated: these are
  maintainer reviews, not independent audits.
- `docs/releases/npm-2.0.0.md` records that 2.0.0 is published.
- `SECURITY-AUDITS.md` scopes each review result to its date and scope, and its
  dependency, test-count and transport statements match the code.

## [2.0.0] - 2026-10-31

npm only; Python package versions are unchanged. Nothing between 1.0.0 and
2.0.0 was ever published, so everything below ships in this one major. Read
the [release and migration notes](docs/releases/npm-2.0.0.md) before
upgrading.

### Changed: Cred Link on Delegation Tokens

- `@credninja/server`: a Cred Link delegation (`connection_id`) is a
  Delegation Token like any other. The agent sends `agent_did` (a did:key)
  and a DPoP proof by that key, and gets `token_type: "DPoP"` with
  `cnf.jkt`, alongside `connection_id`, `grant_id` and `grant_version`. The
  token is recorded with the Link grant it was issued under, so it survives
  a restart and is still checked against the grant at every call (revoked,
  narrowed or `needs_reauth` connections are refused); revoking the did:key
  agent revokes it too, but one Link token cannot yet be revoked by id. It
  lasts no longer than a receipt, and the did:key agent checks (suspended,
  scope ceiling) apply. It is exercised with `Authorization: DPoP` at
  `/api/v1/use`; a `delegation_id` with `Authorization: Bearer` no longer
  authorizes anything. Link tokens are never issued to the shared static
  Bearer identity (`server-agent`); a TOFU proof on a Link call must name
  the `agent_did` the token is bound to (`agent_did` in the signed payload),
  so a replayed proof cannot bind another key. Guard rate limits at use key
  on the Link agent. Link tokens carry no ceilings yet.
- `CRED_REQUIRE_DPOP` (`requireDpop`) is removed; setting it logs that it
  is ignored.

### Added: consent records, approvals and CIBA

- `@credninja/server`: a did:key agent's Permission is now checked at
  `/api/v1/delegate`. A Permission that requires approval names its
  approver (`approver`: `subject`, the default, `admin`, or `both`). Such a
  delegation is asked for at `POST /bc-authorize` (OpenID CIBA, poll mode;
  the request is bound to the agent's DPoP key) and redeemed at
  `/api/v1/token` with `grant_type=urn:openid:params:grant-type:ciba`. The
  subject is asked through the built-in approval page, a signed single-use
  link posted to `CRED_APPROVAL_WEBHOOK_URL`, or through an external
  OpenID Provider's CIBA endpoints (`CRED_CIBA_*`); admins decide at
  `/admin/approvals`. An approved consent (`source: "ciba"`) is reused for
  later requests it covers for `CRED_CIBA_CONSENT_TTL_SECONDS` (default one
  day); a broader request, an expired consent or a security event
  (`POST /admin/consents/revoke`) means asking again, and tokens under a
  revoked consent are refused at exercise (`401 consent_revoked`).
  Approval requests are held in process memory.
- The approval flow applies the checks `/api/v1/delegate` does: the
  subject in `login_hint` is resolved like `user_id`, the agent's record
  (revoked, suspended, scope ceiling) and its Permission's `allowedScopes`
  bound the request, and the ceilings are validated. They are checked
  again at redemption: an approval whose agent, Permission or connection
  changed is refused (`invalid_grant`), as is one not redeemed before the
  request expires (`expired_token`). A consent is reused only for the same
  app client, ceilings at least as tight, and a Permission whose approver
  needs no role that did not approve. A security event also ends approvals
  not yet redeemed. A webhook that answers with an error ends the request
  (`502`). A did:key agent's Permission is applied even when TOFU fields
  accompany the request, and its rate limit counts approval-gated requests.
  Guard policy applies at `/bc-authorize` as at `/api/v1/delegate`. Live
  approval requests are capped overall (10,000), per agent (20), per
  subject (50) and per agent for one subject (5); the cap is checked as the
  request is stored. Finished requests are dropped a minute after.
- `@credninja/server`: under a Guard, a request naming no scopes (meaning
  every stored scope) now shows Guard the stored scopes, on
  `/api/v1/delegate`, `/bc-authorize` and `GET /api/token/:provider`, so
  scope policies decide on what would be granted; a decision that allows
  no scope is refused (`403 invalid_scope`), never read as "everything".
- `@credninja/vault`: updating a Permission with `requiresApproval: true`
  and no `approver` keeps the approver already set.
- Consent records are kept `CONSENT_RETENTION_DAYS` (at least 90, the
  default) after the later of grant and expiry, then purged daily; the
  purge is recorded in the audit chain. Consent revocations are a
  separate append-only table; records are never edited.
- `@credninja/vault`: `Permission.approver`; `revokeConsents`,
  `getConsentRevocation`, `findConsents`, `purgeConsents`.

### Changed: per-exercise ceilings, measured by the server

- `@credninja/server`: every constraint is decided from what the server
  measures; `quantities` in the `/api/v1/use` body is no longer read.
  Metered keys: `calls`/`max_calls`, `method`, `destination`,
  `request_bytes` (before the upstream call) and `response_bytes`,
  `items`/`rows`/`max_rows`/`max_results` (from the response). The
  per-exercise types `max`, `min`, `one_of`, `not_one_of`, `prefix` and
  `rank` are now enforced at exercise (`403 ceiling_exceeded`); a response
  over a bound is withheld (`withheld: true`, with the `upstream_status`
  of the call that ran, so a completed write is not retried) and audited
  with its measurement, never truncated; records are counted on the whole
  response body, in every array reachable through objects whatever the
  provider names it, not inside the records; a response whose records
  cannot be counted is withheld (`unmeasurable_response`); a request-side
  debit is given back when the upstream cannot be reached; a
  `destination` prefix holds only at a URL boundary; methods compare in
  upper case; a catalogue listing with a page-size parameter
  (`per_page`, `pageSize`) is capped at an item bound up front. A
  constraint on a key with no meter cannot be decided, so an exercise
  under it is refused (`403 unmetered_constraint`); it is still carried
  and narrowed across hops. `calls` is a running count, so a per-call
  `max` on it is refused at issuance. Method-override query parameters
  are refused in any spelling (`$httpMethod`, `_HttpMethod`, `_method`,
  `method`, ...).

### Added: capabilities and the operation catalogue

- `@credninja/server`: `/api/v1/delegate` and `/api/v1/subdelegate` accept
  `authorization_details` (RFC 9396, type `cred_delegation`). An operation
  is a granted OAuth scope, which allows what that scope allows, or a
  catalogue operation, which allows one method and URL template: GitHub
  (`github.user.get`, `github.repos.get`, `github.contents.get`,
  `github.issues.{list,get,create,comment}`, `github.pulls.{list,get}`)
  and Google Drive (`drive.files.{list,get,export,create}`). Resources
  narrow a catalogue operation: `repo:owner/name` (case-insensitive) or
  `file:<id>`. Unknown operations and resource kinds are refused at
  issuance (`400 invalid_authorization_details`) and calls outside the
  capabilities are refused at exercise (`403 capability_denied`). A child
  is held within its parent's capabilities (`403
  capability_escalation_denied`); a child that names none inherits a
  narrowed parent's. Without `authorization_details`, a token's
  capabilities are its granted scopes, as before. A token names scopes or
  catalogue operations, never both: a scope operation allows what the
  broker lets that scope do (for GitHub, the whole API), so beside a
  narrowed entry it would silently widen it. `authorization_details` is
  refused on raw-token and Cred Link requests. Brokered calls never
  forward a method override (`X-HTTP-Method-Override`, `$httpMethod`).
  Drive folder resources are not offered: holding a listing to a folder
  would mean parsing Drive's query language.
- `@credninja/sdk`: `authorizationDetails` on `delegateHandle()`,
  `subDelegateHandle()` and `subDelegateGrant()`.

### BREAKING: Delegation Tokens replace brokered handles

- `@credninja/server`: `/api/v1/delegate`, `/api/v1/subdelegate` and the
  `/api/v1/token` exchange issue a Delegation Token
  (draft-sweeney-wimse-credential-delegation-02 Section 5): a JWT (`typ`
  `dt+jwt`) carrying `iss`, `sub`, `client_id`, `act`,
  `authorization_details` (type `cred_delegation`, the granted scopes as
  operations), `delegation_constraints`, `cnf.jkt`, `consent_id`,
  `credential_handle` and `prf` (the receipts' SHA-256 content
  identifiers), with `token_type` `DPoP`. It is issued only to a did:key
  agent. `/api/v1/use` takes `Authorization: DPoP <token>` and a DPoP proof
  whose `ath` covers the token; the body no longer names a delegation.
  Bearer-bound handles, `token_format`-without-key and the
  `delegation-handle` token type are gone. The delegation state behind a
  token is recorded in the vault, so tokens survive restarts and work
  across replicas sharing one vault. `CRED_REQUIRE_DPOP=false` now affects
  Cred Link only, and `CRED_REQUIRE_AGENT_IDENTITY=false` is ignored.
  Exercise authenticates with the token alone: the deployment Bearer
  credential and a custom `agentRequestVerifier` no longer gate
  `/api/v1/use` (guard policies key on the token's agent and key).
  Revoking a connection revokes every delegation issued from it. A token
  under a cumulative constraint is refused by a process whose ledger does
  not hold its running total (a restart or another replica), unless a
  shared `cumulativeLedgerPath` is configured.
- `@credninja/vault`: delegation records carry the token's grant state;
  consent records (`recordConsent`, `getConsent`) are stored once and
  never updated.
- `@credninja/attenuation`: `mintDelegationToken`,
  `verifyDelegationToken`, `delegationTokenAth`, `receiptContentId`.
- `@credninja/sdk`: `delegateHandle()` requires `agentIdentity` and
  returns `token`; `use()` takes `token` and `agentIdentity`; new
  `subDelegateGrant()` and `redeemDelegationGrant()`. MCP and
  `@credninja/ai` keep the token in-process and show the model only an id.
- Cred Link moves to Delegation Tokens too (see "Cred Link on Delegation
  Tokens" above).

### Added: tamper-evident audit log; receipts name their issuer

- `@credninja/vault` (SQLite storage): every audit row carries an HMAC-SHA256
  over the previous row's hash and its own stored fields, under a key
  derived from the vault passphrase and never stored. `verifyAuditChain()`
  reports the first missing, edited or reordered entry; `auditChainHead()`
  returns the newest entry to record outside the host, which is what shows
  a truncated tail. Rows written before this release stay unchained and are
  counted as such; their number is bound into the first chained entry, so
  an unchained row added later, or a chained row stripped of its chain
  columns, is reported as a break at entry 1. An audit write fails (and
  with it the operation) if the vault has not been initialized. The hash
  covers every column listed in `AUDIT_CHAIN_FIELDS`; a field added to
  `AuditRow` without being listed fails to compile. Exported:
  `auditChainHash`, `auditChainGenesis`, `AUDIT_CHAIN_GENESIS`,
  `AUDIT_CHAIN_FIELDS`, `AuditChainHead`, `AuditChainVerification`.
- `@credninja/vault`: `CredVault.init()` refuses a passphrase other than the
  one the vault was created with, before any read or write, instead of
  failing later at decryption (and, until now, extending the audit chain
  under the wrong key). The check value is an HMAC of the derived key in
  `<path>.check`, next to `<path>.salt`, written mode 0600 and only if
  absent, so processes creating a vault at once agree on one salt and one
  check value. It holds no key material, but with the salt it allows
  offline passphrase guessing, as the vault file does. A vault created
  before this release gets one on its first init; if that init used a
  mistaken passphrase, remove the file and start again. Removing the salt
  starts a new vault and a new check value.
- **Breaking** for code that uses `SQLiteBackend` directly: `writeAuditEvent`
  throws until `setAuditChainKey()` has been called (`CredVault.init()` does
  this). Custom `StorageBackend` implementations need no change; without the
  optional `verifyAuditChain` the verify route answers `501`. The exported
  `SQLiteAuditBackend` writes unchained rows: do not point it at a vault
  database, where verification reports its rows as tampering.
- `@credninja/server`: `GET /admin/audit/verify` (admin token) runs the
  check. Receipts now carry the Delegation Server's identifier
  (`REDIRECT_BASE_URI`) in `iss` instead of the fixed `did:key:local-cred`,
  and a parent receipt naming any other issuer is refused. The old value is
  accepted only on a receipt issued (`iat`) before the server process
  started, so the allowance ends one receipt lifetime after the upgrade.
- `@credninja/sdk` local mode: receipts name their signer, the did:key of
  the local receipt signing key, in `iss`, and a parent receipt naming any
  other issuer is refused (`invalid_parent`). The old `did:key:local-cred`
  is accepted only on a receipt issued before the `Cred` instance was
  created.

### Changed: delegation lifetimes and the draft's revocation path (`@credninja/server`)

- Receipts default to 15 minutes (was 1 hour) and `RECEIPT_TTL_SECONDS`
  above 3600 fails at startup, as Section 10.6 of
  draft-sweeney-wimse-credential-delegation requires. A brokered handle
  lives no longer than its receipt lifetime or the provider token it
  brokers. Legacy receipts minted without `exp` now age out at `iat` plus
  the same lifetime, 15 minutes by default.
- `DELETE /delegation/:delegationId`, the path the draft names, revokes
  exactly as `DELETE /api/v1/delegations/:delegationId` does. A test
  measures a single revocation under 1 second, after which the handle is
  refused.

### BREAKING: no provider tokens, and one proof per upstream call

- `@credninja/server` no longer hands provider access tokens to callers:
  `token_format: "raw"` on `/api/v1/delegate` and `GET /api/token/:provider`
  get `403 raw_token_disabled`, and Cred Link raw tokens (Link's
  `400 invalid_request`) are refused even
  for clients with `allow_raw_tokens`. A provider token is a bearer
  credential with the connection's full scope that cannot be bound to an
  agent key or revoked per delegation. `CRED_ALLOW_RAW_TOKENS=true` restores
  raw tokens (deprecated, warns at startup). Local mode is unchanged.
- Each `/api/v1/use` DPoP proof also carries `cred_req`, base64url SHA-256 of
  the RFC 8785 (JCS) form of the whole request body (handle, URL, method,
  body, extra headers, quantities). The server recomputes it from the
  request it received, so a proof authorizes exactly one upstream call; a
  proof made for one call cannot carry another. `@credninja/sdk` `use()`
  and `cred-auth` `use()` add it.
- Cred Link, with DPoP on, issues no handle to the key-less static Bearer
  identity (`server-agent`); TOFU agents and verified principals keep their
  binding.
- Python: `cred-auth` 1.1.0 adds `agent_identity`, `create_dpop_proof()`
  and an RFC 8785 serializer (`canonical_json()`); the LangChain, CrewAI,
  OpenAI Agents, AutoGen and Semantic Kernel integrations move to 1.1.0 and
  require `cred-auth>=1.1.0`.

### BREAKING: brokered handles are bound to the agent's key (DPoP, RFC 9449)

A handle id plus the deployment's Bearer credential was enough to use a
brokered handle. Now, by default (`CRED_REQUIRE_DPOP=true`):

- `@credninja/server` issues a handle only to a did:key agent (`agent_did`;
  otherwise `400 agent_key_required`) and binds it to that key (`cnf.jkt`
  in the response, the same thumbprint the receipt's `cnf` carries).
  `/api/v1/delegate` needs a `DPoP` proof by the key; every `/api/v1/use`
  needs a fresh proof naming the request (`htm`, `htu`) and the handle
  (`ath`). Missing, stale, replayed or mismatched proofs get
  `401 invalid_dpop_proof` before any upstream call.
- Sub-delegated handles, from `/api/v1/subdelegate` or `/api/v1/token`,
  are bound to the receiving agent's key, which must be a did:key. The
  delegating agent that relays one cannot use it.
- `@credninja/sdk`: `delegateHandle()` and `use()` take `agentIdentity`
  and sign the proofs; `createDpopProof()` is exported.
- `@credninja/mcp`: cloud mode needs `CRED_AGENT_PRIVATE_KEY_HEX` for
  `cred_delegate` and `cred_use`.
- `@credninja/vercel-ai`: `credDelegateTool` and `credUseTool` take
  `agentIdentity`.
- While DPoP is on, `/api/v1/subdelegate` always requires the delegating
  agent's `actor_token`; `CRED_REQUIRE_AGENT_IDENTITY=false` is ignored
  (with a warning), so a leaked receipt cannot mint a handle bound to
  another key.
- The SDK's base URL must be the same origin and path as the server's
  `REDIRECT_BASE_URI` (`htu` is compared by scheme, host, port and path).
- The `CRED_REQUIRE_AGENT_IDENTITY=false` migration step above applies only
  with `CRED_REQUIRE_DPOP=false`.
- Python: `cred-auth` `delegate_handle()` and `use()` take `agent_identity`
  (`create_dpop_proof()` is exported), and the LangChain, CrewAI, OpenAI
  Agents, AutoGen and Semantic Kernel integrations take `agent_identity`.
- `CRED_REQUIRE_DPOP=false` keeps the old Bearer-bound handles and logs a
  deprecation warning. Raw-token delegation and Cred Link handles are
  unchanged.

### Changed: Node 26 (`@credninja/server`, CI, Docker)

- Development, CI and the server image move to Node 26 (LTS since
  2026-10-28). Node 20, which CI used, reached end of life on 2026-04-30.
  `.nvmrc` pins 26.
- BREAKING for npm consumers: every package's `engines` floor moves from
  `>=18` to `>=22`, the oldest Node release line still supported (to
  2027-04-30). CI runs the tests on Node 22 and 26.
- `@credninja/server` moves `better-sqlite3` from `^11.8.1` to `^12.6.2`,
  the range `@credninja/vault` and `@credninja/tofu` already use, so the
  workspace resolves one copy (12.11.1). 11.x has no Node 26 build.
- npm 11 asks for install scripts to be approved: `allowScripts` in the
  root `package.json` approves `better-sqlite3` (native binding) and
  `esbuild`, pinned to their locked versions. A version bump of either
  needs `npm install-scripts approve <pkg>` again.
- `packages/server/Dockerfile`: `node:26-alpine`. The image did not build
  before this change: it lacked `scripts/write-package-types.cjs`, which the
  package builds call, and the protocol, attenuation, tofu and guard
  packages the server imports. It now copies and builds all of them.

### Added: draft-02 conformance

- New package `@credninja/attenuation`, with no npm runtime dependencies: the
  scope grammar, constraint ceilings, `validateSubDelegation`,
  `verifyDelegationChain` and `parseStrictJson` move here from
  `@credninja/vault`, which re-exports them unchanged. It adds RFC 8785 JCS,
  a compact JWS signer interface (EdDSA, ES256, `kid` in the header) with a
  verifier that holds its own accepted-algorithm list, and
  `verifyAgentDelegationChain()` / `mintAgentDelegationToken()` for the
  draft-asor-wimse-agent-delegation-chain-02 Delegation Chain format. The 35
  -02 interop vectors run in CI: 35 of 35.
- `@credninja/vault`: `SqliteCumulativeLedger`, the single writer of
  `max_lifetime` and `max_subtree` running totals, debited atomically.
- `@credninja/server`: receipts signed behind the signer interface
  (`RECEIPT_SIGNING_KEY_PEM` for ES256, `RECEIPT_ACCEPTED_ALGS`); the
  cumulative ledger on `/api/v1/use` replaces the blanket deny; the
  Sub-Delegation Exchange (`exchange: "grant"` on `/api/v1/subdelegate`,
  then `POST /api/v1/token`); `token_profile: "agent_delegation"` on
  `/api/v1/delegate` and `/api/v1/subdelegate`.

### BREAKING: brokered handles by default, bound to their caller (`@credninja/server`)

- `/api/v1/delegate` returns a brokered handle when `token_format` is
  omitted. The provider token leaves the server only on an explicit
  `"token_format": "raw"`. A service with no brokered-use path answers
  `400 brokered_format_unsupported` unless `raw` is requested. The JS and
  Python `delegate()` / `tofuDelegate()` clients now send `raw` explicitly,
  so their behavior is unchanged.
- A handle from `/api/v1/delegate` or `/api/v1/token` is bound to the caller
  that minted it (agent principal, plus the Web Bot Auth key when the
  request was signed). `/api/v1/use` from any other caller answers `404`,
  the same as an unknown handle, and writes a `delegation_holder_mismatch`
  deny event. Before, any caller holding the deployment's Bearer token and a
  handle id could use it. A custom verifier caller with no `principalId`
  and no Bearer token answers `400 holder_identity_required` for a handle.
- Revoking a connection ends every live handle minted from it, instead of
  leaving them usable until their TTL (up to 900 s), and revokes the grant
  at the provider in the background. `/api/v1/use` answers
  `401 connection_revoked` when the connection behind a non-Link handle is
  gone, including after a revocation in another process.
- Permission `expiresAt`, `rateLimit` and `requiresApproval` are enforced on
  `/api/v1/delegate` (TOFU principals) and `/api/v1/subdelegate`.
  `requiresApproval: true` answers `403 approval_required` there (a did:key
  agent's root delegation is approved through CIBA instead: see "consent
  records, approvals and CIBA" above). `rateLimit` answers `429 rate_limited`, an expired
  permission `403 permission_expired`.

### Fixed: local mode revocation in `cred_use` (`@credninja/mcp`, `@credninja/sdk`)

- `cred_use` in local mode checks that the connection still exists before
  each call, and still holds the cached token, through the new
  `Cred.authorizeLocalUse()`, and writes an
  `access` (or `deny`) audit event. A connection revoked by any process
  sharing the vault stops the call.
- `cred_revoke` drops the cached handles for the revoked connection.

### BREAKING: caller identity on `/api/v1/subdelegate` (`@credninja/server`)

`/api/v1/subdelegate` now requires the caller to prove it is the agent the
parent receipt names, with an RFC 7523 `actor_token` signed by that agent's
did:key. Before, any caller holding the deployment's Bearer token and a
validly signed receipt could sub-delegate from it. Errors:
`401 agent_identity_required`, `403 agent_identity_mismatch`,
`403 agent_identity_unverifiable` (parent agent not a did:key).

Migration:

1. SDK callers: pass the delegating agent's identity as
   `delegatorIdentity` to `subDelegate()` / `subDelegateHandle()`; the SDK
   signs the token (`createActorToken()` is exported for other clients).
2. MCP in cloud mode: set `CRED_AGENT_PRIVATE_KEY_HEX` to the key of
   `CRED_AGENT_DID`.
3. Other clients: send `actor_token` as described in the server README.
4. Until every caller does, set `CRED_REQUIRE_AGENT_IDENTITY=false` on the
   server. That keeps the old behaviour, logs a deprecation warning at
   startup, and will be removed.

### Changed: receipt claim layout (`@credninja/server`, `@credninja/sdk` local mode)

New receipts put the principal in `sub` and the acting agent in
`client_id` and `act.sub`, with ancestors as nested `act`, plus `jti` and
`cnf`. Receipts in the old layout are still accepted everywhere, and the
SDK verifiers (TypeScript and Python) read both. A third-party verifier
that reads the agent DID from `sub` must read `act.sub` instead, or the
server can keep minting the old layout with `RECEIPT_CLAIM_LAYOUT=legacy`.
Under a cumulative constraint other than `max_calls`, `/api/v1/use` now
needs the exercise's quantity in `quantities`.

Migration: read the agent DID from `act.sub` (equal to `client_id`) and
the principal from `sub`; until every verifier does, set
`RECEIPT_CLAIM_LAYOUT=legacy`. Known downstream consumer needing the same
change: Cred Link, which is moving to `cred-ninja/link`.

### Cascading revocation (`@credninja/vault`, `@credninja/server`)

- Every delegation the server issues is recorded with its parent delegation
  (new SQLite table `vault_delegations`, created on startup; existing
  databases need no migration step). File vaults keep the records in process
  memory, like their brokered handles.
- New `DELETE /api/v1/delegations/:delegationId` revokes a delegation and,
  transitively, every delegation derived from it, and answers
  `{ revoked_count, revoked_ids, elapsed_ms, truncated }`. Agent revocation
  (`DELETE /admin/agents/:agentId`, `POST /api/v1/agents/:agentId/revoke-all`)
  now cascades the same way to every delegation issued to the agent's DID.
- `POST /api/v1/use` and `POST /api/v1/subdelegate` refuse a revoked
  delegation with `401 {"error":"delegation_revoked"}`, including a `use`
  request already in flight that has not yet gone upstream.
- One `revoke` audit event per revoked delegation, naming the revoked
  ancestor (`revokedAncestorId`) as the root cause.
- A sub-delegated handle no longer outlives its parent receipt.
- Vault: `CredVault.recordDelegation()`, `getDelegation()`,
  `revokeDelegations()`, `revokeAgentCascade()`, `writeAuditEvents()`;
  `DelegationRevokedError`; `collectDelegationSubtree()`;
  `validateSubDelegation()` takes optional `parent.expiresAt` and
  `requestedExpiresAt` and throws `expiry_escalation_denied` for a child that
  would outlive its parent.

### BREAKING: explicit user ids on the legacy routes (`@credninja/server`)

These change behavior for callers that relied on the silent fallback to the
shared `default` user. Migration, one line: set `SINGLE_USER_MODE=true` on
the server, or send `user_id` on every call.

Migration for legacy-route callers:

1. Find calls that omit `user_id` (or send it blank) to `/providers`,
   `/connect`, `DELETE /connect/:provider`, `/api/token/:provider`,
   `/api/v1/delegate`, `/api/v1/subdelegate`, `/api/v1/connections`,
   `/api/v1/audit` or `/api/v1/audit/stream`. After upgrading, they get
   `400 {"error":"user_id_required"}`. Exception: when a custom
   `agentRequestVerifier` binds the agent to a user (its principal carries
   `userId`), an omitted or blank `user_id` acts on that user, and a
   different explicit `user_id` gets `403 {"error":"user_id_mismatch"}`.
2. Single-tenant deployment that always meant the `default` user: set
   `SINGLE_USER_MODE=true` (or `singleUserMode: true` in `createServer`).
   Nothing else changes. New `create-cred-app` projects already set it.
3. Multi-user deployment: send `user_id` on every call. To keep acting on
   the old shared user, send `user_id=default` explicitly.
4. Stop building or parsing consent links by hand. Use the `consent_url`
   returned by `POST /api/v1/delegate`; it is now an opaque single-use
   `/connect/<provider>?request=<id>` link valid for 10 minutes.
5. Admin tooling that opened `/connect/<provider>?user_id=...&scopes=...`
   under the admin cookie now lands on the operator connect page. Start the
   flow there, call `POST /connect/<provider>/start`, or send the admin
   Bearer token.
6. Custom `agentRequestVerifier`: if it returns a principal with `userId`,
   requests naming a different user now get
   `403 {"error":"user_id_mismatch"}`.

- New setting `SINGLE_USER_MODE` (`singleUserMode` in `createServer`),
  default `false`. A legacy request without `user_id` (blank counts as
  missing) is now refused with `400 {"error":"user_id_required"}` instead
  of acting on `default`. With `SINGLE_USER_MODE=true` it acts on `default`
  as before. Naming `user_id`, `default` included, works in both modes. A
  request whose agent a custom `agentRequestVerifier` binds to a user
  (principal `userId`) resolves to that user instead, and a different
  explicit `user_id` gets `403 {"error":"user_id_mismatch"}`. This
  covers `/providers`, `/connect`, `DELETE /connect/:provider`,
  `/api/token/:provider`, `/api/v1/delegate`, `/api/v1/subdelegate`,
  `/api/v1/connections`, `/api/v1/audit` and `/api/v1/audit/stream`.
  `.env.example` and `create-cred-app` set `SINGLE_USER_MODE=true`.
- A custom `agentRequestVerifier` may return a principal with `userId`.
  Agent requests from it act on that user when they name none, and are
  refused with `403 {"error":"user_id_mismatch"}` when they name another.
- `consent_url` from `POST /api/v1/delegate` is now
  `/connect/<provider>?request=<id>`, a single-use connect request (10
  minutes) bound to the user id and scopes of that call. It no longer
  carries `user_id`, `scopes` or `app_client_id`; do not parse it.
- `GET /connect/<provider>?user_id=...&scopes=...` no longer starts OAuth
  under the admin session cookie: it redirects to `/connect?user_id=...`,
  where the operator starts the flow (the page uses the new
  `POST /connect/<provider>/start`, JSON `{ user_id, scopes }`, which
  answers `{ url }`). The same URL with the admin Bearer token still starts
  the flow directly.
- Links built client-side by `getConsentUrl()` (`@credninja/sdk`) and
  `get_consent_url()` (Python SDK) keep the old shape. Opened in a browser
  session they now land on the connect page for that user id, and the scopes
  in the link are not applied; prefer the `consent_url` the server returns.

### Cred Link, Phase 1 (off by default, behind `LINK_ENABLED`)

A drop-in account-connection widget and the server flow behind it. See the
Link sections of the `@credninja/server` and `@credninja/link` READMEs.

- New packages `@credninja/link` (vanilla JS) and `@credninja/link-react`.
- `@credninja/protocol`: Link contracts (wire shapes, typed error codes, the
  scope catalog, storage and policy interfaces).
- `@credninja/server`: pushed authorization requests, hosted picker and
  confirmation pages, pending-until-activate connections, the connection
  management API, and an access check on `/api/v1/delegate` and `/api/v1/use`
  that runs whether or not a Guard is configured. Requires the SQLite vault.
- `@credninja/vault`: SQLite Link store, Link token custody under reserved
  user ids, `CredVault.getStored`, connection-wide permission methods.
- `@credninja/guard`: `createLinkHooks`, `clientGrantPolicy`, and a typed
  `code` on policy results and deny responses.
- `@credninja/oauth`: `OAuthTokenError` with the parsed OAuth error code, and
  access to the raw token response for provider identity.

Polish round:

- Narrowing: `POST /link/v1/connections/:id/narrow` shrinks a grant without
  a provider round trip and intersects every permission on the connection.
  The response field `enforcement` says whether brokered calls are
  restricted too (`broker`, only when whole Google API families were
  removed) or only the records changed (`record`).
- Reconnect diff: connecting an account that is already connected shows the
  current grant next to the new one on the confirmation screen. Activation
  fails closed if the grant's scopes changed after the user confirmed.
- Popup fallback: when the popup loses its opener after the provider hop,
  the result is delivered by redirect and relayed to the waiting widget, and
  the provider is remembered as redirect-only in that browser for 30 days.
  `Cred.handleRedirect()` gains `relay` and `onRelayed`.
- Crash heal: a startup sweep resolves every activation that committed but
  never settled its token move; such a connection ends in `needs_reauth`.
- The Link SQLite schema is version 2, with a migration from version 1.
- Raw provider tokens (`allow_raw_tokens`) are refused when the delegation is
  narrower than what the provider granted.
- `@credninja/server`: the Google scope-to-endpoint table moved from
  `server.ts` to `google-scopes.ts` unchanged, so the broker and the narrow
  response share it.

### Behavior changes that apply even with Link disabled

- User ids starting with `link:` or `link-staged:` are reserved. Every route
  and every public `CredVault` method that takes a user id now refuses them.
- Brokered calls (`/api/v1/use`) refuse URLs whose path contains an encoded
  dot, slash, backslash or percent sign, dot segments, or an empty segment.
- Brokered calls to Slack `auth.revoke` and `apps.uninstall` are refused.
- Linear and HubSpot now have broker allowlist entries (Linear: the GraphQL
  endpoint only; HubSpot: the CRM, CMS, content and automation APIs).
- The OAuth callback page no longer renders provider error text or exception
  messages; it shows a generic message and a request id.
- A 2xx token response that carries an OAuth `error` and no token now throws
  instead of yielding an empty token.
- A `delegate` or `subdelegate` body that names `connection_id` is rejected
  with 400 when Link is disabled.

### npm 2.0.0 release preparation

The npm major version reflects integration changes since the public March 2026
packages; the wire-protocol version remains `0.1.0`.

- Align all twelve npm packages and internal dependency ranges at 2.0.0. Include
  the previously unpublished `@credninja/protocol`, `@credninja/tofu`,
  `@credninja/link` and `@credninja/link-react` packages.
- Publish the scaffold as `@credninja/create-app`. The unscoped npm name belongs
  to an unrelated project. Update quickstart commands and the packaged-install
  smoke test to use the scoped package.
- Add repository, homepage, and issue links to package metadata.
- Allow npm and PyPI release versions to advance independently while checking
  version consistency within each ecosystem.
- Make the release-hygiene checker work with Windows filesystem paths.

### Included changes since the public npm 1.0.0 release

- Brokered delegation handles and authenticated upstream calls through
  `delegateHandle()` / `use()`; brokered framework integration tools.
- Brokered-only server sub-delegation, signed receipt ancestry, parent-bounded
  expiry, constraint ceilings, and offline receipt-chain verification.
- Protocol-version negotiation with explicit unsupported-version errors.
- Web Bot Auth request signing and verified-identity requirements for sensitive
  agent identity operations.
- Guard policies integrated into MCP handlers, provider discovery, audit
  inspection, identity lifecycle tools, and permission introspection.
- Admin permission CRUD, incremental audit reads, and revocation-event streaming.
- Dependency updates and the fixes already merged into main through `ff00421`.

