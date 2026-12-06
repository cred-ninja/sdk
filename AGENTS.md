# AGENTS.md

Machine-oriented entry point for an agent or agent framework landing on this
repository. This file lists Cred's current capability surface — every MCP
tool, REST endpoint, and framework-integration tool that exists in source —
so an agent can discover what it can do without guessing. It is generated
from source, not aspirational; if something here doesn't match the code,
the code is authoritative.

## What never goes in this repo

This repository is public. Standards-work registers, sweep reports and
anything else built from private mail live in the private
`cred-ninja/standards-private` repository, never here. Do not put the
content of private mail, mailbox message or draft identifiers, or stances
on named people into files, commit messages, or PR titles and bodies. Cite only public archives (mailarchive.ietf.org,
datatracker.ietf.org). `.github/workflows/public-leak-guard.yml` enforces
this on every PR and push to `main`.

## When docs and code disagree

When docs or marketing describe behavior the code doesn't have, fix the code in
the same change, or file an issue for it. Don't add a caveat to the docs instead.

## Code Review Rules

Apply these rules repository-wide, including native Codex and local reviews.
Inspect relevant callers, storage backends and tests beyond the diff; retain
applicable nested guidance if it is added later.

### Security and credential boundaries

- Prioritize OAuth scope escalation, authorization or privilege bypasses, unsafe
  default permissions, policy-engine bypasses and cross-tenant credential access.
  Trace user/agent identity and consent through issuance, refresh and use.
  Never trust identity, scopes or receipt contents before verifying their proof.
- Child delegations must not widen parent scopes, lifetime or constraints. In
  vault delegation code, preserve validation through `validateSubDelegation` and
  verification of every signed chain hop. Use `scopeCovers` / `scopeCoveredBy`:
  a granted wildcard covers concrete descendants, never the reverse; `crm.*`
  covers `crm.contacts.read`, not `crm`, `crm.` or `crmx.read`. Invalid legacy
  literal scopes still cover themselves exactly so default-request renewal works.
  Keep the scope-subsumption checklist in
  `docs/solutions/conformance/scope-subsumption-review-checklist.md` authoritative.
  Scope changes need malformed/self-match, direction, dot-boundary, multi-level,
  legacy-renewal and affected error-precedence tests. Changes to draft-asor
  conformance behavior must identify whether the protocol vectors were run.
- In server code, all `scopeCeiling` paths (request, stored consent and
  sub-delegation) must use shared helpers. `resolveGrantedScopes` intentionally
  matches provider scopes exactly; do not silently make wildcard provider grants
  storable. Require HTTP-level regressions at every affected enforcement path,
  not only helper tests.
- Flag access/refresh tokens or vault keys exposed in responses, logs, exceptions
  or audit data. Preserve vault isolation, AES-256-GCM, fresh random nonces,
  authenticated decryption and key-derivation strength; never skip authentication
  tags, swallow tag failures or loosen strict parsing of signed payloads. Rotation
  must return to idle through promotion or failed-to-rollback recovery.
- Revocation, expiration, consent narrowing and policy ceilings must reach live
  credentials and derived delegations. Preserve verification before trust,
  replay rejection, DPoP/body/key binding and parent expiry. Audit backends fail
  closed: flag removed or conditional grant/delegation/sub-delegation/action/
  revocation audit writes. The explicit unsupported-backend exception in
  `writeAuditEventIfSupported` is not permission to swallow other audit failures.
- Treat provider endpoints, redirects and broker URLs as untrusted: check SSRF,
  address validation and credential forwarding. Review dependency and workflow
  changes for supply-chain risk, untrusted execution and excessive permissions.
  Never execute PR-controlled code with model credentials or write tokens.

### Correctness and compatibility

- Trace authorization/state/PKCE, refresh-token replacement and expiry, provider
  errors, concurrency, retries and idempotency through real call paths. Flag lost
  refresh updates, races, swallowed failures or duplicate side effects with a
  concrete failure scenario and regression-test expectation.
- Compare affected Python and TypeScript SDK behavior and framework adapters.
  Flag unexpected public API/wire changes, broken provider integrations and
  backward-compatibility regressions, including supported runtimes and package
  installation. Fixture tests are not evidence of a live provider integration.

### Findings and review quality

- Prefer actionable security/correctness bugs over style. Give severity
  (P0 critical, P1 high, P2 medium, P3 low), a useful file/line range, the reachable
  exploit or failure path and required remediation. Distinguish reproduced
  defects from unverified hypotheses; omit speculation without a plausible path.
  Do not claim tests ran unless they did.
- Do not duplicate lint/formatting or failures already explained by CI. Inspect
  whether tests exercise the real boundary. Bind findings to the current head;
  a reaction, summary, skipped check or older review is not completed review.
- Review is advisory and never replaces deterministic checks, required approvals
  or maintainer disposition. Do not approve, merge, publish, change protection
  or expose credentials as part of a review. Cite the applicable rule in a
  finding when it helps explain the defect; do not invent findings to prove
  that instructions were loaded.

## What this repo does

Cred is OAuth2 credential delegation middleware for AI agents. An agent
requests delegated access to a user's third-party account (Google, GitHub,
Slack, Notion, Salesforce, ...); Cred verifies the agent's identity, checks
user consent, and returns either a short-lived access token or an opaque
brokered delegation handle — never the user's long-lived refresh token. It
runs in two modes:

- **Cloud mode**: an agent (or an MCP client) talks to a hosted
  `packages/server` deployment over HTTPS with a Bearer agent token.
- **Local mode**: an MCP client talks directly to a local encrypted vault
  (`packages/vault`), no server required.

An optional policy engine, `packages/guard`, can be wired into either the
MCP tool layer or the REST server to add rate limiting, scope filtering,
TTL ceilings, time-window restrictions, and URL allowlisting on top of the
base delegation flow.

## MCP tools (`packages/mcp`)

Registered by `packages/mcp/src/server.ts` (`createCredMcpServer()` /
`startServer()`, both via the single `registerTools()` path). 11 tools:

| Tool | Purpose |
|---|---|
| `cred_delegate` | Request delegated OAuth2 access for a service on behalf of a user; returns a delegation handle (or a consent URL if the user hasn't authorized) and, when configured, a signed delegation receipt. |
| `cred_subdelegate` | Create a child delegation from a signed parent receipt, for agent-to-agent handoff. |
| `cred_use` | Make an authenticated API call through a delegation handle from `cred_delegate`; the raw token never reaches the LLM. |
| `cred_status` | Check a user's service connections and granted scopes. |
| `cred_revoke` | Revoke a user's connection to a service. |
| `cred_register_identity` | Register or import a Web Bot Auth public signing key for this agent. |
| `cred_rotate_key` | Rotate this agent's own Web Bot Auth signing key (defaults to the server's configured self agent identity). |
| `cred_revoke_identity` | Revoke this agent's own identity (emergency self-revocation). |
| `cred_audit_log` | Read the calling agent's own audit trail. Read-only; never guard-wrapped, so it survives a guard-subsystem outage. |
| `cred_capabilities` | Discover which providers are configured on this deployment and their default scopes, before calling `cred_delegate`/`cred_subdelegate`. |
| `cred_whoami` | Introspect the calling agent's own runtime permission state: active guard policy names, remaining rate-limit headroom, and (best-effort, cloud mode) its effective delegated scopes. Read-only; never guard-wrapped, so it survives a guard-subsystem outage. |

When a `CredGuard` is configured (opt-in), every tool above except
`cred_delegate`/`cred_subdelegate` in cloud mode (already enforced
server-side) and `cred_audit_log`/`cred_whoami` (read-only introspection,
kept available during a guard outage) runs through policy evaluation before
executing, and allow-path responses include the guard-computed TTL and
rate-limit headroom.

## REST endpoints (`packages/server`)

From `packages/server/src/server.ts`. Auth
column: `None` (no auth), `Admin` (`requireAdminAuth`, admin token/session),
`Bearer` (`requireAgentAuth`, agent Bearer token), `Bearer+VI` (Bearer plus
`requireVerifiedIdentityRegardlessOfMode`, i.e. Web Bot Auth-verified). `Link client` = Cred
Link client authentication (`client_secret_basic` or `private_key_jwt`; every
failure is the opaque `401 {"error":"access_denied"}`). The `/link/v1/*` and
`/admin/link/*` routes exist only when `LINK_ENABLED` is set.

User ids on the legacy routes: every route that acts on stored provider
tokens resolves its user id through one resolver (`requestUserId` in
server.ts). Without `user_id` it refuses with `400 user_id_required` unless
`SINGLE_USER_MODE=true`, which acts on the shared user `default`; a generated app sets it to `false`. A custom
`agentRequestVerifier` principal with `userId` binds agent requests to that
user (`403 user_id_mismatch` for another). Never add a route that falls
back to `default` on its own.

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/.well-known/http-message-signatures-directory` | None | Web Bot Auth key directory |
| GET | `/health` | None | Liveness check |
| GET | `/admin/login` | None | Admin login form |
| POST | `/admin/login` | None | Create admin session cookie |
| GET | `/providers` | Admin | List configured providers |
| POST | `/admin/permissions` | Admin | Create or replace a Permission record. A did:key agent is issued nothing without one (`403 permission_required`), and this ends a revocation that holds it out (`403 agent_access_revoked`). `409 permission_limits_would_drop` rather than silently drop an approval gate or rate limit |
| POST | `/admin/permissions/:id/restore` | Admin | End the holds on this Permission's agent, for one user (`user_id`) or all, leaving the Permission as it is |
| GET | `/admin/agent-holds` | Admin | List the revocations holding agents out (`agent_id`, `service`, `user_id`) |
| GET | `/admin/permissions` | Admin | List/fetch Permission records |
| PATCH | `/admin/permissions/:id` | Admin | Update a Permission record. Narrowing reaches live delegations at their next `/api/v1/use` |
| DELETE | `/admin/permissions/:id` | Admin | Revoke a Permission: the agent's live delegations on the service end, and it is issued nothing new until granted again |
| GET | `/admin/audit` | Admin | Audit events across all agents (not scoped to one user) |
| POST | `/bc-authorize` | Bearer + DPoP | CIBA backchannel authentication request for a delegation whose Permission requires approval; returns `auth_req_id`, `expires_in`, `interval`; the agent polls `/api/v1/token` with `grant_type=urn:openid:params:grant-type:ciba` and a DPoP proof by the same key |
| GET | `/approve/:authReqId` | None (signed link) | Built-in approval page for the subject, reached by the signed link the approval webhook carries |
| POST | `/approve/:authReqId` | None (signed link) | The subject's approve or deny decision |
| GET | `/admin/approvals` | Admin | Pending approvals that need an admin |
| POST | `/admin/approvals/:authReqId` | Admin | An admin's approve or deny decision |
| POST | `/admin/consents/revoke` | Admin | Security event: revoke consents by id, subject or agent; their tokens are refused at exercise and the next request asks again |
| GET | `/admin/audit/verify` | Admin | Recompute the tamper-evident audit chain; `200` with `entries`, `unchained` and the `head` (`seq`, `hash`) to record outside the host, or `409` naming the first broken entry (`501` on storage without the chain) |
| GET | `/admin/agents` | Admin | List registered agent identities and status |
| DELETE | `/admin/agents/:agentId` | Admin | Revoke an agent identity as an operator |
| GET | `/connect` | Admin | Browser UI for managing provider connections |
| GET | `/connect/:provider` | Admin | Start OAuth flow (browser) from a single-use connect request (`?request=<id>`); query `user_id`/`scopes` only with the Bearer admin token |
| POST | `/connect/:provider/start` | Admin | JSON `{ user_id, scopes }`: mint a single-use connect request, answers `{ url }` |
| DELETE | `/connect/:provider` | Admin | Disconnect a provider connection |
| GET | `/connect/:provider/callback` | None | OAuth callback |
| GET | `/api/token/:provider` | Bearer | Deprecated raw-token route. Use `POST /api/v1/delegate` with brokered exercise |
| DELETE | `/api/token/:provider` | Bearer | Deprecated connection revocation. Use `DELETE /api/v1/connections/:provider` |
| GET | `/api/v1/providers` | Bearer | List configured provider slugs and discover the Cred approval profile |
| GET | `/api/v1/connections` | Bearer | List stored connections |
| DELETE | `/api/v1/connections/:provider` | Bearer | Revoke a stored connection |
| POST | `/api/v1/use` | Delegation Token + DPoP (+ WIT and HTTP signature when `externalIdentity` is set; required, with a bound Txn-Token, for agents in a trust domain that requires Txn-Tokens) | Brokered upstream API call: `Authorization: DPoP <Delegation Token>` and a DPoP proof by the key the token is bound to, naming the token (`ath`) and the exact body (`cred_req`), Cred Link delegations included. Each call is classified against the grant (`packages/guard/src/operations.ts`): `403 operation_not_mapped` when the tables do not map it, `403 scope_insufficient` when the grant does not cover it |
| POST | `/exercise` | Delegation Token + DPoP | Run the typed `github.issues.get` operation. The optional gateways add `github.issues.list` and `notion.bot.get`. |
| POST | `/exercise/managed-agents-cloud` | Managed Agents cloud bearer | When `managedAgentsCloud` is configured, run the bounded `notion.bot.get` operation through the Notion gateway with live authority checks. |
| DELETE | `/api/v1/delegations/:delegationId` (also `/delegation/:delegationId`) | Bearer | Revoke a delegation and, transitively, every delegation derived from it; returns `revoked_count`, `revoked_ids`, `elapsed_ms` |
| POST | `/api/v1/delegate` | Bearer + DPoP, or WIT + WPT/HTTP signature + DPoP (`externalIdentity`; a bound Txn-Token where the trust domain requires one) | Primary v1 delegation endpoint; issues a Delegation Token (DPoP-bound JWT: `authorization_details` as requested (granted scopes or catalogue operations with resources) or the granted scopes, `prf`, `consent_id`, `credential_handle`) to the did:key agent that proves its key with a DPoP proof, and records the consent behind it; raw-token requests naming a did:key, or a record id whose record holds one, also require a fresh DPoP proof at issuance; the returned provider token remains a bearer token |
| POST | `/api/v1/subdelegate` | Bearer + actor token | Sub-delegate from a verified parent receipt; the caller proves it is the receipt's agent with an RFC 7523 `actor_token`; always required; returns the child's Delegation Token, bound to the receiving agent's key, or with `exchange: "grant"` a single-use delegation grant |
| POST | `/api/v1/token` | Bearer + actor token (+ DPoP when required), or Bearer + DPoP (CIBA) | RFC 8693 token exchange redeeming a delegation grant, or a CIBA poll (`grant_type=urn:openid:params:grant-type:ciba`) redeeming an approved request; the receiving agent proves its did:key with an RFC 7523 `actor_token` and receives its Delegation Token (`token_type` DPoP) |
| POST | `/api/v1/tofu/register` | Bearer | Register a TOFU identity |
| GET | `/api/v1/web-bot-auth/keys` | Bearer | List registered Web Bot Auth identities |
| POST | `/api/v1/web-bot-auth/keys` | Bearer | Register or import a Web Bot Auth public key |
| POST | `/api/v1/web-bot-auth/keys/:agentId/rotate` | Bearer+VI | Rotate a registered Web Bot Auth key |
| POST | `/api/v1/agents/:agentId/revoke-all` | Bearer+VI | Revoke a stored agent record |
| GET | `/api/v1/audit` | Bearer | Read audit events (`since` cursor param supported) |
| GET | `/api/v1/audit/stream` | Bearer | SSE stream of `revoke` audit events for the connecting agent/user |
| POST | `/admin/link/clients` | Admin | Register a Cred Link client (secret returned once) |
| GET | `/admin/link/clients` | Admin | List Cred Link clients |
| POST | `/admin/link/clients/:client_id/disable` | Admin | Disable a Cred Link client |
| POST | `/admin/link/clients/:client_id/enable` | Admin | Re-enable a Cred Link client |
| POST | `/link/v1/par` | Link client | Pushed request for a hosted connect, update or reauth flow; returns the widget `request_uri` |
| GET | `/link/v1/authorize` | None (request_uri) | Hosted flow entry: renders the provider picker |
| POST | `/link/v1/picker` | None (envelope + binding cookie) | Picker submission; redirects to the provider |
| GET | `/link/v1/callback/:provider` | None (provider state envelope) | Provider callback; renders the scope confirmation |
| POST | `/link/v1/confirm` | None (envelope + binding cookie) | Confirm, back or cancel; delivers the result |
| GET | `/link/v1/connections` | Link client | List a subject's Link connections (`?subject=`) |
| GET | `/link/v1/connections/:id` | Link client | Connection status, provider, subject and grant |
| DELETE | `/link/v1/connections/:id` | Link client | Revoke at the provider, delete secrets, revoke the grant |
| DELETE | `/link/v1/connections/:id/delegations/:jti` | Link client | Revoke one bound delegation and its descendants |
| POST | `/link/v1/connections/:id/activate` | Link client | Activate with the one-time code and the session subject |
| POST | `/link/v1/connections/:id/refresh` | Link client | Force a token refresh; returns status only |
| POST | `/link/v1/connections/:id/reauth` | Link client | Reauth pushed request for this connection |
| POST | `/link/v1/connections/:id/permissions` | Link client | Grant an agent scopes within the grant |
| POST | `/link/v1/connections/:id/narrow` | Link client | Narrow the grant to a subset of itself (no provider round trip; `enforcement` is `broker`, since every brokered call is classified against the grant as it now stands; `record` for GitHub, whose table does not separate every scope, and with `CRED_ALLOW_UNCLASSIFIED_BROKER_CALLS` set) |

With `externalIdentity` configured (opt-in), any `Bearer` route above also accepts a WIMSE workload: `Workload-Identity-Token` plus `Authorization: WPT` (draft-ietf-wimse-wpt-02) or an HTTP message signature (draft-ietf-wimse-http-signature-08), mapped by exact subject to an existing agent. HTTP-signature failures are one `400` `application/problem+json` (`…#wimse-signature-invalid`); `wimse-sign-response` gets a response signed with Cred's own WIT when `externalIdentity.responseSigning` is set, else `501`. A `Txn-Token` (draft-ietf-oauth-transaction-tokens-11) must be bound to that proof and narrows brokered calls: `403` `txn_autonomous`, `txn_user_mismatch`, `txn_scope_unmapped`, `txn_scope_exceeded`, `txn_handle_required`, `txn_subdelegation_refused`, `txn_token_required`, or `401 txn_token_unbound`. See `packages/server/README.md`.

`GET /api/v1/audit` and `GET /admin/audit` are separate routes: the former
is scoped to the requesting agent's own `userId`; the latter is
admin-authenticated and unscoped, covering all agents.

WIMSE source construction requires `sharedReplay` or an explicit
`replayMode: 'single-process'`. Only a cross-process store can reject replays
across replicas; the in-memory store is not such a store. HTTP request and
response signatures expire exclusively (`now < expires`).

## Framework integration tool names (`packages/integrations`)

Each of the six framework integrations wraps the same underlying delegate /
use flow, exposed under that framework's own tool-registration convention.

- **LangChain** (`cred-langchain`, `CredToolkit.get_tools()`): `cred_delegate`,
  `cred_status`, `cred_revoke` always; `cred_use` additionally when
  `token_format="handle"`.
- **CrewAI** (`cred-crewai`): `CredTool` — single-service delegate tool,
  name auto-generated as `cred_<service>_delegate` (e.g.
  `cred_google_delegate`, `cred_github_delegate`); default `name` attribute
  is `cred_delegate`. `CredUseTool` — `cred_use`, paired with
  `token_format="handle"`.
- **AutoGen** (`cred-autogen`): `cred_delegate_tool()` / `cred_use_tool()`
  factories register `cred_delegate` and `cred_use`.
- **OpenAI Agents SDK** (`cred-openai-agents`): `cred_delegate_tool()` /
  `cred_use_tool()` factories register `cred_delegate` and `cred_use`.
- **Semantic Kernel** (`cred-semantic-kernel`): a single `cred` plugin
  (`kernel.add_plugin(plugin, plugin_name="cred")`) exposing kernel
  functions `delegate` and `use` (invoked as `cred.delegate` / `cred.use`).
- **Vercel AI SDK** (`@credninja/ai`): `credDelegateTool()` /
  `credUseTool()` factories, conventionally registered under the tool keys
  `cred_delegate` and `cred_use`.

## Packages

| Package | Role |
|---|---|
| `packages/protocol` | Shared wire-protocol constants/types (version negotiation, error shapes). |
| `packages/attenuation` | Dependency-free attenuation: scope grammar, constraint ceilings, chain verification, JWS signer interface, and the draft-asor -02 `agent_delegation` token format. Re-exported by `packages/vault`. |
| `packages/oauth` | Provider OAuth adapters (Google, GitHub, Slack, Notion, Salesforce, ...). |
| `packages/tofu` | Trust-on-first-use agent identity registry (Web Bot Auth keys, DIDs). |
| `packages/vault` | Encrypted credential storage, Permission records, audit log, cumulative-constraint ledger. |
| `packages/guard` | Composable policy engine (rate limit, scope filter, TTL, time window, URL allowlist) for MCP and Express, and the operation classifier the broker uses to decide whether a grant covers a call. |
| `packages/sdk` | `Cred` client class — the shared surface both `packages/mcp` and `packages/server` build on. |
| `packages/sdk-python` | Python port of the SDK client, used by the Python framework integrations. |
| `packages/server` | Hosted REST API (cloud mode) — see endpoint table above. |
| `packages/managed-agents` | Private workspace for short-lived MCP OAuth and Cred proxy bearer sync, session vault attachment, and revocation reconciliation. |
| `packages/mcp` | MCP server exposing the tool surface above, in local or cloud mode. |
| `packages/integrations/*` | Framework-specific tool wrappers — see table above. |
| `packages/create-cred-app` | Project scaffold/template. |
