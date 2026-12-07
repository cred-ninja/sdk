# @credninja/server

Self-hosted credential delegation server for AI agents.

Stores OAuth tokens in an encrypted vault and can either serve delegated access tokens to authenticated agents or broker upstream API calls behind DPoP-bound Delegation Tokens.

## Quick Start

Requires Node.js 22.x, 24.x, or 26+ (`^22.0.0 || ^24.0.0 || >=26.0.0`),
matching the guard's GraphQL dependency. Node 23 and 25 are excluded.

```bash
# Install
npm install @credninja/server

# Set up configuration
cp node_modules/@credninja/server/.env.example .env
# Edit .env — set VAULT_PASSPHRASE, ADMIN_TOKEN, AGENT_TOKEN, and at least one provider

# Run
npx cred-server
```

Or from the repo:

```bash
cd packages/server
cp .env.example .env
# Edit .env
npm run dev
```

## How It Works

```
┌─────────────────┐         ┌──────────────────────┐         ┌─────────────┐
│   AI Agent      │  HTTP   │   Cred Server        │  OAuth  │  Google     │
│   (Machine B)   │────────▸│   (Machine A)        │────────▸│  GitHub     │
│                 │◂────────│                      │◂────────│  Slack ...  │
│  Bearer token   │  token  │  Encrypted vault     │  tokens │             │
└─────────────────┘         └──────────────────────┘         └─────────────┘
```

1. **Admin connects providers** — Sign in at `/admin/login`, then complete OAuth
2. **Tokens stored encrypted** — AES-256-GCM, PBKDF2-SHA256 key derivation
3. **Agent requests delegation** — `POST /api/v1/delegate` with Bearer auth, the agent's did:key as `agent_did`, and a `DPoP` proof by that key
4. **Server returns a Delegation Token** — a JWT bound to the agent's key; provider tokens stay on the server. Legacy token routes remain available.

## Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | `/health` | None | Liveness check |
| GET | `/.well-known/http-message-signatures-directory` | None | Web Bot Auth key directory |
| GET | `/admin/login` | None | Admin login form |
| POST | `/admin/login` | None | Create admin session cookie |
| GET | `/providers` | Admin | List configured providers + connection status |
| GET | `/connect` | Admin | Browser UI for managing provider connections |
| GET | `/connect/:provider` | Admin | Start OAuth flow (browser): `?request=<id>` from a connect request; see [User ids](#user-ids) |
| POST | `/connect/:provider/start` | Admin | JSON `{ user_id, scopes }`: mint a single-use connect request, answers `{ url }` |
| GET | `/connect/:provider/callback` | None | OAuth callback |
| POST | `/api/v1/delegate` | Bearer + DPoP | Primary v1 delegation endpoint. A Delegation Token is issued to the did:key in `agent_did`, which proves its key with a `DPoP` proof (see Delegation Tokens below). Returns `access_token`, `token_type: "DPoP"` and `cnf.jkt`. `"token_format": "raw"` gets `403 raw_token_disabled` unless the server runs with `CRED_ALLOW_RAW_TOKENS=true`; a service with no brokered-use path can then only be reached with that setting (`400 brokered_format_unsupported` otherwise). An agent that holds no Permission gets `403 permission_required`, and one whose access was revoked gets `403 agent_access_revoked`, see [Agent access](#agent-access) |
| POST | `/api/v1/subdelegate` | Bearer + actor token | Sub-delegate from a verified parent receipt; the delegator's `actor_token` is always required. Always returns a brokered Delegation Token (never the raw provider token), or with `exchange: "grant"` a single-use grant, regardless of the requested `token_format` — see note below |
| POST | `/api/v1/use` | `Authorization: DPoP <token>` + DPoP | Broker an upstream API call with a Delegation Token, with a `DPoP` proof by the key the token is bound to (no `delegation_id` in the body). Under a cumulative constraint the call is debited against the running totals first (see below) |
| POST | `/exercise` | `Authorization: DPoP <token>` + DPoP | Run `github.issues.get` or an enrolled gateway operation. See [Operation exercise](#operation-exercise). |
| POST | `/exercise/managed-agents-cloud` | Managed Agents cloud bearer | Run the bounded `notion.bot.get` operation when enabled. See [Managed Agents gateway configuration](#managed-agents-gateway-configuration). |
| POST | `/api/v1/token` | Bearer + actor token (+ DPoP when required) | Sub-Delegation Exchange step 2: RFC 8693 token exchange redeeming a single-use delegation grant from `/api/v1/subdelegate` with `exchange: "grant"` |
| DELETE | `/api/v1/delegations/:delegationId`, `/delegation/:delegationId` | Bearer | Revoke a delegation and every delegation derived from it, see [Cascading revocation](#cascading-revocation). The second path is the one the Internet-Draft names; the id is the receipt `jti` |
| POST | `/admin/permissions/:id/restore` | Admin | End the holds on this Permission's agent and keep its limits, see [Agent access](#agent-access) |
| GET | `/admin/agent-holds` | Admin | List the revocations holding agents out |
| GET | `/api/v1/connections` | Bearer | List stored connections for SDK compatibility |
| DELETE | `/api/v1/connections/:provider` | Bearer | Revoke stored credentials for SDK compatibility |
| POST | `/api/v1/tofu/register` | Bearer | Register a TOFU identity |
| GET | `/api/v1/web-bot-auth/keys` | Bearer | List registered Web Bot Auth identities |
| POST | `/api/v1/web-bot-auth/keys` | Bearer | Register or import a Web Bot Auth public key |
| POST | `/api/v1/web-bot-auth/keys/:agentId/rotate` | Bearer + verified identity | Rotate a registered Web Bot Auth key — see [Security](#security) |
| POST | `/api/v1/agents/:agentId/revoke-all` | Bearer + verified identity | Revoke a stored agent record — see [Security](#security) |
| GET | `/api/token/:provider` | Bearer | Deprecated raw-token route. See [Legacy token routes](#legacy-token-routes) |
| DELETE | `/api/token/:provider` | Bearer | Deprecated connection revocation. Use `DELETE /api/v1/connections/:provider` |
| POST | `/admin/link/clients` | Admin | Register a Cred Link client, see [Cred Link](#cred-link-phase-1) |
| GET | `/admin/link/clients` | Admin | List Cred Link clients |
| POST | `/admin/link/clients/:client_id/disable` | Admin | Disable a Cred Link client (its connections stop working) |
| POST | `/admin/link/clients/:client_id/enable` | Admin | Re-enable a Cred Link client |
| POST | `/link/v1/par` | Link client | Pushed request (connect, update, reauth); returns the widget `request_uri` |
| GET | `/link/v1/authorize` | None (request_uri) | Hosted flow entry, renders the provider picker |
| POST | `/link/v1/picker` | None (envelope + cookie) | Picker submission, redirects to the provider |
| GET | `/link/v1/callback/:provider` | None (provider state) | Provider callback, renders the scope confirmation |
| POST | `/link/v1/confirm` | None (envelope + cookie) | Confirm, back or cancel; delivers the result |
| GET | `/link/v1/connections?subject=` | Link client | List a subject's connections |
| GET | `/link/v1/connections/:id` | Link client | Connection status, provider, subject, grant |
| DELETE | `/link/v1/connections/:id` | Link client | Revoke the grant and delete secrets; revoke at the provider when safe (`provider_revoked`) |
| DELETE | `/link/v1/connections/:id/delegations/:jti` | Link client | Revoke the named Link Delegation Token and its descendants |
| POST | `/link/v1/connections/:id/activate` | Link client | `{ code, subject }`: pending to active (or commit a staged update) |
| POST | `/link/v1/connections/:id/refresh` | Link client | Force a refresh, status only |
| POST | `/link/v1/connections/:id/reauth` | Link client | `{ subject }`: reauth pushed request |
| POST | `/link/v1/connections/:id/permissions` | Link client | `{ agent_id, scopes }`: grant an agent scopes within the grant |
| POST | `/link/v1/connections/:id/narrow` | Link client | `{ subject, scopes }`: narrow the grant to a subset, no provider round trip |

> **Sub-delegation is broker-only.** Scope attenuation on a raw provider access token can't be
> enforced once it has left the server, so every response from `/api/v1/subdelegate`
> (chain depth ≥ 1) is a brokered handle, even if the request sends `"token_format": "raw"`.
> A downgraded request gets `token_format_enforced: "brokered"` (and `requested_token_format`)
> in the response instead of an error. If the target service has no brokered-use path
> (`POST /api/v1/use`) at all, the request is rejected with `400 brokered_format_unsupported`
> rather than minting a handle that could never be redeemed. `/api/v1/subdelegate` also checks
> the status of *every* ancestor agent in the delegation chain — not just the immediate parent —
> before minting a child receipt, so revoking a grandparent (or any earlier ancestor) still blocks
> new descendants even if the presenting parent agent is itself still active. This is enforced via
> a signed `lineage` claim each receipt carries (extended at every hop), alongside the
> delegation records [Cascading revocation](#cascading-revocation) walks; receipts minted before this claim existed carry no
> lineage and degrade to a parent-only check for that hop until they age out under
> `RECEIPT_TTL_SECONDS`. Delegation receipts also now carry an `exp` claim (see
> `RECEIPT_TTL_SECONDS` below) — expired parent receipts are rejected.

> **Delegation receipts (draft-sweeney-wimse-credential-delegation-02).** Receipts are
> compact JWS behind a signer interface: EdDSA by default (the passphrase-derived Ed25519 key,
> as before), ES256 when `RECEIPT_SIGNING_KEY_PEM` holds a P-256 key, or any `receiptSigner`
> passed to `createServer`. The header carries `kid`. The server verifies with its own
> accepted-algorithm list (`RECEIPT_ACCEPTED_ALGS`); a receipt whose `alg` is off the list or
> differs from its key's algorithm is rejected. New receipts use the -02 claim layout: the
> principal in `sub`, the acting agent in `client_id` and `act.sub`, ancestors as nested `act`,
> the delegation id as `jti`, and `cnf.jkt` bound to the agent's did:key. Receipts in the old
> layout (agent in `sub`) are still accepted; `RECEIPT_CLAIM_LAYOUT=legacy` keeps minting them
> for verifiers that key on `sub`.
>
> **Migration.** A verifier of your own that reads the agent DID from receipt `sub` must read
> `act.sub` (equal to `client_id`) instead, and the principal from `sub`. Until it does, set
> `RECEIPT_CLAIM_LAYOUT=legacy` on the server. The SDK verifiers (`verifyDelegationReceipt`,
> Python `verify_delegation_receipt`), SDK local mode, and the server's own receipt checks already
> read both layouts. The SDK verifiers check EdDSA (Ed25519) receipts only: with a P-256
> `RECEIPT_SIGNING_KEY_PEM` the server mints ES256 receipts they reject, so keep the default EdDSA
> key while clients verify receipts with the SDK.

> **Cumulative constraints.** `max_lifetime` and `max_subtree` are enforced by this server as
> the single writer of their running totals. `/api/v1/use` debits, in one SQLite transaction, the
> delegation's own `max_lifetime` and every `max_subtree` held by it or an ancestor, right before
> the upstream call, or right after it for a quantity read from the response. The server measures
> every quantity itself; an agent never declares one. Metered keys: `calls` and `max_calls` (one
> per call), `method`, `destination` (the upstream URL), `request_bytes`, `response_bytes`, and
> `items`, `rows`, `max_rows`, `max_results` (records in the response). A constraint on any other
> key cannot be decided, so a call under it is refused with `403 unmetered_constraint`. Past a
> per-call bound: `403 ceiling_exceeded`; a response over a bound is withheld (`withheld: true`).
> A catalogue listing with a page-size parameter is capped at an item bound up front.
> Past a cumulative bound: `403 cumulative_constraint_exceeded`. A
> delegation whose ancestors the ledger does not hold (for example after a restart with the
> in-memory default) is refused with `403 cumulative_constraint_unenforceable`, never given a
> fresh budget. Set `CUMULATIVE_LEDGER_PATH` to keep the totals across restarts.

> **Caller identity on sub-delegation.** A valid parent receipt is not authority on its own.
> `/api/v1/subdelegate` requires `actor_token`: an RFC 7523 JWT signed with the did:key of the agent
> the parent receipt names (`act.sub`, whose key the receipt's `cnf` binds), with `iss` = `sub` =
> that DID, `aud` = `<REDIRECT_BASE_URI>/api/v1/subdelegate`, `exp` at most `iat` + 300 and a fresh
> `jti`. Missing: `401 agent_identity_required`. Signed by another key or for another DID: `403
> agent_identity_mismatch`. Parent agent not a did:key: `403 agent_identity_unverifiable`. The SDK
> signs it when `subDelegate()` gets `delegatorIdentity`; the MCP server when
> `CRED_AGENT_PRIVATE_KEY_HEX` is set. `CRED_REQUIRE_AGENT_IDENTITY=false` is ignored and
> deprecated: the actor token is always required.

> **Delegation Tokens (RFC 9449).** Every brokered delegation is a JWT bound to the key of the
> did:key agent it is issued to; the deployment Bearer credential alone can neither issue nor use
> one. `POST /api/v1/delegate` with a handle format needs `agent_did` (a did:key; otherwise
> `400 agent_key_required`) and a `DPoP` header: a JWS with `typ` `dpop+jwt`, `alg` `EdDSA` or
> `ES256`, the agent's public `jwk` in the header, and claims `htm` `POST`,
> `htu` `<REDIRECT_BASE_URI>/api/v1/delegate`, `iat` and a fresh `jti`. The response carries
> `access_token` (the token), `token_type: "DPoP"` and `cnf.jkt`, the RFC 7638 thumbprint of that
> key. Every `POST /api/v1/use` sends `Authorization: DPoP <token>` and a new proof by the same
> key with `htu` `<REDIRECT_BASE_URI>/api/v1/use`, `ath` = base64url SHA-256 of the token, and
> `cred_req` = base64url SHA-256 of the RFC 8785 (JCS) form of the whole JSON request body
> (`url`, `method`, `body`, `extra_headers`; there is no `delegation_id`). The
> server recomputes `cred_req` from the request it received, so a proof authorizes exactly that
> one upstream call. A missing, stale (over 120 seconds), replayed, or mismatched proof gets
> `401 invalid_dpop_proof` with a `WWW-Authenticate: DPoP` header, before any upstream call. A
> `Bearer` token or a `delegation_id` in the body does not work for agent delegations.
> Sub-delegated tokens (`/api/v1/subdelegate`, and `/api/v1/token` after a grant) are bound to the
> receiving agent's key, so the delegating agent that relays one cannot use it; the receiving
> agent must be a did:key. The SDK signs proofs when `delegateHandle()` and `use()` get
> `agentIdentity`; the MCP server when `CRED_AGENT_DID` and `CRED_AGENT_PRIVATE_KEY_HEX` are set.
> Raw-token delegation is off by default (`CRED_ALLOW_RAW_TOKENS`). Cred Link delegations are
> Delegation Tokens too, bound to the agent's key and to the Link grant. `htu` is compared with `REDIRECT_BASE_URI` by scheme, host, port and path
> (case-insensitive scheme and host, default port ignored), so the client's base URL must be the
> same origin and path as `REDIRECT_BASE_URI`: `localhost` and `127.0.0.1` are different, and so
> are `http` and `https` or two ports. At `/api/v1/use` the response does not say why a proof
> failed; the audit log does. `/api/v1/subdelegate` always requires the delegating agent's
> `actor_token`, so a leaked receipt cannot mint a token bound to another key.
> `CRED_REQUIRE_DPOP` is removed (ignored, with a warning); `CRED_REQUIRE_AGENT_IDENTITY=false` is
> ignored.

#### Root agent assertion

`POST /api/v1/delegate` and `POST /bc-authorize` accept the following fields
alongside the usual request body. Keep the deployment authorization and DPoP
headers on the request. [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html#section-3)

```json
{
  "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
  "client_assertion": "<signed JWT>"
}
```

- Sign with Ed25519 (`EdDSA`) or P-256 (`ES256`) using the same `did:key` as
  the DPoP proof. Set both `iss` and `sub` to that DID.
- Set `aud` to a single string with the exact endpoint URL. Use
  `REDIRECT_BASE_URI` with trailing slashes removed and append
  `/api/v1/delegate` or `/bc-authorize`. Configure the SDK base URL to match.
- Use integer Unix seconds for `iat` and `exp`, with `0 < exp - iat <= 300`.
  The server accepts `iat` up to 60 seconds ahead and requires `now < exp`.
  If present, integer `nbf` must be at or before the current time and precede `exp`.
- Use a fresh `jti` of 1–256 characters for each request. The replay cache
  checks each DID across both root routes and lives in the server instance's
  memory. Each replica and restart has a separate cache.

By default both fields may be omitted. When supplied, send exactly one of
each. A malformed field pair gets `400 invalid_request`. An assertion that
fails verification, including reuse with a fresh DPoP proof, gets
`401 invalid_client`. Enable `CRED_REQUIRE_ROOT_ASSERTION=true` (or
`requireRootAssertion: true` in `createServer()`) to require the assertion on
both routes. Requests that cannot prove a `did:key` by DPoP, including legacy
TOFU-only, anonymous raw and Cred Link raw delegation, cannot use this mode.
The `agent_model` and `agent_operator` JWT claims are self-asserted metadata.
Cred ignores them for identity, access, audit attribution and consent reuse.

The TypeScript and Python SDKs send the assertion on handle requests. The
TypeScript SDK also sends it on cloud raw delegation when `agentIdentity` is
provided. For direct CIBA calls, mint a separate assertion for `/bc-authorize`
and send the usual DPoP proof. Polling continues to use its existing proof.

> **Sub-Delegation Exchange.** With `"exchange": "grant"`, `/api/v1/subdelegate` runs every hop
> check and signs the child receipt, but issues no handle: it returns a single-use
> `delegation_grant` (60 seconds by default) bound to the receiving agent's DID. The receiving
> agent redeems it at `POST /api/v1/token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
> the grant as `subject_token` (`subject_token_type=urn:credninja:params:oauth:token-type:delegation-grant`),
> and as `actor_token` an RFC 7523 JWT it signed with its own did:key (`iss` = `sub` = its DID,
> `aud` = `<REDIRECT_BASE_URI>/api/v1/token`, `exp` at most `iat` + 300, a fresh `jti`). A second
> redemption is `invalid_grant`; an actor token for another DID is `401 invalid_client` and leaves
> the grant redeemable by the right agent.
>
> Current SDKs send a fresh DPoP proof for the token endpoint using the same key as the actor
> assertion. The server verifies supplied proofs before consuming the grant. After exchange
> clients send the proof, set `CRED_REQUIRE_EXCHANGE_DPOP=true` or `requireExchangeDpop: true`
> to require it. A refused proof leaves the grant available for a fresh actor assertion and proof.

> **Chain-Verifiable Profile.** `"token_profile": "agent_delegation"` on `/api/v1/delegate` or
> `/api/v1/subdelegate` (optional `audience`, and `max_depth` on a root) also returns
> `agent_delegation_token`, a token in the draft-asor-wimse-agent-delegation-chain-02 format,
> unchanged, signed with the receipt key, that a party holding only the chain verifies with
> `verifyAgentDelegationChain()` from `@credninja/attenuation`. A child needs the parent's chain,
> root first, as `agent_delegation_chain`. The agent must be an Ed25519 or P-256 did:key so the
> token can carry `cnf`. The receipt records the token's `jti` and the scope mapping
> (`chain_profile`).

### Cred CIBA poll profile

Discover the `cred-ciba-poll-v1` profile through the `approval` object in
`GET /api/v1/providers`. It gives the approval endpoint, token endpoint, grant
type, and pending state lifetime.

Authenticate as a Cred agent and send DPoP proof for the endpoint. Send
`service`, `agent_did`, a `login_hint` identifying the Cred user, and optional
provider-native `scopes` and `binding_message` to `POST /bc-authorize`. The
response gives `auth_req_id`, `expires_in`, and `interval`. Poll the token
endpoint with that `auth_req_id`, the advertised grant type, and a new DPoP
proof from the same key.

| Response | Meaning |
|---|---|
| `authorization_pending` | Poll again after the advertised interval. |
| `slow_down` | Increase the polling interval by five seconds. |
| `access_denied` | The approval ended in denial. |
| `expired_token` | Start a new approval request. |
| `invalid_grant` | Cred cannot redeem this request ID. A successful redemption consumes it. |
| `consent_required` from `/bc-authorize` | The requested provider connection requires consent before Cred can ask for approval. |

This Cred profile uses Cred agent authentication, a `scopes` array, and Cred
Delegation Tokens.

Cred's outbound connection to an external OpenID Provider uses
[OpenID CIBA Poll](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#token_response).
Configure that provider separately with the `CRED_CIBA_*` settings.

### Require OIDC for built-in browser approval

By default, a built-in approval webhook delivers a time-limited signed URL.
Possession of that URL authorizes the subject's decision until the URL expires
or the request ends. To require the browser user to sign in before deciding,
set `approvalBrowserOidc` when creating the server.

```typescript
const app = createServer({
  ...config,
  redirectBaseUri: 'https://cred.example.com',
  approvalBrowserOidc: {
    issuer: 'https://login.example.com',
    authorizationEndpoint: 'https://login.example.com/authorize',
    tokenEndpoint: 'https://login.example.com/token',
    jwksUri: 'https://login.example.com/jwks',
    clientId: approvalClientId,
    clientSecret: approvalClientSecret,
    resolveAccount: ({ issuer, subject }) => accounts.findActiveUserId(issuer, subject),
  },
});
```

Keep `approvalWebhookUrl` configured. Register the public redirect URI ending
in `/approve/oidc/callback` with the trusted OpenID Provider. Use a confidential
OIDC client that supports authorization code flow, S256 PKCE, query response
mode, and `client_secret_basic`. Configure the issuer and endpoints from trusted
provider metadata. The registered ID-token signing algorithm defaults to
`RS256` and can be set to `PS256` or `ES256` with `idTokenSigningAlg`.

Implement `resolveAccount` against the deployment's account store. Return one
current Cred user ID for the exact verified `(issuer, subject)` pair, and return
`null` when no unique active mapping exists. Surface account-store outages by
throwing. Cred checks the mapping at login and again at the decision. The
browser must present its request-bound session cookie and the form's CSRF
token when it approves or denies the request.

This option applies to the built-in subject channel. A configured external
CIBA provider takes precedence. When a Permission requires both roles, the
admin still decides separately on `/admin/approvals` using admin authentication.
The subject's decision and the admin leg of a dual approval each take effect
after their decision audit is written. Use SQLite for these audited decisions.

### Single-process deployment for approvals and grants

Run CIBA approvals and delegation-grant exchange on one Cred server process.
Send approval initiation, decisions, polls and cancellation to that process.
For cancellation, this includes `POST /admin/consents/revoke` with `subject`
or `agent_did`, and Permission or agent revocations through
`DELETE /admin/permissions/:id` and `DELETE /admin/agents/:agentId`. Route
other operations that cancel affected approvals there too, including
delegation revocations and Permission updates that require approval and
revoke existing delegations.

Send all `POST /api/v1/subdelegate` requests and grant redemptions to the
same process. Cred keeps pending approvals, approval link signing keys,
strict browser logins and sessions, outstanding delegation grants, and the
actor-token replay history for direct subdelegation and grant exchange there.

After a restart, request approval again for pending requests that did not
produce a token, and obtain fresh grants for exchanges still in progress.
The process starts with an empty local replay history. Send a fresh proof or
assertion for each request.
Consents already recorded in the vault follow their configured retention and
revocation rules.

WIMSE `sharedReplay` coordinates WPT IDs and HTTP-message-signature nonces.
Use one server process for these approval and grant flows even when WIMSE
`sharedReplay` is configured.

### Resource-server DPoP nonce

For a deployment running one Cred server process, set
`CRED_USE_DPOP_NONCE_MODE=single-process` or pass
`useDpopNonceMode: 'single-process'` to `createServer()`. The default is off.
With the profile enabled, a valid proof on `POST /api/v1/use` needs a nonce.
The broker challenges a missing, expired, or mismatched nonce before it
refreshes a provider credential or calls the provider. It sends HTTP 401,
`WWW-Authenticate: DPoP error="use_dpop_nonce"`, `DPoP-Nonce`, and
`Cache-Control: no-store`. [RFC 9449 §9](https://www.rfc-editor.org/rfc/rfc9449.html#section-9)

The TypeScript and Python SDKs (including Python's async client) answer a
single DPoP challenge with one nonce header once per `use()` call.
They resend the same token and body and sign a
fresh proof with the nonce and a new `jti`. A configured request signer also
signs the retry. Custom clients should follow the same exchange and send the
retry directly to the same public URL. A second challenge is returned to the
caller as an error. Both attempts count toward the broker's rate limit.

Each challenge has its own nonce, bound to the Delegation Token and the
canonical request body. It lasts 60 seconds and can be accepted once. The
server process holds the issuer key, spent nonces and proof replay state.
Independent challenges can be answered concurrently. A process restart
invalidates outstanding challenges.

Upgrade callers before enabling the profile. A caller that sends a valid
proof without handling the challenge receives a 401. Behind a reverse proxy,
set `REDIRECT_BASE_URI` to the public base URL and pass the challenge headers
through to the client. This profile covers `/api/v1/use`, including Cred Link
delegations, and `/exercise`. A typed exercise caller uses the nonce in a fresh
proof for the same route, token, and request body. Authorization-server nonce challenges for root issuance,
exchange and CIBA, and shared nonce and replay state for multiple replicas
remain open. [Issue #116](https://github.com/cred-ninja/sdk/issues/116)

### Legacy token routes

Both methods on `/api/token/:provider` are deprecated as of December 3, 2026.
Their responses include the [Deprecation header](https://www.rfc-editor.org/rfc/rfc9745.html)
and link here. A removal date has yet to be set.

- For agent access, request a brokered delegation using `POST /api/v1/delegate`.
  Use the returned Delegation Token with `POST /api/v1/use`. Clients that consume
  the raw provider token must migrate their provider calls to the broker.
  The legacy GET still requires the existing `CRED_ALLOW_RAW_TOKENS` opt-in.
- For connection revocation, use `DELETE /api/v1/connections/:provider` with
  the same provider and user selection.

## Operation exercise

Send `POST /exercise` with `Content-Type: application/json`,
`Authorization: DPoP <Delegation Token>` and a fresh `DPoP` proof. The proof
uses `htm` `POST`, `htu` `<REDIRECT_BASE_URI>/exercise`, `ath` for the presented
token and the `cred_req` extension for the canonical JSON request body as
described for `/api/v1/use` above.

```json
{
  "operation": "github.issues.get",
  "resource": { "owner": "acme", "repo": "app" },
  "parameters": { "number": 42 }
}
```

All three members are required. `owner` is 1–39 ASCII letters, digits or
hyphens. `repo` is 1–100 ASCII letters, digits, underscores, periods or hyphens,
excluding `.` and `..`. `number` is a positive JSON safe integer. Unknown
members, resource shapes and operation names return `400 invalid_request`.
The catalogue supplies `GET https://api.github.com/repos/{owner}/{repo}/issues/{number}`.

Use a GitHub vault-backed Delegation Token. This route requires a current
stored credential on cold restore and does not refresh it. Tokens for other
providers and Cred Link tokens receive `403 exercise_not_supported`.
Provider, live scopes, catalogue capabilities and
resource restrictions, Guard, constraints, metering, revocation and audit
are enforced in the shared broker path. Catalogue and scope checks apply
even when `CRED_ALLOW_UNCLASSIFIED_BROKER_CALLS` is enabled for `/api/v1/use`.

A dispatched request uses the same JSON response as `/api/v1/use`, with
`status` (upstream HTTP status), `ok` (upstream success), `contentType` (media
type), `body` (parsed JSON or text) and optional `truncated` and `truncatedAt`
fields. Upstream redirects are returned as upstream responses. Broker
refusals use their own HTTP status and error body before dispatch, or after
dispatch for response-metering refusals.

## Operation enforcement

A grant means what it says. `/api/v1/use` classifies the exact URL, method and
body it will forward, against tables of each provider's API in
`packages/guard/src/operations.ts`:

- `403 operation_not_mapped`: the tables do not map this call, or know none of
  the delegation's scopes. A call is refused until it is mapped, so a provider
  API this server has not mapped stays closed.
- `403 scope_insufficient`: the call is mapped and the delegation's scopes do not
  cover it. `needs_one_of` lists what would.

Both are audited. So `gmail.readonly` reads and cannot send, `calendar.readonly`
cannot create an event and can run a `freeBusy` POST, a Slack read scope can use a
read method over POST and cannot call `chat.postMessage`, and Linear's `read` runs
queries and no mutation, however the document is arranged.

Google metadata grants do not cover content: Drive `$alt` (including `%24alt`)
receives the same conservative content check as `alt`, and `gmail.metadata` cannot
use `q` on messages or threads lists and reaches no draft at all. `userinfo.email` and
`userinfo.profile` read `people/me`, not another contact. Duplicate `alt`, `format` or `q` parameters,
including mixed `alt`/`$alt`, and unrecognized case or dollar-prefixed aliases are
refused with `operation_not_mapped` for every grant. Ordinary broad-scope `alt=media`,
`format=full` and `q` requests still work.

| Provider | Mapped | Not mapped, so refused |
|---|---|---|
| Google | Gmail (messages, threads, labels, drafts, profile); Calendar events, calendars and `freeBusy`; Drive files; Sheets values; Docs; People; Directory users and groups; userinfo | HTTP batch, uploads (`/upload/`, `uploadType`), Gmail `batchDelete` and `batchModify`, anything else |
| Slack | The methods in `SLACK_READ_METHODS` and `SLACK_WRITE_METHODS` | Every other method, and a write method over GET |
| Linear | GraphQL queries (`read`, `write`, `admin`); mutations (`write`); `issueCreate` and `attachmentCreate` (`issues:create`); `commentCreate` (`comments:create`) | Subscriptions, batches, persisted queries, unparseable documents, and a mutation under `admin` alone |
| GitHub | REST reads; repository, gist, org and user writes under the scope that covers them; GraphQL queries (`repo`, `public_repo`); the GraphQL mutations `createIssue`, `closeIssue` and `addComment` (`repo`, `public_repo`) | Every other GraphQL mutation, enterprise routes, GraphQL over GET, anything else |
| HubSpot | Contacts, companies, deals, tickets, line items and quotes: read, search, create, update and delete; owners; properties. HubSpot's legacy `tickets` scope, which token responses can still name, covers ticket reads and writes | Batch endpoints, `/cms/`, `/content/`, `/automation/` |
| Notion | Pages, blocks, databases, data sources, comments, users, search | File uploads |
| Salesforce | `query`, `queryAll`, `search`, `limits` and `sobjects`, at the connection's own instance | Composite, tooling, jobs, Apex REST, and any other host |

GitHub documents scopes for many REST endpoints but not all, and none per GraphQL
field. HubSpot documents them per API guide. Where those stop, the tables follow the
provider's scope descriptions, and neither table has been exercised against the live
provider. `GET /user` is open to any GitHub grant, so an agent can learn whose account
it acts for; on a token holding `user` the answer includes private profile fields.
`GET /repos/*/*/pulls/*` under `github.read` can make GitHub create a test merge
commit, as its docs describe, and a contents download URL can be used once without the
broker. Where a provider accepts more scopes than a rule lists, the rule is
narrower on purpose: a Drive scope does not reach the Sheets API here, and Linear's
own `issues:create` also updates issues.

Cred-side read scopes. GitHub, Salesforce and Notion have no read-only scope, so
a connection with wider consent can give an agent a read-only delegation that
only the broker enforces: `github.read` (from stored `repo` or `public_repo`),
`salesforce.read` (from `api` or `full`) and `notion.read` (from `content`,
`read_content` or a Notion connection with no stored scopes). Over a token that holds
`repo`, only `repo` derives `github.read`, since a `public_repo` Permission must not
read private repositories through it. Name one in a Permission's `allowedScopes`, a ceiling or a request.
The provider token is unchanged, so a derived scope is never issued as a raw token
(`400 invalid_scope`). A Notion connection stores what `/connect` asked for, or no
scopes at all, and `content` then names all it can do. `/connect` used to offer
`read_content`, `update_content` and `insert_content`: rows stored under them keep
what they said. `read_content` reads; `insert_content` creates and appends;
`update_content` changes what exists, but not a body naming `archived` or `in_trash`,
at any value, which needs `content`. Neither of the last two reads or deletes.

`github.read` reaches code, issues, pull requests and search. It does not reach a
repository's secrets, variables, hooks, keys, collaborators, branch protection or
alerts, or account and org settings, which need the provider scope itself. It does
not cover GraphQL at all: a query can reach deploy keys, collaborators and a user's
keys and gists, so GraphQL needs `repo` or `public_repo`.

A Salesforce token goes only to the instance stored for its connection, which the
OAuth callback records from Salesforce's answer, and which each delegation records
when it is issued: `400 salesforce_instance_mismatch` for any other host or when the
two differ, and `400 salesforce_instance_unknown` when none is stored, with no
opt-out. A Salesforce connection made before this version has none and must be
reconnected. Reconnecting to another org revokes the delegations and approvals given
for the old one; their agents can ask again.

The request classified is the request sent. Encoded separators (`%2F`, `%2E` in a
segment, `%5C`, `%25`), doubled slashes, trailing-dot hosts, and a percent-encoded
plain character or matrix parameter in a path are refused. Every method-override
channel is refused rather than dropped: the query (`_method`, `$httpMethod`,
`_HttpMethod`, ...), the headers (`X-HTTP-Method-Override`, `X-HTTP-Method`,
`X-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`) and the top level of a JSON
body. A `Content-Type` other than JSON is refused, since every body forwarded is
JSON. Upstream redirects are not followed: the agent gets the 3xx.

This decides whether the broker forwards a call, not what the provider allows: a
token still needs the scope at the provider. The URL allowlist and Google API
family check still apply in front of it.

An `authorization_details` entry can set `expires` to a UTC RFC 3339 timestamp
ending in `Z`, with up to three fractional-second digits. Cred stops accepting
calls under that capability at the deadline. The token and stored credential
lifetimes still bound the call. A different matching capability can still
authorize the operation until its own deadline. The deadline applies when Cred
dispatches a call. An admitted call can finish after that time. A child capability
inherits the latest deadline among parent entries that cover its requested
operations and resources when it omits `expires`. An explicit child deadline
cannot extend that authority.

## Audit attribution

Each `/api/v1/use` event names its agent as `actor.id` (the did:key, then the
Cred Link agent, then the shared `server-agent`) with the key thumbprint as
`actor.fingerprint`, and carries `metadata.delegationId`, `origin` and `route`.
`route` is a template: it keeps known API path words and listed Slack method
names and writes `{id}` for every other segment, so it holds no query string and
no identifier, at the cost of some detail. `origin` is recorded only for a known
provider host or the instance stored for a Salesforce connection, else as
`refused`. Refusals are events too (`guard_denied`, `url_refused`,
`method_override_refused`, `capability_denied`, `upstream_unreachable`). Repeats
of one refusal within a minute (same agent, delegation, method, origin, route and
policy) collapse into the first event and a summary with `metadata.aggregated`,
`metadata.repeats` and `metadata.distinctClaims`, which counts claimed values while
the first is kept. Past 20 distinct refusals by one agent in a window, the rest
collapse into one summary with `metadata.overflow`, so its details are those of
the first it held. Summaries are written when the window ends or when `cred-server` gets
SIGTERM or SIGINT. An embedding app calls `flushAuditAggregates()` from
`createServer` itself. Capability denials are written each time. A crash can lose
a window's count, though not its first event. A Guard denial on a route's
middleware comes before anything in the request is authorized, so a named
`user_id` or `agent_did` is only a claim in its metadata, and the event is in no
user's feed unless a verifier bound the caller to that user. `GET /admin/audit`
still finds it by `service`. Rows written before
this version are unchanged and still say `server-agent`.

`GET /api/v1/audit` and `getAuditLog()` return `actor`, except on a failed DPoP proof,
which would tell a Bearer caller who a token it does not hold is bound to.
`GET /admin/audit` shows it. An event's own fields are under `metadata.details`
(`delegationId`, `origin`, `route`, ...). `metadata.webBotAuth` is deprecated: as in
2.0.0 it holds every stored field, whether or not a signature was involved, and a Web
Bot Auth signature was checked only when it carries `webBotAuthKeyId`. Read event
fields from `details`. This is the response's shape; stored rows and the hash chain
are unchanged.

## Agent access

An agent gets what it was granted. A request naming `agent_did` needs a
Permission for that agent on that service, stored under its DID or its agent
record id. Create one with `POST /admin/permissions`:

```json
{ "agentId": "did:key:z6Mk...", "connectionId": "github", "allowedScopes": ["repo"] }
```

`connectionId` is the service slug on these routes. Without a Permission the
agent gets `403 permission_required`, so a new key presented with the agent
token gets nothing. Permissions need `VAULT_STORAGE=sqlite`, the default: on a
file vault no agent can be granted one, so every agent is refused and the server
warns at startup. Moving means connecting providers again on the new vault; there is
no migration command. Cred Link
connections use their own Permissions and are not affected.

Narrowing a Permission with `PATCH /admin/permissions/:id` reaches live delegations:
each `/api/v1/use` is held to the Permission as it stands, so a token loses at once
what the Permission no longer allows (`403 scope_insufficient`). The same goes for a
Permission that has expired, and for one replaced by a new grant: a re-grant is a new
row, so delegations issued under the old one must ask again. Restoring keeps them.

A revocation holds until an operator grants access again:

- `DELETE /admin/permissions/:id` revokes the agent's live delegations on that
  service and holds it out for every user of the service.
- `DELETE /api/v1/delegations/:id` holds out each agent the cascade reached,
  for that user and service. Any holder of the agent token can make this call,
  and only an operator can undo it.
- Revoking an agent record is permanent for that record.
- `POST /admin/permissions/:id/restore` ends the hold and leaves the Permission as
  it is. With `user_id` it ends only that user's.
- `POST /admin/permissions` ends every hold, for that agent and connection, at the
  limits it names. It replaces a Permission that already exists, and refuses with
  `409 permission_limits_would_drop` if that would silently drop an approval gate,
  rate limit, expiry, TTL override or an `admin` or `both` approver: name them in the
  body, or restore instead.
- `GET /admin/agent-holds` lists holds (`agent_id`, `service`, `user_id`).
- Replaying a revocation changes nothing, so it cannot undo a restore or re-grant. A
  delegation a disconnect already revoked gets no hold from a later revocation by id.
- A revocation also ends the agent's consents there, so a re-grant asks for approval
  again where the Permission requires it. A hold reaches the Cred Link agent as well
  as its key, and `POST /link/v1/connections/:id/permissions` ends it.
- Disconnecting a connection revokes its delegations but holds no agent out:
  they may be delegated to again once the user reconnects.

While held out, the agent gets `403 agent_access_revoked` at `/api/v1/delegate`,
`/bc-authorize`, `/api/v1/subdelegate` and `/api/v1/token`, and approved CIBA
requests cannot be redeemed. On a SQLite vault the hold survives a restart.

A Permission is per agent and service, not per user, and `user_id` is not an
authorization boundary for the static agent token: whoever holds the token can name
any user and act on that user's connections, within the named agent's Permission.
To bind callers to one user each, configure a custom `agentRequestVerifier` (see
[User ids](#user-ids)).

Raw tokens (the deprecated `CRED_ALLOW_RAW_TOKENS=true`) hold the connection's whole
scope and remain bearer credentials at the provider, so their use is not bound by the
broker. A `/api/v1/delegate` request naming a did:key in `agent_did` must prove that
key with a fresh DPoP proof for this endpoint before credential retrieval or refresh.
Missing, invalid, wrong-agent and replayed proofs receive `401 invalid_dpop_proof`.
A request naming the agent by a record id whose record holds a did:key needs the same
proof. An agent with no key on record cannot be proved, so any holder of the agent token
can name it: give raw-token Permissions to did:key agents only.
A raw token is refused unless the Permission covers every scope on the connection,
and when the request names no agent unless `CRED_ALLOW_AGENTS_WITHOUT_PERMISSION=true`
is set too. Each is marked in the audit log (`enforcementOptOuts`).

With only `CRED_ALLOW_AGENTS_WITHOUT_PERMISSION=true`, a did:key with no agent record
is refused on a service and user with any hold, so a new key cannot walk around a
revocation. A registered key with no Permission is not refused there: that is the
limit of this opt-out, and its startup warning says so.

If an agent has a Permission under both its DID and its record id, it gets the
limits of both.

Known limits: `POST /api/v1/agents/:agentId/revoke-all` and `DELETE
/admin/agents/:agentId` still need an agent record; revoke the Permission of a
did:key that has none. `POST /admin/consents/revoke` ends consents, not an
agent's standing, so an agent with a Permission that needs no approval can be
issued a new delegation after it.

## Cascading revocation

Every delegation the server issues (`/api/v1/delegate`, `/api/v1/subdelegate`)
is recorded in the vault with the id of the delegation it was derived from.
Revoking one revokes all of its descendants:

```bash
curl -X DELETE "https://cred.example.com/api/v1/delegations/del_abc?user_id=alice" \
  -H "Authorization: Bearer $CRED_AGENT_TOKEN"
# {"delegation_id":"del_abc","revoked_count":3,"revoked_ids":[...],"elapsed_ms":1.9,"truncated":false}
```

- The walk is iterative and cycle-safe, bounded at 64 hops below the revoked
  delegation (`truncated: true` if it ever stops there). On SQLite the walk
  and every write run in one transaction: the whole subtree is revoked or
  none of it is.
- `POST /api/v1/use` refuses a revoked handle with
  `401 {"error":"delegation_revoked","revoked_ancestor_id":...}`, and checks
  again right before the upstream call, so a request already in flight is
  refused too. `/api/v1/subdelegate` refuses a revoked parent the same way,
  atomically with recording the child.
- A Delegation Token from `/api/v1/delegate`, `/api/v1/subdelegate` or
  `/api/v1/token` works only for the agent it names: every `/api/v1/use`
  needs a DPoP proof by the key in its `cnf.jkt`. A token taken from a log
  or a prompt, without that key, gets `401 invalid_dpop_proof`. A request
  that names no did:key agent gets `400 agent_key_required` unless it
  requests `token_format: "raw"`. A child token from `/api/v1/subdelegate`
  is bound to the receiving agent, not to the parent that requested it.
- Revoking a connection (`DELETE /api/v1/connections/:provider`,
  `DELETE /api/token/:provider`, `DELETE /connect/:provider`) revokes every
  delegation issued from it and revokes the grant at the provider in the
  background, best effort. `/api/v1/use` also checks, right before the
  upstream call, that the connection behind a non-Link delegation still exists,
  so a revocation in another process or one that raced the handle's
  issuance answers `401 connection_revoked`.
- Revoking an agent (`DELETE /admin/agents/:agentId`,
  `POST /api/v1/agents/:agentId/revoke-all`) revokes every delegation issued
  to its DID and everything below them. These routes still answer `204`; the
  agent's `revoke` audit event carries `revokedCount`.
- Each revoked delegation gets its own `revoke` audit event (resource
  `service/user`) whose metadata names `delegationId`, `parentDelegationId`,
  `revokedAncestorId` (the root cause), `cascadeDepth` and `revocationTime`.
- 1,111 delegations revoke in about 12 ms on SQLite (about 90 ms for the
  whole HTTP request including the audit writes); a test holds it under 5 s.

Limits: raw provider tokens already handed out cannot be recalled and live
until they expire. Delegations issued before this release have no record, so
a cascade does not reach them; they age out under their receipt and handle
TTLs. Brokered handles live in process memory, so this holds within one
server process (the draft scopes it to one Delegation Server). Revocation
records are not garbage-collected yet.

## User ids

Every legacy route that acts on stored provider tokens (`/providers`,
`/connect`, `/api/token/:provider`, `/api/v1/delegate`,
`/api/v1/subdelegate`, `/api/v1/connections`, `/api/v1/audit` and its
stream) works for one user id, sent as `user_id` in the JSON body or the
query string. Cred Link routes are not affected.

- **Multi-user mode (the default).** A request without `user_id` (or with a
  blank one) is refused with `400 {"error":"user_id_required"}`, so a
  backend that forgets it on one call never silently acts on someone else's
  tokens. Browser pages (`/connect`, and `/providers` for a browser) answer
  with a short page saying to add `?user_id=`.
- **Single-user mode** (`SINGLE_USER_MODE=true`). A request without
  `user_id` acts on the shared user `default`, as in earlier versions. The
  quickstart `.env.example` sets this.

Naming a user id explicitly works in both modes, `default` included. The
reserved Link ids (`link:...`, `link-staged:...`) are always refused. The
server logs the mode once at startup.

**Agents bound to a user.** A custom `agentRequestVerifier` may return a
principal with `userId`. A request from that agent without `user_id` then
acts on that user (in both modes), and one that names a different
`user_id` is refused with `403 {"error":"user_id_mismatch"}`. The static
`AGENT_TOKEN` principal is never bound to a user. Admin routes are not
affected.

**Require a user binding.** Pass `requireBoundAgentUser: true` to
`createServer()` after configuring an `agentRequestVerifier` that returns a
trusted `principal.userId`. User-scoped non-Link agent routes then return
`403 agent_user_binding_required` when the authenticated principal has no
user binding, including during CIBA polling and delegation-grant exchange.
`SINGLE_USER_MODE` cannot supply a user on those routes when this flag is
enabled. Existing agent auth and proof requirements still apply.
The built-in static bearer and external workload principals carry agent
identity only. Migrate callers that need these routes to a user-bound
verifier before enabling the flag. The server warns at startup if the flag is
on and no verifier is configured. The flag defaults to `false`.

### Subject-scoped Permissions

On SQLite, enable `requireSubjectScopedPermissions: true` in `createServer()`
with `requireBoundAgentUser: true` and an `agentRequestVerifier` that supplies
the authenticated `principal.userId`. The server refuses startup with file
storage or either deprecated Permission or revocation opt-out. The generated
CLI uses compatibility mode. A custom entry point configures the verifier and
enables this profile.

An administrator creates an exact row with `POST /admin/permissions` using
`agentId`, `connectionId` (the ordinary provider slug), `subject` (the
canonical user ID) and `allowedScopes`. The response includes `subject`.
`GET /admin/permissions?agent_id=…&subject=…` lists that subject's rows. Add
`connection_id` to fetch the exact row. Omit `subject` to read unscoped rows.
PATCH edits limits by ID and keeps the subject immutable. DELETE and restore
affect the named subject and the applicable delegation tree. A scoped restore
or re-grant clears holds for that subject. An existing all-user hold remains
in force and can be managed in compatibility mode.

Root and child issuance, approval, grant redemption and brokered exercise
require the exact subject's Permission. When the same agent has a matching
row under both its record ID and DID, both limit its authority. A new child
handoff or exchange grant with no matching grantor row returns
`403 delegation_not_allowed` and records a `grantor_permission_missing` denial.
In compatibility mode, a missing grantor row still falls back to the receiving
agent's Permission. Each use logs a deprecation warning and records an audit
event with the grantor's DID and the `grantor_permission_fallback` marker.

Newly issued ordinary handles and pending delegation grants record every authorizing
Permission at each hop. An in-place scope reduction applies to existing
authority. Replacing any recorded row requires a fresh delegation. The server
refuses an ordinary handle or parent receipt if any hop lacks a complete
record of its issuing Permission IDs. Follow the
[upgrade checklist](#reissue-strict-subject-scoped-delegations)
to reissue the affected root and child delegations. A missing, expired or
denied row never triggers an unscoped retry in the subject profile.
Subject `ttlOverride` is a positive whole number of seconds. A raw provider
token must already satisfy any subject Permission deadline. The legacy raw GET
continues to require the legacy compatibility gates. Connection revocation
continues to use its existing user and authentication checks. Cred Link uses
its existing Permissions keyed by Link connection ID.

Provision the exact rows before enabling the profile. The migration preserves
existing unscoped row IDs and limits, and the server still uses them in
compatibility mode. In the subject profile unscoped ordinary rows are read-only.
Back up the SQLite vault before upgrading. For a binary rollback, restore the
pre-migration backup because older binaries expect the previous unique key.

#### Reissue strict subject-scoped delegations

With `requireSubjectScopedPermissions: true`, an ordinary handle or receipt
requires the recorded IDs of every authorizing Permission at each hop. This
applies to older unscoped delegations and earlier strict delegations that
recorded a single Permission ID without the complete set. Even a recently
issued child needs reissue if one of its ancestors lacks that record. The
server refuses incomplete lineage at exercise with `403 scope_insufficient`
and at sub-delegation with `403 permission_required` when the grantor's exact
row exists. Both responses instruct the caller to reissue.
An in-flight exchange grant with incomplete lineage returns `400 invalid_grant`.

1. Back up the SQLite vault. Check that the user-bound verifier supplies each
   canonical subject, and provision the required subject-scoped Permission rows
   for the intended root agents and recipients.
2. Restart with the upgraded server and the strict profile enabled. For each
   affected root, have its agent request a fresh handle and receipt using
   `POST /api/v1/delegate` with its normal authentication and proof. If the
   Permission requires approval, start a fresh request at `POST /bc-authorize`,
   obtain approval, and redeem it at `POST /api/v1/token`.
3. Recreate child delegations in order from the new parent receipts using
   `POST /api/v1/subdelegate`. If the workflow uses exchange grants, request a
   fresh grant and have the recipient redeem it at `POST /api/v1/token`.
   Pending approvals and unredeemed exchange grants are process-local and
   need to be recreated after a restart.
4. Replace the affected handles and receipts in clients and queued jobs before
   resuming those workflows.

Deployments using ordinary compatibility mode and Cred Link clients continue
to use their existing Permission policies.

### Cross-App Access broker connection

An embedded application can pass `xaa` to `createServer` with one IdP and
one distinct Resource Authorization Server registration. The controlled
profile uses TLS on literal loopback addresses and one exact `/documents`
resource. The broker classifies `GET /documents` under `documents.read`.
It accepts the configured resource URL exactly and refuses custom upstream
headers. Enable the existing bound-agent and subject-scoped Permission
settings with SQLite.

1. After verifying its SSO session, the application calls
   `server.xaa.connect(session)` in process. The session carries
   `tenantId`, `issuer`, `subject`, a unique `sessionId`, and
   `expiresAt`. The configured `getSubjectAssertion(session, signal)`
   retrieves that session's IdP ID token from the application's trusted
   session store. The adapter checks the issuer, subject, signature,
   audience and expiry before exchange.
2. The existing `agentRequestVerifier` authenticates the agent's request
   and resolves the same active session through the application. It sets
   `principal.userId` to `server.xaa.userIdFor(session)`. The application
   resolves the session from its authenticated context and session store.
   An administrator grants the agent an exact Permission for the returned
   user ID with `connectionId: "xaa"` and the intended scopes.
3. The agent calls `cred.delegateHandle()` with `service: "xaa"`, the
   bound user ID, app client ID, scopes and agent identity. It invokes
   `cred.use()` with the Delegation Token, the same DPoP identity and the
   configured resource URL. The encrypted vault holds the resource Bearer
   token. The SDK receives the ordinary Cred Delegation Token.

`connect` reuses a live credential for the same bound session while its
expiry fits the application's deadline. The app calls `connect` with the
updated session when that deadline shortens. Cred persists the earlier
deadline before attempting a replacement. If acquisition fails, the previous
credential and its handles still expire by the earlier deadline. A deadline
that has passed ends exercise without attempting acquisition. A subsequent
explicit call with an active session can acquire using its current assertion.
Deadline changes, acquisition and disconnect are serialized per connection
in one broker process. The resource credential expires by the upstream expiry
or the application session deadline, whichever comes first. Only the resource
access token enters vault custody. The app calls `server.xaa.disconnect(session)`
on logout or session invalidation to delete the encrypted row and revoke its
Cred delegations. An expired row remains encrypted until disconnect or
replacement. Disconnect live sessions before changing the registered peer,
resource or scope ceiling. The broker binds each connection to its original
profile. Existing consent and audit retention apply to their records.
XAA supports brokered root delegations. Permissions requiring CIBA approval
refuse issuance, and XAA handles cannot be subdelegated. See
[@credninja/oauth's requesting-client profile](../oauth/README.md#cross-app-access-xaa).

The resource returns `204 No Content` or a UTF-8 `application/json` response
of at most 32,768 bytes. The broker returns the numeric status, success flag,
canonical media type and checked JSON body. For `204` the media type and body
are empty. The broker discards upstream headers and media type parameters.
The trusted resource must keep credentials, assertions and secrets out of its
responses, including encoded or derived values. Cred checks the resource Bearer
against the raw JSON and the decoded broker result and refuses unsafe or
unsupported responses.

A hosted profile would first need verified issuer metadata, token endpoints
and signing keys, separate registrations and a bound SSO session, plus the
exact resource, mapped operation, effective scope, sender-binding policy and
response contract. The hosted egress policy and an authorized end-to-end run
against that exact configuration require review before the broker enables it.

### Starting a connection

`GET /connect/:provider` no longer takes the user
id and scopes from the query string when the browser is signed in with the
admin session cookie (that cookie is sent on a cross-site top-level link, so
a crafted link could otherwise connect an account under a user id and scopes
the operator did not choose). Instead:

- `POST /api/v1/delegate` answers `consent_required` with a `consent_url` of
  the form `/connect/<provider>?request=<id>`: a single-use connect request
  (random 256-bit id, 10 minutes) bound to the user id and scopes of that
  call. Open it signed in as the operator.
- The `/connect?user_id=<id>` page starts a connection with
  `POST /connect/<provider>/start` (JSON `{ user_id, scopes }`, answers
  `{ url }`, requires `Content-Type: application/json`) and then opens that
  url.
- `GET /connect/<provider>?user_id=...&scopes=...` with the admin Bearer
  token (scripts, curl) still starts the flow directly, since a Bearer
  header cannot be sent cross-site. With only the session cookie it starts
  nothing and redirects to `/connect?user_id=...`.

An unknown, expired, already used or wrong-provider request id gives a
generic error page with a request id; nothing starts.

## Cred Link (Phase 1)

Cred Link is the hosted account-connection flow behind `@credninja/link` and
`@credninja/link-react`. With `LINK_ENABLED=true` this server serves the
`/link/v1/*` routes itself (self-hosted, SQLite). Raw provider credentials
never reach the developer's code: the developer receives a `connection_id`,
and agents receive brokered handles.

**Setup**

1. Set `LINK_ENABLED=true` and `VAULT_STORAGE=sqlite`. Optionally set
   `LINK_STORE_PATH` and `LINK_BASE_URL`.
2. At every provider you offer through Link, register
   `<LINK_BASE_URL>/link/v1/callback/<provider>` as an OAuth redirect URI
   (for example `https://cred.example.com/link/v1/callback/google`). Link uses
   the same `<PROVIDER>_CLIENT_ID` / `_CLIENT_SECRET` as the admin connect UI.
3. Register each developer app as a Link client (admin auth):

   ```bash
   curl -X POST https://cred.example.com/admin/link/clients \
     -H "Authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
     -d '{"name":"Acme","redirect_uris":["https://app.example.com/cred/return"],"origins":["https://app.example.com"]}'
   ```

   The response carries `client_secret` once (only its SHA-256 is stored).
   `name` is required: it is the app name the consent pages show (unless the
   registered `theme.appName` overrides it), and the logo comes only from the
   registered `theme.logoUrl`; the browser can change only cosmetic theme
   fields. RSA client keys must be at least 2048 bits.
   For `private_key_jwt`, send `"token_endpoint_auth_method":"private_key_jwt"`
   and `"jwks":{"keys":[...]}` (public RSA, EC or Ed25519 keys). Redirect URIs
   and origins must be https (plain http only on loopback); redirect URIs may
   not carry a fragment or any Link result parameter (`cred_link`, `code`,
   `state`, ...). `"allow_raw_tokens": true` is the operator's per-client
   escape hatch for raw provider tokens (see below).

**Client authentication.** `client_secret_basic` (`Authorization: Basic`,
RFC 6749 2.3.1) or `private_key_jwt` (RFC 7523): the assertion travels as
`Authorization: Bearer <jwt>` on every route, or as `client_assertion_type` +
`client_assertion` body fields on routes with a body. `iss` = `sub` =
client_id, `aud` = `REDIRECT_BASE_URI` (or `LINK_BASE_URL`), `exp - iat` at
most 300 seconds, `jti` single use. Every client authentication failure, and
every lookup of an unknown or foreign connection, answers exactly
`401 {"error":"access_denied"}` with a `Cred-Request-Id` header.

**Flow.** The backend pushes `POST /link/v1/par` and hands the returned
`request_uri` to the widget; the user picks a provider and permissions,
consents at the provider, confirms what the provider actually granted (and
may narrow it), and the widget reports `connection_id` and a one-time `code`.
The connection stays `pending` until the backend calls
`POST /link/v1/connections/:id/activate` with that code and the `subject` of
its own current session; any mismatch revokes it. Transactions expire after
10 minutes; anything unactivated is cleaned up by a background sweep (and
revoked at the provider under the revocation rule below). Activation runs,
under the connection's token lock: the database commit, the token move, the
permission intersect for an existing grant (every agent Permission clipped to
the new grant and the previous one), and only then marks the activation
settled. If the token move fails, the connection is set to `needs_reauth`,
never left active without tokens. If that write fails, the staged
tokens are kept, the activation stays unsettled for the startup heal, and
the connection is quarantined in memory: until a later activation of it
succeeds or it is revoked, this process hands out no token for it and does
not refresh it (calls are refused with `reauth_required`), so nothing
rewrites the connection before the next start reverts it. If the intersect
fails, the client gets the opaque failure (the grant audit record is still
written) and the activation stays unsettled; the startup heal runs the
intersect again.

**Startup heal.** Every activation that is not settled (the process died
between the database commit and the settle, or a step failed) is resolved
once at the next start, before Link serves any request (the `/link/v1/*`
routes and the Link branches of `/api/v1/delegate` and `/api/v1/use` wait for
it; other routes do not). Before Link opens, only local work happens: for
every transaction whose connection still exists, the permission intersect
with the connection's current grant runs first (whatever its status; it
never widens). It stands in for the activation's own call, so it clips to
the grant's scopes from just before that activation when the transaction
recorded them (an update, reauth or reconnect), and to the current grant
otherwise. Then:

- no staged tokens left: settled. An active connection with no stored
  tokens at all becomes `needs_reauth`.
- staged tokens equal to the stored ones: settled; the leftover staged copy
  is deleted afterwards.
- the connection was written since that activation (a later reauth, update
  or narrowing, the activation's own failure handling, or the heal's own
  earlier pass; detected as a status other than active or an `updated_at`
  that is not the activation time): stale. The connection is left alone, the
  staged copy is deleted locally, nothing is revoked at the provider.
- the activation created the connection and the connection holds tokens:
  the move finished and a refresh rotated the tokens since; settled.
- a refresh token was staged and the stored one equals it: moved then
  refreshed, or never moved and the provider answered the re-consent with the
  same refresh token, which cannot be told apart. The staged refresh token is
  written onto the connection marked expired (keeping whichever access token
  expires later), so the next use refreshes with
  that refresh token (the same credential either way) and gets tokens for
  the current consent; a refresh that fails with `invalid_grant` moves the
  connection to `needs_reauth` as usual. Settled; the connection stays
  active.
- otherwise the move never happened: the connection becomes `needs_reauth`
  (`reauth_required`) and keeps its old tokens for an update or reauth.

Provider revocation of discarded staged tokens (under the revocation rule
below, bounded by the provider call timeout, never while the connection
holds tokens) and the deletion of staged copies run afterwards in the
background. A reverted or stale transaction stays unsettled until that is
done, so a restart finds it again. A transaction whose intersect or any
other step fails is logged and left unsettled for the next start; startup
never fails because of it. The first start after upgrading from a version 1
Link database re-checks every earlier activation once (that version did not
record whether the token move finished); no provider is called before Link
opens. The heal does not re-run `onActivate`: if a crash skipped the seeding
of the pushed `agent_id`'s Permission, that agent is refused until the app
adds it with `POST /link/v1/connections/:id/permissions`.

Known limits of the heal:

- Two cases fail closed (a working connection ends `needs_reauth` and the
  user reconnects): an update or reauth on a provider that rotates refresh
  tokens, a crash inside the token move, and a refresh before the next start;
  and a transaction where no refresh token was staged and the access token
  was refreshed before the heal decided (this needs an earlier start whose
  heal failed for that transaction, or a version 1 leftover).
- If the process dies after the heal marked a connection `needs_reauth` but
  before the background revocation ran, the next start treats the
  transaction as stale and only deletes the staged tokens locally; they are
  never revoked at the provider.
- A leftover staged copy whose background deletion failed after its
  transaction was settled is never swept; it is an orphan that no connection
  reads again.
- The heal's intersect with the pre-activation scopes strips a Permission
  the app set for a newly added scope between a failed-hook response and the
  restart (fails closed).
- Two missed intersects in a row (a store failure during a narrowing, then a
  store failure, not a crash, during the next widening) leave the stale
  Permission usable until the next start.
- `setAgentPermission` racing a widening activation can have its new scope
  stripped (fails closed).
- The in-memory quarantine dies with the process; the next start reverts
  the connection as long as nothing rewrote its row.

**Reconnecting an account.** When a connect flow lands on a provider account
this client and subject already have connected, the confirmation screen shows
what the app can do today and what it keeps, gains and loses on confirm.
Confirming replaces the grant with exactly the confirmed permissions; anything
unchecked or not offered in this flow is removed. The form carries which grant
and which scopes the page was rendered against (or that it showed none); if
the account's grant is different when the user confirms (another flow went
live, or its scopes changed), the page is shown again with the current
picture instead of committing. What the page showed is recorded with the
confirmation, and activation compares it with the grant's scopes at that
moment: an update, reauth or reconnect whose grant scopes changed after the
screen (a narrowing, a provider scope reduction, or another activation) is
refused, the client gets the opaque failure, the staged tokens are discarded
under the revocation rule, and the newer grant stands. A status change alone
does not refuse it: a reauth confirmed while the old token was still
working activates normally after that token died and the connection went to
`needs_reauth`.

**Revoking one Link Delegation Token.** Call
`DELETE /link/v1/connections/:id/delegations/:jti` with Link client
authentication and the `delegation_id` from issuance. The route takes no body.
The same client must own the connection and match the token's stored Link
binding. Failed authentication and unknown or unrelated connection or
delegation IDs all return `401 {"error":"access_denied"}` with
`Cred-Request-Id`.

Success returns `200` with `delegation_id`, `revoked_count`, `revoked_ids`,
`elapsed_ms`, and `truncated` (whether the cascade reached its depth bound).
The target and each descendant reached by the cascade return
`401 delegation_revoked` at `/api/v1/use`.
Each newly revoked delegation produces one audit event. Repeating the request
after the cascade completes returns a count of zero and an empty ID list.
The connection, its provider credentials, agent permissions, and delegations
outside the cascade keep their existing authority.

**Narrowing without a round trip.** `POST /link/v1/connections/:id/narrow`
with `{ "subject", "scopes" }` replaces the grant with a subset of itself
(canonical scope names, non-empty, keeping every scope the provider always
grants). It answers `{ connection, changed, removed_scopes, enforcement }`;
repeating it with the same scopes answers `changed: false` and changes
nothing (it re-runs the Permission intersect). A grant that changed
underneath the request answers `503 temporarily_unavailable`; retry it.

What narrowing enforces, exactly. Narrowing never contacts the provider and
never changes the stored token, which keeps every scope the provider
granted.

- Always: the grant and every agent Permission shrink, and agents can no
  longer request or be issued the removed scopes (`/api/v1/delegate` refuses
  them, and new handles never carry them). Raw tokens are no longer issued
  for the connection (see below).
- Brokered calls, except GitHub: the response says `enforcement: "broker"`. Every call is
  classified against the grant as it now stands (see
  [Operation enforcement](#operation-enforcement)), so a call only the removed
  scopes covered is refused before it reaches the provider, also through a
  handle issued before the narrowing. A scope that stays can still cover the
  same call: narrowing `[gmail.modify, gmail.send]` to `[gmail.modify]` still
  lets a handle send mail, because `gmail.modify` allows it.
- A remaining scope that narrows by resource (`drive.file`, `drive.metadata*`, Slack
  `channels:*`, `groups:*`, `im:*`, `mpim:*`) answers `enforcement: "record"` when the
  provider token still holds a wider or sibling scope: the call is allowed, and what
  comes back depends on the whole token.
- GitHub answers `enforcement: "record"`. Calls are still classified against the
  grant, but the table does not separate every GitHub scope: remove `workflow`,
  keep `repo`, and the broker cannot tell a workflow file from any other.
- With `CRED_ALLOW_UNCLASSIFIED_BROKER_CALLS=true` (deprecated) the broker tells
  only Google API families apart. It answers `broker` when every removed scope
  belongs to a family no remaining scope unlocks, and otherwise `record`, which
  means the call still reaches the provider: narrowing `[gmail.readonly,
  gmail.send]` to `[gmail.readonly]` then still lets a handle send mail.

A raw provider token, where one was issued, keeps every scope the provider
granted. To remove access at the provider, run an update or reauth flow that
asks the provider for fewer scopes, or delete the connection.

**Popup fallback.** In popup mode the result page posts the result to the
opener at the registered origin and waits up to 2 seconds for the widget's
`cred.link.ack`. Without an opener, or without an ack, it falls back to
redirect delivery: it navigates to the registered `redirect_uri` with the
usual result parameters plus `cred_link_via=popup` and `cred_link_flow` (the
SHA-256 hex of the flow's `request_uri`, which binds the result to the widget
that started the flow); read them with `parseLinkRedirectResult`,
`parseLinkRedirectVia` and `parseLinkRedirectFlowId` from
`@credninja/protocol`. The embedded mode's top-level window behaves the same
way, with the iframe as its opener. One case delivers twice: an opener page
that is blocked (busy, or throttled in the background) for longer than the
ack timeout still receives the postMessage after the popup already fell back
to the redirect. The activation code is single use, so one of the two
activation attempts fails; the app should treat that failure as harmless when
the connection is already active.

A provider whose consent page cut the opener is remembered in the browser
(`localStorage`, 30 days), and the next popup for it hands the flow to the
top window in redirect delivery. The memory is written only by a window that
demonstrably started the flow with an opener and lost it: the picker reports
whether the window had an opener when the user submitted, the server records
that in a short-lived, HttpOnly cookie bound to the transaction, and the
result page writes the memory only when that cookie matches. A popup-mode
link opened directly in a tab never writes it, and neither does the top
window that completes a handoff (so an entry expires after 30 days). Only
the popup picker page allows `connect-src 'self'` (for that handoff); every
other Link page sends `connect-src 'none'`. Link pages send no
Cross-Origin-Opener-Policy.

**Agents and enforcement.** Link is deny-by-default per agent: an agent can
use a connection only through a Permission, seeded on activation from the
pushed `agent_id` or added with `POST /link/v1/connections/:id/permissions`.
`POST /api/v1/delegate` with `connection_id` runs the Link check before any
vault access whether or not a Guard is configured, returns a brokered handle
by default (300 seconds, see `LINK_HANDLE_TTL_SECONDS`), and
`POST /api/v1/use` re-runs the check on every call, so a
revoked or `needs_reauth` connection is refused at once with a typed code
(`grant_revoked`, `reauth_required`, `permission_required`,
`insufficient_scope`, ...); for a narrowed one see "What narrowing enforces"
above. Raw tokens are issued only when the client has `allow_raw_tokens`, the
provider's tokens expire and refresh (never Slack, Notion or GitHub OAuth App
tokens), and the delegated scopes cover every scope the provider granted for
the connection (a raw provider token carries all of them; a narrower grant,
Permission or request gets a handle only). The check counts only scopes in
Link's catalog, so a raw token can still carry provider scopes no grant can
express (for example the app-level scopes HubSpot requires). Each raw
issuance has its own audit event.

The agent id for Link checks comes from verified request state only: a custom
`agentRequestVerifier`'s `principalId`; otherwise a signature-verified TOFU
proof or Web Bot Auth key of a local TOFU agent (`tofu:<agentId>`); otherwise
the fixed id `server-agent`. A single-agent deployment that uses the shared
`AGENT_TOKEN` passes `"agent_id": "server-agent"` in PAR.

**Provider notes.** Slack connects as a bot install (bot token, account
`<team id>/<bot user id>`). Notion has no OAuth scopes: its `content`
permission is enforced by Cred. Salesforce pins every brokered call to the
instance host captured at connect time. Brokered calls can never reach
provider revocation endpoints (Linear is limited to its GraphQL endpoint,
HubSpot to its data API paths, Slack `auth.revoke` and `apps.uninstall` are
refused).

**Provider revocation.** Every Link client on this server shares the
server's provider OAuth app. A provider revocation can affect other
connections for the same account. Link attempts provider revocation
(after cancel, back, failure, expiry, a superseded
activation, or `DELETE /link/v1/connections/:id`) only when no other
non-revoked Link connection on this server, for any client or subject, uses
the same provider account and no other open flow holds staged tokens for it.
`DELETE` reports the local disconnect in `status`. `provider_revoked` is
true only if the provider confirms revocation for that request. Skipped,
unsupported, failed and unconfirmed attempts return false. Notion
disconnect currently ends the local Link connection. Connections made through the
legacy admin `/connect` UI carry no provider account id, so Link cannot see
them; revoking a Link connection can still end a legacy connection on the
same account. Do not mix legacy and Link connections for one account if
that matters.

**Reserved user ids.** Link tokens live in the vault under the user ids
`link:<connection_id>` and `link-staged:<tid>`. Every legacy route that takes
a `user_id` rejects those ids with `400 invalid_user_id`.

## Configuration

All configuration via environment variables (or `.env` file):

| Variable | Required | Description |
|----------|----------|-------------|
| `VAULT_PASSPHRASE` | Yes | Encryption passphrase for the token vault |
| `ADMIN_TOKEN` | Yes | Admin token for provider-management browser routes (must start with `cred_admin_`) |
| `AGENT_TOKEN` | Yes | Bearer token for agent API access (must start with `cred_at_`) |
| `PORT` | No | Server port (default: 3456) |
| `HOST` | No | Bind address (default: 127.0.0.1) |
| `VAULT_STORAGE` | No | `sqlite` (default, audit-capable) or `file` |
| `VAULT_PATH` | No | Path to vault file (default: `./data/vault.sqlite`) |
| `REDIRECT_BASE_URI` | No | OAuth redirect base (default: `http://localhost:3456`) |
| `SINGLE_USER_MODE` | No | `true`: legacy requests without `user_id` act on the shared user `default`. `false` (default): they are refused with `400 user_id_required`. See [User ids](#user-ids) |
| `RECEIPT_TTL_SECONDS` | No | TTL (seconds) for the `exp` claim on delegation receipts, and the max age for legacy receipts minted without one (default: `900`, at most `3600`; a larger value fails at startup). A brokered handle lives no longer than this or than the provider token it brokers |
| `RECEIPT_AUDIENCE` | No | Audience (`aud` claim) for delegation receipts (default: `REDIRECT_BASE_URI`) |
| `RECEIPT_SIGNING_KEY_PEM` | No | PKCS#8 Ed25519 (EdDSA) or P-256 (ES256) private key for receipts (default: Ed25519 key derived from `VAULT_PASSPHRASE`) |
| `RECEIPT_ACCEPTED_ALGS` | No | Comma-separated receipt algorithms this server accepts (default: `EdDSA,ES256`) |
| `RECEIPT_CLAIM_LAYOUT` | No | `draft-02` (default: principal in `sub`, agent in `client_id` and `act.sub`) or `legacy` (agent in `sub`) |
| `CUMULATIVE_LEDGER_PATH` | No | SQLite file for cumulative-constraint running totals (default: in memory) |
| `CONSENT_RETENTION_DAYS` | No | Days a consent record is kept after the later of its grant and expiry, then purged daily (default and minimum `90`) |
| `CRED_APPROVAL_WEBHOOK_URL` | No | Where an approval request for the subject is posted (`cred.approval_requested`, with a signed single-use `approve_url` for the built-in page). An error or redirect from it ends the request |
| `CRED_CIBA_BACKCHANNEL_ENDPOINT`, `CRED_CIBA_TOKEN_ENDPOINT`, `CRED_CIBA_CLIENT_ID`, `CRED_CIBA_CLIENT_SECRET`, `CRED_CIBA_ISSUER`, `CRED_CIBA_JWKS_URI` | No | Configure all six to use an external OpenID Provider's CIBA poll flow. Set the issuer and JWKS URI from the trusted provider's metadata. The Cred user ID must equal the provider's ID-token `sub` for this client. |
| `CRED_CIBA_ID_TOKEN_SIGNING_ALG` | No | ID-token signing algorithm registered for this client. One of `RS256` (default), `PS256`, or `ES256`. |
| `CRED_CIBA_CONSENT_TTL_SECONDS` | No | How long an approved CIBA consent lasts (default `86400`). It is reused for later requests it covers, and no token, receipt, child delegation or grant issued under it outlives it: from its expiry, sub-delegation answers `403 consent_expired`, grant redemption `invalid_grant` and brokered use `401 consent_expired` |
| `CRED_ALLOW_RAW_TOKENS` | No | `false` (default): the server never hands out provider access tokens; `token_format: "raw"` and `GET /api/token/:provider` are refused with `403 raw_token_disabled`, and Cred Link raw tokens with Link's `400 invalid_request`. `true`: deprecated, restores them and logs a warning at startup |
| `CRED_ALLOW_AGENTS_WITHOUT_PERMISSION` | No | `false` (default): an agent named by `agent_did` is issued nothing without a Permission (`403 permission_required`). `true`: deprecated, issues up to the whole connection to an agent with no Permission, logs a warning at startup and marks each such issuance in the audit log (`enforcementOptOuts`) |
| `CRED_ALLOW_REDELEGATION_AFTER_REVOCATION` | No | `false` (default): an agent whose delegation or Permission was revoked is issued nothing on that service until it is granted a Permission again (`403 agent_access_revoked`). `true`: deprecated, lets it ask again at once, logs a warning at startup and marks each such issuance in the audit log (`enforcementOptOuts`) |
| `CRED_ALLOW_UNCLASSIFIED_BROKER_CALLS` | No | `false` (default): each `/api/v1/use` call is classified, and refused with `403 operation_not_mapped` or `403 scope_insufficient`. `true`: deprecated, forwards any call the URL allowlist admits, so a read-only scope can reach a write endpoint; logs a warning at startup and marks every `/api/v1/use` audit event (`enforcementOptOuts`). Also read by `@credninja/mcp` in local mode, where it also follows redirects |
| `CRED_REQUIRE_DPOP` | No | Removed: ignored, with a warning at startup. Every delegation, Cred Link's included, is a DPoP-bound Delegation Token, and a Link token is never issued to the shared static Bearer identity |
| `CRED_DPOP_ACCEPTED_ALGS` | No | Comma-separated DPoP verification algorithms, default `EdDSA,ES256`. Use `EdDSA`, `ES256`, or both. The TypeScript and Python SDKs currently sign DPoP proofs with `EdDSA`. Programmatic equivalent: `createServer({ …, dpopAcceptedAlgs: ['EdDSA'] })`. |
| `CRED_USE_DPOP_NONCE_MODE` | No | `off` (default) or `single-process`. See [Resource-server DPoP nonce](#resource-server-dpop-nonce) |
| `CRED_REQUIRE_AGENT_IDENTITY` | No | Ignored and deprecated: `/api/v1/subdelegate` always requires an `actor_token` proving the caller is the agent the parent receipt names |
| `WEB_BOT_AUTH_MODE` | No | `off` (default), `optional`, or `require` for ingress Web Bot Auth verification |
| `WEB_BOT_AUTH_NONCE_STORE` | No | `memory` (default) or `sqlite` for replay defense state |
| `WEB_BOT_AUTH_NONCE_PATH` | No | SQLite path for shared Web Bot Auth nonce storage |
| `WEB_BOT_AUTH_ALLOWED_ORIGINS` | No | Comma-separated trusted remote `Signature-Agent` origins for ingress verification |
| `GOOGLE_CLIENT_ID` | No | Google OAuth client ID |
| `GOOGLE_CLIENT_SECRET` | No | Google OAuth client secret |
| `GITHUB_CLIENT_ID` | No | GitHub OAuth client ID |
| `GITHUB_CLIENT_SECRET` | No | GitHub OAuth client secret |
| `SLACK_CLIENT_ID` | No | Slack OAuth client ID |
| `SLACK_CLIENT_SECRET` | No | Slack OAuth client secret |
| ... | No | Same pattern for NOTION, SALESFORCE, LINEAR, HUBSPOT |
| `LINK_ENABLED` | No | `true` to enable Cred Link. Requires `VAULT_STORAGE=sqlite`; startup fails otherwise |
| `LINK_STORE_PATH` | No | Link SQLite file (default: `link.sqlite` next to `VAULT_PATH`) |
| `LINK_BASE_URL` | No | Public origin of the Link pages and provider callback, no path (default: `REDIRECT_BASE_URI`) |
| `LINK_HANDLE_TTL_SECONDS` | No | Lifetime of Link brokered handles (default `300`, capped at `900`) |

`ADMIN_TOKEN` and `AGENT_TOKEN` are required when you use `loadConfig()` from environment variables. For embedded/programmatic agent auth, you can instead provide a custom `agentRequestVerifier` function in `createServer(config)` and omit the static agent token entirely. Admin routes still require `adminToken`.

## Docker Deployment (Production)

```bash
cd packages/server
cp .env.example .env
# Edit .env with your credentials

# Build and run
docker compose up -d

# Verify
curl http://localhost:3456/health
```

The vault is stored in a named Docker volume (`cred-data`) — survives container restarts and rebuilds.

### HTTPS with Caddy

For production with automatic TLS:

1. Point your domain's DNS to the server
2. Edit `Caddyfile` — replace `cred.yourdomain.com` with your domain
3. Uncomment the `caddy` service in `docker-compose.yml`
4. Run `docker compose up -d`

Caddy auto-provisions Let's Encrypt certificates. Agents connect via `https://cred.yourdomain.com`.

**SSE endpoint (`GET /api/v1/audit/stream`):** this is a long-lived HTTP connection, not a request/response call. Caddy's defaults work here, but if you front this service with a different reverse proxy (ALB, nginx, k8s ingress, etc.), verify its idle/read timeouts are long enough to keep the connection open and that it doesn't buffer the response — an aggressively-timed-out or buffered proxy will silently kill or delay the stream.

### Updating

```bash
cd packages/server
git pull
docker compose build
docker compose up -d
```

Vault data is in the named volume and survives rebuilds.

## Two-Machine Setup (Production)

For true credential isolation, run the server on a separate host from your agents:

### 1. Server (Machine A)

```bash
# On your server (VPS, on-prem, etc.)
git clone https://github.com/cred-ninja/sdk.git
cd sdk/packages/server
cp .env.example .env
# Edit .env with your credentials

# Install Caddy for automatic HTTPS
sudo apt install caddy

# Configure Caddy (create /etc/caddy/Caddyfile)
echo 'cred.yourdomain.com {
    reverse_proxy localhost:3456
}' | sudo tee /etc/caddy/Caddyfile
sudo systemctl restart caddy

# Start the server
npm install && npm start
```

### 2. Agent (Machine B)

```typescript
import { Cred, importAgentIdentity } from '@credninja/sdk';

const cred = new Cred({
  agentToken: process.env.CRED_AGENT_TOKEN!,
  baseUrl: 'https://cred.yourdomain.com',
});

// The Delegation Token is bound to this agent key, which an operator has granted a
// Permission (step 3). Keep it stable: a new key holds no Permission.
const agentIdentity = await importAgentIdentity({
  did: process.env.CRED_AGENT_DID!,
  privateKeyHex: process.env.CRED_AGENT_PRIVATE_KEY_HEX!,
});

const google = await cred.delegateHandle({
  service: 'google',
  userId: 'user_123',
  appClientId: 'local',
  scopes: ['calendar.readonly'],
  agentIdentity,
});

const events = await cred.use({
  token: google.token,
  agentIdentity,
  url: 'https://www.googleapis.com/calendar/v3/calendars/primary/events',
  method: 'GET',
});
```

Or with curl. The `DPoP` header is a fresh proof JWS signed by the agent's key (the SDK builds it for
you); the `/use` proof must carry `ath` = base64url SHA-256 of the token and `cred_req` over the exact
JSON body:

```bash
curl https://cred.yourdomain.com/api/v1/delegate \
  -H "Authorization: Bearer $CRED_AGENT_TOKEN" \
  -H "DPoP: $DELEGATE_PROOF" \
  -H "Content-Type: application/json" \
  -d '{"service":"google","user_id":"user_123","appClientId":"local","agent_did":"did:key:z6Mk..."}'
# {"access_token":"<token>","token_type":"DPoP","cnf":{"jkt":"..."},...}

curl https://cred.yourdomain.com/api/v1/use \
  -H "Authorization: DPoP $DELEGATION_TOKEN" \
  -H "DPoP: $USE_PROOF" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://www.googleapis.com/calendar/v3/calendars/primary/events","method":"GET"}'
```

### 3. Grant the agent (Machine A)

An agent is issued nothing without a Permission. Generate its identity once on Machine B,
with `generateAgentIdentity()` from `@credninja/sdk`, and keep the key there. Grant its DID
on Machine A, where `ADMIN_TOKEN` stays:

```bash
curl https://cred.yourdomain.com/admin/permissions \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"agentId":"did:key:z6Mk...","connectionId":"google","allowedScopes":["calendar.readonly"]}'
```

## Security

- **Refresh tokens never leave the server.** Brokered Delegation Tokens also keep provider access tokens on the server.
- **Vault encrypted at rest** with AES-256-GCM (PBKDF2-SHA256, 100K iterations).
- **Agent tokens validated** using constant-time comparison (timing-attack resistant).
- **Provider-management routes require admin auth.** Browser login posts `ADMIN_TOKEN`, then sets an HttpOnly same-site session cookie.
- **Brokered upstream calls are bounded.** `/api/v1/use` enforces service URL allowlists, delegated Google scope checks, configured Guard policies, and strips caller-supplied auth, cookie, proxy, forwarding, signature, and hop-by-hop headers before forwarding.
- **Optional ingress Web Bot Auth verification** validates `Signature`, `Signature-Input`, and `Signature-Agent` on incoming agent requests and rejects replayed nonces within the signature validity window.
- **`POST /api/v1/web-bot-auth/keys/:agentId/rotate` and `POST /api/v1/agents/:agentId/revoke-all` always require a verified caller identity**, regardless of `WEB_BOT_AUTH_MODE`. A caller must present either a valid Web Bot Auth signature for the target agent, or (with a custom `agentRequestVerifier`) a `principalId` equal to the target agent's id — the shared static bearer token alone is not sufficient. Static-bearer-only deployments (`WEB_BOT_AUTH_MODE=off`, no custom `agentRequestVerifier`) will receive `403` on these two routes until one of those identity sources is configured. Requirements for each identity source:
  - **Custom `agentRequestVerifier`:** `principalId` must equal the internal id these routes compare against — the registered Web Bot Auth `agent_id` for `rotate`, or the vault `AgentRecord.id` for `revoke-all` — not merely a stable, unforgeable identifier in the verifier's own scheme.
  - **Vault `AgentRecord.fingerprint`** (used by `revoke-all`) must be provisioned as `sha256(hex(publicKey))`, matching the Web Bot Auth key's fingerprint exactly — a different encoding or digest denies every legitimate owner, not only after a key rotation.
  - There is currently no supported tool to update an `AgentRecord`'s `fingerprint` after a key rotation; an owner locked out of `revoke-all` after rotating their key needs the record refreshed via direct storage-layer access, the same way `AgentRecord`s are provisioned today.
- **Shared replay defense is available** with `WEB_BOT_AUTH_NONCE_STORE=sqlite`, allowing multiple Cred instances to reject the same nonce when they share the same nonce database.
- **Remote `Signature-Agent` fetches are origin-gated.** Cred only resolves remote directories from `WEB_BOT_AUTH_ALLOWED_ORIGINS`, requires the canonical well-known directory path, and rejects redirects during fetch.
- **HTTPS required for remote access.** The SDK refuses to send agent tokens over HTTP to non-localhost servers.
- **For production:** Always run behind a TLS reverse proxy (Caddy auto-provisions certificates).

## Web Bot Auth Validation

For local verification, run the server test suite:

```bash
npm test --workspace=packages/server
```

For a live deployed directory smoke check, run:

```bash
RUN_WEB_BOT_AUTH_LIVE_SMOKE=1 \
WEB_BOT_AUTH_LIVE_BASE_URL=https://cred.example.com \
npm test --workspace=packages/server
```

That smoke path fetches the live `/.well-known/http-message-signatures-directory` document and verifies that the response is signed and non-empty.

## Programmatic Usage

```typescript
import { createServer, loadConfig } from '@credninja/server';

const config = loadConfig(); // reads from process.env
const { app, vault } = createServer(config);
await vault.init();
app.listen(3456);
```

### Custom Agent Auth

For integrations that already have their own agent identity system, use a programmatic verifier instead of a shared static bearer token:

```typescript
import { createServer } from '@credninja/server';

const { app, vault } = createServer({
  port: 3456,
  host: '127.0.0.1',
  vaultPassphrase: process.env.VAULT_PASSPHRASE!,
  vaultStorage: 'sqlite',
  vaultPath: './data/vault.sqlite',
  tofuStorage: 'file',
  tofuPath: './data/tofu.json',
  adminToken: process.env.CRED_ADMIN_TOKEN!,
  redirectBaseUri: 'http://localhost:3456',
  providers: [],
  agentRequestVerifier: async (req) => {
    const assertion = req.get('X-Agent-Assertion');
    if (!assertion) {
      return { ok: false, status: 401, error: 'Missing agent assertion' };
    }

    // Verify the assertion using your own runtime's identity system.
    return {
      ok: true,
      principal: {
        type: 'external-runtime',
        principalId: 'agent_123',
        metadata: { runtime: 'external-runtime' },
      },
    };
  },
});

await vault.init();
app.listen(3456);
```

This keeps Cred core generic while letting adapters for external runtimes translate their native auth model into Cred's issuance path.

If your verifier returns a stable `principalId`, Cred can derive a stable per-agent hash for downstream Guard policies and rate limits even when no bearer token is present on the request.

### External identity: WIMSE workloads and Tailscale nodes

Off unless `externalIdentity` is set. An agent can authenticate with an identity Cred verifies but does not issue, instead of the agent token. Cred never issues workload credentials and never creates an agent or a Permission from an identity: each verified subject maps, by exact string, to an agent DID that already exists in the vault. From there the request runs as that DID, so Permissions, Guard, receipts and audit behave as they do for a did:key agent. A did:key DPoP proof is still required wherever the route requires one today; a body `agent_did` naming a different agent is refused (`403 agent_mismatch`).

```typescript
import {
  createServer, createWimseIdentitySource, loadTrustBundle, createReplayCache, startTailscaleListener,
} from '@credninja/server';

const wimse = createWimseIdentitySource({
  trustDomains: { 'prod.example': loadTrustBundle({ path: '/etc/cred/prod.example.bundle.json' }, { keyUse: 'wit-svid' }) },
  replay: createReplayCache(),
  replayMode: 'single-process', // Explicit choice for one process, not replicas.
});
const { app, vault } = createServer({
  /* ...usual config... */
  externalIdentity: {
    sources: [wimse],
    mappings: [{ kind: 'wimse', subject: 'spiffe://prod.example/ns/agents/sa/planner', agentDid: 'did:key:z6Mk...' }],
  },
});
```

**WIMSE.** Implements Workload Identity Token validation from draft-ietf-wimse-workload-creds-03 (§5.1, §5.1.3), the Workload Proof Token from draft-ietf-wimse-wpt-02 (§2) and identifier checks from draft-ietf-wimse-identifier-04 (§4), as far as the tests in `src/__tests__/identity-wimse.test.ts` cover them. Requests carry `Workload-Identity-Token` and `Authorization: WPT <token>`; a WIT without a WPT is refused.
- Trust anchors are configured per trust domain only (a JWKS or a SPIFFE trust bundle, filtered by the key `use` you name, for example `wit-svid`). Keys are never taken from a token. A trust domain not configured is refused.
- The WPT `aud` must equal the broker's configured base URI plus the request path, without the query; it is never derived from `Host`.
- `wth` binds the WPT to the WIT. If a `Txn-Token` header is present, `tth` must match it. Unknown `oth` entries are refused.
- Replay: each WPT `jti` is accepted once; it is held until the WPT expires plus 60 seconds of clock skew (a WPT may expire at most 300 seconds ahead, plus skew). The cache is per process, like the DPoP and actor-token caches. For replicas behind a load balancer, pass `sharedReplay`: a `SharedReplayStore` (`checkAndRecord(key, ttlSeconds)`, returning a Promise) whose check and record are one atomic operation, for example Redis `SET key 1 NX EX <ttlSeconds>`. It is consulted once per request, after the per-process cache accepts a WPT `jti` or signature nonce, with keys scoped to the presenting workload, and given a relative lifetime: the acceptance window plus one more clock skew, so a replica whose clock lags still finds the entry. A value it has already seen, a store error, or no answer within `sharedReplayTimeoutMs` (default 1000 ms) refuses the request. Cred ships no network store, only `createInMemorySharedReplayStore` for tests and single-process use.
- Supported workload keys: ES256 and Ed25519.

`createWimseIdentitySource` requires an explicit deployment choice: provide
`sharedReplay` for replicas, or set `replayMode: 'single-process'` to acknowledge
process-local replay protection. Without either, startup fails. The in-memory
shared-store helper does not provide cross-process protection. Local replay keys
are scoped to the verified trust domain and workload subject, for WPTs and HTTP
request/response signatures alike. Equal random values from different workloads
do not interfere; repeating one for the same workload is refused.

**HTTP message signatures.** Implements draft-ietf-wimse-http-signature-08 (an RFC 9421 profile) as an alternative proof to the WPT, as far as the tests and the #419 test vectors (`conformance/wimse-419`, 28 of 28) cover it. A request carries `Workload-Identity-Token` plus `Signature-Input`/`Signature`. It is accepted wherever WIT + WPT is.
- The WIMSE signature is the one tagged `wimse-workload-to-workload`, chosen by tag and never by label. Two such signatures are refused. `keyid` and `alg` parameters are refused, because the key and algorithm come from the WIT's `cnf.jwk`.
- It must cover `@method`, `@path`, `@query`, `workload-identity-token`, and `content-type`, `content-digest`, `authorization` and `txn-token` whenever they are present. A body needs a `Content-Digest` that matches the bytes received (sha-256 or sha-512), for any content type. A `Content-Encoding` is refused.
- `created`, `expires` (at most 300 s apart by default, `httpSignature.maxSignatureLifetimeSec`), `nonce` (16+ characters by default, `httpSignature.minNonceLength`) and `wimse-aud` are required. `wimse-aud` must equal the broker's base URI plus path or one of `httpSignature.audiences`, by exact string, never derived from `Host`.
- The WIT is validated before the signature. The nonce is recorded only after every check passes, in the same per-process replay cache.
- Request and response signatures are refused at `now == expires` as well as after it; sign fresh requests before that boundary.
- Every failure, including an unmapped workload, is the same `400` `application/problem+json` with type `https://iana.org/assignments/http-problem-types#wimse-signature-invalid`. A request with `wimse-sign-response` gets a signed response when `externalIdentity.responseSigning` holds Cred's own WIT and key (§3.4-3.5): the signature covers `@status`, the WIT, Content-Type, Content-Digest and `@method;req`/`@path;req`/`@query;req`, carries `wimse-req-nonce`, and applies to whatever the route answers, including refusals. Without `responseSigning` the answer is `501` `…#wimse-signed-response-unsupported`. The event stream (`/api/v1/audit/stream`) cannot be signed and gets `400` `…#wimse-signed-response-unavailable`.
- On `POST /api/v1/use`, a WIT + HTTP signature may accompany the Delegation Token and its DPoP proof. The signature must cover `Authorization` (the Delegation Token), and the workload must map to the agent the token was issued to.
- A signature tagged for WIMSE is never treated as Web Bot Auth. A request mixing it with another signature is refused where Web Bot Auth runs. So with `webBotAuthMode: 'require'`, an HTTP-signature workload is always refused, and Cred warns about that combination at startup.
- `verifyWimseRequestSignature`, `verifyWimseResponseSignature` and `signWimseRequest` are exported for clients and tests.

**Transaction Tokens.** Implements Txn-Token validation from draft-ietf-oauth-transaction-tokens-11 (§9, §12.2) on the final hop, as far as the tests cover it. Configure `externalIdentity.txnTokens`, keyed by the WIMSE trust domain of the presenting workload, with the expected `aud`, the Txn-Token Service's keys (selected by `kid`, never `iss`), a `userSubject` rule (a claim and a full-string pattern with one capture group) and a `scopeMap` from Txn-Token scopes to provider scopes per service.
- A Txn-Token must be bound to the request's proof: the WPT `tth`, or covered by the HTTP signature. A Txn-Token with any other authentication is refused (`401 txn_token_unbound`). With `required` (the default), a workload from that trust domain must send one. Without `txnTokens`, the header is ignored.
- Checked: `typ` `txntoken+jwt`, an asymmetric `alg`, the signature, `aud` equal to the configured value, `iat`/`exp` (lifetime at most 3600 s by default), and the presence of `txn`, `sub`, `scope` and `req_wl`.
- Authority only narrows. On `POST /api/v1/use` the grant's scopes are intersected with the scopes the Txn-Token's `scope` maps to, before Guard and the operation classifier. An unmapped scope (`403 txn_scope_unmapped`), another user than the delegation's (`403 txn_user_mismatch`) and a Txn-Token with no user subject (`403 txn_autonomous`) are refused. On `POST /api/v1/delegate`, the user must match `user_id`, every requested scope must be within the mapping, and only a handle is issued. An agent whose trust domain requires Txn-Tokens (from any trust domain it is mapped from) must present its WIT, HTTP signature and Txn-Token on `/use`, cannot obtain a delegation with the agent token or as a raw token (on `/api/v1/delegate` or through CIBA at `/bc-authorize`), and cannot sub-delegate (`403 txn_subdelegation_refused`). `required` binds the routes that obtain or use credentials; revocation and audit reads work without a Txn-Token.
- Every audit event a request writes after its Txn-Token verifies carries `txn`, and every event of a WIMSE-authenticated request carries `workload` (`subject`, `trustDomain`, `proof`). A delegation receipt minted inside a verified transaction carries `txn`.
- `Txn-Token`, `Workload-Identity-Token`, `Signature`, `Signature-Input`, `Content-Digest`, `DPoP` and `Accept-Signature` are never forwarded to a provider, even as `extra_headers`.
- Just before each provider call, Cred re-checks that the agent, if it has a vault record, is still active, and, for delegations other than Cred Link ones, that the Permission still covers the scopes the call was classified under.
- On `POST /api/v1/use`, the verified Txn-Token's lifetime is also re-checked after asynchronous Guard and storage work, immediately before provider dispatch. The exclusive boundary is `exp + clockSkewSec` (default skew 60 seconds), using the same clock as authentication. Expiry returns `403 txn_token_expired` without calling the provider or repeating Guard admission; any request-side cumulative debit is refunded.

**Cred Link transaction policy.** Opt in programmatically with `externalIdentity.linkTxnTokens`. Each entry names a Link client, its Link agent, one exact WIMSE workload subject, and a mapping from verified transaction user IDs to that client's Link user subjects. The workload must also map to a registered agent through `externalIdentity.mappings`. Configure `txnTokens` with a user subject rule for the workload's trust domain.

```ts
linkTxnTokens: [{
  clientId: 'the-link-client-id',
  agentId: 'the-agent-id-on-the-link-permission',
  workloadSubject: 'spiffe://example.com/agent',
  subjects: { 'transaction-user-id': 'link-user-subject' },
}],
```

- On `/api/v1/delegate`, authenticate the configured workload, bind the Txn-Token to its proof, and send the agent's DPoP proof. The server matches the mapped user against the connection's stored subject and issues only a brokered handle. The issued scopes are the intersection of the transaction, Link Permission, current grant, and applicable Guard limits.
- On `/api/v1/use`, present the Delegation Token, its DPoP proof, the workload's HTTP signature, and a bound Txn-Token. The transaction must map to the same Link user. Every exercise is checked against its current transaction and live Link grant and Permission. Operation classification is required for these calls.
- Apply the same policy on every replica. The policy uses the stored Link client and agent on existing handles, so they require a transaction as soon as a replica runs the updated configuration. Revocation works without a Txn-Token. Clients and agents outside the profile retain the existing behavior, including refusal of transaction-bearing Link requests and refusal of issuance to Link agents mapped to a Txn-required trust domain.

**Tailscale.** `startTailscaleListener(app, config)` listens on a unix socket that `tailscale serve` forwards to, and Cred asks the local tailscaled (LocalAPI WhoIs) who the peer is. The identity is the node's `StableID` (`tailscale:node:<StableID>`); `requireTags` limits which tagged nodes are accepted.
- Identity comes only from WhoIs. `Tailscale-User-*` headers are never read, and a request that did not arrive on the listener socket never gets a Tailscale identity.
- At startup the listener socket and its directory must be owned by Cred's user or the tailscaled user, not be symlinks, and not be writable by other users (group-writable only for a configured `allowedGid`); tailscaled's socket and directory must be owned by `localApiOwnerUid` (root by default). If any check fails the source is disabled and every request on that listener is refused.
- Expired, shared-in and WireGuard-only nodes, nodes outside the configured tailnet and Funnel requests are refused.
- A node is not an agent: every Tailscale-authenticated request must also carry a DPoP proof by the mapped agent's did:key, so two agents on one node are told apart by their keys.
- `POST /api/v1/use` with a Delegation Token is authenticated by the token and its DPoP proof on any listener, as today; the Tailscale source is not consulted there.
- Limits: Linux only (the macOS LocalAPI is not supported). The checks run at startup only. The root of trust is the tailnet's control plane and the admins who assign tags. The tests use a fake LocalAPI; no run on a live tailnet is recorded.

Credential refusals return one response per source (`401 invalid_workload_identity` with `WWW-Authenticate: WPT`, the HTTP-signature `400` problem above, or `401 invalid_tailnet_identity`) and never say which credential check failed (the separate `403 agent_mismatch` is about the request body, not the credential); the reason goes to the server log and a `deny` audit event. A request carrying a source's credential that fails is refused; it never falls back to the agent token.

In the SDK, set `authenticateRequest` instead of `agentToken` to send these headers on every request.

## GitHub issue page gateway

The optional single-host gateway enables `github.issues.list` through `POST /exercise` on SQLite deployments. Issue a Delegation Token with the named operation and an explicit `repo:owner/name` resource in `authorization_details`. The gateway checks the GitHub repository reach recorded at the original authorization. Reissue a root delegation and its children if that reach was never recorded. Obtain fresh approval for a listing if the original approval did not cover the current credential's reach. The ordinary `github.issues.get` operation remains available. While dispatch is enabled, use the typed route for repository issue listings with ordinary GitHub delegations. Authorized Link issue listings continue through `/api/v1/use`.

Set `CRED_GITHUB_ISSUE_GATEWAY_MODE=dispatch`, an absolute local SQLite `CRED_GITHUB_ISSUE_GATEWAY_PATH`, a deployment identifier in `CRED_GITHUB_ISSUE_GATEWAY_EPOCH`, and a positive `CRED_GITHUB_ISSUE_GATEWAY_MAX_CALLS` per subject. Use `CRED_GITHUB_ISSUE_GATEWAY_INITIALIZE=true` once to create a new journal. Reopen that same journal with the same deployment identifier and call limit on restart. Keep its database and WAL together. A claim consumes capacity, including when the outcome is unresolved. The limit applies across agents and token reissuance for the subject. Existing delegation-wide cumulative constraints require their existing accounting path, so the typed gateway refuses them.

Send a fresh DPoP proof for each request. The proof binds the body, including the caller-selected admission ID. Pass a positive integer `page` and `per_page` between 1 and 100. Use a new ID for each page, typically a UUID. The SDK methods are `listGitHubIssues` in TypeScript and `list_github_issues` in Python. The first completed response can include issue numbers and states. A retry with the original ID and page returns the recorded state and any recorded provider status. Pass `lookup: true` to query only. An `unresolved` state means a send may have occurred and the gateway will not resend that admission. The record remains available while the original delegation still authorizes disclosure.

To roll back dispatch and retain authorized outcome lookup, use `CRED_GITHUB_ISSUE_GATEWAY_MODE=observe` with the existing journal. Issue-list requests through `/api/v1/use` then follow the ordinary broker path. `off` disables the gateway and leaves the journal on disk.

## Managed Agents gateway configuration

These `ServerConfig` options are programmatic opt-ins for `createServer`.

- `notionBotGateway` enables the SQLite admission gateway for the typed `notion.bot.get` operation. Configure its mode, journal path, deployment epoch, and per-subject call limit. In dispatch mode, use `Cred.getNotionBot()` with a DPoP-bound Delegation Token for the enrolled operation. The gateway injects the Notion credential and returns the bot ID with the admission receipt.
- `managedAgentsCloud` requires subject-scoped Permissions and a dispatching Notion gateway. Configure the canonical HTTPS proxy origin and a dedicated signing key of at least 32 bytes, shared by the gateway replicas. The launcher uses `server.managedAgentsCloud` to create an inert one-second bearer and later rotate to a session-bound bearer for `POST /exercise/managed-agents-cloud`. The proxy refuses the inert bearer before dispatch and audits it as pre-session. The rotated bearer lasts at most 120 seconds, bounded by live backing authority. Each exercise checks current authority and the exact `Cred-Managed-Session-Id` for newly launched bindings. Legacy bindings check the header when supplied. Ingress refusal audits record fixed reasons without request data or token claims. Each process writes the first refusal for each reason in a one-minute window and counts repeats in one summary.
- `onCommittedRevocation` registers an asynchronous observer for supported committed revocation events. Use the workspace's `createAnthropicRevocationAdapter` to archive matching vault credentials and run reconciliation at startup and periodically.

The [Managed Agents workspace](../managed-agents/README.md) describes the deployment requirements and the [fixture example](../../examples/managed-agents-hybrid/README.md) shows all three flows.

## License

Apache License 2.0
