# cred-auth

Python SDK for Cred. OAuth2 credential delegation for AI agents. Supports both legacy short-lived access tokens and brokered Delegation Tokens (DPoP-bound).

## Install

```bash
pip install cred-auth
```

## Quick Start

```python
import os
from cred import Cred, ConsentRequiredError

cred = Cred(
    agent_token=os.environ["CRED_AGENT_TOKEN"],
    base_url=os.environ["CRED_BASE_URL"],
)

try:
    result = cred.delegate(
        service="google",
        user_id="user_123",
        app_client_id="my_app_client_id",
        scopes=["calendar.readonly"],
    )
    print(result.access_token)
except ConsentRequiredError as e:
    # Redirect user to e.consent_url to complete OAuth consent
    print(f"Redirect user to: {e.consent_url}")
```

For brokered server-side use, the server issues a Delegation Token (a JWT) bound to the agent's own did:key. `delegate_handle()` requires an `agent_identity`; every `use()` carries a DPoP proof (RFC 9449) signed by the agent, so a token copied out of a log is useless without the agent's private key. `delegation_id` (the token's `jti`) is only for revocation and logging; use `result.token` to call `use()`.

```python
from cred import AgentIdentity, generate_agent_identity

identity = generate_agent_identity()  # persist with identity.export(); reload with AgentIdentity.from_export()

handle = cred.delegate_handle(
    service="google",
    user_id="user_123",
    app_client_id="my_app_client_id",
    scopes=["calendar.readonly"],
    agent_identity=identity,
)

events = cred.use(
    handle.token,
    url="https://www.googleapis.com/calendar/v3/calendars/primary/events",
    agent_identity=identity,
)
```

## API

### Verify a delegation receipt

```python
from cred import verify_delegation_receipt

valid = verify_delegation_receipt(
    handle.receipt,
    expected_did=identity.did,
    accepted_algs=["EdDSA"],
)
```

`accepted_algs` sets the local signature algorithm allowlist for this receipt
verification. It defaults to `("EdDSA",)`, which verifies the existing `EdDSA`
wire label with an Ed25519 key. The reader returns `False` for any other
allowlist, including an empty list.

### Integration support (since 2.2.0)

`cred.integration_support` is a supported public module for independently
installed adapter wheels. Its exported names and signatures follow the SDK's
major-version compatibility contract; adapters must require `cred-auth>=2.2.0`.
The 2.2.0 SDK wheel contains these helpers; an older SDK does not. Build/install
the matching SDK wheel when testing an unreleased adapter, rather than assuming
the registry already provides it.

Exports: `resolve_client`, `identity_kwargs`, `agent_did`, `expiry_epoch`, and
`DelegationTokenStore`. There are no framework dependencies or global token
stores in this module. `resolve_client` preserves a caller-built synchronous
client, including request-signing callbacks, and refuses conflicting token/URL
configuration. It does not transfer ownership or close the client.

Each integration creates its own `DelegationTokenStore`. `remember` records a
handle's token, expiry, server URL, agent DID and optional user ID. `lookup`
returns only a live matching token and otherwise raises `ValueError`; expiry is
exclusive. URLs ignore trailing slashes. A lookup with `user_id=None` retains
the single-user compatibility path, skipping the user check; multi-user callers
must supply the user. Tokens remain in process memory, not model-facing output.
Framework registration, tool schemas and exception translation remain adapter
responsibilities. The module is not a persistent cache or a cross-worker store.

### `Cred(agent_token, base_url)`

### `Cred(base_url=..., sign_request=create_wimse_http_signer(wit, private_key, alg, audience=None, txn_token=None, lifetime_sec=60))`

Authenticates as a WIMSE workload instead of with an agent token: every request carries the WIT and an HTTP Message Signature (draft-ietf-wimse-http-signature-08) over the request as sent, covering `Authorization`, `Content-Type`, `Content-Digest`, `Txn-Token` and the WIT. `wit` and `txn_token` may be callables, read per request. `private_key` is a `cryptography` P-256 key for `ES256` or an Ed25519 key for `EdDSA`. Pass `agent_token` or `sign_request`, not both. `AsyncCred` takes the same option.

### `delegate(service, user_id, app_client_id, scopes=None) → DelegationResult`

Get a delegated access token for a service on behalf of a user.

Raises `ConsentRequiredError` (with `.consent_url`) if the user hasn't connected the service.

### `delegate_handle(service, user_id, app_client_id, scopes=None, agent_did=None, agent_identity=None) → DelegationHandleResult`

Get a brokered Delegation Token for a service. The provider access token stays on the Cred server. The result has `token`, `jkt` (key thumbprint), `token_type` (`"DPoP"`), `delegation_id`, `receipt`, `expires_in`, `expires_at`, `service`, `user_id` and `scopes`.

`agent_identity` is required (`CredError` with code `invalid_config` otherwise, before any HTTP call). The token is issued to that identity's did:key (`agent_did` is set from it; passing a different `agent_did` raises `CredError`) and the request carries a `DPoP` proof of the key.

### `use(token, url, method="GET", body=None, extra_headers=None, *, agent_identity) → BrokeredUseResult`

Broker an upstream API request through the Cred server with a Delegation Token (`DelegationHandleResult.token`), sent as `Authorization: DPoP <token>`. The server enforces service URL allowlists, delegated scopes, and any configured Guard policies before forwarding.

`token` and the same `agent_identity` the token was issued to are required (`invalid_config` otherwise). The `DPoP` proof commits to the token (`ath`, SHA-256 of the token) and to this exact request (`cred_req`: URL, method, body and extra headers).

Both `Cred.use()` and `AsyncCred.use()` answer a 401 DPoP nonce challenge
once, with the same token and body and a fresh proof. [Server configuration](../server/README.md#resource-server-dpop-nonce)

### `create_dpop_proof(identity, htm, htu, handle=None, request_body=None, *, nonce=None) → str`

Build a DPoP proof (compact JWS, `typ: dpop+jwt`, EdDSA) for one request, signed with the agent's Ed25519 key. `htu` is the request URL without query or fragment; `handle` (the token string for `/api/v1/use`) adds `ath`, its base64url SHA-256. `request_body` adds `cred_req`, the base64url SHA-256 of the RFC 8785 (JCS) serialization of the whole JSON body sent, so the proof authorizes that one request; `use()` sets it for you. `canonical_json(value)` exposes the JCS serializer. The client methods above call this for you; make a new proof per request, since the server rejects a replayed `jti` or a proof older than two minutes.

Supply `nonce` when signing a proof for a retry to the endpoint that issued
the `DPoP-Nonce` challenge.

### `get_user_connections(user_id, app_client_id=None) → list[Connection]`

List all active service connections for a user.

### `get_consent_url(service, user_id, app_client_id, scopes, redirect_uri) → str`

Build a consent URL. Pure URL construction, no HTTP call.

### `revoke(service, user_id, app_client_id=None) → None`

Revoke a user's connection to a service.

## Context Manager

```python
with Cred(agent_token=token, base_url=base_url) as cred:
    result = cred.delegate(service="github", user_id="u1", app_client_id="app1")
```

## Self-Hosted Server Mode

Point `base_url` at your own `@credninja/server` deployment when you want a separate credential broker instead of local-only usage.
