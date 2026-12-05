# @credninja/oauth

**Standalone OAuth2 middleware toolkit for Node.js.** Zero runtime dependencies. TypeScript-first. Works standalone with zero cloud dependency.

Seven battle-tested provider adapters: Google, GitHub, Slack, Notion, Salesforce, Linear, HubSpot. Each with provider-specific quirks handled correctly out of the box.

---

## Installation

```bash
npm install @credninja/oauth
```

**Requirements:** Node.js ≥ 22 (uses built-in `fetch` and `crypto`).

---

## 5-Minute Quickstart

```typescript
import { OAuthClient, GoogleAdapter } from '@credninja/oauth';

const google = new OAuthClient({
  adapter: new GoogleAdapter(),
  clientId: process.env.GOOGLE_CLIENT_ID!,
  clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
  redirectUri: 'http://localhost:3000/callback',
});

// Step 1: Generate auth URL (PKCE + CSRF state auto-generated)
const { url, state, codeVerifier } = await google.getAuthorizationUrl({
  scopes: ['calendar.readonly', 'gmail.readonly'],
});

// Store `state` and `codeVerifier` in session, then redirect user to `url`

// Step 2: Handle callback
const tokens = await google.exchangeCode({
  code: req.query.code as string,
  codeVerifier,            // required for PKCE
});

// Step 3: Refresh when expired
const refreshed = await google.refreshToken(tokens.refresh_token!);

// Step 4: Revoke
await google.revokeToken(tokens.access_token);
```

---

## Provider Reference

### Cross-App Access (XAA)

`XaaClient` is an opt-in server-side client that exchanges an existing OIDC session's ID token for an ID-JAG at a configured IdP, then redeems that grant for a Bearer access token at a separate Resource Authorization Server. It uses the scope-based OIDC profile of the [ID-JAG Internet-Draft -06](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06), [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) and [RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html).

Use two confidential client registrations with separate IDs and secrets. The IdP registration must be authorized for the exact resource and mapped to the Resource Authorization Server's client registration. Both must support `client_secret_post`. See the [XAA.dev registration guide](https://xaa.dev/docs/client-registration/) for the sandbox pair below.

| Setting | Identity provider | Resource Authorization Server |
| --- | --- | --- |
| Issuer | `https://idp.xaa.dev` | `https://auth.resource.xaa.dev` |
| Metadata | `https://idp.xaa.dev/.well-known/openid-configuration` | `https://auth.resource.xaa.dev/.well-known/oauth-authorization-server` |
| Token endpoint | `https://idp.xaa.dev/token` | `https://auth.resource.xaa.dev/token` |
| IdP signing keys | `https://idp.xaa.dev/jwks` | |

Keep peer URLs, secrets, the registered resource identifier and its allowed scopes in trusted application configuration. The resource identifier is the protected API's registered URL. Preserve its exact spelling, including any trailing slash.

```typescript
import { XaaClient } from '@credninja/oauth';
import type { XaaRegistration, XaaSubjectAssertion } from '@credninja/oauth';

// The application supplies its existing authenticated session context and SSO store.
function createXaaClient<Session>(
  idp: XaaRegistration & { jwksUri: string },
  resourceAuthorizationServer: XaaRegistration,
  resource: string,
  allowedScopes: readonly string[],
  loadSessionAssertion: (session: Session, signal: AbortSignal) => Promise<XaaSubjectAssertion>,
) {
  return new XaaClient({
    idp, resourceAuthorizationServer, resource, allowedScopes,
    getSubjectAssertion: loadSessionAssertion,
  });
}

// In your trusted server-side handler:
// const token = await client.acquire(authenticatedSession, ['todos.read']);
// Use token.scope as the effective scope and token.expires_in as the lifetime in seconds.
// Pass token.access_token directly to your existing credential handling.
```

The session source must read the ID token and expected issuer and subject from the application's authenticated SSO session. Bind them during the OIDC login, including validation of session state and nonce when used. Derive the expected subject from that session binding and honor the callback's abort signal. The adapter verifies RS256 signatures with keys from the pinned IdP JWKS and checks the ID token's audience, issuer, subject and validity before exchange. The ID-JAG must name the configured resource, downstream client and issuer, and carry the same IdP subject. This profile supports the same subject across both legs, signed grants of up to ten minutes and explicitly reported Bearer token scopes and lifetime. It refuses alternate subject mappings, tenant-scoped claims, rich authorization details and grants that require sender binding. See the [XAA.dev token exchange guide](https://xaa.dev/docs/step2/) and [JWT Bearer grant guide](https://xaa.dev/docs/step3/).

The adapter verifies both metadata documents before posting either credential, refuses redirects, and gives each acquisition a ten-second budget. It returns the access token, Bearer type, lifetime reported by the peer and effective scopes. Use the token for the configured resource and keep it out of application logs and responses to untrusted callers. Each acquisition requests and redeems a fresh ID-JAG once. The IdP may require a new SSO assertion for a later acquisition.

On `XaaClientError`, diagnostics can use `stage`, `code`, `status` and `oauthError`. If the IdP reports `insufficient_user_authentication`, complete step-up through the application SSO flow and acquire with the updated authenticated session. If either server reports `access_denied`, resolve access with that server's operator.

### Google

```typescript
import { OAuthClient, GoogleAdapter } from '@credninja/oauth';

const client = new OAuthClient({
  adapter: new GoogleAdapter(),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});

// Short scope names are auto-prefixed
const { url } = await client.getAuthorizationUrl({
  scopes: ['calendar.readonly', 'drive', 'gmail.readonly'],
  // Becomes: https://www.googleapis.com/auth/calendar.readonly, etc.
});
```

**Quirks handled:**
- `access_type=offline` and `prompt=consent` added automatically (required for refresh tokens)
- Short scope names prefixed with `https://www.googleapis.com/auth/`
- Full PKCE support (S256)

---

### GitHub

```typescript
import { OAuthClient, GitHubAdapter } from '@credninja/oauth';

const client = new OAuthClient({
  adapter: new GitHubAdapter(),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});

const { url } = await client.getAuthorizationUrl({
  scopes: ['repo', 'read:user'],
});
```

**Quirks handled:**
- `Accept: application/json` header sent automatically (GitHub returns plain text by default)
- Scopes are comma-separated
- Token revocation via `DELETE /applications/{clientId}/token` with Basic auth
- 404 on revoke treated as success (already revoked)
- No PKCE (GitHub doesn't support it)

---

### Slack

```typescript
import { OAuthClient, SlackAdapter } from '@credninja/oauth';

const client = new OAuthClient({
  adapter: new SlackAdapter(),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});

const { url } = await client.getAuthorizationUrl({
  scopes: ['channels:read', 'chat:write'],
});
```

**Quirks handled:**
- Scopes are comma-separated
- `authed_user.access_token` extracted from nested response (user tokens)
- Tokens don't expire → `refreshToken()` throws `Error('Slack tokens do not expire')`
- Revocation uses `Bearer {token}` auth (not client credentials)
- `token_revoked` error treated as success on revoke

---

### Notion

```typescript
import { OAuthClient, NotionAdapter } from '@credninja/oauth';

const client = new OAuthClient({
  adapter: new NotionAdapter(),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});
```

**Quirks handled:**
- Token exchange and refresh send Basic authentication and the Notion-Version header with a JSON grant request.
- Keep the refresh token when the exchange supplies one. `refreshToken()` returns the replacement access token and any rotated refresh token. Save the replacement pair for subsequent requests.
- Access-token expiry stays unknown when Notion omits it.
- The adapter treats `revokeToken()` as a no-op for Notion.
- No PKCE support

---

### Salesforce

```typescript
import { OAuthClient, SalesforceAdapter, SALESFORCE_SANDBOX } from '@credninja/oauth';

// Production (default)
const client = new OAuthClient({
  adapter: new SalesforceAdapter(),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});

// Sandbox
const sandboxClient = new OAuthClient({
  adapter: new SalesforceAdapter(SALESFORCE_SANDBOX),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});

const tokens = await client.exchangeCode({ code: '...' });
// tokens.instance_url → 'https://na1.salesforce.com' (use for API calls)
```

**Quirks handled:**
- `instance_url` returned in token response (required for Salesforce API calls)
- Full PKCE support (S256)
- Sandbox config available via `SALESFORCE_SANDBOX`

### Linear

```typescript
import { OAuthClient, LinearAdapter } from '@credninja/oauth';

// Default: user actor
const client = new OAuthClient({
  adapter: new LinearAdapter(),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});

// Agent/service account mode
const agentClient = new OAuthClient({
  adapter: new LinearAdapter('app'),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});

const { url } = await client.getAuthorizationUrl({
  scopes: ['read', 'write', 'issues:create'],
});
```

**Quirks handled:**
- Scopes are comma-separated
- Full PKCE support (S256)
- Refresh tokens supported (access tokens expire in 24 hours)
- `actor=app` param added for agent/service account flows

---

### HubSpot

```typescript
import { OAuthClient, HubSpotAdapter } from '@credninja/oauth';

// Standard (any portal)
const client = new OAuthClient({
  adapter: new HubSpotAdapter(),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});

// Scoped to a specific HubSpot portal/account
const portalClient = new OAuthClient({
  adapter: new HubSpotAdapter('12345678'),
  clientId: '...',
  clientSecret: '...',
  redirectUri: '...',
});

const { url } = await client.getAuthorizationUrl({
  scopes: ['crm.objects.contacts.read', 'crm.objects.contacts.write'],
  optionalScope: ['automation', 'content'], // HubSpot-specific: nice-to-have scopes
});

const tokens = await client.exchangeCode({ code: '...' });
// tokens.expires_in: 1800 (30 minutes)

// Refresh before expiry
const refreshed = await client.refreshToken(tokens.refresh_token!);
```

**Quirks handled:**
- Scopes are space-separated
- No PKCE support
- Refresh tokens supported (access tokens expire in 30 minutes)
- Account-specific auth URLs via optional `accountId` constructor param
- `optional_scope` parameter for nice-to-have permissions
- Revocation via `DELETE /oauth/v1/refresh-tokens/:token` (not POST)

---

## PKCE

PKCE (Proof Key for Code Exchange, RFC 7636) is generated automatically for adapters that support it (Google, Salesforce, Linear). You can also use the helpers directly:

```typescript
import { generatePKCE, generateVerifier, computeChallenge } from '@credninja/oauth';

const { verifier, challenge } = generatePKCE();
// verifier: 64-char URL-safe random string
// challenge: base64url(sha256(verifier)), no padding

// Or separately:
const verifier2 = generateVerifier(96);           // 43–128 chars
const challenge2 = computeChallenge(verifier2);   // S256 method
```

The challenge method is always `S256`. Plain challenge (`code_challenge_method=plain`) is not supported.

---

## Express Middleware

Optional import. Keeps your bundle lean if you don't need it:

```typescript
import express from 'express';
import session from 'express-session';
import { credOAuth } from '@credninja/oauth/express';
import { GoogleAdapter, GitHubAdapter } from '@credninja/oauth';

const app = express();
app.use(session({ secret: 'keyboard cat', resave: false, saveUninitialized: false }));

app.use('/auth', credOAuth({
  google: {
    adapter: new GoogleAdapter(),
    clientId: process.env.GOOGLE_CLIENT_ID!,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET!,
    scopes: ['calendar.readonly'],
  },
  github: {
    adapter: new GitHubAdapter(),
    clientId: process.env.GITHUB_CLIENT_ID!,
    clientSecret: process.env.GITHUB_CLIENT_SECRET!,
    scopes: ['repo'],
  },
}, {
  redirectUri: 'http://localhost:3000/auth/callback',
  onSuccess: (req, res, { provider, tokens }) => {
    req.session.tokens = tokens;
    res.redirect('/dashboard');
  },
  onError: (req, res, error) => {
    res.status(400).json({ error: error.message });
  },
}));

// Routes created automatically:
// GET /auth/google          → redirects to Google consent screen
// GET /auth/google/callback → exchanges code, calls onSuccess
// GET /auth/github          → redirects to GitHub auth
// GET /auth/github/callback → exchanges code, calls onSuccess
```

State parameter is validated on callback (CSRF protection). PKCE verifier is stored in session and sent automatically.

---

## Custom Adapters

Extend `BaseServiceAdapter` for any OAuth 2.0 provider:

```typescript
import { BaseServiceAdapter } from '@credninja/oauth';

export class MyProviderAdapter extends BaseServiceAdapter {
  readonly slug = 'my-provider';
  readonly authorizationUrl = 'https://provider.example.com/oauth/authorize';
  readonly tokenUrl = 'https://provider.example.com/oauth/token';
  readonly revocationUrl = 'https://provider.example.com/oauth/revoke';
  readonly supportsPkce = true;
  readonly supportsRefresh = true;
}
```

---

## Zero Dependencies

`@credninja/oauth` has **zero runtime dependencies**. It uses:
- `fetch`: built into Node 18+ (no axios, no node-fetch)
- `crypto`: built into Node.js (no jsonwebtoken, no bcrypt)
- `URLSearchParams`: built into Node.js

---

## Pairing With Cred Server

`@credninja/oauth` is the low-level OAuth toolkit in this repo. When you want a separate credential broker with browser-based connection management and delegated token issuance, pair it with the self-hosted [`@credninja/server`](../server).

---

## License

Apache License 2.0 © CredNinja
