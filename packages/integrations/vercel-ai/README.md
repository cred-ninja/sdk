# @credninja/ai

Vercel AI SDK integration for Cred. OAuth2 credential delegation for AI agents.

## Install

```bash
npm install @credninja/ai @credninja/sdk ai zod
```

## Quick Start

Install the OpenAI provider for this example with `npm install @ai-sdk/openai`.
Set `CRED_AGENT_DID` and `CRED_AGENT_PRIVATE_KEY_HEX` to an existing Ed25519
agent identity. The DID needs a Permission for the requested service on your
Cred server. Keep the private key in your application environment and configure
`CRED_AGENT_TOKEN`, `CRED_BASE_URL` and `OPENAI_API_KEY` there too.

```typescript
import { credDelegateTool, credUseTool } from '@credninja/ai';
import { importAgentIdentity } from '@credninja/sdk';
import { generateText } from 'ai';
import { openai } from '@ai-sdk/openai';

const agentIdentity = importAgentIdentity({
  did: process.env.CRED_AGENT_DID!,
  privateKeyHex: process.env.CRED_AGENT_PRIVATE_KEY_HEX!,
});
const connection = {
  agentToken: process.env.CRED_AGENT_TOKEN!,
  baseUrl: process.env.CRED_BASE_URL!,
  agentIdentity,
};
const tool = credDelegateTool({
  ...connection,
  userId: 'user_123',
  appClientId: 'my_app_client_id',
});

const result = await generateText({
  model: openai('gpt-4o'),
  tools: {
    cred_delegate: tool,
    cred_use: credUseTool(connection),
  },
  stopWhen: ({ steps }) => steps.length >= 3,
  prompt: 'Get my Google Calendar events for today',
});
```

## Tool Schema

The `cred_delegate` tool accepts:

| Parameter | Type | Description |
|-----------|------|-------------|
| `service` | `string` | Service slug (e.g. `google`, `github`) |
| `scopes` | `string[]` | OAuth scopes to request |

`userId` and `appClientId` are pre-configured at factory time, not agent-controlled.

Handle mode is the default. It returns `delegationId`, `tokenType`, `expiresIn`, `service`, `scopes` and `userId`. The server binds the Delegation Token to the agent's did:key. Pass the same `agentIdentity` to `credDelegateTool()` and `credUseTool()` so both calls can prove possession of the key. The tools keep the token in process and the model passes `delegationId` to `cred_use`.

Set `tokenFormat: "raw"` explicitly to return a provider `accessToken` to the caller. This tool mode does not require `agentIdentity`.

### `cred_use`

The `cred_use` tool accepts:

| Parameter | Type | Description |
|-----------|------|-------------|
| `delegationId` | `string` | Delegation id returned by `cred_delegate`; the tool looks up the matching Delegation Token and signs the DPoP proof with `agentIdentity` |
| `url` | `string` | Full HTTPS API URL |
| `method` | `GET`, `POST`, `PUT`, `PATCH`, or `DELETE` | HTTP method |
| `body` | `object` | Optional JSON body |
| `extraHeaders` | `object` | Optional service-specific headers |

The Cred server enforces service URL allowlists, delegated scopes, and configured Guard policies before forwarding brokered requests.

## Handling Consent

When the user hasn't connected the service, the tool throws a `ConsentRequiredError`.
The error's `consentUrl` property contains the URL to redirect the user.

```typescript
import { ConsentRequiredError } from '@credninja/sdk';

try {
  const result = await tool.execute?.(
    { service: 'google', scopes: ['calendar.readonly'] },
    { toolCallId: 'manual-delegate', messages: [] },
  );
} catch (e) {
  if (e instanceof ConsentRequiredError) {
    console.log(`Redirect user to: ${e.consentUrl}`);
  }
}
```

## Brokered Server Mode

Point `baseUrl` at your self-hosted `@credninja/server` deployment and set `tokenFormat: "handle"` and an `agentIdentity` when you want brokered, key-bound delegation instead of provider access tokens.
