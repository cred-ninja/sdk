# Cred and Claude Managed Agents

`@credninja/managed-agents` is a private workspace for syncing short-lived MCP OAuth credentials or Cred proxy bearers into an existing Claude Managed Agents vault. It uses the Claude Managed Agents `managed-agents-2026-04-01` beta through the pinned Anthropic TypeScript SDK 1.17.0.

See the [runnable hybrid example](../../examples/managed-agents-hybrid/README.md) for the three local HTTP flows and the [deployment assumptions](../../examples/managed-agents-hybrid/README.md#live-deployment-assumptions).

## Configure Cred

Supply a Cred-controlled issuer for each target and pass the deployment's Guard to `syncToAnthropicVault`. The target names a provider, its exact canonical HTTPS MCP server URL, its approved concrete scopes, and a maximum lifetime of up to 300 seconds.

The issuer must use a provider-specific mechanism that restricts token exercise to the verified subject, resource, scopes and expiry. Its `mint` result reports the authority the upstream actually enforces. A stored provider access token or using a locally computed expiry for a broader upstream token cannot satisfy this contract. Keep refresh credentials in the issuer. The Anthropic request carries the issued access token and its actual upstream expiry in an `mcp_oauth` credential.

Use a live subject-specific SQLite Permission and provide the exact agent, subject, provider and scopes from trusted Cred application state. Delegation-backed syncs also require the delegation ID, complete Permission lineage and ordinary scope-only grants. Approval or Permission rate-limit requirements, resource-constrained delegation claims, and Guard policies that need unsupported context are refused. Supported Guard policies are scope filters, maximum TTLs, time windows and URL allowlists, evaluated before issuance and before upload.

## Sync, archive and attach to a session

Create a `CredentialBindingStore` in the deployment's durable storage. Serialize sync and archive for each workspace, vault and URL across replicas. A binding write must commit before returning from `save`, including when the operation subsequently throws. A time-limited lock that can be lost while its former holder keeps sending HTTP requests fails this contract.

Pass the same store and Anthropic workspace to the sync functions and to `createAnthropicRevocationAdapter`. Provide a `resolvePolicy` function that resolves the current Guard and lifetime cap for the binding's workspace, vault and target from deployment configuration. Set the resulting `onCommittedRevocation` handler on the local `CredVault` or on the server's `ServerConfig`. Both entry points start reconciliation after a committed Permission change, connection disconnect, or supported revocation. The remote attempt runs independently of the Cred response. Archive outcomes are audited against the binding, and a failed attempt stays eligible for retry. The adapter uses the original remote credential ID once known. A correlation marker allows recovery if Anthropic accepted a create before Cred received its response.

Run `reconcileAnthropicVaultRevocations` on startup and periodically. It recovers failed archives and revocations committed before a process stopped. It also archives credentials whose uploaded lifetime exceeds a current Permission or Guard ceiling. Each successful upload records the time its authority was checked and its upstream expiry. Unresolved writes retain those bounds until the remote state is resolved. Use `onArchiveFailure` to observe retryable failures. The verified upstream expiry bounds the lifetime of any token that was already copied before archive. The Anthropic workspace is a trust boundary because workspace API keys can attach its vaults to sessions.

Use `createSessionWithCred` with the required syncs, a Managed Agents agent and an environment ID. It runs the required syncs before creating the session and merges the synced vaults with any vault IDs supplied by the deployment. Use `syncToAnthropicVault` directly from a separate scheduler when existing sessions need renewed credentials.

## Cloud sessions through the Cred proxy

Enable `ServerConfig.managedAgentsCloud` with the proxy's canonical HTTPS origin and a dedicated random signing key of at least 32 bytes, shared by its replicas. This requires subject-scoped Permissions and a dispatching `notionBotGateway`. The trusted server application exposes `server.managedAgentsCloud` for issuance. Supply it as the `issuer` of a `kind: 'b-cloud'` target, along with `provider: 'notion'`, a `secretName` for the sandbox environment variable, and the actual `expectedSessionId`. Pass the exact subject, agent, scopes, Permission ID and delegation ID to `syncToAnthropicVault`. The backing delegation and Consent must cover the named `notion.bot.get` capability. Sender proof and unsupported collateral grant constraints cause refusal.

The sandbox uses an opaque Anthropic placeholder with `createManagedAgentsCloudClient`. Its request goes to the configured proxy HTTPS URL and carries the placeholder in its Authorization header. Anthropic substitutes the Cred bearer at egress. Both credential create and renewal set the same single-host networking scope and enable only header substitution. Configure the environment's egress policy separately to allow the proxy. This workflow requires a cloud environment that supports environment-variable credentials.

Create the cloud session with its existing vault attached and leave it idle until synchronization succeeds for the returned session ID. On renewal, use the same target and binding. Use `credentialLocationKey` when indexing a binding store. The cloud key is the environment variable name within the workspace and vault. Resolve the B-cloud target in the same revocation adapter and run the same reconciliation job.

Cred accepts these bearers at `POST /exercise/managed-agents-cloud`. Each is limited to the approved Notion bot lookup and expires within 120 seconds or at the earliest backing authority deadline. Cred checks a supplied `Cred-Managed-Session-Id` against the expected value. This is correlation. The proxy authenticates possession of the substituted bearer, so anyone with the value can exercise that bounded authority until expiry or revocation. The Anthropic workspace is trusted with the proxy bearer. Upstream access and refresh credentials stay in Cred, and the existing self-hosted use of `Cred.getNotionBot()` continues to require DPoP.
