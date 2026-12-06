# Cred and Claude Managed Agents

`@credninja/managed-agents` is a private workspace for syncing short-lived MCP OAuth credentials from Cred into an existing Claude Managed Agents vault. It uses the Claude Managed Agents `managed-agents-2026-04-01` beta through the pinned Anthropic TypeScript SDK.

## Configure Cred

Supply a Cred-controlled issuer for each target and pass the deployment's Guard to `syncToAnthropicVault`. The target names a provider, its exact canonical HTTPS MCP server URL, its approved concrete scopes, and a maximum lifetime of up to 300 seconds.

The issuer must use a provider-specific mechanism that restricts token exercise to the verified subject, resource, scopes and expiry. Its `mint` result reports the authority the upstream actually enforces. A stored provider access token or using a locally computed expiry for a broader upstream token cannot satisfy this contract. Keep refresh credentials in the issuer. The Anthropic request carries the issued access token and its actual upstream expiry in an `mcp_oauth` credential.

Use a live subject-specific SQLite Permission and provide the exact agent, subject, provider and scopes from trusted Cred application state. Delegation-backed syncs also require the delegation ID, complete Permission lineage and ordinary scope-only grants. Approval or Permission rate-limit requirements, resource-constrained delegation claims, and Guard policies that need unsupported context are refused. Supported Guard policies are scope filters, maximum TTLs, time windows and URL allowlists, evaluated before issuance and before upload.

## Sync, archive and attach to a session

Create a `CredentialBindingStore` in the deployment's durable storage. Serialize sync and archive for each workspace, vault and URL across replicas. A binding write must commit before returning from `save`, including when the operation subsequently throws. A time-limited lock that can be lost while its former holder keeps sending HTTP requests fails this contract.

Pass the same store and Anthropic workspace to the sync functions and to `createAnthropicRevocationAdapter`. Provide a `resolvePolicy` function that resolves the current Guard and lifetime cap for the binding's workspace, vault and target from deployment configuration. Set the resulting `onCommittedRevocation` handler on the local `CredVault` or on the server's `ServerConfig`. Both entry points keep remote archive attempts outside Cred's revocation result. The adapter uses the original remote credential ID once known. A correlation marker allows recovery if Anthropic accepted a create before Cred received its response.

Run `reconcileAnthropicVaultRevocations` on startup and periodically. It recovers failed archives and revocations committed before a process stopped. It also archives credentials whose uploaded lifetime exceeds a current Permission or Guard ceiling. Each successful upload records the time its authority was checked and its upstream expiry. Unresolved writes retain those bounds until the remote state is resolved. Use `onArchiveFailure` to observe retryable failures. The verified upstream expiry bounds the lifetime of any token that was already copied before archive. The Anthropic workspace is a trust boundary because workspace API keys can attach its vaults to sessions.

Use `createSessionWithCred` with the required syncs, a Managed Agents agent and an environment ID. It runs the required syncs before creating the session and merges the synced vaults with any vault IDs supplied by the deployment. Use `syncToAnthropicVault` directly from a separate scheduler when existing sessions need renewed credentials.
