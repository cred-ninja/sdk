# npm and PyPI 2.3.0

The Node packages and Python integrations move to version 2.3.0. The
[changelog](../../CHANGELOG.md#230---2026-12-05) lists the changes.

## Upgrade steps

1. If you enable `requireBoundAgentUser`, configure an authenticated user binding for ordinary user-scoped agent routes.
2. If you enable `requireSubjectScopedPermissions`, assign exact subject Permissions and [reissue older ordinary handles and receipts](../../packages/server/README.md#reissue-strict-subject-scoped-delegations). Recreate child delegations from fresh roots and drain or recreate pre-upgrade approvals and unredeemed grants. Cred Link uses its connection-based Permissions.
3. If you set `dpopAcceptedAlgs` or `CRED_DPOP_ACCEPTED_ALGS`, check the proof algorithms your agents use. The server default accepts EdDSA and ES256. The TypeScript and Python SDK proof generators use EdDSA.
4. If a Cred Link deployment requires Transaction Tokens, verify the workload, user, and scope mappings used at issuance and exercise. A disconnect response distinguishes confirmed provider revocation from local cleanup.
5. Use a supported Node release for the GraphQL-dependent packages. The server, Guard, MCP and generated apps advertise Node 22.x, 24.x or 26+. Building the workspace on the Node 22 line requires 22.13 or later. Each published package declares its supported runtime.

## Optional XAA configuration

The opt-in requesting client supports one configured identity provider and resource authorization server pair through OAuth ID-JAG -06. The [server setup](../../packages/server/README.md) covers trusted application sessions, encrypted connection storage, and brokered exercise. Local IdP and resource authorization server checks verify the implemented compatibility profile. Hosted interoperability is pending.

## Receipt readers and legacy routes

The TypeScript receipt verifier accepts `acceptedAlgs` and the Python verifier accepts `accepted_algs`. Both default to EdDSA and use the existing Ed25519, trusted-key and subject checks.

Both deprecated legacy token-route methods remain available in 2.x. Generated apps document the raw-token opt-in. Use delegation handles and brokered exercise for new integrations.
