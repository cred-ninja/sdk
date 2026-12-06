# Cred SDK 2.4.0 release and upgrade notes

Cred SDK 2.4.0 adds two opt-in server profiles and tightens the lifetime of delegations issued under finite CIBA consent.

## Browser approval

Deployments that enable `approvalBrowserOidc` can bind the built-in approval page to a verified OIDC identity. Configure a trusted issuer and an account resolver for the issuer and subject. The approval decision requires the verified pending-request session, the current account mapping, and a CSRF token. Deployments that omit `approvalBrowserOidc` keep the signed-link flow. [Server configuration](../../packages/server/README.md)

The server records the subject decision after its required audit write succeeds. When the request requires both roles, the administrator's decision also requires its own decision audit.

## GitHub issue-page gateway

SQLite deployments can enroll one bounded repository issue-list operation through the typed `/exercise` route. Use `listGitHubIssues` in TypeScript or `list_github_issues` in Python with an explicit repository capability and a new admission ID for each page. Retry the original ID to inspect its durable outcome. An unresolved claim still counts toward the subject's configured call limit. Observation mode retains authorized outcome lookups and restores ordinary broker dispatch. [Server configuration](../../packages/server/README.md#github-issue-page-gateway)

Typed listing uses the provider access authorized for the original delegation. Obtain a fresh root delegation if its gateway authorization cannot be established or a reconnect widens the GitHub credential's access. The gateway checks authorization and credential deadlines before dispatch. Authorized Cred Link issue listing uses the existing `/api/v1/use` route.

## Upgrade and recovery

- Review the [2.3.0 upgrade notes](npm-2.3.0.md) when upgrading across both releases.
- Requests issued under finite CIBA consent expire when the applicable consent ends, including descendant delegations and grant redemptions. Plan any necessary reapproval before upgrading.
- Consent revocation reaches broker dispatch, child issuance, and grant redemption. With strict subject-scoped Permissions, child delegations also inherit the earlier recorded parent and applicable Permission deadlines.
- The existing strict subject profile requires the grantor's matching Permission for sub-delegation. The default recipient fallback carries a deprecation warning and an audit event.
- Plan backups before enabling a profile. For the gateway, retain the SQLite admission journal and its WAL together and reuse its deployment identifier when reopening it. Verify the ordinary broker path before switching a deployment to observation mode.
