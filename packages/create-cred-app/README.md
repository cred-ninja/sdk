# @credninja/create-app

Scaffold a self-hosted [Cred](https://cred.ninja) server in seconds.

## Usage

```bash
npx @credninja/create-app my-cred-server
cd my-cred-server
npm start
```

Open `http://localhost:3456/admin/login` and sign in with `ADMIN_TOKEN` from `.env` to manage OAuth providers, then grant your agent what it may do with `npm run grant -- github github.read`.

Use a new directory, or run `npx @credninja/create-app .` in an empty directory. Existing directories and nonempty current directories are refused before scaffolding; existing project files are not merged or replaced.

## What You Get

- **Express server** powered by `@credninja/server`
- **SQLite vault** — zero config, audit-capable, no external database needed
- **Admin UI** at `/connect` for managing OAuth provider connections
- **Auto-generated credentials** — vault passphrase, admin token, agent token, and an agent identity in `agent.env`
- **Multi-user by default**. The generated server grants Permissions by agent and service, and the shared agent token can name any user. A custom server can require [exact subject Permissions](https://github.com/cred-ninja/sdk/tree/main/packages/server#subject-scoped-permissions).
- **A grant script** — an agent with no Permission is issued nothing
- **Pre-configured** for Google, GitHub, and Slack

## How It Works

1. `@credninja/create-app` scaffolds a project with `@credninja/server` as a dependency
2. Generates a `.env` with a random vault passphrase and tokens
3. Run `npm start` to launch the server with the built-in CLI
4. Use the admin UI to connect OAuth providers
5. Grant your agent a Permission with `npm run grant`
6. Give your agent `agent.env`. Through `@credninja/sdk` it gets a Delegation Token bound to its key, and makes calls through `POST /api/v1/use`, where each is checked against what it was granted

## Documentation

- [cred.ninja](https://cred.ninja) — Project home
- [cred.ninja/docs](https://cred.ninja/docs) — Full docs
- [Repo docs index](https://github.com/cred-ninja/sdk/blob/main/docs/README.md) — Public repo docs
- [TOFU proof of possession](https://github.com/cred-ninja/sdk/blob/main/docs/tofu-proof-of-possession.md) — Self-hosted agent identity flow
- [Web Bot Auth overview](https://github.com/cred-ninja/sdk/blob/main/docs/web-bot-auth.md) — Signed transport identity overview
- [@credninja/server](https://github.com/cred-ninja/sdk/tree/main/packages/server) — Server package
- [@credninja/sdk](https://github.com/cred-ninja/sdk/tree/main/packages/sdk) — TypeScript SDK for agents

## License

Apache License 2.0
