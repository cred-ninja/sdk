import { once } from 'node:events';
import { appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { createServer } from '../../server.js';

const [dir, agentToken, redirectBaseUri, agentId, phase] = process.argv.slice(2);
if (!dir || !agentToken || !redirectBaseUri || !agentId || (phase !== 'seed' && phase !== 'reopen')) {
  throw new Error('Expected a directory, fixture credentials, agent DID and metering phase');
}

const provider = 'google';
const scopes = ['openid', 'email'];
const { app, vault } = createServer({
  port: 0,
  host: '127.0.0.1',
  vaultPassphrase: 'test-passphrase-not-for-production',
  vaultStorage: 'sqlite',
  vaultPath: join(dir, 'vault.sqlite'),
  tofuStorage: 'file',
  tofuPath: join(dir, 'tofu.json'),
  cumulativeLedgerPath: join(dir, 'cumulative.sqlite'),
  adminToken: 'cred_admin_YOUR_ADMIN_TOKEN',
  agentToken,
  providers: [{ slug: provider, clientId: 'cid', clientSecret: 'secret', defaultScopes: scopes }],
  redirectBaseUri,
});
await vault.init();
if (phase === 'seed') {
  await vault.store({
    provider, userId: 'alice', accessToken: 'synthetic-metering-token',
    expiresAt: new Date(Date.now() + 3600 * 1000), scopes,
  });
  if (!vault.createPermission) throw new Error('The fixture needs SQLite Permission storage');
  await vault.createPermission({
    agentId, connectionId: provider, allowedScopes: scopes, delegatable: true,
    maxDelegationDepth: 3, requiresApproval: false, createdBy: 'admin',
  });
}

globalThis.fetch = async (input) => {
  const url = input instanceof Request ? input.url : String(input);
  appendFileSync(join(dir, 'provider-calls.txt'), `${url}\n`);
  return Response.json({ sub: 'alice' });
};

const listener = app.listen(0, '127.0.0.1');
process.once('disconnect', () => listener.close());
await once(listener, 'listening');
const address = listener.address();
if (!address || typeof address === 'string' || !process.send) {
  throw new Error('Expected a loopback HTTP listener and a parent IPC channel');
}
process.send(address.port);
