import { createHash } from 'node:crypto';
import { readFile, readdir, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { credentialLocationKey, type CredentialBinding, type CredentialBindingStore, type CredentialLocation } from '../types.js';

const tails = new Map<string, Promise<void>>();

/** File-backed fixture with immediate commits and a shared lock across its in-process clients. */
export function bindings(dir: string): CredentialBindingStore {
  function key(location: CredentialLocation) {
    return createHash('sha256').update(JSON.stringify([location.workspaceId, location.vaultId, credentialLocationKey(location)])).digest('hex');
  }
  return {
    async withLock(location, run) {
      const file = join(dir, key(location));
      const result = (tails.get(file) ?? Promise.resolve()).then(async () => {
        const content = await readFile(file, 'utf8').catch((error: unknown) => {
          if (error instanceof Error && 'code' in error && error.code === 'ENOENT') return undefined;
          throw error;
        });
        const current: CredentialBinding | undefined = content === undefined ? undefined : JSON.parse(content);
        return run(current, async (record) => {
          const pending = `${file}.pending`;
          await writeFile(pending, JSON.stringify(record), { mode: 0o600 });
          await rename(pending, file);
        });
      });
      const settled = result.then(() => {}, () => {});
      tails.set(file, settled);
      try {
        return await result;
      } finally {
        if (tails.get(file) === settled) tails.delete(file);
      }
    },
    async *list(workspace) {
      for (const name of await readdir(dir)) {
        if (!/^[\da-f]{64}$/.test(name)) continue;
        const record: CredentialBinding = JSON.parse(await readFile(join(dir, name), 'utf8'));
        if (record.location.workspaceId === workspace) yield record;
      }
    },
  };
}
