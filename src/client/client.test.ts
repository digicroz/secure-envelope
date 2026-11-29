import { describe, expect, it } from 'vitest';

import { deriveClientSecret } from '../core/index.js';
import { createSecureFetch } from './index.js';
import type { FetchLike } from './index.js';

const secret = deriveClientSecret('client-master', 'web');

const clientFor = (respond: () => Response) =>
  createSecureFetch({
    clientId: 'web',
    secret,
    baseFetch: ((_input, _init) => Promise.resolve(respond())) satisfies FetchLike,
  });

describe('requireSealedResponse', () => {
  it('rejects an unsealed successful response to a sealed request', async () => {
    const client = clientFor(() => new Response('{"fake":true}', { status: 200 }));
    await expect(client('http://x.test/api/a')).rejects.toThrow('expected a sealed response');
  });

  it('lets unsealed errors through (rejections, gateway failures)', async () => {
    const rejection = clientFor(
      () => new Response('{}', { status: 400, headers: { 'x-se-t': String(Date.now()) } }),
    );
    expect((await rejection('http://x.test/api/a')).status).toBe(400);
    const gateway = clientFor(() => new Response('bad gateway', { status: 502 }));
    expect((await gateway('http://x.test/api/a')).status).toBe(502);
  });

  it('can be switched off', async () => {
    const client = createSecureFetch({
      clientId: 'web',
      secret,
      requireSealedResponse: false,
      baseFetch: () => Promise.resolve(new Response('ok', { status: 200 })),
    });
    expect(await (await client('http://x.test/api/a')).text()).toBe('ok');
  });
});
