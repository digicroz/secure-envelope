import type { AddressInfo } from 'node:net';

import express from 'express';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createSecureFetch } from '../client/index.js';
import { deriveClientSecret } from '../core/index.js';
import type { EnvelopeMode } from '../core/index.js';
import { secureEnvelopeExpress } from './express.js';

const MASTER = 'express-master';
let mode: EnvelopeMode = 'enforce';
let base = '';
let close = (): void => undefined;

beforeAll(async () => {
  const app = express();
  app.use(express.json());
  app.use(
    secureEnvelopeExpress({
      masterKey: MASTER,
      getMode: () => mode,
      ignore: ['/open/**', '/events'],
    }),
  );
  app.get('/users', (req, res) => {
    res.json({ method: req.method, query: req.query });
  });
  app.put('/users/:id', (req, res) => {
    res.json({ id: req.params['id'], body: req.body as unknown });
  });
  app.get('/open/ping', (_req, res) => {
    res.json({ pong: true });
  });
  app.get('/events', (_req, res) => {
    res.setHeader('content-type', 'text/event-stream');
    res.write('data: hi\n\n');
    res.end();
  });
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, () => {
      resolve(s);
    });
  });
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  close = () => {
    server.close();
  };
});

afterAll(() => {
  close();
});

const secureFetch = createSecureFetch({
  clientId: 'web',
  secret: deriveClientSecret(MASTER, 'web'),
});

describe('express adapter', () => {
  it('seals GET (header transport) and PUT (body transport) for plain REST routes', async () => {
    const get = await secureFetch(`${base}/users?page=2`);
    expect(await get.json()).toEqual({ method: 'GET', query: { page: '2' } });

    const put = await secureFetch(`${base}/users/7`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'a' }),
    });
    expect(await put.json()).toEqual({ id: '7', body: { name: 'a' } });
  });

  it('enforces plaintext rejection but exempts ignored paths', async () => {
    expect((await fetch(`${base}/users`)).status).toBe(400);
    expect((await fetch(`${base}/open/ping`)).status).toBe(200);
    const sse = await fetch(`${base}/events`, { headers: { accept: 'text/event-stream' } });
    expect(await sse.text()).toBe('data: hi\n\n');
  });

  it('allows plaintext when mode is off', async () => {
    mode = 'off';
    expect((await fetch(`${base}/users`)).status).toBe(200);
    mode = 'enforce';
  });
});
