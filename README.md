# @digicroz/secure-envelope

Encrypted, replay-protected request/response envelope for HTTP APIs. A client seals each request
(method, URL, body) into an opaque envelope; the server opens it, rejects replays, and seals the
response. Built to make bot attacks (edit the body and resend, replay captured requests) expensive.

Works with **Fastify** and **Express**, for **plain REST** routes and **tRPC**, from **browsers,
Next.js, React Native, Node servers** and anything that can implement the protocol. Requests the
envelope cannot carry (streaming, SSE, file uploads, ...) are skipped automatically, and you can
exclude more by path or by logic.

> **Not authentication.** A secret shipped in a client can be extracted. This raises the cost of
> attacks and blocks replay and tampering; keep real auth (JWT, sessions) and rate limits in place.

## Contents

1. [Add it to a new project (checklist)](#1-add-it-to-a-new-project-checklist)
2. [Keys and CLI](#2-keys-and-cli)
3. [Server: Fastify](#3-server-fastify) (REST and tRPC)
4. [Server: Express](#4-server-express) (REST and tRPC)
5. [Server: any other framework](#5-server-any-other-framework)
6. [Mode switch and stores](#6-mode-switch-and-stores)
7. [Client](#7-client) (fetch, tRPC, axios, React Native)
8. [Excluding requests](#8-excluding-requests)
9. [How it works](#9-how-it-works)
10. [Hardening and development](#10-hardening-and-development)

## 1. Add it to a new project (checklist)

Everything project-specific is a handful of values. Nothing else needs to change.

| Where          | What to change                                                                                                |
| -------------- | ------------------------------------------------------------------------------------------------------------- |
| Server env     | `SECURE_ENVELOPE_MASTER_KEY` (32+ chars, `npx secure-envelope master-key`)                                    |
| Server code    | One call: `registerSecureEnvelope(app, {...})` (Fastify) or `app.use(secureEnvelopeExpress({...}))` (Express) |
| Server options | `include` (which paths are protected), `ignore` (paths to skip), `getMode` (where the on/off switch lives)    |
| Server CORS    | `exposedHeaders: ['x-se-r', 'x-se-t']` (browser clients only)                                                 |
| Client env     | `CLIENT_ID` and `CLIENT_SECRET` (`npx secure-envelope client-secret <clientId>`)                              |
| Client code    | Pass `createSecureFetch({...})` wherever your HTTP layer accepts a `fetch`                                    |
| Client options | `include`, `ignore` (mirror the server lists), `enabled` (debug switch)                                       |

```bash
npm install @digicroz/secure-envelope
```

Entry points: `/core` (crypto, types), `/client` (fetch wrapper), `/server` (framework-neutral guard,
stores), `/fastify`, `/express`. `fastify` and `express` are not dependencies of this package; you
use the adapter that matches your app. Clients need `crypto.getRandomValues` (React Native needs a
polyfill such as `react-native-get-random-values`).

## 2. Keys and CLI

- One **master key** per backend. Never ship it to a client.
- One **client id** per client app (`admin-panel`, `web`, `rn-app`, ...). Letters, digits, `_ . -`, max 64.
- A **client secret** is derived from the master key and the id, so the server stores nothing per client.
  A new client needs no backend change, just a new id and secret.

```bash
npx secure-envelope master-key                  # prints a new random master key
npx secure-envelope client-secret admin-panel   # prints the secret for that id
```

`client-secret` reads `SECURE_ENVELOPE_MASTER_KEY` from the environment or `./.env` (the key is never
passed on the command line). Add an npm script to your backend if you like:

```json
"se:client-secret": "node node_modules/@digicroz/secure-envelope/dist/cli.mjs client-secret"
```

Changing the master key invalidates every client secret. From code:
`deriveClientSecret(masterKey, clientId)` (from `/core`).

## 3. Server: Fastify

Register once, **before** the routes it protects. Hooks apply to routes registered after it,
including child plugins.

```ts
import { registerSecureEnvelope } from '@digicroz/secure-envelope/fastify';
import { staticMode } from '@digicroz/secure-envelope/server';

await app.register(cors, { origin: true, credentials: true, exposedHeaders: ['x-se-r', 'x-se-t'] });

registerSecureEnvelope(app, {
  masterKey: process.env.SECURE_ENVELOPE_MASTER_KEY!,
  getMode: staticMode('monitor'), // see "Mode switch and stores"
  include: ['/api/**', '/trpc/**'], // protected paths (default: everything)
  ignore: ['/api/webhooks/**'], // never required to be sealed
});

// REST: nothing else changes.
app.get('/api/users', async (req) => ({ page: req.query.page }));
app.put('/api/users/:id', async (req) => ({ body: req.body }));

// tRPC: register the plugin after the call above.
await app.register(fastifyTRPCPlugin, { prefix: '/trpc', trpcOptions: { router } });
```

Handlers see the original method, URL, query, params and body: `req.query` and `req.body` are the
real values, as parsed objects with the default JSON parser (or the raw string if you use a raw
parser, as tRPC's plugin does).

## 4. Server: Express

Mount at the app root, **after** `express.json()` and **before** the routes.

```ts
import { secureEnvelopeExpress } from '@digicroz/secure-envelope/express';
import { staticMode } from '@digicroz/secure-envelope/server';

app.use(cors({ origin: true, credentials: true, exposedHeaders: ['x-se-r', 'x-se-t'] }));
app.use(express.json());
app.use(
  secureEnvelopeExpress({
    masterKey: process.env.SECURE_ENVELOPE_MASTER_KEY!,
    getMode: staticMode('monitor'),
    include: ['/api/**', '/trpc/**'],
    ignore: ['/api/webhooks/**'],
  }),
);

// REST: nothing else changes.
app.get('/api/users', (req, res) => res.json({ page: req.query.page }));

// tRPC (after the middleware):
app.use('/trpc', createExpressMiddleware({ router }));
```

The middleware restores `req.method`, `req.url`, `req.originalUrl` and `req.body`, and seals the
response when the handler finishes (SSE and bodiless statuses pass through). If you use `compression`,
place it before this middleware; ciphertext does not compress.

## 5. Server: any other framework

`createEnvelopeGuard` has no framework dependency. An adapter is about 30 lines: call `inspect` with
the request, then act on the result.

```ts
import { createEnvelopeGuard, restoreBody } from '@digicroz/secure-envelope/server';

const guard = createEnvelopeGuard({ masterKey, getMode });

const result = await guard.inspect({
  method,
  path /* pathname only */,
  header: (name) => headers[name],
  body: parsedBody,
});
// result.action:
//   'pass'   -> continue untouched
//   'reject' -> answer 400 (generic) and send header x-se-t: String(result.serverTime)
//   'open'   -> set method = result.request.method, url = result.request.url,
//               body = restoreBody(parsedBody, result.request.body); remember result.session
// Later, when answering a request that was opened:
const text = guard.seal(result.session, contentType, bodyText); // send as application/json
// ...with headers x-se-r: 1 and x-se-t: String(Date.now()), and no content-length.
```

Read `src/server/fastify.ts` and `src/server/express.ts` for complete examples.

## 6. Mode switch and stores

`getMode` returns one of:

| Mode      | Plaintext requests     | Sealed requests |
| --------- | ---------------------- | --------------- |
| `off`     | accepted               | opened          |
| `monitor` | accepted, reported     | opened          |
| `enforce` | rejected (generic 400) | opened          |

Sealed requests are always opened, so switching to `off` for debugging never breaks a client. Roll
out as `monitor` first, watch `onEvent` for plaintext requests, then move to `enforce`. Every failure
returns the same `400 { status: 'error', message: 'bad_request' }`.

Pick where the switch lives:

```ts
import {
  createCachedMode,
  createRedisModeStore,
  createRedisReplayStore,
  modeFromEnv,
  staticMode,
} from '@digicroz/secure-envelope/server';

getMode: staticMode('monitor'); // fixed
getMode: staticMode(modeFromEnv(process.env.SE_MODE, 'monitor')); // from env
getMode: createCachedMode(() => db.settings.get('secureEnvelope')); // any loader, cached 5 s

// Redis (node-redis v4+): admin-editable mode + replay store shared by all workers
const modeStore = createRedisModeStore(redis); // .get() / .set(mode), e.g. from an admin API
getMode: createCachedMode(modeStore.get);
replayStore: createRedisReplayStore(redis);
```

**Replay store.** `claim(key, ttlSeconds)` must return `true` only the first time. The default is
per-process memory, which is fine for one process. With several workers or instances use a shared
store (`createRedisReplayStore`, or your own implementation of `ReplayStore`), otherwise a replay can
hit a different worker.

Other options: `maxAgeSeconds` (60), `clockSkewSeconds` (5), `resolveClientSecret(id)` (return `null`
to block a client), `exempt(request)`, `onEvent(event)` (rejections and, in monitor mode, plaintext).

## 7. Client

```ts
import { createSecureFetch } from '@digicroz/secure-envelope/client';

export const secureFetch = createSecureFetch({
  clientId: 'admin-panel',
  secret: CLIENT_SECRET,
  include: ['/api/**', '/trpc/**'],
  ignore: ['/api/webhooks/**'],
  enabled: () => import.meta.env.VITE_SECURE_ENVELOPE_ENABLED !== 'false', // debug switch
});
```

It has the same signature as `fetch` and returns normal `Response` objects with the original status,
content type and body. Use it anywhere a `fetch` is accepted:

```ts
// plain REST
const res = await secureFetch('/api/users?page=2');

// tRPC (all links that take `fetch`)
httpBatchLink({ url, fetch: secureFetch, transformer });
httpLink({ url, fetch: secureFetch, transformer });

// axios: use the fetch adapter
axios.create({ adapter: 'fetch', fetch: secureFetch });
```

If your code already wraps fetch (token refresh, retries), make that wrapper call `secureFetch`
instead of `fetch`, so retries are sealed too. Put the client id and secret in your build-time env;
keep one id per client app so you can retire it later. React Native needs
`react-native-get-random-values` imported once at app start. For Android, Windows or other
languages, implement the [protocol](#9-how-it-works) and verify against the unit tests.

## 8. Excluding requests

### 8.1 Automatic (nothing to configure)

Some requests cannot be carried by the envelope. Client and server both skip them with
`getUnsupportedReason`, so such requests are sent and accepted in plaintext, even in `enforce`:

| Request                                                | Why                              |
| ------------------------------------------------------ | -------------------------------- |
| `OPTIONS`, `HEAD`                                      | no body (CORS preflight, probes) |
| SSE (`accept: text/event-stream`)                      | long-lived stream                |
| tRPC streaming (`trpc-accept: ...jsonl`)               | needs an incremental response    |
| Websocket upgrades (`upgrade` header)                  | not HTTP request/response        |
| `multipart/form-data`, `application/octet-stream`      | uploads                          |
| FormData / Blob / ArrayBuffer / stream bodies (client) | cannot be sealed as text         |
| `Range` requests                                       | partial content downloads        |

Sealed responses are buffered before sending, so streaming cannot be sealed. Use a normal (batch)
link for protected traffic and opt into streaming only where plaintext is acceptable.

### 8.2 By path

`include` limits protection to some paths; `ignore` carves out exceptions. Rules are exact strings,
globs (`*` = one path segment, `**` = anything) or RegExps, matched against the pathname.

```ts
include: ['/api/**', /^\/trpc\//],
ignore: ['/api/webhooks/**', '/api/health', /\/download$/],
```

Typical entries: payment/webhook callbacks (third parties cannot seal), health checks, file
downloads, OAuth redirects, SSE endpoints.

### 8.3 By logic

- Client: `skip({ url, method, headers })` returns `true` to send in plaintext.
- Server: `exempt(request)` returns `true` to never require sealing.

```ts
createSecureFetch({ ..., skip: ({ headers }) => headers.has('x-public-call') });
registerSecureEnvelope(app, { ..., exempt: (req) => req.headers['x-api-key'] !== undefined });
```

### 8.4 Making a rule apply everywhere

Add a case to `getUnsupportedReason` in `src/core/unsupported.ts`. Client and server share it.

### 8.5 Keep client and server in sync

- The **client** `ignore`/`skip` decides what is not sealed; the **server** `ignore`/`exempt` decides
  what may arrive unsealed in `enforce`.
- A path ignored only on the client is rejected by the server in `enforce` (400).
- A path ignored only on the server is simply sealed anyway (still opened normally).
- Safest: put the same list in both. A sealed request is always opened, so extra sealing never hurts.

## 9. How it works

- **Keys.** `clientSecret = HKDF(MASTER, salt=clientId)`. Each message key is
  `HKDF(secret, salt=nonce, info="se/v1/<c2s|s2c>")`, so directions differ and every message has
  its own key.
- **Cipher.** ChaCha20-Poly1305 (`@noble/ciphers`), pure JS, one code path for every JS runtime.
- **Replay protection.** The timestamp must be within `maxAgeSeconds` (60) and not in the future by
  more than `clockSkewSeconds` (5); each nonce is accepted once (stored for about 70 s).
- **Binding.** The sealed payload carries the original method, URL (path and query) and body. The
  server checks the sealed path equals the transport path and the sealed method equals the transport
  method (a `POST` transport is allowed as the fallback for large GETs), then restores the original
  method, URL, query and body for your handlers. Responses are bound to the request nonce, so they
  cannot be swapped between requests.
- **Transport.** The transport method equals the original method, so ordinary REST routes still
  match. Non-GET requests carry the envelope as the JSON body
  `{ "v":1, "c":"<clientId>", "t":<ms>, "e":"<base64url>" }`. GET requests cannot have a body, so the
  envelope is base64url in header `x-se-e` and the query string travels encrypted (if it would exceed
  about 6 KB the client sends a `POST` instead, which works for catch-all handlers such as tRPC).
  Header `x-se-v: 1` marks every sealed request.
- **Responses.** `{ "v":1, "e":"..." }` with header `x-se-r: 1`; the status code stays visible. Every
  sealed response and every rejection also carries `x-se-t` (server time); the client corrects its
  clock from it and retries once after a skew rejection.
- **Cryptographic layout.** Request associated data: `1|<clientId>|<timestamp>|c2s`. Response
  associated data: `1|<requestNonce>|s2c`. Output is `base64url(nonce12 | ciphertext | tag16)`. The
  request plaintext is `{ "m": method, "u": "/path?query", "b": body }`; the response plaintext is
  `{ "ct": contentType, "b": body }`. Use `src/core` and the tests as the reference for other
  platforms (Android, Windows, ...).

## 10. Hardening and development

The secret lives in your client bundle. Raise the cost of extraction by obfuscating the build,
issuing a new client id per release and retiring old ones (`resolveClientSecret`), and pairing this
with rate limits and anomaly detection per `clientId` (use `onEvent`).

```bash
npm run check   # lint (oxlint, type-aware), format (oxfmt), typecheck, tests
npm run build   # tsdown -> dist (ESM + CJS + types + CLI)
```
