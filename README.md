# @digicroz/secure-envelope

Encrypted, replay-protected request/response envelope for HTTP APIs. A client seals each request
(method, URL, body) into an opaque envelope; the server opens it, rejects replays, and seals the
response. Built to make bot attacks (edit the body and resend, replay captured requests) expensive.

Works with **Fastify** and **Express**, for **plain REST** routes and **tRPC**, from **browsers,
Next.js, React Native, Node servers** and anything that can implement the protocol. Endpoints that
cannot carry it (streaming, SSE, file uploads, ...) are excluded by explicit server-side rules; no
request header can ever exempt a request.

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
8. [Excluding requests](#8-excluding-requests), [revoking and rate limiting](#8b-revoking-clients-and-rate-limiting), [failing closed](#8c-fail-closed)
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

Other options: `rateLimit` (see 8b), `maxAgeSeconds` (60), `clockSkewSeconds` (5), `resolveClientSecret(id)` (return `null`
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

### 8.1 The rule: only the server decides

In `enforce` mode a plaintext request is accepted **only** if the server's own configuration says so:
a path matching `ignore`, or the server-side `exempt(request)` function. **Request headers can never
exempt a request.** Adding `trpc-accept: ...jsonl`, `Accept: text/event-stream`, `Upgrade`, `Range`,
or a multipart/octet-stream content type does nothing, so a client cannot talk its way around
`enforce`. The only built-in exemption is `OPTIONS` (CORS preflight, which carries no data).

So every endpoint that cannot use the envelope must be listed on the server:

| Endpoint kind                            | Why it cannot be sealed       | What to do                                    |
| ---------------------------------------- | ----------------------------- | --------------------------------------------- |
| SSE / event streams                      | long-lived stream             | `ignore` its exact path                       |
| tRPC streaming (`httpBatchStreamLink`)   | needs an incremental response | use a normal batch link, or `ignore` the path |
| File uploads (multipart / octet-stream)  | body cannot be sealed as text | `ignore` the exact upload path                |
| File downloads, `Range` requests         | binary / partial content      | `ignore` the exact path                       |
| Webhooks, OAuth callbacks, health checks | third parties cannot seal     | `ignore` the exact path                       |
| `HEAD` requests                          | no body                       | `ignore` the path, or avoid them              |

Sealed responses are buffered before sending, so streaming cannot be sealed.

### 8.2 By path (server)

`include` limits protection to some paths; `ignore` carves out exceptions. Rules are exact strings,
globs (`*` = one path segment, `**` = anything) or RegExps, matched against the pathname. **Prefer
exact strings**: a loose glob such as `/api/**/export` exempts more than you intend.

```ts
include: ['/api/**', /^\/trpc\//],
ignore: ['/api/webhooks/stripe', '/api/health', '/trpc/app/dashboard.liveFeed'],
```

Path tricks cannot widen an exemption. The server matches the raw path **and** a normalized form
(percent-decoded, duplicate slashes and `.`/`..` resolved, no trailing slash): a path is protected if
**either** spelling is in `include`, and ignored only if **both** spellings match `ignore`. Variants
like `//api/x`, `/api//x`, `/%61pi/x`, `/other/../api/x` or `/api/x/` are therefore still protected. Also
set your router to reject odd spellings (Fastify: `routerOptions: { ignoreDuplicateSlashes: true }`).

A sealed request is opened on any path, whether or not it is in `include`/`ignore`.

### 8.3 By logic (server)

`exempt(request)` returns `true` to never require sealing for a request. It runs on the server, so it
must not trust anything the client controls (do not exempt based on a header the client can set,
unless that header is itself verified, for example an API key you check).

```ts
registerSecureEnvelope(app, { ..., exempt: (req) => isInternalNetwork(req.ip) });
```

### 8.4 Client side (convenience only)

The client decides what to _send_ sealed. This never grants an exemption: the server still applies
its own rules. The client skips, and sends in plaintext, requests the envelope cannot carry:
`OPTIONS`/`HEAD`, SSE, tRPC streaming, websocket upgrades, multipart/octet-stream, `Range`, and
FormData/Blob/stream bodies, plus anything matching its own `ignore` or `skip({ url, method, headers })`.
If such a request goes to a path the server does not `ignore`, `enforce` rejects it. That is the
intended failure: list the path on the server.

To make a skip rule apply to both client and server helpers, add a case to `getUnsupportedReason`
in `src/core/unsupported.ts` (used by the client).

### 8.5 Keep the lists in sync

- Server `ignore`/`exempt`: what may arrive unsealed.
- Client `ignore`/`skip`: what is not sealed.
- A path ignored only on the client is rejected in `enforce`; a path ignored only on the server is
  sealed anyway and opened normally. Keep the same list in both.

Best practice: define the client id, the protected prefix and the ignored paths **once**, in a constants file that is already shared with your clients (for example a server-to-client sync folder, a monorepo package or a generated file), and import it on both sides. Then the lists cannot drift. Only the client secret stays local to each client build.

## 8b. Revoking clients and rate limiting

- **Block a client id** without rotating the master key: return `null` from `resolveClientSecret`.
  The backend example reads a block list from an env var and a Redis set.
- **Rate limit per client id**: `rateLimit: { limit: 3000, windowSeconds: 60, limiter }`. Over the
  limit the server answers `429` (only clients holding a valid secret ever see it). The default
  limiter is in-memory; use `createRedisRateLimiter(redis)` (or your own `RateLimiter`) with several
  workers. A limiter outage never takes the API down.
- **New client id per release**: derive a new secret per release, then block the old id once the old
  build is retired. The id is part of the sealed envelope, so a leaked build stops working when
  blocked.
- Unauthenticated floods (no valid secret) are not rate limited here: use your framework's limiter
  (`@fastify/rate-limit`, `express-rate-limit`) per IP.

## 8c. Fail closed

- Run in `enforce` once clients are rolled out. `monitor` and `off` accept plaintext, so they are
  rollout/debug modes, not protection.
- Make the master key a required setting (a missing key should stop the server, not disable the
  feature).
- If your mode lives in Redis/DB, decide the fallback when the store is unreachable at startup.
  Prefer `enforce`.
- The client throws on a successful response to a sealed request that is not sealed
  (`requireSealedResponse`, default on), so a network attacker cannot feed it fake data. Unsealed
  errors (rejections, gateway failures) still pass through. The client trusts the server clock
  header only from sealed responses and from the server's 400 rejection.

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
