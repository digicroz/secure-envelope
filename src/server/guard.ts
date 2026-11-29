import {
  DEFAULT_CLOCK_SKEW_SECONDS,
  DEFAULT_MAX_AGE_SECONDS,
  HEADER_ENVELOPE,
  HEADER_REQUEST,
  compilePathRules,
  deriveClientSecret,
  fromBase64Url,
  openRequest,
  parseRequestEnvelope,
  sealResponse,
} from '../core/index.js';
import type { EnvelopeMode, OpenFailure, OpenedRequest, PathRule } from '../core/index.js';
import { createMemoryRateLimiter } from './rate-limit.js';
import type { RateLimiter } from './rate-limit.js';
import { createMemoryReplayStore } from './replay-store.js';
import type { ReplayStore } from './replay-store.js';

export interface SecureEnvelopeEvent {
  readonly type: 'rejected' | 'plaintext';
  readonly reason: OpenFailure | 'plaintext';
  readonly method: string;
  readonly path: string;
  readonly clientId?: string;
}

export interface RateLimitOptions {
  /** Max sealed requests per client id per window. */
  readonly limit: number;
  /** Window length. Default 60 s. */
  readonly windowSeconds?: number;
  /** Defaults to an in-memory limiter. Use a shared one with several workers. */
  readonly limiter?: RateLimiter;
}

/** Framework-independent options, shared by every adapter. */
export interface SecureEnvelopeOptions {
  /** Server master key. Never ship it to clients. */
  readonly masterKey: string;
  /** Current mode. Called per request, so cache it (see `createCachedMode`). */
  readonly getMode: () => EnvelopeMode | Promise<EnvelopeMode>;
  /** Defaults to an in-memory store. Use a shared store with several workers. */
  readonly replayStore?: ReplayStore;
  /** Only these pathnames are protected (sealed requests are still opened anywhere). Default: all. */
  readonly include?: readonly PathRule[];
  /**
   * Pathnames that never need to be sealed. This is the ONLY way to exempt a path (besides the
   * adapter's `exempt` function): request headers can never exempt a request, so a client cannot
   * talk its way around `enforce`. Prefer exact strings over globs/RegExps.
   */
  readonly ignore?: readonly PathRule[];
  /** Return null to block a client id. Default: derive from the master key. */
  readonly resolveClientSecret?: (clientId: string) => string | null | Promise<string | null>;
  /** Per-client request cap. Off when omitted. */
  readonly rateLimit?: RateLimitOptions;
  readonly maxAgeSeconds?: number;
  readonly clockSkewSeconds?: number;
  /** Called on rejected requests and, in monitor mode, on plaintext requests. */
  readonly onEvent?: (event: SecureEnvelopeEvent) => void;
}

export interface EnvelopeSession {
  readonly secret: string;
  readonly nonce: string;
}

export interface InspectInput {
  readonly method: string;
  /** Pathname of the transport request (no query string). */
  readonly path: string;
  /** Case-insensitive header lookup. */
  readonly header: (name: string) => string | undefined;
  /** Body as parsed by the framework (string or object), if any. */
  readonly body: unknown;
  /** Adapter-level custom exemption (e.g. `exempt(request)`), decided server-side. */
  readonly exempt?: boolean;
}

export type InspectResult =
  | { readonly action: 'pass' }
  | {
      readonly action: 'reject';
      readonly reason: OpenFailure | 'plaintext';
      /** HTTP status to answer with: 400 (generic) or 429 (client over its rate limit). */
      readonly status: 400 | 429;
      /** Send as `x-se-t` so clients can correct clock skew. */
      readonly serverTime: number;
    }
  | { readonly action: 'open'; readonly request: OpenedRequest; readonly session: EnvelopeSession };

export interface EnvelopeGuard {
  /** Decides what to do with an incoming request. */
  inspect(input: InspectInput): Promise<InspectResult>;
  /** Seals a response body for an opened request. Returns the JSON text to send. */
  seal(session: EnvelopeSession, contentType: string, body: string): string;
}

const decoder = new TextDecoder();

/**
 * Canonical form of a pathname: percent-decoded, duplicate slashes and `.` removed, `..` resolved,
 * no trailing slash. Used so path tricks cannot change how `include`/`ignore` rules match.
 */
export function normalizePath(pathname: string): string {
  let path = pathname;
  try {
    path = decodeURIComponent(path);
  } catch {
    // keep the raw path
  }
  const segments: string[] = [];
  for (const segment of path.split('/')) {
    if (segment === '' || segment === '.') {
      continue;
    }
    if (segment === '..') {
      segments.pop();
    } else {
      segments.push(segment);
    }
  }
  return `/${segments.join('/')}`;
}

function envelopeSource(input: InspectInput): unknown {
  const header = input.header(HEADER_ENVELOPE);
  if (header === undefined) {
    return input.body;
  }
  const bytes = fromBase64Url(header);
  return bytes === null ? null : decoder.decode(bytes);
}

/** Core request/response logic with no framework dependency. Adapters are thin wrappers. */
export function createEnvelopeGuard(options: SecureEnvelopeOptions): EnvelopeGuard {
  const store = options.replayStore ?? createMemoryReplayStore();
  const isIncluded = options.include ? compilePathRules(options.include) : () => true;
  const isIgnored = options.ignore ? compilePathRules(options.ignore) : () => false;
  const maxAge = options.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS;
  const skew = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;
  const ttlSeconds = maxAge + skew + 5;
  const rate = options.rateLimit;
  const limiter = rate ? (rate.limiter ?? createMemoryRateLimiter()) : null;
  const rateWindow = rate?.windowSeconds ?? 60;

  const reject = (
    input: InspectInput,
    reason: OpenFailure | 'plaintext',
    clientId?: string,
  ): InspectResult => {
    options.onEvent?.({
      type: 'rejected',
      reason,
      method: input.method,
      path: input.path,
      ...(clientId === undefined ? {} : { clientId }),
    });
    return {
      action: 'reject',
      reason,
      status: reason === 'rate' ? 429 : 400,
      serverTime: Date.now(),
    };
  };

  const overRateLimit = async (clientId: string): Promise<boolean> => {
    if (rate === undefined || limiter === null) {
      return false;
    }
    try {
      return (await limiter.hit(clientId, rateWindow)) > rate.limit;
    } catch {
      // abuse control only: a limiter outage must not take the API down
      return false;
    }
  };

  return {
    async inspect(input) {
      const rawPath = input.path;
      const path = normalizePath(rawPath);

      if (input.header(HEADER_REQUEST) === undefined) {
        // Plaintext request. Protected if either spelling of the path is included;
        // ignored only if BOTH spellings are, so path tricks can only make us stricter.
        if (!isIncluded(rawPath) && !isIncluded(path)) {
          return { action: 'pass' };
        }
        const exempt =
          input.method.toUpperCase() === 'OPTIONS' || // CORS preflight carries no data
          input.exempt === true ||
          (isIgnored(rawPath) && isIgnored(path));
        if (exempt) {
          return { action: 'pass' };
        }
        const mode = await options.getMode();
        if (mode === 'enforce') {
          return reject(input, 'plaintext');
        }
        if (mode === 'monitor') {
          options.onEvent?.({
            type: 'plaintext',
            reason: 'plaintext',
            method: input.method,
            path: rawPath,
          });
        }
        return { action: 'pass' };
      }

      // Sealed requests are always opened, on any path and in any mode, so `off` never breaks
      // clients and an include/ignore mismatch cannot hand an envelope to a handler.
      const envelope = parseRequestEnvelope(envelopeSource(input));
      if (envelope === null) {
        return reject(input, 'malformed');
      }
      const secret = options.resolveClientSecret
        ? await options.resolveClientSecret(envelope.c)
        : deriveClientSecret(options.masterKey, envelope.c);
      if (secret === null) {
        return reject(input, 'client', envelope.c);
      }
      const opened = openRequest({
        envelope,
        secret,
        now: Date.now(),
        maxAgeSeconds: maxAge,
        clockSkewSeconds: skew,
      });
      if (!opened.ok) {
        return reject(input, opened.reason, envelope.c);
      }
      const { value } = opened;
      const transportMethod = input.method.toUpperCase();
      if (
        normalizePath(value.url.split('?')[0] ?? '') !== path ||
        (transportMethod !== value.method && transportMethod !== 'POST')
      ) {
        return reject(input, 'mismatch', envelope.c);
      }
      if (await overRateLimit(value.clientId)) {
        return reject(input, 'rate', envelope.c);
      }
      if (!(await store.claim(`${value.clientId}:${value.nonce}`, ttlSeconds))) {
        return reject(input, 'replay', envelope.c);
      }
      return { action: 'open', request: value, session: { secret, nonce: value.nonce } };
    },

    seal(session, contentType, body) {
      return JSON.stringify(
        sealResponse({ secret: session.secret, requestNonce: session.nonce, contentType, body }),
      );
    },
  };
}

/**
 * Query object for a URL, as web frameworks build it (repeated keys become arrays).
 * Adapters whose framework parses the query before hooks run use this after opening.
 */
export function parseQuery(url: string): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  const search = url.includes('?') ? url.slice(url.indexOf('?') + 1) : '';
  for (const [key, value] of new URLSearchParams(search)) {
    const existing = out[key];
    if (existing === undefined) {
      out[key] = value;
    } else if (Array.isArray(existing)) {
      existing.push(value);
    } else {
      out[key] = [existing, value];
    }
  }
  return out;
}

/**
 * The body handlers should see after opening. If the framework gave us a string (e.g. tRPC raw
 * parser) keep a string; if it had parsed JSON into an object (default Fastify/Express JSON
 * parsers), hand back a parsed object so ordinary REST handlers keep working unchanged.
 */
export function restoreBody(transportBody: unknown, sealedBody: string | undefined): unknown {
  if (sealedBody === undefined || typeof transportBody === 'string') {
    return sealedBody;
  }
  try {
    return JSON.parse(sealedBody) as unknown;
  } catch {
    return sealedBody;
  }
}
