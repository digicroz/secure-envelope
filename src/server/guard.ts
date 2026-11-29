import {
  DEFAULT_CLOCK_SKEW_SECONDS,
  DEFAULT_MAX_AGE_SECONDS,
  HEADER_ENVELOPE,
  HEADER_REQUEST,
  compilePathRules,
  deriveClientSecret,
  fromBase64Url,
  getUnsupportedReason,
  openRequest,
  parseRequestEnvelope,
  sealResponse,
} from '../core/index.js';
import type { EnvelopeMode, OpenFailure, OpenedRequest, PathRule } from '../core/index.js';
import { createMemoryReplayStore } from './replay-store.js';
import type { ReplayStore } from './replay-store.js';

export interface SecureEnvelopeEvent {
  readonly type: 'rejected' | 'plaintext';
  readonly reason: OpenFailure | 'plaintext';
  readonly method: string;
  readonly path: string;
  readonly clientId?: string;
}

/** Framework-independent options, shared by every adapter. */
export interface SecureEnvelopeOptions {
  /** Server master key. Never ship it to clients. */
  readonly masterKey: string;
  /** Current mode. Called per request, so cache it (see `createCachedMode`). */
  readonly getMode: () => EnvelopeMode | Promise<EnvelopeMode>;
  /** Defaults to an in-memory store. Use a shared store with several workers. */
  readonly replayStore?: ReplayStore;
  /** Only these pathnames are protected. Default: all. */
  readonly include?: readonly PathRule[];
  /** These pathnames are never required to be sealed (sealed requests are still opened). */
  readonly ignore?: readonly PathRule[];
  /** Return null to block a client id. Default: derive from the master key. */
  readonly resolveClientSecret?: (clientId: string) => string | null | Promise<string | null>;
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
  /** Adapter-level custom exemption (e.g. `exempt(request)`). */
  readonly exempt?: boolean;
}

export type InspectResult =
  | { readonly action: 'pass' }
  | {
      readonly action: 'reject';
      readonly reason: OpenFailure | 'plaintext';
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
    return { action: 'reject', reason, serverTime: Date.now() };
  };

  return {
    async inspect(input) {
      if (!isIncluded(input.path)) {
        return { action: 'pass' };
      }

      if (input.header(HEADER_REQUEST) === undefined) {
        const exempt =
          input.exempt === true ||
          getUnsupportedReason({ method: input.method, header: input.header }) !== null ||
          isIgnored(input.path);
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
            path: input.path,
          });
        }
        return { action: 'pass' };
      }

      // Sealed requests are always opened, whatever the mode, so `off` never breaks clients.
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
        (value.url.split('?')[0] ?? '') !== input.path ||
        (transportMethod !== value.method && transportMethod !== 'POST')
      ) {
        return reject(input, 'mismatch', envelope.c);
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
