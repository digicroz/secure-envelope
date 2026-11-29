import { decrypt, encrypt } from './crypto.js';
import {
  CLIENT_ID_PATTERN,
  DEFAULT_CLOCK_SKEW_SECONDS,
  DEFAULT_MAX_AGE_SECONDS,
  ENVELOPE_METHODS,
  PROTOCOL_VERSION,
} from './protocol.js';
import type { HttpMethod, OpenFailure, RequestEnvelope, ResponseEnvelope } from './protocol.js';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function isHttpMethod(value: string): value is HttpMethod {
  return (ENVELOPE_METHODS as readonly string[]).includes(value);
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

const requestAad = (clientId: string, ts: number): string =>
  `${PROTOCOL_VERSION}|${clientId}|${ts}|c2s`;

const responseAad = (requestNonce: string): string => `${PROTOCOL_VERSION}|${requestNonce}|s2c`;

/* ---------- request ---------- */

export interface SealRequestInput {
  readonly clientId: string;
  readonly secret: string;
  readonly method: string;
  /** Path and query of the original request, e.g. `/trpc/a?batch=1`. */
  readonly url: string;
  readonly body?: string | undefined;
  /** Current time in ms. */
  readonly now: number;
}

export interface SealedRequest {
  readonly envelope: RequestEnvelope;
  /** Needed later to open the matching response. */
  readonly nonce: string;
}

export function sealRequest(input: SealRequestInput): SealedRequest {
  const { nonce, data } = encrypt(
    input.secret,
    'c2s',
    requestAad(input.clientId, input.now),
    JSON.stringify({ m: input.method.toUpperCase(), u: input.url, b: input.body }),
  );
  return {
    envelope: { v: PROTOCOL_VERSION, c: input.clientId, t: input.now, e: data },
    nonce,
  };
}

/** Accepts a raw JSON string or an already-parsed object. Returns null if malformed. */
export function parseRequestEnvelope(raw: unknown): RequestEnvelope | null {
  const value = typeof raw === 'string' ? parseJson(raw) : raw;
  if (!isRecord(value)) {
    return null;
  }
  const { v, c, t, e } = value;
  if (
    v !== PROTOCOL_VERSION ||
    typeof c !== 'string' ||
    !CLIENT_ID_PATTERN.test(c) ||
    typeof t !== 'number' ||
    !Number.isFinite(t) ||
    typeof e !== 'string'
  ) {
    return null;
  }
  return { v, c, t, e };
}

export interface OpenedRequest {
  readonly clientId: string;
  readonly nonce: string;
  readonly timestamp: number;
  readonly method: HttpMethod;
  readonly url: string;
  readonly body: string | undefined;
}

export interface OpenRequestInput {
  readonly envelope: RequestEnvelope;
  readonly secret: string;
  readonly now: number;
  readonly maxAgeSeconds?: number;
  readonly clockSkewSeconds?: number;
}

export type OpenRequestResult =
  | { readonly ok: true; readonly value: OpenedRequest }
  | { readonly ok: false; readonly reason: OpenFailure };

export function openRequest(input: OpenRequestInput): OpenRequestResult {
  const { envelope, secret, now } = input;
  const maxAgeMs = (input.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS) * 1000;
  const skewMs = (input.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS) * 1000;

  if (now - envelope.t > maxAgeMs) {
    return { ok: false, reason: 'expired' };
  }
  if (envelope.t - now > skewMs) {
    return { ok: false, reason: 'future' };
  }
  const opened = decrypt(secret, 'c2s', requestAad(envelope.c, envelope.t), envelope.e);
  if (opened === null) {
    return { ok: false, reason: 'decrypt' };
  }
  const payload = parseJson(opened.plaintext);
  if (!isRecord(payload)) {
    return { ok: false, reason: 'malformed' };
  }
  const { m, u, b } = payload;
  const method = typeof m === 'string' ? m : '';
  if (
    !isHttpMethod(method) ||
    typeof u !== 'string' ||
    !u.startsWith('/') ||
    (b !== undefined && typeof b !== 'string')
  ) {
    return { ok: false, reason: 'malformed' };
  }
  return {
    ok: true,
    value: {
      clientId: envelope.c,
      nonce: opened.nonce,
      timestamp: envelope.t,
      method,
      url: u,
      body: b,
    },
  };
}

/* ---------- response ---------- */

export interface SealResponseInput {
  readonly secret: string;
  /** Nonce of the request being answered. */
  readonly requestNonce: string;
  readonly contentType: string;
  readonly body: string;
}

export function sealResponse(input: SealResponseInput): ResponseEnvelope {
  const { data } = encrypt(
    input.secret,
    's2c',
    responseAad(input.requestNonce),
    JSON.stringify({ ct: input.contentType, b: input.body }),
  );
  return { v: PROTOCOL_VERSION, e: data };
}

export interface OpenResponseInput {
  readonly secret: string;
  readonly requestNonce: string;
  readonly raw: string;
}

export function openResponse(
  input: OpenResponseInput,
): { readonly contentType: string; readonly body: string } | null {
  const envelope = parseJson(input.raw);
  if (!isRecord(envelope)) {
    return null;
  }
  const { v, e } = envelope;
  if (v !== PROTOCOL_VERSION || typeof e !== 'string') {
    return null;
  }
  const opened = decrypt(input.secret, 's2c', responseAad(input.requestNonce), e);
  if (opened === null) {
    return null;
  }
  const payload = parseJson(opened.plaintext);
  if (!isRecord(payload)) {
    return null;
  }
  const { ct, b } = payload;
  if (typeof ct !== 'string' || typeof b !== 'string') {
    return null;
  }
  return { contentType: ct, body: b };
}
