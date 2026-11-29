import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';

import { fromBase64Url, toBase64Url } from './base64url.js';

export type Direction = 'c2s' | 's2c';

const NONCE_LENGTH = 12;
const TAG_LENGTH = 16;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

/** Derives the per-client secret from the server master key. Server stores nothing per client. */
export function deriveClientSecret(masterKey: string, clientId: string): string {
  return toBase64Url(
    hkdf(
      sha256,
      textEncoder.encode(masterKey),
      textEncoder.encode(clientId),
      textEncoder.encode('se/client-secret'),
      32,
    ),
  );
}

function messageKey(secret: string, nonce: Uint8Array, direction: Direction): Uint8Array {
  return hkdf(
    sha256,
    textEncoder.encode(secret),
    nonce,
    textEncoder.encode(`se/v1/${direction}`),
    32,
  );
}

export interface Encrypted {
  readonly nonce: string;
  readonly data: string;
}

export function encrypt(
  secret: string,
  direction: Direction,
  aad: string,
  plaintext: string,
): Encrypted {
  const nonce = randomBytes(NONCE_LENGTH);
  const sealed = chacha20poly1305(
    messageKey(secret, nonce, direction),
    nonce,
    textEncoder.encode(aad),
  ).encrypt(textEncoder.encode(plaintext));
  const out = new Uint8Array(NONCE_LENGTH + sealed.length);
  out.set(nonce);
  out.set(sealed, NONCE_LENGTH);
  return { nonce: toBase64Url(nonce), data: toBase64Url(out) };
}

export function decrypt(
  secret: string,
  direction: Direction,
  aad: string,
  data: string,
): { readonly nonce: string; readonly plaintext: string } | null {
  const raw = fromBase64Url(data);
  if (raw === null || raw.length < NONCE_LENGTH + TAG_LENGTH) {
    return null;
  }
  const nonce = raw.subarray(0, NONCE_LENGTH);
  try {
    const opened = chacha20poly1305(
      messageKey(secret, nonce, direction),
      nonce,
      textEncoder.encode(aad),
    ).decrypt(raw.subarray(NONCE_LENGTH));
    return { nonce: toBase64Url(nonce), plaintext: textDecoder.decode(opened) };
  } catch {
    return null;
  }
}
