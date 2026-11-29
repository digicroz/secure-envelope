import type { EnvelopeMode } from '../core/index.js';
import type { ReplayStore } from './replay-store.js';

export const isEnvelopeMode = (value: unknown): value is EnvelopeMode =>
  value === 'off' || value === 'monitor' || value === 'enforce';

/** Parses an env value such as `process.env.SECURE_ENVELOPE_MODE`. Unknown values use `fallback`. */
export function modeFromEnv(value: string | undefined, fallback: EnvelopeMode): EnvelopeMode {
  return isEnvelopeMode(value) ? value : fallback;
}

/** A fixed mode. Simplest option when no runtime switch is needed. */
export function staticMode(mode: EnvelopeMode): () => EnvelopeMode {
  return () => mode;
}

export interface CachedModeOptions {
  /** How long a loaded mode is reused. Default 5000 ms. */
  readonly ttlMs?: number;
  /** Used until the first successful load, and when nothing is stored. Default 'monitor'. */
  readonly fallback?: EnvelopeMode;
}

/**
 * Wraps a loader (database, Redis, config service) with caching so `getMode` is cheap per request.
 * The loader may return null/undefined (nothing stored) or throw (keeps the last known mode).
 */
export function createCachedMode(
  load: () => Promise<string | null | undefined>,
  options: CachedModeOptions = {},
): () => Promise<EnvelopeMode> {
  const ttlMs = options.ttlMs ?? 5000;
  const fallback = options.fallback ?? 'monitor';
  let cached = fallback;
  let loadedAt = 0;

  return async () => {
    const now = Date.now();
    if (now - loadedAt < ttlMs) {
      return cached;
    }
    try {
      const stored = await load();
      cached = isEnvelopeMode(stored) ? stored : fallback;
      loadedAt = now;
    } catch {
      // keep the last known mode
    }
    return cached;
  };
}

/** The slice of a node-redis (v4+) client these helpers need. */
export interface RedisLike {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, options?: { NX?: true; EX?: number }): Promise<string | null>;
}

/** Shared replay store. Works across workers and instances. */
export function createRedisReplayStore(redis: RedisLike, prefix = 'se:nonce:'): ReplayStore {
  return {
    claim: async (key, ttlSeconds) =>
      (await redis.set(`${prefix}${key}`, '1', { NX: true, EX: ttlSeconds })) === 'OK',
  };
}

/** Mode persisted in Redis, e.g. changed from an admin panel. Pair with `createCachedMode`. */
export function createRedisModeStore(
  redis: RedisLike,
  key = 'settings:secureEnvelope:mode',
): {
  get: () => Promise<EnvelopeMode | null>;
  set: (mode: EnvelopeMode) => Promise<void>;
} {
  return {
    get: async () => {
      const value = await redis.get(key);
      return isEnvelopeMode(value) ? value : null;
    },
    set: async (mode) => {
      await redis.set(key, mode);
    },
  };
}
