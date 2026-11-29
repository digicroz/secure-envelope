import { defineConfig } from 'tsdown';

export default defineConfig([
  {
    entry: {
      index: 'src/index.ts',
      'core/index': 'src/core/index.ts',
      'client/index': 'src/client/index.ts',
      'server/index': 'src/server/index.ts',
      'fastify/index': 'src/server/fastify.ts',
      'express/index': 'src/server/express.ts',
    },
    format: ['esm', 'cjs'],
    platform: 'neutral',
    dts: true,
    clean: true,
    sourcemap: false,
    target: 'es2023',
  },
  {
    entry: { cli: 'src/cli.ts' },
    format: ['esm'],
    platform: 'node',
    dts: false,
    clean: false,
    target: 'node22',
  },
]);
