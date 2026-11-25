import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/bin.ts'],
  format: ['esm'],
  target: 'node22',
  platform: 'node',
  outDir: 'dist',
  clean: true,
  sourcemap: true,
  noExternal: ['@accsw/core', '@accsw/providers', '@accsw/server'],
  external: ['koffi', '@hono/node-server', 'hono', 'commander', 'zod'],
  banner: {
    js: '#!/usr/bin/env node',
  },
});
