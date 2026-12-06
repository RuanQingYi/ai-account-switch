import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const rootDir = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@accsw/core': path.join(rootDir, 'packages/core/src/index.ts'),
      '@accsw/providers': path.join(rootDir, 'packages/providers/src/index.ts'),
      '@accsw/server': path.join(rootDir, 'packages/server/src/index.ts'),
    },
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    setupFiles: ['tests/setup.ts'],
    testTimeout: 30000,
    hookTimeout: 20000,
    pool: 'forks',
  },
});
