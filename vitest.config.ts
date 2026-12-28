import { defineConfig } from 'vitest/config';

// The unit tests of the Challenge. The protocol checks stay in scripts/phase-checks.ts, and the
// browser tests in e2e/ belong to Playwright.
export default defineConfig({ test: { include: ['src/**/*.test.ts'] } });
