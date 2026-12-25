// SPDX-License-Identifier: AGPL-3.0-only

import { defineConfig } from "vitest/config";

export default defineConfig({
  // `#src/*` resolves to src/ under this condition (package.json `imports`).
  resolve: { conditions: ["@arkwarden/source"] },
  ssr: { resolve: { conditions: ["@arkwarden/source"] } },
  test: {
    environment: "node",
    // many tests start real processes; five seconds is not enough for them on a busy machine
    testTimeout: 30_000,
    hookTimeout: 30_000,
    include: ["src/**/*.test.ts", "test/**/*.test.ts", "scripts/**/*.test.ts"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/.pnpm-store/**"],
    // clears the CI markers and a pull request's run context in every worker (see the file)
    setupFiles: ["./vitest.setup.ts"],
    // The sandbox runs from `@arkwarden/sandbox`. Inlined, its modules go through Vite like
    // ours: a test's `vi.mock` of `node:child_process` or of one of its subpaths reaches the
    // runner's own imports, and `vi.resetModules` resets its process-wide state (the host, the
    // network policy) together with the module that sets it (`src/mcp/sandboxHost.ts`).
    server: { deps: { inline: ["@arkwarden/sandbox"] } },
    // Coverage is opt-in (only collected with `--coverage`, i.e. `pnpm
    // test:coverage`) so the default `pnpm test` run stays fast.
    coverage: {
      provider: "v8",
      reporter: ["text-summary", "html"],
      include: ["src/**/*.ts"],
      exclude: ["src/**/*.test.ts"],
      // Still emit the report when a test fails, so the floor is always evaluated.
      reportOnFailure: true,
      // A ratchet: raise these as coverage grows, never lower them to turn a red
      // run green. The red run is the signal.
      thresholds: {
        statements: 93,
        branches: 86,
        functions: 95,
        lines: 95,
      },
    },
  },
});
