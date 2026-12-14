// SPDX-License-Identifier: AGPL-3.0-or-later

import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["src/**/*.test.ts", "test/**/*.test.ts"],
    exclude: ["**/node_modules/**", "**/dist/**", "**/.pnpm-store/**"],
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
        statements: 90,
        branches: 85,
        functions: 90,
        lines: 90,
      },
    },
  },
});
