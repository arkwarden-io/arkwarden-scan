// SPDX-License-Identifier: AGPL-3.0-or-later

import { defineConfig, mergeConfig } from "vitest/config";
import base from "./vitest.config.ts";

// The Vitest config Stryker runs (stryker.config.json and
// stryker.command.config.json); `pnpm test` keeps using vitest.config.ts.
//
// Both Stryker configs name a `tsconfigFile` that does not exist, on purpose.
// Stryker rewrites the tsconfig it is given through the TypeScript compiler
// API, and TypeScript 7 has none, so the rewrite would crash before the first
// mutant. Vitest compiles through esbuild and never reads that file.
//
// Differences from vitest.config.ts:
// - no coverage: Stryker instruments the code itself;
// - `reporters` is pinned. With GITHUB_ACTIONS=true Vitest adds its
//   `github-actions` reporter, which appends a report to the step summary on
//   every run and prints an `::error` annotation for every failing test.
//   Stryker starts a run per mutant, and a killed mutant is a failing test, so
//   that reporter would flood the summary past GitHub's size limit and annotate
//   every killed mutant as an error.
//
// Stryker runs Vitest in worker threads, where `process.chdir()` throws: a test
// that needs a working directory has to be given one rather than change into it.
export default mergeConfig(
  base,
  defineConfig({
    test: {
      reporters: ["default"],
      coverage: { enabled: false },
    },
  }),
);
