// SPDX-License-Identifier: AGPL-3.0-or-later
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { builtinModules } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * The runner executes `action/dist/index.mjs` from the checkout, so the committed file is what
 * ships. It must be exactly what the sources build to: rebuild with `pnpm build:action` and
 * commit it with any change to what the Action imports.
 */
const root = new URL("../../", import.meta.url).pathname;
const committed = join(root, "action", "dist", "index.mjs");

describe("the Action bundle", () => {
  it("is what the sources build to, notices included", { timeout: 120_000 }, () => {
    const dir = mkdtempSync(join(tmpdir(), "action-bundle-"));
    try {
      execFileSync(process.execPath, [join(root, "scripts", "build-action.mjs"), dir], {
        cwd: root,
        stdio: ["ignore", "ignore", "pipe"],
      });
      for (const file of ["index.mjs", "THIRD_PARTY_LICENSES.txt"]) {
        const same =
          readFileSync(join(dir, file), "utf8") ===
          readFileSync(join(root, "action", "dist", file), "utf8");
        expect(same, `action/dist/${file} is stale: run \`pnpm build:action\` and commit it`).toBe(
          true,
        );
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("imports nothing but Node's own modules at run time", () => {
    // code lines only: the bundled sources' JSDoc names modules in `import('...')` types
    const code = readFileSync(committed, "utf8")
      .split("\n")
      .filter((line) => !/^\s*(\*|\/\/|\/\*)/.test(line))
      .join("\n");
    const specifiers = [
      ...code.matchAll(/^import\s[^"']*["']([^"']+)["']/gm),
      ...code.matchAll(/\bimport\(\s*["']([^"']+)["']\s*\)/g),
      ...code.matchAll(/__require\(\s*["']([^"']+)["']\s*\)/g),
    ].map((m) => m[1] as string);
    expect(specifiers.length).toBeGreaterThan(0);
    const builtins = new Set(builtinModules);
    for (const s of specifiers) {
      expect(s.startsWith("node:") || builtins.has(s), s).toBe(true);
    }
  });
});
