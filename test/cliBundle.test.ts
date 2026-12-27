// SPDX-License-Identifier: AGPL-3.0-only

/**
 * The release publishes the bundled command (`pnpm build:cli`), and the other tests run the sources.
 * This builds that file, moves it away from the repository's node_modules and scans the bad fixture
 * with it, so a bundle that starts but cannot scan does not pass. The third-party scanners are not
 * needed: the native rules alone must report.
 */
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const root = fileURLToPath(new URL("..", import.meta.url));
const dir = mkdtempSync(join(tmpdir(), "cli-bundle-"));
const node = (...args: string[]) =>
  spawnSync(process.execPath, args, { cwd: dir, encoding: "utf8", timeout: 60_000 });

describe("the bundled command", () => {
  beforeAll(() => {
    const built = node(join(root, "scripts", "build-cli.mjs"), dir);
    expect(built.stderr).toBe("");
    expect(built.status).toBe(0);
    cpSync(join(root, "fixtures", "terraform-bad"), join(dir, "tree"), { recursive: true });
  }, 60_000);
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("prints the package's version", () => {
    const { version } = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
    expect(node("arkwarden-scan.mjs", "--version").stdout.trim()).toBe(version);
  });

  it("scans a tree and reports what the native rules find", () => {
    const run = node(
      "arkwarden-scan.mjs",
      "tree",
      "--format",
      "json",
      "--details",
      "full",
      "--fail-on",
      "never",
    );
    expect(run.status, run.stderr).toBe(0);
    const result = JSON.parse(run.stdout);
    expect(result.scanned).toBe(true);
    expect(result.findings.map((f: { rule_id: string }) => f.rule_id)).toContain(
      "arkwarden:missing-required-version",
    );
  });
});
