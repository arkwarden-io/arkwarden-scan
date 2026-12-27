// SPDX-License-Identifier: AGPL-3.0-only
import { spawnSync } from "node:child_process";
import { existsSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
// `--out` is joined onto the repository root, so a scratch directory under the
// (ignored) results directory keeps the run out of the tree.
const out = join("test", "eval", "results", `run-test-${process.pid}`);

afterEach(() => {
  rmSync(join(repoRoot, out), { recursive: true, force: true });
});

describe("eval run", () => {
  it("writes the accuracy report into an output directory that does not exist yet", () => {
    const run = spawnSync(
      process.execPath,
      [
        "--conditions=@arkwarden/source",
        "test/eval/run.ts",
        "--target",
        "fixtures/terraform-dedup",
        "--out",
        out,
      ],
      // CI=true as on a runner, where the scanners go through the sandbox
      { cwd: repoRoot, encoding: "utf8", timeout: 120_000, env: { ...process.env, CI: "true" } },
    );
    expect(`${run.stdout}${run.stderr}`).toContain("accuracy: recall");
    expect(run.stderr).not.toContain("ENOENT");
    expect(run.status).toBe(0);
    expect(existsSync(join(repoRoot, out, "terraform-dedup.accuracy.json"))).toBe(true);
  }, 130_000);
});
