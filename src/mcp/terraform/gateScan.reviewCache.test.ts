// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

// The scanner is doubled and the cache in front of it is real: a double that reads a file the
// pull request changes stands for a scanner (Checkov, Trivy) that evaluates `file()` or walks deep.
const doubled = vi.hoisted(() => ({ roots: [] as string[], read: "" }));
vi.mock("#src/mcp/terraform/secretScan", () => ({
  scanAddedSecrets: vi.fn(async () => ({ ran: true, concerns: [] })),
}));
vi.mock("#src/mcp/terraform/scanners", async (orig) => {
  const actual = (await orig()) as Record<string, unknown>;
  const { buildConcern } = await import("#src/mcp/terraform/types");
  return {
    ...actual,
    runScanners: vi.fn(async (root: string) => {
      doubled.roots.push(root);
      const text = readFileSync(join(root, doubled.read), "utf8");
      return [
        {
          source: "checkov",
          ran: true,
          concerns: text.includes("public")
            ? [
                buildConcern({
                  source: "checkov",
                  rule: "CKV_AWS_20",
                  file: "main.tf",
                  line: 1,
                  severity: "critical",
                  category: "security",
                  evidence: "public bucket",
                  remediation_hint: null,
                }),
              ]
            : [],
        },
      ];
    }),
  };
});

import { runFindingsGate } from "#src/gate/findingsGate";
import { scanGate } from "#src/mcp/terraform/gateScan";
import { clearScannerCache } from "#src/mcp/terraform/scannerCache";

const dirs: string[] = [];
const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", args, { cwd, stdio: ["ignore", "pipe", "pipe"] }).toString();

afterEach(() => {
  vi.unstubAllEnvs();
  clearScannerCache();
  doubled.roots.length = 0;
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** A repository whose pull request changes only `file`, which the scanner double reads. */
function pullRequestChanging(file: string, before: string, after: string): string {
  const cwd = mkdtempSync(join(tmpdir(), "review-cache-"));
  dirs.push(cwd);
  writeFileSync(join(cwd, "main.tf"), "# root\n");
  mkdirSync(join(cwd, dirname(file)), { recursive: true });
  writeFileSync(join(cwd, file), before);
  git(cwd, "init", "-q", "-b", "main");
  git(cwd, "config", "user.email", "t@example.com");
  git(cwd, "config", "user.name", "t");
  git(cwd, "config", "commit.gpgsign", "false");
  git(cwd, "add", "-A");
  git(cwd, "commit", "-qm", "base");
  git(cwd, "update-ref", "refs/remotes/origin/main", "HEAD");
  git(cwd, "checkout", "-qb", "feature");
  writeFileSync(join(cwd, file), after);
  git(cwd, "commit", "-qam", "change");
  vi.stubEnv("GITHUB_BASE_REF", "main");
  vi.stubEnv("GITHUB_EVENT_NAME", "pull_request");
  doubled.read = file;
  return cwd;
}

async function review(cwd: string) {
  const head = git(cwd, "rev-parse", "HEAD").trim();
  const base = git(cwd, "rev-parse", "main").trim();
  return runFindingsGate(
    { cwd, severityThreshold: "low", review: { baseSha: base, headSha: head } } as never,
    (ctx, reviewed) => scanGate(ctx, undefined, reviewed),
  );
}

describe("a pull request's review scans its base and head separately", () => {
  it.each([
    [
      "a Terraform file nine directories down",
      "a/b/c/d/e/f/g/h/i/main.tf",
      "private",
      "public-read",
    ],
    ["a policy document file() reads", "policy.json", '{"a": "private"}', '{"a": "public"}'],
  ])(
    "introduces what a change to %s adds, instead of reading it as unchanged",
    async (_what, file, before, after) => {
      const cwd = pullRequestChanging(file, before, after);
      const run = await review(cwd);
      expect(run.judged).toHaveLength(1);
      expect(run.verdict).toBe("fail");
      // one scan of the base and one of the head: the two trees differ
      expect(new Set(doubled.roots).size).toBe(2);
    },
  );
});
