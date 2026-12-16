// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("#src/mcp/terraform/secretScan", () => ({
  scanAddedSecrets: vi.fn(async () => ({ ran: true, concerns: [] })),
}));

import { runFindingsGate } from "#src/gate/findingsGate";
import { type ScanScanners, scanGate } from "#src/mcp/terraform/gateScan";
import { buildConcern, type Concern } from "#src/mcp/terraform/types";

const dirs: string[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", args, { cwd, stdio: ["ignore", "pipe", "pipe"] }).toString();

const bucket = 'resource "aws_s3_bucket" "a" {\n  bucket = "a"\n}\n';

const finding = (file: string): Concern =>
  buildConcern({
    source: "checkov",
    rule: "CKV_AWS_18",
    file,
    line: 1,
    severity: "high",
    category: "security",
    evidence: "access logging is off",
    remediation_hint: null,
  });

/** a pull request that adds Terraform in `infra/`, a directory the base does not have */
function pullRequestAddingDirectory(): { root: string; base: string; head: string } {
  const root = mkdtempSync(join(tmpdir(), "new-directory-"));
  dirs.push(root);
  writeFileSync(join(root, "README.md"), "# repo\n");
  git(root, "init", "-q", "-b", "main");
  git(root, "config", "user.email", "t@example.com");
  git(root, "config", "user.name", "t");
  git(root, "config", "commit.gpgsign", "false");
  git(root, "add", "-A");
  git(root, "commit", "-qm", "base");
  git(root, "update-ref", "refs/remotes/origin/main", "HEAD");
  const base = git(root, "rev-parse", "HEAD").trim();
  git(root, "checkout", "-qb", "feature");
  mkdirSync(join(root, "infra"));
  writeFileSync(join(root, "infra", "main.tf"), bucket);
  git(root, "add", "-A");
  git(root, "commit", "-qm", "add infra");
  vi.stubEnv("GITHUB_BASE_REF", "main");
  vi.stubEnv("GITHUB_EVENT_NAME", "pull_request");
  return { root, base, head: git(root, "rev-parse", "HEAD").trim() };
}

function scanning(...found: Concern[]): ScanScanners {
  const outcomes = async (cwd: string) => [
    // the base has no such directory, so a scanner has nothing there to report
    { source: "checkov" as const, ran: true, concerns: cwd.includes("infra") ? found : [] },
  ];
  return { runScannersCached: outcomes, runScanners: outcomes, changedTerraformFiles: () => null };
}

describe("a pull request that adds Terraform in a directory the base lacks", () => {
  it("scans it with no base findings, so every finding in it is introduced", async () => {
    const { root, base, head } = pullRequestAddingDirectory();
    const run = await runFindingsGate(
      {
        cwd: join(root, "infra"),
        severityThreshold: "low",
        review: { baseSha: base, headSha: head },
      },
      (ctx, review) => scanGate(ctx, scanning(finding("main.tf")), review),
    );
    expect(run.reviewed).toBe(true);
    expect(run.judged).toHaveLength(1);
    expect(run.gaps).toEqual([]);
    expect(run.verdict).toBe("fail");
  });

  it("passes when the added Terraform has nothing wrong with it", async () => {
    const { root, base, head } = pullRequestAddingDirectory();
    const run = await runFindingsGate(
      {
        cwd: join(root, "infra"),
        severityThreshold: "low",
        review: { baseSha: base, headSha: head },
      },
      (ctx, review) => scanGate(ctx, scanning(), review),
    );
    expect(run.gaps).toEqual([]);
    expect(run.verdict).toBe("pass");
  });
});
