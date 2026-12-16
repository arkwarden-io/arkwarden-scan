// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("#src/mcp/terraform/secretScan", () => ({
  scanAddedSecrets: vi.fn(async () => ({ ran: true, concerns: [] })),
}));

import { runFindingsGate } from "#src/gate/findingsGate";
import { type ScanScanners, scanGate } from "#src/mcp/terraform/gateScan";
import { buildConcern, type Concern } from "#src/mcp/terraform/types";
import { resetCheckedOutPrBase } from "#src/utils/config/gateBaseRef";

// A waiver is policy the pull request wrote, and it applies once merged. A pull request that
// edits one's expiry (or adds one) must not have it honoured in its own gate.

const dirs: string[] = [];
afterEach(() => {
  vi.unstubAllEnvs();
  resetCheckedOutPrBase();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", args, { cwd, stdio: ["ignore", "pipe", "pipe"] }).toString();

const finding = (line: number): Concern =>
  buildConcern({
    source: "checkov",
    rule: "CKV_AWS_18",
    file: "main.tf",
    line,
    severity: "high",
    category: "security",
    evidence: "access logging is off",
    remediation_hint: null,
  });

function scanning(...found: Concern[]): ScanScanners {
  const outcomes = async () => [{ source: "checkov" as const, ran: true, concerns: found }];
  return { runScannersCached: outcomes, runScanners: outcomes, changedTerraformFiles: () => null };
}

/** A repository on `main` holding `files`, with a pull request branch checked out. */
function pullRequest(files: Record<string, string>): string {
  const cwd = mkdtempSync(join(tmpdir(), "waiver-expiry-"));
  dirs.push(cwd);
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(cwd, rel)), { recursive: true });
    writeFileSync(join(cwd, rel), text);
  }
  git(cwd, "init", "-q", "-b", "main");
  git(cwd, "config", "user.email", "t@example.com");
  git(cwd, "config", "user.name", "t");
  git(cwd, "config", "commit.gpgsign", "false");
  git(cwd, "add", "-A");
  git(cwd, "commit", "-qm", "base");
  git(cwd, "update-ref", "refs/remotes/origin/main", "HEAD");
  git(cwd, "checkout", "-qb", "feature");
  vi.stubEnv("GITHUB_BASE_REF", "main");
  vi.stubEnv("GITHUB_EVENT_NAME", "pull_request");
  return cwd;
}

const bucket = 'resource "aws_s3_bucket" "a" {\n  bucket = "a"\n}\n';
const waiver = (expires: string) =>
  `# arkwarden:ignore:CKV_AWS_18: legacy expires=${expires}\n${bucket}`;

const gate = (cwd: string) =>
  runFindingsGate({ cwd, severityThreshold: "low" }, (ctx, review) =>
    scanGate(ctx, scanning(finding(2)), review),
  );

describe("a pull request's edit to a waiver's expiry", () => {
  it("does not revive an inline waiver that has lapsed on the base", async () => {
    const cwd = pullRequest({ "main.tf": waiver("2026-01-01") });
    expect((await gate(cwd)).verdict).toBe("fail");

    writeFileSync(join(cwd, "main.tf"), waiver("2099-01-01"));
    git(cwd, "commit", "-qam", "extend the waiver");
    const run = await gate(cwd);

    expect(run.open).toHaveLength(1);
    expect(run.verdict).toBe("fail");
  });

  it("does not honour a waiver the pull request adds", async () => {
    const cwd = pullRequest({ "main.tf": bucket });
    writeFileSync(join(cwd, "main.tf"), waiver("2099-01-01"));
    git(cwd, "commit", "-qam", "waive it");
    const run = await gate(cwd);
    expect(run.open).toHaveLength(1);
  });

  it("still honours a waiver the base carries unchanged, whatever else the change touches", async () => {
    const cwd = pullRequest({ "main.tf": waiver("2099-01-01") });
    writeFileSync(join(cwd, "main.tf"), `# a note\n${waiver("2099-01-01")}`);
    git(cwd, "commit", "-qam", "unrelated edit");
    const run = await runFindingsGate({ cwd, severityThreshold: "low" }, (ctx, review) =>
      scanGate(ctx, scanning(finding(3)), review),
    );
    expect(run.open).toHaveLength(0);
    expect(run.verdict).toBe("pass");
  });

  it("does not take an expiry the pull request wrote in .arkwarden.yml: the base's policy applies", async () => {
    const policy = (expires: string) =>
      `suppressions:\n  - rule: checkov:CKV_AWS_18\n    reason: legacy\n    paths: [main.tf]\n    expires: ${expires}\n`;
    const cwd = pullRequest({ "main.tf": bucket, ".arkwarden.yml": policy("2026-01-01") });
    writeFileSync(join(cwd, ".arkwarden.yml"), policy("2099-01-01"));
    git(cwd, "commit", "-qam", "extend the policy waiver");
    const run = await gate(cwd);
    expect(run.open).toHaveLength(1);
    expect(run.verdict).toBe("fail");
  });
});

describe("the same edit in a review against the base", () => {
  it("raises the finding again and does not pass", async () => {
    const cwd = pullRequest({ "main.tf": waiver("2026-01-01") });
    writeFileSync(join(cwd, "main.tf"), waiver("2099-01-01"));
    git(cwd, "commit", "-qam", "extend the waiver");
    const run = await runFindingsGate(
      {
        cwd,
        severityThreshold: "low",
        review: {
          baseSha: git(cwd, "rev-parse", "main").trim(),
          headSha: git(cwd, "rev-parse", "HEAD").trim(),
        },
      },
      (ctx, review) => scanGate(ctx, scanning(finding(2)), review),
    );
    expect(run.open).toHaveLength(1);
    expect(run.verdict).not.toBe("pass");
    expect(run.gaps.join(" ")).toContain("inline suppression");
  });
});
