// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runScanCli } from "#src/cli/scan";
import type { GateScan } from "#src/gate/findingsGate";
import { type ScanScanners, scanGate } from "#src/mcp/terraform/gateScan";
import { parseCheckovOutput } from "#src/mcp/terraform/scanners";
import { RERAISED_LABEL } from "#src/mcp/terraform/suppressionReview";
import { resetTreeTrust } from "#src/mcp/terraform/treeTrust";
import type { ScannerOutcome } from "#src/mcp/terraform/types";
import { resetCheckedOutPrBase } from "#src/utils/config/gateBaseRef";

/**
 * `--base` end to end, through the real gate scan: only the scanner is a double. It answers from
 * the tree it is handed the way checkov does, so a live `#checkov:skip` hides its finding.
 */

const BUCKET = `resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n`;
const SKIPPED = `# checkov:skip=CKV_AWS_20: fine\n${BUCKET}`;
const EMPTY = "# nothing yet\n";

const failed = JSON.stringify({
  check_type: "terraform",
  results: {
    failed_checks: [
      {
        check_id: "CKV_AWS_20",
        check_name: "S3 Bucket has an ACL defined which allows public READ access.",
        check_result: { result: "FAILED" },
        file_path: "/main.tf",
        file_line_range: [2, 4],
        resource: "aws_s3_bucket.b",
        severity: "HIGH",
      },
    ],
  },
  summary: { passed: 0, failed: 1, skipped: 0, parsing_errors: 0 },
});
const skipped = JSON.stringify({
  check_type: "terraform",
  results: { failed_checks: [] },
  summary: { passed: 0, failed: 0, skipped: 1, parsing_errors: 0 },
});

function fakeCheckov(cwd: string): ScannerOutcome[] {
  const tf = readFileSync(join(cwd, "main.tf"), "utf8");
  const hidden = !tf.includes("aws_s3_bucket") || /#\s*checkov:skip=CKV_AWS_20/.test(tf);
  return [
    { source: "checkov", ran: true, concerns: parseCheckovOutput(hidden ? skipped : failed) },
  ];
}

const scanners: ScanScanners = {
  runScannersCached: async (cwd) => fakeCheckov(cwd),
  runScanners: async (cwd) => fakeCheckov(cwd),
  changedTerraformFiles: () => null,
};
const scan: GateScan = (ctx, review) => scanGate(ctx, scanners, review);

let dir: string;
const git = (...args: string[]) =>
  execFileSync("git", args, { cwd: dir, stdio: ["ignore", "pipe", "ignore"] }).toString();

/** `main` (also `origin/main`) holds `base`; the checkout is a branch that writes `head`. */
function repo(base: string, head: string): void {
  git("init", "-q", "-b", "main");
  git("config", "user.email", "t@example.com");
  git("config", "user.name", "t");
  git("config", "commit.gpgsign", "false");
  writeFileSync(join(dir, "main.tf"), base);
  git("add", "-A");
  git("commit", "-q", "-m", "base");
  git("update-ref", "refs/remotes/origin/main", "HEAD");
  git("checkout", "-q", "-b", "feature");
  writeFileSync(join(dir, "main.tf"), head);
  git("add", "-A");
  git("commit", "-q", "--allow-empty", "-m", "change");
}

describe("arkwarden-scan --base", () => {
  const out: string[] = [];
  const err: string[] = [];
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "scan-base-"));
    out.length = 0;
    err.length = 0;
    for (const name of [
      "GITHUB_BASE_REF",
      "GITHUB_EVENT_NAME",
      "GITHUB_WORKSPACE",
      "BUILD_REASON",
      "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
    ]) {
      vi.stubEnv(name, undefined);
    }
    vi.spyOn(console, "log").mockImplementation((s: unknown) => void out.push(String(s)));
    vi.spyOn(console, "error").mockImplementation((s: unknown) => void err.push(String(s)));
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    resetTreeTrust();
    resetCheckedOutPrBase();
    rmSync(dir, { recursive: true, force: true });
  });

  it("raises again the finding a #checkov:skip the change added hid, and fails the gate", async () => {
    repo(EMPTY, SKIPPED);
    const stdout: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation((chunk: unknown) => {
      stdout.push(String(chunk));
      return true;
    });
    const code = await runScanCli(
      { args: [dir, "--trust-tree", "--base", "main", "--format", "json"] },
      { scan },
    );
    const doc = JSON.parse(stdout.join(""));
    expect(code).toBe(1);
    expect(doc.verdict).toBe("fail");
    const finding = doc.findings.find(
      (f: { rule_id: string }) => f.rule_id === "checkov:CKV_AWS_20",
    );
    expect(finding).toMatchObject({ severity: "high", new: true });
    expect(finding.message).toContain(RERAISED_LABEL);
  });

  it("re-scans the copy without the added skip fresh, never through the scan cache", async () => {
    repo(EMPTY, SKIPPED);
    const cached: string[] = [];
    const fresh: string[] = [];
    const recording: ScanScanners = {
      runScannersCached: async (cwd) => {
        cached.push(cwd);
        return fakeCheckov(cwd);
      },
      runScanners: async (cwd) => {
        fresh.push(cwd);
        return fakeCheckov(cwd);
      },
      changedTerraformFiles: () => null,
    };
    vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    await runScanCli(
      { args: [dir, "--trust-tree", "--base", "main", "--format", "json"] },
      { scan: (ctx, review) => scanGate(ctx, recording, review) },
    );
    // a cache could hand the copy the result kept for the tree it was copied from
    expect(fresh).toHaveLength(1);
    expect(fresh[0]).not.toBe(dir);
    expect(cached).not.toContain(fresh[0]);
  });

  it("keeps open a finding the base has that the change skips, and is inconclusive", async () => {
    repo(BUCKET, SKIPPED);
    const stdout: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation((chunk: unknown) => {
      stdout.push(String(chunk));
      return true;
    });
    const code = await runScanCli(
      { args: [dir, "--trust-tree", "--base", "main", "--format", "json"] },
      { scan },
    );
    const doc = JSON.parse(stdout.join(""));
    // not introduced (the base has it), but no longer hidden, and the added skip is a gap
    expect(doc.counts).toMatchObject({ open: 1, new: 0, suppressed: 0 });
    expect(doc.verdict).toBe("inconclusive");
    expect(doc.gaps.join(" ")).toContain("inline suppression");
    expect(code).toBe(2);
  });

  it("keeps a skip the base already carries: nothing is introduced", async () => {
    repo(SKIPPED, `# a comment\n${SKIPPED}`);
    const code = await runScanCli(
      { args: [dir, "--trust-tree", "--base", "main", "-q"] },
      { scan },
    );
    expect(out.join("\n")).toMatch(/pass/);
    expect(code).toBe(0);
  });

  it("judges only what the change introduced: an old finding does not fail it", async () => {
    repo(BUCKET, `${BUCKET}# unrelated\n`);
    const code = await runScanCli(
      { args: [dir, "--trust-tree", "--base", "main", "-q"] },
      { scan },
    );
    expect(code).toBe(0);
  });

  it("fails the same finding without --base, when there is no baseline", async () => {
    repo(BUCKET, `${BUCKET}# unrelated\n`);
    const code = await runScanCli({ args: [dir, "--trust-tree", "-q"] }, { scan });
    expect(code).toBe(1);
  });

  it("exits 2 when the base branch cannot be read", async () => {
    repo(BUCKET, BUCKET);
    const code = await runScanCli({ args: [dir, "--trust-tree", "--base", "nope"] }, { scan });
    expect(code).toBe(2);
    expect(err.join("\n")).toContain("--base nope");
  });

  it("exits 2 when the CI run names a different base", async () => {
    repo(BUCKET, BUCKET);
    vi.stubEnv("GITHUB_BASE_REF", "release");
    const code = await runScanCli({ args: [dir, "--trust-tree", "--base", "main"] }, { scan });
    expect(code).toBe(2);
    expect(err.join("\n")).toContain("disagrees");
  });
});
