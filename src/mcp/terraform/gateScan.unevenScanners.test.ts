// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("#src/mcp/terraform/secretScan", () => ({
  scanAddedSecrets: vi.fn(async () => ({ ran: true, concerns: [] })),
}));

import { type ScanScanners, scanGate } from "#src/mcp/terraform/gateScan";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", args, { cwd, stdio: ["ignore", "pipe", "pipe"] })
    .toString()
    .trim();

/** a pull request that changes one bucket, with a temporary directory for its base checkout */
function pullRequest() {
  const root = mkdtempSync(join(tmpdir(), "uneven-scanners-"));
  const scratch = mkdtempSync(join(tmpdir(), "uneven-scanners-tmp-"));
  dirs.push(root, scratch);
  const commit = (bucket: string) => {
    writeFileSync(
      join(root, "main.tf"),
      `resource "aws_s3_bucket" "a" {\n  bucket = "${bucket}"\n}\n`,
    );
    git(root, "add", "-A");
    git(root, "commit", "-qm", bucket);
    return git(root, "rev-parse", "HEAD");
  };
  git(root, "init", "-q", "-b", "main");
  git(root, "config", "user.email", "t@example.com");
  git(root, "config", "user.name", "t");
  git(root, "config", "commit.gpgsign", "false");
  return { root, scratch, baseSha: commit("a"), headSha: commit("b") };
}

describe("a review whose base and head were not scanned by the same scanners", () => {
  for (const side of ["base", "head"] as const) {
    it(`names the scanner missing from the ${side} and why it did not run`, async () => {
      const { root, scratch, baseSha, headSha } = pullRequest();
      const scan = async (dir: string) => {
        const failed = dir.includes("scan-delta-base-") === (side === "base");
        return [
          { source: "trivy" as const, ran: true, concerns: [] },
          failed
            ? { source: "checkov" as const, ran: false, skipped_reason: "timed out", concerns: [] }
            : { source: "checkov" as const, ran: true, concerns: [] },
        ];
      };
      const scanners: ScanScanners = {
        runScannersCached: scan,
        runScanners: scan,
        changedTerraformFiles: () => null,
      };
      const result = await scanGate(
        { payload: { cwd: root }, tmpdir: scratch } as Parameters<typeof scanGate>[0],
        scanners,
        { baseSha, headSha },
      );
      expect(result?.delta).toBeUndefined();
      const gap =
        "the base and head scans ran different scanners, so no delta was computed " +
        `(checkov did not run on the ${side}: timed out)`;
      expect(result?.coverage?.gaps).toContain(gap);
      expect(result?.coverage?.counted).toContain(gap);
    });
  }
});
