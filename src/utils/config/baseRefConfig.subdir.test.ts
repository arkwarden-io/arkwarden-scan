// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { resolveGateSettings } from "#src/gate/settings";
import { readConfigAtBaseRef } from "#src/utils/config/baseRefConfig";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
    cwd,
    encoding: "utf-8",
  }).trim();

/**
 * A checkout of a pull request whose base (`origin/main`) carries `.arkwarden.yml` in `sub` (the
 * scanned directory: the repository root when `sub` is "."), and whose head adds a file.
 */
function pullRequestCheckout(sub: string): { root: string; scanned: string } {
  const root = mkdtempSync(join(tmpdir(), "iw-base-config-subdir-"));
  dirs.push(root);
  const scanned = join(root, sub);
  git(root, "init", "-q", "-b", "main");
  mkdirSync(scanned, { recursive: true });
  writeFileSync(join(scanned, "main.tf"), 'resource "aws_s3_bucket" "b" {}\n');
  writeFileSync(join(scanned, ".arkwarden.yml"), "severity_threshold: critical\n");
  git(root, "add", "-A");
  git(root, "commit", "-qm", "base");
  git(root, "update-ref", "refs/remotes/origin/main", "HEAD");
  git(root, "checkout", "-qb", "pr");
  writeFileSync(join(scanned, "extra.tf"), "# the change\n");
  git(root, "add", "-A");
  git(root, "commit", "-qm", "change");
  return { root, scanned };
}

const prEnv = {
  GITHUB_EVENT_NAME: "pull_request",
  GITHUB_BASE_REF: "main",
} as NodeJS.ProcessEnv;

describe("the base config of a scanned subdirectory", () => {
  it.each([".", "infra", "stacks/prod"])(
    "is read relative to the scanned directory (%s), not the repository root",
    (sub) => {
      const { scanned } = pullRequestCheckout(sub);
      const source = readConfigAtBaseRef(scanned, "main");
      expect(source.kind).toBe("file");
      if (source.kind === "file") expect(source.raw).toContain("severity_threshold: critical");
    },
  );

  it.each([".", "infra"])(
    "gives a pull request run the same settings a push run reads (%s)",
    (sub) => {
      const { scanned } = pullRequestCheckout(sub);
      expect(resolveGateSettings(scanned, {}, prEnv).severityThreshold).toBe("critical");
    },
  );
});
