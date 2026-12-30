// SPDX-License-Identifier: AGPL-3.0-only
/** A secret written in a merge commit is reported; one the base branch already had is not. */
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const report = vi.hoisted(() => ({ text: "", args: [] as string[] }));

vi.mock("#src/mcp/terraform/subprocess", async (importOriginal) => {
  const real = await importOriginal<typeof import("#src/mcp/terraform/subprocess")>();
  const fs = await import("node:fs");
  return {
    ...real,
    runAsync: async (_cmd: string, args: string[]) => {
      report.args = args;
      fs.writeFileSync(args[args.indexOf("-o") + 1] as string, report.text);
      return { status: 0, stdout: "", stderr: "", missing: false };
    },
  };
});

const { scanAddedSecrets } = await import("#src/mcp/terraform/secretScan");

let repo: string;
let tmp: string;
const git = (...args: string[]) =>
  execFileSync("git", args, { cwd: repo, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
const commit = (file: string, text: string) => {
  writeFileSync(join(repo, file), text);
  git("add", "-A");
  git("commit", "-q", "-m", file);
  return git("rev-parse", "HEAD").trim();
};
const hit = (path: string, line: number, sha: string) => ({
  rule_id: "marker",
  location: { path, start_line: line, end_line: line },
  attributes: { "git.sha": sha },
});

beforeEach(() => {
  repo = mkdtempSync(join(tmpdir(), "merge-secret-"));
  tmp = mkdtempSync(join(tmpdir(), "merge-secret-tmp-"));
  git("init", "-q", "-b", "main");
  git("config", "user.email", "t@example.com");
  git("config", "user.name", "t");
  git("config", "commit.gpgsign", "false");
});
afterEach(() => {
  rmSync(repo, { recursive: true, force: true });
  rmSync(tmp, { recursive: true, force: true });
});

describe("secrets in merge commits", () => {
  it("keeps a line only the merge writes, and drops one the base brought in", async () => {
    const base = commit("a.txt", "a\n");
    git("checkout", "-q", "-b", "feature");
    commit("b.txt", "b\n");
    git("checkout", "-q", "main");
    commit("onmain.tfvars", "marker-on-main\n");
    git("checkout", "-q", "feature");
    git("merge", "-q", "--no-commit", "--no-ff", "main");
    const merge = commit("new.tfvars", "x = 1\nmarker-in-merge\n");
    report.text = JSON.stringify({
      findings: [hit("onmain.tfvars", 1, merge), hit("new.tfvars", 2, merge)],
      scan: { state: "complete" },
    });

    const result = await scanAddedSecrets(repo, base, tmp);

    expect(report.args).toContain("--include=merges");
    expect(result.concerns.map((c) => c.location.file)).toEqual(["new.tfvars"]);
  });
});
