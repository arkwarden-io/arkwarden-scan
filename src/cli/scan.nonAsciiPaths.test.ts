// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runScanCli } from "#src/cli/scan";
import { changedTerraformFiles } from "#src/mcp/terraform/scanners";
import { resetTreeTrust } from "#src/mcp/terraform/treeTrust";
import { resetCheckedOutPrBase } from "#src/utils/config/gateBaseRef";

/**
 * git quotes a non-ASCII path (`"r\303\251seau/main.tf"`) unless asked for NUL-separated names,
 * and a quoted name is in no directory: the change was then left out of the scan and passed.
 * The real command, its own scanners and a real repository; no `--trust-tree`, so no terraform
 * runs and the finding is the native rule's.
 */

const ROOT = `terraform {\n  backend "s3" {}\n}\n`;
const BAD = `resource "aws_db_instance" "db" {\n  password = "Sup3rS3cretPassw0rd!2024"\n}\n`;

let dir: string;
const git = (...args: string[]) =>
  execFileSync("git", args, { cwd: dir, stdio: ["ignore", "pipe", "ignore"] }).toString();

function write(files: Record<string, string>): void {
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
}

function commit(message: string): void {
  git("add", "-A");
  git("commit", "-q", "-m", message);
}

/** `main` (also `origin/main`) holds `files`; the checkout is then a branch off it. */
function repo(files: Record<string, string>): void {
  git("init", "-q", "-b", "main");
  git("config", "user.email", "t@example.com");
  git("config", "user.name", "t");
  git("config", "commit.gpgsign", "false");
  write(files);
  commit("base");
  git("update-ref", "refs/remotes/origin/main", "HEAD");
  git("checkout", "-q", "-b", "feature");
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "scan-accent-"));
  for (const name of [
    "GITHUB_BASE_REF",
    "GITHUB_EVENT_NAME",
    "GITHUB_WORKSPACE",
    "BUILD_REASON",
    "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
  ]) {
    vi.stubEnv(name, undefined);
  }
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  resetTreeTrust();
  resetCheckedOutPrBase();
  rmSync(dir, { recursive: true, force: true });
});

async function scan(cwd: string): Promise<{ code: number; files: string[] }> {
  const stdout: string[] = [];
  vi.spyOn(process.stdout, "write").mockImplementation((chunk: unknown) => {
    stdout.push(String(chunk));
    return true;
  });
  const code = await runScanCli({ args: [cwd, "--base", "main", "--format", "json"] });
  const doc = JSON.parse(stdout.join(""));
  return {
    code,
    files: doc.findings.filter((f: { new: boolean }) => f.new).map((f: { file: string }) => f.file),
  };
}

describe("a change under a non-ASCII path", () => {
  it("fails the gate when the accented folder is the only one changed", async () => {
    repo({ "réseau/main.tf": ROOT, "app/main.tf": ROOT });
    write({ "réseau/db.tf": BAD });
    commit("change");
    const { code, files } = await scan(dir);
    expect(files).toContain("réseau/db.tf");
    expect(code).toBe(1);
  });

  it("fails the gate when another root changed too", async () => {
    repo({ "réseau/main.tf": ROOT, "app/main.tf": ROOT });
    write({ "réseau/db.tf": BAD, "app/main.tf": `${ROOT}# harmless\n` });
    commit("change");
    const { code, files } = await scan(dir);
    expect(files).toContain("réseau/db.tf");
    expect(code).toBe(1);
  });

  it("fails the gate when the scanned directory's own name is non-ASCII", async () => {
    repo({ "réseau/app/main.tf": ROOT, "réseau/db/main.tf": ROOT });
    write({ "réseau/db/db.tf": BAD, "réseau/app/main.tf": `${ROOT}# harmless\n` });
    commit("change");
    const { code, files } = await scan(join(dir, "réseau"));
    expect(files).toContain("db/db.tf");
    expect(code).toBe(1);
  });

  it("fails the gate when a file was renamed into an accented name", async () => {
    repo({ "réseau/main.tf": ROOT, "réseau/db.tf": "# the database\n", "app/main.tf": ROOT });
    git("mv", "réseau/db.tf", "réseau/données.tf");
    write({ "réseau/données.tf": `# the database\n${BAD}`, "app/main.tf": `${ROOT}# x\n` });
    commit("change");
    const { code, files } = await scan(dir);
    expect(files).toContain("réseau/données.tf");
    expect(code).toBe(1);
  });

  it("keeps the files in a `scan_scope: diff` run, from the root and from a subdirectory", () => {
    repo({ "réseau/main.tf": ROOT, "réseau/db.tf": "# the database\n" });
    git("mv", "réseau/db.tf", "réseau/données.tf");
    commit("change");
    expect(changedTerraformFiles(dir)).toEqual(new Set(["réseau/données.tf"]));
    expect(changedTerraformFiles(join(dir, "réseau"))).toEqual(new Set(["données.tf"]));
  });
});
