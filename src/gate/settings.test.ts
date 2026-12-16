// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type GateScan, runFindingsGate } from "#src/gate/findingsGate";
import type { GateScanContext } from "#src/mcp/terraform/gateScan";
import { markTreeUntrusted, resetTreeTrust } from "#src/mcp/terraform/treeTrust";
import { log } from "#src/utils/cli";
import { resolveToolSelection } from "#src/utils/config/toolSelection";

const FULL_CONFIG = [
  "severity_threshold: medium",
  "tools_enabled: -trivy",
  "iac_languages: terraform",
  "repeated_literal_threshold: 5",
  "identifier_style: snake_case",
  "naming:",
  "  preset: azure-caf",
  "var_files:",
  "  - envs/prod=prod.tfvars",
  "",
].join("\n");

let dir: string;
let seen: GateScanContext | undefined;
const scan: GateScan = async (ctx) => {
  seen = ctx;
  return { concerns: [], baseline: { keys: null }, coverage: { gaps: [], counted: [] } };
};

/** an environment with no CI: the tree is not a pull request's, and nothing names a base */
const NO_CI: NodeJS.ProcessEnv = {};

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "gate-settings-"));
  seen = undefined;
});
afterEach(() => {
  vi.restoreAllMocks();
  resetTreeTrust();
  rmSync(dir, { recursive: true, force: true });
});

const gate = (extra: Parameters<typeof runFindingsGate>[0] extends infer O ? Partial<O> : never) =>
  runFindingsGate({ cwd: dir, env: NO_CI, ...extra }, scan);

const trivyRuns = (ctx: GateScanContext | undefined) =>
  resolveToolSelection(ctx?.payload ?? {}).enabled("trivy");

describe("the .arkwarden.yml scan keys on a trusted tree", () => {
  it("feeds every scan key the gate reads into the scan", async () => {
    writeFileSync(join(dir, ".arkwarden.yml"), FULL_CONFIG);
    await gate({});
    expect(seen?.payload).toMatchObject({
      severityThreshold: "medium",
      repeatedLiteralThreshold: 5,
      identifierStyle: "snake_case",
      varFiles: [{ root: "envs/prod", file: "prod.tfvars" }],
    });
    expect(seen?.payload.naming).not.toBeNull();
    expect(trivyRuns(seen)).toBe(false);
  });

  it("does not read iac_languages, which no scanner of the gate uses", async () => {
    writeFileSync(join(dir, ".arkwarden.yml"), FULL_CONFIG);
    await gate({});
    expect(seen?.payload.iacLanguages).toBeUndefined();
  });

  it("lets an explicit flag or input win over the file, and the file over the default", async () => {
    writeFileSync(
      join(dir, ".arkwarden.yml"),
      "severity_threshold: medium\ntools_enabled: -trivy\n",
    );
    await gate({ severityThreshold: "high", toolsEnabled: "trivy" });
    expect(seen?.payload.severityThreshold).toBe("high");
    expect(trivyRuns(seen)).toBe(true);
    rmSync(join(dir, ".arkwarden.yml"));
    await gate({});
    expect(seen?.payload).toMatchObject({
      severityThreshold: "low",
      identifierStyle: "off",
      naming: null,
      repeatedLiteralThreshold: undefined,
      varFiles: undefined,
    });
    expect(trivyRuns(seen)).toBe(true);
  });

  it("puts the file's tool list after the flavor", async () => {
    writeFileSync(join(dir, ".arkwarden.yml"), "tools_enabled: -tflint\n");
    await gate({ flavor: "full" });
    expect(resolveToolSelection(seen?.payload ?? {}).enabled("tflint")).toBe(false);
  });

  it("does not read scan_scope: the gate scans the whole tree, and says so", async () => {
    const info = vi.spyOn(log, "info");
    writeFileSync(join(dir, ".arkwarden.yml"), "scan_scope: diff\n");
    await gate({});
    expect(seen?.payload.scanScope).toBe("full");
    expect(info.mock.calls.flat().join("\n")).toContain("scan_scope is not read");
  });

  it("is inconclusive, scanning nothing, when the file holds a value that is not one", async () => {
    writeFileSync(join(dir, ".arkwarden.yml"), "severity_threshold: loud\n");
    const run = await gate({});
    expect(seen).toBeUndefined();
    expect(run).toMatchObject({ verdict: "inconclusive", failed: true });
    expect(run.gaps.join("\n")).toContain("the scan settings could not be read");
  });
});

describe("the .arkwarden.yml scan keys on an untrusted tree", () => {
  beforeEach(() => markTreeUntrusted("not given --trust-tree"));

  it("drops the head's gate-relevant keys with no base to read them from: a hostile -trivy does not take", async () => {
    const warning = vi.spyOn(log, "warning");
    writeFileSync(join(dir, ".arkwarden.yml"), FULL_CONFIG);
    await gate({});
    expect(trivyRuns(seen)).toBe(true);
    expect(seen?.payload).toMatchObject({
      severityThreshold: "low",
      repeatedLiteralThreshold: undefined,
      identifierStyle: "off",
      naming: null,
      varFiles: undefined,
    });
    const said = warning.mock.calls.flat().join("\n");
    expect(said).toContain("the tree is not trusted");
    expect(said).toContain("tools_enabled");
  });

  it("still lets an explicit flag set what the file may not", async () => {
    writeFileSync(join(dir, ".arkwarden.yml"), "tools_enabled: -trivy\n");
    await gate({ toolsEnabled: "-checkov", severityThreshold: "medium" });
    expect(trivyRuns(seen)).toBe(true);
    expect(resolveToolSelection(seen?.payload ?? {}).enabled("checkov")).toBe(false);
    expect(seen?.payload.severityThreshold).toBe("medium");
  });

  it("takes them from the base branch when there is one", async () => {
    const git = (...args: string[]) =>
      execFileSync("git", args, { cwd: dir, stdio: ["ignore", "pipe", "ignore"] });
    git("init", "-q", "-b", "main");
    git("config", "user.email", "t@example.com");
    git("config", "user.name", "t");
    git("config", "commit.gpgsign", "false");
    writeFileSync(join(dir, ".arkwarden.yml"), "severity_threshold: medium\n");
    git("add", "-A");
    git("commit", "-q", "-m", "base");
    git("update-ref", "refs/remotes/origin/main", "HEAD");
    git("checkout", "-q", "-b", "feature");
    writeFileSync(
      join(dir, ".arkwarden.yml"),
      "severity_threshold: critical\ntools_enabled: -trivy\n",
    );
    git("commit", "-q", "-am", "loosen the gate");
    await runFindingsGate({ cwd: dir, env: { GITHUB_BASE_REF: "main" } }, scan);
    expect(seen?.payload.severityThreshold).toBe("medium");
    expect(trivyRuns(seen)).toBe(true);
  });
});
