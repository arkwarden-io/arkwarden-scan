// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

const secretScan = vi.hoisted(() => ({
  scanAddedSecrets: vi.fn(async () => ({ ran: false, reason: "not under test", concerns: [] })),
}));
vi.mock("#src/mcp/terraform/secretScan", () => secretScan);

import { writeBaseline } from "#src/mcp/terraform/baseline";
import {
  type GateScanContext,
  runGateScan,
  type ScanScanners,
  scanGate,
} from "#src/mcp/terraform/gateScan";
import { lineageKeyOf } from "#src/mcp/terraform/lineage";
import { buildConcern, type Concern } from "#src/mcp/terraform/types";
import { log } from "#src/utils/cli";
import { parseToolSelection } from "#src/utils/config/toolSelection";

const tempDirs: string[] = [];

function makeDir(files: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "arkwarden-gate-scan-"));
  tempDirs.push(dir);
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(dir, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return dir;
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function makeCtx(cwd: string, payload: Record<string, unknown> = {}): GateScanContext {
  return {
    payload: { cwd, toolsEnabled: parseToolSelection("all"), ...payload },
    tmpdir: makeDir(),
  } as unknown as GateScanContext;
}

function concern(rule: string, file: string, severity: Concern["severity"]): Concern {
  return buildConcern({
    source: "trivy",
    rule,
    file,
    line: 2,
    severity,
    category: "security",
    evidence: `${rule} flagged`,
    remediation_hint: null,
  });
}

function fakeScanners(concerns: Concern[], changed: Set<string> | null = null) {
  const runScannersCached = vi.fn(async () => [{ source: "trivy" as const, ran: true, concerns }]);
  return {
    runScannersCached,
    runScanners: runScannersCached,
    changedTerraformFiles: () => changed,
  } satisfies ScanScanners;
}

const TF = 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n';

describe("scanGate: the sources a report may not clear", () => {
  const scanning = (): ScanScanners => {
    const runScannersCached = vi.fn(async () => [
      { source: "trivy" as const, ran: true, concerns: [concern("A", "main.tf", "low")] },
      { source: "checkov" as const, ran: false, disabled: true, concerns: [] },
      { source: "tflint" as const, ran: false, disabled: true, concerns: [] },
    ]);
    return { runScannersCached, runScanners: runScannersCached, changedTerraformFiles: () => null };
  };

  it("names neither a scanner with findings below the threshold nor one turned off", async () => {
    const cwd = makeDir({ "main.tf": TF });
    const result = await scanGate(makeCtx(cwd, { severityThreshold: "high" }), scanning());
    expect(result?.incompleteSources).toEqual([]);
    expect(result?.coverage?.gaps).toEqual([]);
  });

  it("names a scanner that was on but did not run", async () => {
    const outcomes = vi.fn(async () => [
      { source: "trivy" as const, ran: false, skipped_reason: "not installed", concerns: [] },
    ]);
    const cwd = makeDir({ "main.tf": TF });
    const result = await scanGate(makeCtx(cwd), {
      runScannersCached: outcomes,
      runScanners: outcomes,
      changedTerraformFiles: () => null,
    });
    expect(result?.incompleteSources).toEqual(["trivy"]);
  });

  it("names a scanner that ran but did not check everything", async () => {
    const outcomes = vi.fn(async () => [
      {
        source: "arkwarden" as const,
        ran: true,
        concerns: [],
        partial: [{ check: "arkwarden:file-too-large", reason: "main.tf was not read" }],
      },
    ]);
    const cwd = makeDir({ "main.tf": TF });
    const result = await scanGate(makeCtx(cwd), {
      runScannersCached: outcomes,
      runScanners: outcomes,
      changedTerraformFiles: () => null,
    });
    expect(result?.incompleteSources).toEqual(["arkwarden"]);
    expect(result?.coverage?.gaps).toEqual([]);
  });
});

describe("runGateScan", () => {
  it("applies the CONFIGURED threshold, whatever an agent scan later asks for", async () => {
    const cwd = makeDir({ "main.tf": TF });
    const high = concern("AVD-AWS-0001", "main.tf", "high");
    const low = concern("AVD-AWS-0002", "main.tf", "low");
    const ctx = makeCtx(cwd, { severityThreshold: "high" });

    const gate = await runGateScan(ctx, fakeScanners([high, low]));

    expect(gate?.map((c) => c.id)).toEqual([high.id]);
  });

  it("defaults to low, the same default terraform_scan uses", async () => {
    const cwd = makeDir({ "main.tf": TF });
    const low = concern("AVD-AWS-0002", "main.tf", "low");
    const info = concern("AVD-AWS-0003", "main.tf", "info");

    const gate = await runGateScan(makeCtx(cwd), fakeScanners([low, info]));

    expect(gate?.map((c) => c.id)).toEqual([low.id]);
  });

  it("honours a configured diff scope", async () => {
    const cwd = makeDir({ "main.tf": TF, "other.tf": TF });
    const inDiff = concern("AVD-AWS-0001", "main.tf", "high");
    const outside = concern("AVD-AWS-0001", "other.tf", "high");
    const ctx = makeCtx(cwd, { scanScope: "diff" });

    const gate = await runGateScan(ctx, fakeScanners([inDiff, outside], new Set(["main.tf"])));

    expect(gate?.map((c) => c.id)).toEqual([inDiff.id]);
  });

  it("annotates suppressed concerns rather than dropping them", async () => {
    // the gate drops suppressed concerns itself; the SARIF still records them.
    const tf = `# arkwarden:ignore:AVD-AWS-0001: accepted risk\n${TF}`;
    const cwd = makeDir({ "main.tf": tf });
    const c = concern("AVD-AWS-0001", "main.tf", "high");

    const gate = await runGateScan(makeCtx(cwd), fakeScanners([c]));

    expect(gate).toHaveLength(1);
    expect(gate?.[0]?.suppression).toBeDefined();
  });

  it("keeps a finding in Terraform JSON syntax, as the review does", async () => {
    const cwd = makeDir({ "main.tf": TF, "extra.tf.json": '{"resource": {}}' });
    const json = concern("CKV_AWS_18", "extra.tf.json", "critical");
    const vars = concern("CKV_AWS_18", "prod.auto.tfvars.json", "high");

    const gate = await runGateScan(makeCtx(cwd), fakeScanners([json, vars]));

    expect(gate?.map((c) => c.id).sort()).toEqual([json.id, vars.id].sort());
  });

  it.each([
    ["Terraform JSON syntax (CDK for Terraform output)", "cdk.tf.json", '{"resource": {}}'],
    ["OpenTofu configuration", "main.tofu", TF],
  ])("scans a checkout whose only configuration is %s", async (_what, name, text) => {
    const cwd = makeDir({ [name]: text });
    const found = concern("CKV_AWS_18", name, "critical");
    const scanners = fakeScanners([found]);

    const gate = await runGateScan(makeCtx(cwd), scanners);

    expect(scanners.runScannersCached).toHaveBeenCalledTimes(1);
    expect(gate?.map((c) => c.id)).toEqual([found.id]);
  });

  it("returns undefined for a checkout with no Terraform, without scanning", async () => {
    const cwd = makeDir({ "README.md": "# hi" });
    const scanners = fakeScanners([]);

    expect(await runGateScan(makeCtx(cwd), scanners)).toBeUndefined();
    expect(scanners.runScannersCached).not.toHaveBeenCalled();
  });
});

describe("the gate scan's log on a run that counts findings without naming them", () => {
  /** A merge request whose head adds an inline skip and a scanner skip comment over `main`. */
  function mergeRequest(): string {
    const cwd = makeDir({ "main.tf": TF });
    const git = (...args: string[]) =>
      execFileSync("git", args, { cwd, stdio: ["ignore", "pipe", "ignore"] });
    git("init", "-q", "-b", "main");
    git("config", "user.email", "t@example.com");
    git("config", "user.name", "t");
    git("config", "commit.gpgsign", "false");
    git("add", "-A");
    git("commit", "-q", "-m", "base");
    git("update-ref", "refs/remotes/origin/main", "HEAD");
    git("checkout", "-q", "-b", "feature");
    writeFileSync(
      join(cwd, "main.tf"),
      `# arkwarden:ignore:AVD-AWS-0001: accepted risk\n# checkov:skip=CKV_AWS_20: fine\n${TF}`,
    );
    git("commit", "-q", "-am", "mr");
    vi.stubEnv("GITLAB_CI", "true");
    vi.stubEnv("CI_PIPELINE_SOURCE", "merge_request_event");
    vi.stubEnv("CI_MERGE_REQUEST_IID", "22");
    vi.stubEnv("CI_MERGE_REQUEST_SOURCE_BRANCH_NAME", "feature");
    vi.stubEnv("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "main");
    return cwd;
  }
  const logged = (spy: { mock: { calls: unknown[][] } }) =>
    spy.mock.calls.map((c) => c.map(String).join(" ")).join("\n");

  it("names no rule, file or line of the suppressions the change adds", async () => {
    const cwd = mergeRequest();
    const warning = vi.spyOn(log, "warning");
    const c = concern("AVD-AWS-0001", "main.tf", "high");
    const gate = await runGateScan({ ...makeCtx(cwd), countsOnly: true }, fakeScanners([c]));
    // the gate is the same: the change's own waiver does not apply
    expect(gate?.[0]?.suppression).toBeUndefined();
    const text = logged(warning);
    expect(text).toContain("ignoring an inline suppression this pull request wrote");
    expect(text).toContain("adds 1 scanner skip comment(s)");
    expect(text).not.toContain("AVD-AWS-0001");
    expect(text).not.toContain("main.tf");
  });

  it("names them when the run's log may", async () => {
    const cwd = mergeRequest();
    const warning = vi.spyOn(log, "warning");
    await runGateScan(makeCtx(cwd), fakeScanners([concern("AVD-AWS-0001", "main.tf", "high")]));
    expect(logged(warning)).toContain("main.tf:");
  });
});

describe("scanGate: the baseline", () => {
  it("is the scanned directory's, the file --write-baseline writes, even on a runner", async () => {
    // concern keys are relative to the scanned directory, and so is the baseline that holds them
    const root = makeDir({ "infra/main.tf": TF });
    const infra = join(root, "infra");
    const c = concern("AVD-AWS-0001", "main.tf", "high");
    writeBaseline(infra, [c], "2026-01-01");
    for (const name of ["GITHUB_BASE_REF", "GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH"]) {
      vi.stubEnv(name, undefined);
    }
    vi.stubEnv("GITHUB_WORKSPACE", root);

    const result = await scanGate(makeCtx(infra), fakeScanners([c]));

    expect(result?.baseline?.keys).toEqual(new Set([lineageKeyOf(c, "aws_s3_bucket.b")]));
  });
});

describe("scanGate: Terraform below the walk's depth", () => {
  const DEEP = "a/b/c/d/e/f/g/h/i/main.tf";

  it("is inconclusive, not a scan of nothing, when the only Terraform lies below the depth limit", async () => {
    const dir = makeDir({ [DEEP]: TF, "README.md": "docs\n" });
    const scanners = fakeScanners([]);
    const result = await scanGate(makeCtx(dir), scanners);
    expect(result?.inconclusive?.join(" ")).toMatch(
      /no Terraform was found within 8 directory levels/,
    );
    expect(result?.concerns).toBeUndefined();
    expect(scanners.runScannersCached).not.toHaveBeenCalled();
  });

  it("still scans nothing, and says so, for a tree with no Terraform at all", async () => {
    const dir = makeDir({ "README.md": "docs\n", "a/b/notes.txt": "x\n" });
    expect(await scanGate(makeCtx(dir), fakeScanners([]))).toBeUndefined();
  });

  it("scans the Terraform it reaches when only some of it lies below the limit (the native pack names that depth as its own gap)", async () => {
    const dir = makeDir({ "main.tf": TF, [DEEP]: TF });
    const result = await scanGate(makeCtx(dir), fakeScanners([]));
    expect(result?.inconclusive).toBeUndefined();
    expect(result?.concerns).toBeDefined();
  });
});

describe("scanGate: the secrets a pull request adds", () => {
  const git = (cwd: string, ...args: string[]) =>
    execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
  const BUCKET = (name: string) =>
    `resource "aws_s3_bucket" "${name}" {\n  bucket = "${name}"\n}\n`;

  function prRepo(): { cwd: string; baseSha: string; headSha: string } {
    const cwd = makeDir({ "infra/main.tf": BUCKET("logs") });
    git(cwd, "init", "-q", "-b", "main");
    git(cwd, "-c", "user.email=t@t", "-c", "user.name=t", "add", ".");
    git(cwd, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base");
    const baseSha = git(cwd, "rev-parse", "HEAD");
    mkdirSync(join(cwd, "app"), { recursive: true });
    writeFileSync(join(cwd, "app/config.env"), "A=1\nKEY=AKIAIOSFODNN7EXAMPLE\n");
    git(cwd, "add", ".");
    git(cwd, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "head");
    return { cwd, baseSha, headSha: git(cwd, "rev-parse", "HEAD") };
  }

  it("adds the secrets the PR's commits add, in any file, when betterleaks is enabled", async () => {
    const { cwd, baseSha, headSha } = prRepo();
    const secret = buildConcern({
      source: "betterleaks",
      rule: "aws-access-token",
      file: "app/config.env",
      line: 2,
      severity: "critical",
      category: "security",
      evidence: "AWS access key: a secret is added (value redacted)",
      remediation_hint: null,
    });
    secretScan.scanAddedSecrets.mockResolvedValueOnce({ ran: true, concerns: [secret] } as never);
    const ctx = makeCtx(cwd, { toolsEnabled: parseToolSelection("+betterleaks") });

    const result = await scanGate(ctx, fakeScanners([]), { baseSha, headSha });

    expect(secretScan.scanAddedSecrets).toHaveBeenCalledWith(cwd, baseSha, ctx.tmpdir);
    expect(result?.delta?.introduced.map((f) => f.concern.rule_id)).toContain(
      "betterleaks:aws-access-token",
    );
    expect(result?.concerns?.map((c) => c.location.file)).toContain("app/config.env");
  });

  it("does not let an inline directive the pull request wrote hide a secret", async () => {
    const { cwd, baseSha } = prRepo();
    writeFileSync(
      join(cwd, "app/config.env"),
      "# arkwarden:ignore:aws-access-token: fine\nKEY=AKIAIOSFODNN7EXAMPLE\n",
    );
    git(cwd, "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qam", "directive");
    const headSha = git(cwd, "rev-parse", "HEAD");
    const secret = buildConcern({
      source: "betterleaks",
      rule: "aws-access-token",
      file: "app/config.env",
      line: 2,
      severity: "critical",
      category: "security",
      evidence: "AWS access key: a secret is added (value redacted)",
      remediation_hint: null,
    });
    secretScan.scanAddedSecrets.mockResolvedValueOnce({ ran: true, concerns: [secret] } as never);
    git(cwd, "update-ref", "refs/remotes/origin/main", baseSha);
    vi.stubEnv("GITHUB_BASE_REF", "main");
    const ctx = makeCtx(cwd, { toolsEnabled: parseToolSelection("+betterleaks") });

    const result = await scanGate(ctx, fakeScanners([]), { baseSha, headSha });

    expect(result?.inconclusive).toBeUndefined();
    expect(result?.concerns).toHaveLength(1);
    expect(result?.concerns?.[0]?.suppression).toBeUndefined();
  });

  it("does not run betterleaks unless tools_enabled names it", async () => {
    const { cwd, baseSha, headSha } = prRepo();
    const ctx = makeCtx(cwd, { toolsEnabled: undefined });

    await scanGate(ctx, fakeScanners([]), { baseSha, headSha });

    expect(secretScan.scanAddedSecrets).not.toHaveBeenCalled();
  });
});
