// SPDX-License-Identifier: AGPL-3.0-only
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("#src/mcp/terraform/secretScan", () => ({
  scanAddedSecrets: vi.fn(async () => ({ ran: true, concerns: [] })),
}));

import { runFindingsGate } from "#src/gate/findingsGate";
import { writeBaseline } from "#src/mcp/terraform/baseline";
import { type ScanScanners, scanGate } from "#src/mcp/terraform/gateScan";
import { buildConcern, type Concern } from "#src/mcp/terraform/types";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function repo(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "gate-baseline-"));
  dirs.push(dir);
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), text);
  }
  return dir;
}

const bucket = (name: string) => `resource "aws_s3_bucket" "${name}" {\n  bucket = "${name}"\n}\n`;

const finding = (file: string, line: number): Concern =>
  buildConcern({
    source: "checkov",
    rule: "CKV_AWS_18",
    file,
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

const gate = (cwd: string, scanners: ScanScanners) =>
  runFindingsGate({ cwd, severityThreshold: "low" }, (ctx, review) =>
    scanGate(ctx, scanners, review),
  );

describe("the file baseline gate", () => {
  it("fails a new resource that breaks an accepted rule in the same file", async () => {
    const cwd = repo({ "main.tf": bucket("a") });
    const accepted = await gate(cwd, scanning(finding("main.tf", 1)));
    expect(accepted.verdict).toBe("fail");
    writeBaseline(cwd, accepted.open, "2026-12-16");

    writeFileSync(join(cwd, "main.tf"), bucket("a") + bucket("b"));
    const run = await gate(cwd, scanning(finding("main.tf", 1), finding("main.tf", 5)));

    expect(run.open).toHaveLength(2);
    expect(run.newConcerns).toHaveLength(1);
    expect(run.newConcerns[0]?.location.line).toBe(5);
    expect(run.verdict).toBe("fail");
  });

  it("passes the accepted finding after the resource moves down the file", async () => {
    const cwd = repo({ "main.tf": bucket("a") });
    const accepted = await gate(cwd, scanning(finding("main.tf", 1)));
    writeBaseline(cwd, accepted.open, "2026-12-16");

    writeFileSync(join(cwd, "main.tf"), `# a note\n\n${bucket("a")}`);
    const run = await gate(cwd, scanning(finding("main.tf", 3)));

    expect(run.newConcerns).toHaveLength(0);
    expect(run.verdict).toBe("pass");
  });
});
