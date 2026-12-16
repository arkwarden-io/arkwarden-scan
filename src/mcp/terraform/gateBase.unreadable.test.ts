// SPDX-License-Identifier: AGPL-3.0-only
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { BASELINE_FILE } from "#src/brand";
import { loadBaselineForRun, nextBaseline } from "#src/mcp/terraform/baseline";
import { loadSuppressionPolicyForRun } from "#src/mcp/terraform/suppressions";
import type { Concern } from "#src/mcp/terraform/types";
import { resetCheckedOutPrBase } from "#src/utils/config/gateBaseRef";

// A pull request run whose base ref cannot be read: git names no commit for it, so
// there is no reviewed state to take a gate input from. The head tree is the
// change's own, so none of its waivers or baseline may stand in.
vi.mock("#src/utils/config/baseRefRead", async (importOriginal) => {
  const actual = await importOriginal<typeof import("#src/utils/config/baseRefRead")>();
  return {
    ...actual,
    resolveBaseCommitRef: () => null,
    readFileAtBaseRef: () => ({ kind: "unavailable" }),
    readTreeAtBaseRef: () => ({ kind: "unavailable" }),
  };
});

let dir: string;
beforeEach(() => {
  resetCheckedOutPrBase();
  vi.stubEnv("GITHUB_BASE_REF", "main");
  dir = mkdtempSync(join(tmpdir(), "gate-base-unreadable-"));
});
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(dir, { recursive: true, force: true });
});

const concern: Concern = {
  id: "c1",
  source: "checkov",
  rule_id: "checkov:CKV_AWS_18",
  severity: "high",
  category: "security",
  evidence: "x",
  location: { file: "main.tf", line: 1 },
  remediation_hint: null,
};

describe("a pull request run whose base ref cannot be read", () => {
  it("applies none of the waivers the head carries, and says so", () => {
    writeFileSync(
      join(dir, ".arkwarden.yml"),
      [
        "suppressions:",
        "  - rule: checkov:CKV_AWS_18",
        "    reason: self-approved",
        "    paths: [main.tf]",
      ].join("\n"),
    );
    const policy = loadSuppressionPolicyForRun(dir);
    expect(policy.suppressions).toEqual([]);
    expect(policy.warnings.join(" ")).toMatch(/could not read the base ref \(main\)/);
    expect(policy.warnings.join(" ")).toMatch(/ignoring this ref's 1 suppression/);
  });

  it("applies none of the baseline the head carries", () => {
    writeFileSync(
      join(dir, BASELINE_FILE),
      JSON.stringify(nextBaseline([concern], null, "2026-09-01")),
    );
    const result = loadBaselineForRun(dir, "main");
    expect(result.keys).toBeNull();
    expect(result.note).toMatch(/could not read the base ref/);
  });
});
