// SPDX-License-Identifier: AGPL-3.0-only
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { emptySarif, type GateScan, runFindingsGate, severityBand } from "#src/gate/findingsGate";
import { flavorToolSelection, isFlavor } from "#src/gate/flavor";
import { introducedFindings, renderJson, renderMarkdown, verdictLine } from "#src/gate/report";
import type { GateScanResult } from "#src/mcp/terraform/gateScan";
import { lineageKeyOf } from "#src/mcp/terraform/lineage";
import type { Concern } from "#src/mcp/terraform/types";

function concern(
  rule: string,
  severity: Concern["severity"],
  extra: Partial<Concern> = {},
): Concern {
  return {
    id: rule,
    source: "checkov",
    rule_id: rule,
    severity,
    category: "security",
    evidence: `${rule} flagged`,
    location: { file: "main.tf", line: 3 },
    remediation_hint: null,
    ...extra,
  };
}

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "gate-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

const gate = (result: GateScanResult | undefined, extra: { ignoreBaseline?: boolean } = {}) => {
  let tmp = "";
  const scan: GateScan = async (ctx) => {
    tmp = ctx.tmpdir;
    return result;
  };
  return runFindingsGate({ cwd: dir, severityThreshold: "low", ...extra }, scan).then((run) => ({
    run,
    tmp,
  }));
};

describe("runFindingsGate", () => {
  it("removes its temporary directory", async () => {
    const { tmp } = await gate({ concerns: [], coverage: { gaps: [], counted: [] } });
    expect(tmp).not.toBe("");
    expect(existsSync(tmp)).toBe(false);
  });

  it("has no verdict when there is no Terraform", async () => {
    const { run } = await gate(undefined);
    expect(run).toMatchObject({ scanned: false, verdict: undefined, sarif: undefined });
    expect(verdictLine(run)).toContain("nothing scanned");
    expect(renderMarkdown(run, { details: true })).toContain("nothing was scanned");
    expect(JSON.parse(renderJson(run))).toMatchObject({
      scanned: false,
      verdict: null,
      band: null,
    });
  });

  it("is inconclusive, never a pass, when the scan failed", async () => {
    const { run } = await gate({ inconclusive: ["findings scan failed: boom"] });
    expect(run).toMatchObject({
      verdict: "inconclusive",
      failed: true,
      gaps: ["findings scan failed: boom"],
    });
    expect(renderMarkdown(run, { details: false })).not.toContain("boom");
    expect(renderMarkdown(run, { details: true })).toContain("boom");
  });

  it("judges against the baseline, unless told to ignore it", async () => {
    const c = concern("checkov:CKV_AWS_20", "high");
    const result: GateScanResult = {
      concerns: [c],
      baseline: { keys: new Set([lineageKeyOf(c, null)]), note: "from main" },
      coverage: { gaps: [], counted: [] },
    };
    const judged = (await gate(result)).run;
    expect(judged).toMatchObject({ verdict: "pass", hasBaseline: true, baselineNote: "from main" });
    const ignored = (await gate(result, { ignoreBaseline: true })).run;
    expect(ignored.verdict).toBe("fail");
    expect(ignored.gating).toHaveLength(1);
  });

  it("judges only what a reviewed change introduced", async () => {
    const old = concern("checkov:CKV_AWS_20", "critical");
    const added = concern("checkov:CKV_AWS_21", "medium");
    const { run } = await gate({
      concerns: [old, added],
      delta: {
        introduced: [{ concern: added }],
        resolved: [],
        unchanged: [{ concern: old }],
        baseSha: "a",
        headSha: "b",
      },
      coverage: { gaps: [], counted: [] },
    } as unknown as GateScanResult);
    expect(run).toMatchObject({ verdict: "pass", reviewed: true, band: "action-required" });
    expect(run.judged.map((c) => c.id)).toEqual([added.id]);
    expect(JSON.parse(renderJson(run)).compared_with).toBe("base");
  });

  it("is inconclusive with a gap and nothing failing, fail with a gap and a new high", async () => {
    const gaps = ["trivy did not run: trivy not installed"];
    expect((await gate({ concerns: [], coverage: { gaps, counted: gaps } })).run.verdict).toBe(
      "inconclusive",
    );
    const failing = await gate({
      concerns: [concern("x", "high")],
      coverage: { gaps, counted: gaps },
    });
    expect(failing.run.verdict).toBe("fail");
  });

  it("keeps suppressed findings in the SARIF but out of the gate", async () => {
    const hidden = concern("checkov:CKV_AWS_20", "high", {
      suppression: { source: "inline", reason: "ok", expires: null },
    });
    const { run } = await gate({ concerns: [hidden], coverage: { gaps: [], counted: [] } });
    expect(run.verdict).toBe("pass");
    expect(run.open).toEqual([]);
    expect(run.sarif?.runs?.[0]?.results).toHaveLength(1);
  });
});

describe("severityBand", () => {
  it("bands by the worst open finding", () => {
    expect(severityBand([])).toBe("clean");
    expect(severityBand([concern("a", "medium")])).toBe("advisory");
    expect(severityBand([concern("a", "low"), concern("b", "critical")])).toBe("action-required");
  });
});

describe("emptySarif", () => {
  it("is a SARIF 2.1.0 document with no results", () => {
    expect(emptySarif()).toMatchObject({ version: "2.1.0" });
    expect(emptySarif().runs?.[0]?.results).toEqual([]);
  });
});

describe("renderMarkdown", () => {
  const evil = "::set-output name=x::y\n##[error]z | col <script>";

  it("names findings only with details, inert and on one line per row", async () => {
    const { run } = await gate({
      concerns: [
        concern("checkov:CKV_AWS_20", "high", {
          evidence: evil,
          location: { file: "a|b.tf", line: 1 },
        }),
      ],
      coverage: { gaps: [], counted: [] },
    });
    const counts = renderMarkdown(run, { details: false, withheldNote: "withheld" });
    expect(counts).not.toContain("CKV_AWS_20");
    expect(counts).not.toContain("a|b.tf");
    expect(counts).toContain("withheld");
    const full = renderMarkdown(run, { details: true });
    const row = full.split("\n").find((l) => l.includes("CKV_AWS_20")) ?? "";
    expect(row).toContain("a\\|b.tf");
    expect(row).not.toContain("\n");
    expect(full).not.toMatch(/^\s*::/m);
    expect(full).not.toContain("<script>");
  });

  describe("naming only what the comparison shows is new", () => {
    const backlog = concern("checkov:CKV_BACKLOG", "critical", {
      location: { file: "old.tf", line: 1 },
    });
    const added = concern("checkov:CKV_ADDED", "high", { location: { file: "new.tf", line: 2 } });
    const waived = concern("checkov:CKV_WAIVED", "high", {
      location: { file: "waived.tf", line: 3 },
      suppression: { source: "inline", reason: "accepted", expires: null },
    });
    const gaps = ["root modules/secret-root was not validated"];
    const named = (text: string) =>
      [
        "CKV_BACKLOG",
        "old.tf",
        "CKV_ADDED",
        "new.tf",
        "CKV_WAIVED",
        "waived.tf",
        "secret-root",
      ].filter((s) => text.includes(s));
    const view = (run: Parameters<typeof renderMarkdown>[0]) =>
      renderMarkdown(run, { details: false, nameIntroduced: true, withheldNote: "rest counted" });

    it("names the findings not in the baseline, and counts the backlog, the waivers and the gaps", async () => {
      const { run } = await gate({
        concerns: [backlog, added, waived],
        baseline: { keys: new Set([lineageKeyOf(backlog, null)]) },
        coverage: { gaps, counted: gaps },
      });
      expect(introducedFindings(run).map((c) => c.id)).toEqual([added.id]);
      const text = view(run);
      expect(named(text)).toEqual(["CKV_ADDED", "new.tf"]);
      expect(text).toContain("### New findings (not in the baseline)");
      expect(text).toContain("| Open | 1 | 1 | 0 | 0 | 0 |");
      expect(text).toContain("- Suppressed: 1");
      expect(text).toContain("rest counted");
    });

    it("names the findings a reviewed change introduced", async () => {
      const { run } = await gate({
        concerns: [backlog, added],
        delta: {
          introduced: [{ concern: added }],
          resolved: [],
          unchanged: [{ concern: backlog }],
          baseSha: "a",
          headSha: "b",
        },
        coverage: { gaps: [], counted: [] },
      } as unknown as GateScanResult);
      expect(named(view(run))).toEqual(["CKV_ADDED", "new.tf"]);
      expect(view(run)).toContain("### New findings (introduced by this change)");
    });

    it("names nothing with no comparison: nothing is known to be introduced", async () => {
      const { run } = await gate({
        concerns: [backlog, added],
        baseline: { keys: null },
        coverage: { gaps: [], counted: [] },
      });
      expect(run.newConcerns).toHaveLength(2);
      expect(introducedFindings(run)).toEqual([]);
      expect(named(view(run))).toEqual([]);
    });

    it("names nothing without nameIntroduced, and everything with details", async () => {
      const { run } = await gate({
        concerns: [backlog, added, waived],
        baseline: { keys: new Set([lineageKeyOf(backlog, null)]) },
        coverage: { gaps, counted: gaps },
      });
      expect(named(renderMarkdown(run, { details: false }))).toEqual([]);
      expect(named(renderMarkdown(run, { details: true }))).toEqual([
        "CKV_BACKLOG",
        "old.tf",
        "CKV_ADDED",
        "new.tf",
        "secret-root",
      ]);
    });
  });

  it("caps the findings table and points at the SARIF file", async () => {
    const many = Array.from({ length: 120 }, (_, i) => concern(`r${i}`, "low"));
    const { run } = await gate({ concerns: many, coverage: { gaps: [], counted: [] } });
    const text = renderMarkdown(run, { details: true });
    expect(text).toContain("and 20 more");
  });
});

describe("flavors", () => {
  it("knows its names", () => {
    expect(isFlavor("full")).toBe(true);
    expect(isFlavor("max")).toBe(false);
  });

  it("adds TFLint for full, Betterleaks only when reviewing, and the operator's list last", () => {
    expect(flavorToolSelection("default", { reviewing: true })).toBeUndefined();
    expect(flavorToolSelection("default", { reviewing: false, extra: " -trivy " })).toBe("-trivy");
    expect(flavorToolSelection("full", { reviewing: false })).toBe("tflint");
    expect(flavorToolSelection("full", { reviewing: true, extra: "-checkov" })).toBe(
      "tflint,betterleaks,-checkov",
    );
  });
});
