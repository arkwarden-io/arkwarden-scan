// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import { buildSarifReport, type Concern, emptySarif } from "#src/index";

// What a consumer of the SARIF this package writes reads back, pinned through the
// public entry: the driver name, the shape of a rule id and the key of the
// lineage fingerprint. Code Scanning alerts and a consumer's own stored
// baselines are matched on these, so a change to any of them re-opens or
// orphans every one of them. They change on purpose, with a release note, or
// not at all.

function concern(overrides: Partial<Concern> = {}): Concern {
  return {
    id: "id-1",
    source: "trivy",
    rule_id: "trivy:AVD-AWS-0088",
    severity: "high",
    category: "security",
    evidence: "S3 bucket is not encrypted",
    location: { file: "main.tf", line: 12 },
    remediation_hint: null,
    ...overrides,
  };
}

describe("the SARIF a consumer reads", () => {
  it("names the driver `arkwarden`, also when nothing was found", () => {
    expect(buildSarifReport([concern()]).runs[0]?.tool.driver.name).toBe("arkwarden");
    expect(emptySarif().runs[0]?.tool.driver.name).toBe("arkwarden");
  });

  it("writes every rule id as `<scanner>:<rule>`, the same in the rule list and the results", () => {
    const run = buildSarifReport([
      concern(),
      concern({ id: "id-2", source: "checkov", rule_id: "checkov:CKV_AWS_19" }),
      concern({ id: "id-3", source: "tflint", rule_id: "tflint:terraform_unused_declarations" }),
    ]).runs[0];
    const ruleIds = run?.results.map((result) => result.ruleId) ?? [];
    expect(ruleIds).toEqual([
      "trivy:AVD-AWS-0088",
      "checkov:CKV_AWS_19",
      "tflint:terraform_unused_declarations",
    ]);
    for (const id of ruleIds) expect(id).toMatch(/^[a-z]+:[^:\s]+$/);
    expect(run?.tool.driver.rules.map((rule) => rule.id).sort()).toEqual([...ruleIds].sort());
  });

  it("keys the lineage fingerprint `arkwarden/lineage/v1`, one per result", () => {
    const results =
      buildSarifReport([
        concern(),
        concern({ id: "id-2", location: { file: "main.tf", line: 40 } }),
      ]).runs[0]?.results ?? [];
    expect(results).toHaveLength(2);
    for (const result of results) {
      expect(Object.keys(result.partialFingerprints ?? {})).toEqual(["arkwarden/lineage/v1"]);
      expect(result.partialFingerprints?.["arkwarden/lineage/v1"]).toMatch(/\S/);
    }
  });

  it("gives the same finding the same fingerprint when its line moves", () => {
    const at = (line: number) =>
      buildSarifReport([concern({ location: { file: "main.tf", line } })]).runs[0]?.results[0]
        ?.partialFingerprints?.["arkwarden/lineage/v1"];
    expect(at(12)).toBeDefined();
    expect(at(12)).toBe(at(97));
  });
});
