// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildSarifReport } from "#src/mcp/terraform/findings";
import { scanPrefix } from "#src/mcp/terraform/gitScope";
import {
  lineageKeyOf,
  lineageResolver,
  repoFileReader,
  resourceAddressResolver,
} from "#src/mcp/terraform/lineage";
import { parseTrivyOutput } from "#src/mcp/terraform/scanners";
import type { Concern } from "#src/mcp/terraform/types";

function concern(overrides: Partial<Concern> = {}): Concern {
  return {
    id: "id",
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

describe("buildSarifReport redaction (LLM02)", () => {
  it("scrubs a secret out of the whole SARIF report (message + rule description) before upload", () => {
    const secret = "ghp_0123456789abcdefghijABCDEF";
    const json = JSON.stringify(
      buildSarifReport([concern({ evidence: `provider block leaked ${secret} in plan output` })]),
    );
    expect(json).not.toContain(secret);
    expect(json).toContain("***");
  });

  it("redacts a secret-shaped suppression justification", () => {
    const secret = "AKIAIOSFODNN7EXAMPLE";
    const json = JSON.stringify(
      buildSarifReport([
        concern({
          suppression: { source: "inline", reason: `waived by ${secret}`, expires: null },
        }),
      ]),
    );
    expect(json).not.toContain(secret);
  });
});

describe("buildSarifReport lineage fingerprints", () => {
  const hcl = [
    'resource "aws_s3_bucket" "logs" {',
    "}",
    'resource "aws_s3_bucket" "data" {',
    "}",
  ].join("\n");
  const keyOf = lineageResolver((file) => (file === "main.tf" ? hcl : null));

  it("gives two resources in one file distinct, line-free fingerprints", () => {
    const report = buildSarifReport(
      [
        concern({ id: "a", location: { file: "main.tf", line: 1 } }),
        concern({ id: "b", location: { file: "main.tf", line: 3 } }),
      ],
      { lineageOf: keyOf },
    );
    const prints = report.runs?.[0]?.results?.map(
      (r) => r.partialFingerprints?.["arkwarden/lineage/v1"],
    );
    expect(prints).toHaveLength(2);
    expect(prints?.[0]).toBeTruthy();
    expect(prints?.[0]).not.toBe(prints?.[1]);
  });

  it("keeps two hits of one rule inside one resource as two alerts, stable across a line shift", () => {
    const sg = ['resource "aws_security_group" "web" {', "  ingress {}", "  ingress {}", "}"].join(
      "\n",
    );
    const prints = (pad: number) => {
      const read = lineageResolver(() => "\n".repeat(pad) + sg);
      return buildSarifReport(
        [
          // emitted out of line order: the ordinal follows the source, not the input
          concern({ id: "second", location: { file: "sg.tf", line: 3 + pad } }),
          concern({ id: "first", location: { file: "sg.tf", line: 2 + pad } }),
        ],
        { lineageOf: read },
      ).runs?.[0]?.results?.map((r) => r.partialFingerprints?.["arkwarden/lineage/v1"]);
    };
    const [second, first] = prints(0) ?? [];
    expect(first).toMatch(/^[0-9a-f]{16}$/);
    expect(second).toBe(`${first}:2`);
    // lines inserted above the resource move both hits; neither fingerprint moves.
    expect(prints(5)).toEqual([second, first]);
  });

  it("marks a result the resolved ledger matches as reintroduced", () => {
    const back = concern({ id: "back" });
    const report = buildSarifReport([back, concern({ id: "new", rule_id: "trivy:OTHER" })], {
      resolved: new Map([[lineageKeyOf(back, null), "2026-08-01"]]),
    });
    const [first, second] = report.runs?.[0]?.results ?? [];
    expect(first?.properties?.reintroduced).toEqual({ resolved_at: "2026-08-01" });
    expect(second?.properties?.reintroduced).toBeUndefined();
  });
});

const run0 = (report: ReturnType<typeof buildSarifReport>) => report.runs[0]!;

describe("buildSarifReport keeps its identity", () => {
  it("names the one driver `arkwarden` and keeps every rule id namespaced", () => {
    const run = run0(
      buildSarifReport([
        concern(),
        concern({ id: "b", source: "checkov", rule_id: "checkov:CKV_AWS_19" }),
      ]),
    );
    expect(run.tool.driver.name).toBe("arkwarden");
    expect(run.results.map((r) => r.ruleId)).toEqual(["trivy:AVD-AWS-0088", "checkov:CKV_AWS_19"]);
    expect(run.tool.driver.rules.map((r) => r.id)).toEqual([
      "checkov:CKV_AWS_19",
      "trivy:AVD-AWS-0088",
    ]);
  });

  it("orders the rules by code unit, the same whatever the machine's locale", () => {
    // a collator would put CKV_AZURE before CKV_AWS under et-EE and CKV2 last under en-US
    const ids = ["checkov:CKV_AZURE_1", "checkov:CKV_AWS_1", "checkov:CKV2_AWS_6"];
    const run = run0(
      buildSarifReport(ids.map((rule_id) => concern({ id: rule_id, source: "checkov", rule_id }))),
    );
    expect(run.tool.driver.rules.map((r) => r.id)).toEqual([
      "checkov:CKV2_AWS_6",
      "checkov:CKV_AWS_1",
      "checkov:CKV_AZURE_1",
    ]);
  });
});

describe("buildSarifReport rule titles", () => {
  const rule = (report: ReturnType<typeof buildSarifReport>, id: string) =>
    run0(report).tool.driver.rules.find((r) => r.id === id);

  it("uses the scanner's check title, not a finding's message", () => {
    const report = buildSarifReport([
      concern({ title: "S3 Data should be versioned", evidence: "Bucket logs has no versioning" }),
    ]);
    expect(rule(report, "trivy:AVD-AWS-0088")?.shortDescription).toEqual({
      text: "S3 Data should be versioned",
    });
  });

  it("takes a native rule's own title", () => {
    const report = buildSarifReport([
      concern({
        source: "arkwarden",
        rule_id: "arkwarden:committed-state-file",
        evidence: "terraform.tfstate is tracked",
      }),
    ]);
    expect(rule(report, "arkwarden:committed-state-file")?.shortDescription?.text).toBe(
      "Terraform state file committed to the repository",
    );
  });

  it("leaves the description out when the scanner gives no title", () => {
    const report = buildSarifReport([
      concern({ source: "tflint", rule_id: "tflint:terraform_naming_convention" }),
    ]);
    expect(rule(report, "tflint:terraform_naming_convention")).not.toHaveProperty(
      "shortDescription",
    );
  });

  it("finds the title on a later finding of the rule when the first has none", () => {
    const report = buildSarifReport([
      concern({ id: "a" }),
      concern({ id: "b", title: "S3 Data should be versioned" }),
    ]);
    expect(rule(report, "trivy:AVD-AWS-0088")?.shortDescription?.text).toBe(
      "S3 Data should be versioned",
    );
  });

  it("redacts a secret-shaped title and keeps it to one line", () => {
    const secret = "ghp_0123456789abcdefghijABCDEF";
    const text = rule(
      buildSarifReport([concern({ title: `leaked\n${secret}` })]),
      "trivy:AVD-AWS-0088",
    )?.shortDescription?.text;
    expect(text).not.toContain(secret);
    expect(text).not.toContain("\n");
  });

  it("reads a trivy title from the scanner's output", () => {
    const [parsed] = parseTrivyOutput(
      JSON.stringify({
        Results: [
          {
            Target: "main.tf",
            Type: "terraform",
            Misconfigurations: [
              {
                AVDID: "AVD-AWS-0088",
                Title: "Unencrypted S3 bucket.",
                Message: "Bucket does not have encryption enabled",
                Severity: "HIGH",
                CauseMetadata: { StartLine: 3 },
              },
            ],
          },
        ],
      }),
    );
    expect(parsed?.title).toBe("Unencrypted S3 bucket.");
    expect(rule(buildSarifReport([parsed!]), "trivy:AVD-AWS-0088")?.shortDescription?.text).toBe(
      "Unencrypted S3 bucket.",
    );
  });
});

describe("buildSarifReport per-result scanner, rule and category", () => {
  it("says which scanner reported each result, under its bare rule and category", () => {
    const results = run0(
      buildSarifReport([
        concern(),
        concern({
          id: "fmt",
          source: "terraform-fmt",
          rule_id: "terraform-fmt:unformatted",
          category: "style",
          severity: "info",
        }),
        concern({
          id: "native",
          source: "arkwarden",
          rule_id: "arkwarden:hardcoded-secret-argument",
        }),
      ]),
    ).results;
    expect(
      results.map((r) => [
        r.properties?.["arkwarden/scanner"],
        r.properties?.["arkwarden/rule"],
        r.properties?.["arkwarden/category"],
      ]),
    ).toEqual([
      ["trivy", "AVD-AWS-0088", "security"],
      ["terraform-fmt", "unformatted", "style"],
      ["arkwarden", "hardcoded-secret-argument", "security"],
    ]);
  });
});

describe("buildSarifReport CWE tags", () => {
  const tagsOf = (c: Concern) => run0(buildSarifReport([c])).tool.driver.rules[0]?.properties;

  it("tags a native rule that declares a CWE", () => {
    expect(
      tagsOf(concern({ source: "arkwarden", rule_id: "arkwarden:hardcoded-secret-argument" })),
    ).toEqual({ tags: ["CWE-798"] });
  });

  it("tags every betterleaks match as a hard-coded credential", () => {
    expect(
      tagsOf(concern({ source: "betterleaks", rule_id: "betterleaks:aws-access-token" })),
    ).toEqual({ tags: ["CWE-798"] });
  });

  it("writes no tags for a rule with no known CWE", () => {
    expect(tagsOf(concern())).toBeUndefined();
    expect(
      tagsOf(concern({ source: "arkwarden", rule_id: "arkwarden:committed-state-file" })),
    ).toBeUndefined();
  });
});

describe("buildSarifReport resource addresses", () => {
  const hcl = [
    'provider "aws" {}',
    'resource "aws_s3_bucket" "logs" {',
    '  bucket = "logs"',
    "}",
    'data "aws_iam_policy_document" "read" {',
    "}",
  ].join("\n");
  const addressOf = resourceAddressResolver((file) => (file === "main.tf" ? hcl : null));

  it("names the enclosing resource as a `resource` logical location", () => {
    const [bucket, data, provider] = run0(
      buildSarifReport(
        [
          concern({ id: "a", location: { file: "main.tf", line: 3 } }),
          concern({ id: "b", location: { file: "main.tf", line: 5 } }),
          concern({ id: "c", location: { file: "main.tf", line: 1 } }),
        ],
        { addressOf },
      ),
    ).results;
    expect(bucket?.locations[0]?.logicalLocations).toEqual([
      { kind: "resource", name: "aws_s3_bucket.logs", fullyQualifiedName: "aws_s3_bucket.logs" },
    ]);
    expect(data?.locations[0]?.logicalLocations?.[0]?.name).toBe(
      "data.aws_iam_policy_document.read",
    );
    // a line outside any resource block has no address, and none is guessed
    expect(provider?.locations[0]).not.toHaveProperty("logicalLocations");
  });

  it("writes no logical location without a resolver", () => {
    expect(run0(buildSarifReport([concern()])).results[0]?.locations[0]).not.toHaveProperty(
      "logicalLocations",
    );
  });
});

describe("buildSarifReport baselineState", () => {
  const known = concern({ id: "known", location: { file: "a.tf", line: 1 } });
  const fresh = concern({ id: "fresh", location: { file: "b.tf", line: 1 } });
  const gone = concern({
    id: "gone",
    rule_id: "trivy:AVD-AWS-0090",
    location: { file: "c.tf", line: 9 },
  });
  const keys = [lineageKeyOf(known, null), lineageKeyOf(gone, null)];
  const index = {
    [lineageKeyOf(known, null)]: { rule_id: known.rule_id, file: "a.tf" },
    [lineageKeyOf(gone, null)]: { rule_id: gone.rule_id, file: "c.tf" },
  };
  const baseline = { keys, index };
  const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

  it("marks a result its baseline key covers unchanged, and any other new", () => {
    const results = run0(buildSarifReport([known, fresh], { baseline })).results;
    expect(results.slice(0, 2).map((r) => r.baselineState)).toEqual(["unchanged", "new"]);
  });

  it("matches the baseline line-independently, as the gate does", () => {
    const moved = { ...known, id: "moved", location: { file: "a.tf", line: 40 } };
    expect(run0(buildSarifReport([moved], { baseline })).results[0]?.baselineState).toBe(
      "unchanged",
    );
  });

  it("writes no baselineState and no baselineGuid without a baseline", () => {
    const run = run0(buildSarifReport([known, fresh]));
    expect(run.results.every((r) => !("baselineState" in r))).toBe(true);
    expect(run).not.toHaveProperty("baselineGuid");
  });

  it("gives every result a state, the absent ones included, and never `updated`", () => {
    const states = run0(buildSarifReport([known, fresh], { baseline })).results.map(
      (r) => r.baselineState,
    );
    expect(states).toEqual(["unchanged", "new", "absent"]);
  });

  it("writes an `absent` result for a baseline entry no finding matches", () => {
    const run = run0(buildSarifReport([known, fresh], { baseline, pathPrefix: "infra" }));
    expect(run.results).toHaveLength(3);
    expect(run.results[2]).toEqual({
      ruleId: "trivy:AVD-AWS-0090",
      kind: "pass",
      level: "none",
      baselineState: "absent",
      message: { text: "trivy:AVD-AWS-0090 is no longer reported in c.tf." },
      partialFingerprints: { "arkwarden/baseline/v1": lineageKeyOf(gone, null) },
      locations: [{ physicalLocation: { artifactLocation: { uri: "infra/c.tf" } } }],
    });
    // its rule is listed, so every result's ruleId resolves in the run
    expect(run.tool.driver.rules.map((r) => r.id)).toContain("trivy:AVD-AWS-0090");
  });

  it("gives the run a baselineGuid derived from the base keys, the same on every call", () => {
    const a = run0(buildSarifReport([known, fresh], { baseline })).baselineGuid;
    const b = run0(
      buildSarifReport([fresh], { baseline: { keys: [...keys].reverse(), index } }),
    ).baselineGuid;
    expect(a).toMatch(GUID);
    expect(b).toBe(a);
    const other = run0(
      buildSarifReport([known], { baseline: { keys: [lineageKeyOf(known, null)], index } }),
    ).baselineGuid;
    expect(other).toMatch(GUID);
    expect(other).not.toBe(a);
  });

  it("carries a baselineGuid on a run with no results", () => {
    const run = run0(buildSarifReport([], { baseline: { keys: [] } }));
    expect(run.results).toEqual([]);
    expect(run.baselineGuid).toMatch(GUID);
  });

  it("writes only absent results, with the guid, when every base finding is fixed", () => {
    const run = run0(buildSarifReport([], { baseline }));
    expect(run.results.map((r) => r.baselineState)).toEqual(["absent", "absent"]);
    expect(run.baselineGuid).toMatch(GUID);
  });

  it("writes none of it when the index cannot name an absent key", () => {
    const knownOnly = { [lineageKeyOf(known, null)]: { rule_id: known.rule_id, file: "a.tf" } };
    for (const partial of [{ keys }, { keys, index: knownOnly }]) {
      const run = run0(buildSarifReport([known, fresh], { baseline: partial }));
      expect(run.results).toHaveLength(2);
      expect(run.results.every((r) => !("baselineState" in r))).toBe(true);
      expect(run).not.toHaveProperty("baselineGuid");
    }
  });

  it("needs no index when every base key is still reported", () => {
    const run = run0(
      buildSarifReport([known], { baseline: { keys: [lineageKeyOf(known, null)] } }),
    );
    expect(run.results.map((r) => r.baselineState)).toEqual(["unchanged"]);
    expect(run.baselineGuid).toMatch(GUID);
  });
});

describe("buildSarifReport paths with a scan below the repository root (cwd: infra)", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });

  it("writes every URI from the repository root, not from the scan directory", () => {
    const repo = realpathSync(mkdtempSync(join(tmpdir(), "sarif-cwd-")));
    dirs.push(repo);
    execFileSync("git", ["init", "-q"], { cwd: repo });
    const cwd = join(repo, "infra");
    mkdirSync(cwd);
    writeFileSync(join(cwd, "main.tf"), 'resource "aws_s3_bucket" "logs" {\n  bucket = "x"\n}\n');
    // trivy reports targets relative to the directory it scanned
    const concerns = parseTrivyOutput(
      JSON.stringify({
        Results: [
          {
            Target: "main.tf",
            Type: "terraform",
            Misconfigurations: [
              { AVDID: "AVD-AWS-0088", Severity: "HIGH", CauseMetadata: { StartLine: 2 } },
            ],
          },
        ],
      }),
      cwd,
    );
    expect(concerns[0]?.location.file).toBe("main.tf");
    expect(scanPrefix(cwd)).toBe("infra/");

    const read = repoFileReader(cwd);
    const report = buildSarifReport(concerns, {
      lineageOf: lineageResolver(read),
      addressOf: resourceAddressResolver(read),
      pathPrefix: scanPrefix(cwd),
    });
    const location = run0(report).results[0]?.locations[0];
    expect(location?.physicalLocation.artifactLocation.uri).toBe("infra/main.tf");
    // the file is still read from the scan directory, so the address resolves
    expect(location?.logicalLocations?.[0]?.name).toBe("aws_s3_bucket.logs");
  });

  it("leaves URIs as they are at the root", () => {
    for (const pathPrefix of [undefined, ""]) {
      const uri = run0(
        buildSarifReport([concern()], pathPrefix === undefined ? {} : { pathPrefix }),
      ).results[0]?.locations[0]?.physicalLocation.artifactLocation.uri;
      expect(uri).toBe("main.tf");
    }
  });
});
