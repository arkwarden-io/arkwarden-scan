// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import {
  findReintroduced,
  lineageKeyOf,
  lineageResolver,
  occurrenceKeys,
} from "#src/mcp/terraform/lineage";
import { type Concern, concernKeyOf } from "#src/mcp/terraform/types";

function concern(overrides: Partial<Concern> = {}): Concern {
  return {
    id: "c1",
    source: "trivy",
    rule_id: "trivy:AVD-AWS-0088",
    severity: "high",
    category: "security",
    evidence: "S3 bucket is not encrypted",
    location: { file: "main.tf", line: 2 },
    remediation_hint: null,
    ...overrides,
  };
}

const TWO_BUCKETS = [
  'resource "aws_s3_bucket" "logs" {',
  '  bucket = "logs"',
  "}",
  "",
  'resource "aws_s3_bucket" "data" {',
  '  bucket = "data"',
  "}",
].join("\n");

describe("lineage keys", () => {
  const read = (file: string) => (file === "main.tf" ? TWO_BUCKETS : null);

  it("tells two resources in one file apart, where the per-file key cannot", () => {
    const logs = concern({ id: "a", location: { file: "main.tf", line: 2 } });
    const data = concern({ id: "b", location: { file: "main.tf", line: 6 } });
    expect(concernKeyOf(logs)).toBe(concernKeyOf(data));
    const keyOf = lineageResolver(read);
    expect(keyOf(logs)).not.toBe(keyOf(data));
  });

  it("survives a line shift inside the same resource", () => {
    const keyOf = lineageResolver(read);
    const before = concern({ location: { file: "main.tf", line: 1 } });
    const after = concern({ location: { file: "main.tf", line: 2 } });
    expect(keyOf(before)).toBe(keyOf(after));
  });

  it("degrades to the per-file identity with no reader or no enclosing block", () => {
    const c = concern();
    expect(lineageResolver()(c)).toBe(lineageKeyOf(c, null));
    const outside = concern({ location: { file: "main.tf", line: 4 } });
    expect(lineageResolver(read)(outside)).toBe(lineageKeyOf(outside, null));
  });

  it("reads each file once", () => {
    let reads = 0;
    const keyOf = lineageResolver((file) => {
      reads++;
      return read(file);
    });
    keyOf(concern({ location: { file: "main.tf", line: 2 } }));
    keyOf(concern({ location: { file: "main.tf", line: 6 } }));
    expect(reads).toBe(1);
  });
});

describe("findReintroduced", () => {
  it("flags a concern whose key the ledger records as resolved, with the ledger date", () => {
    const back = concern({ id: "back" });
    const fresh = concern({ id: "fresh", rule_id: "trivy:OTHER" });
    const ledger = new Map([[lineageKeyOf(back, null), "2026-08-01"]]);
    expect(findReintroduced([back, fresh], ledger)).toEqual([
      {
        concern_id: "back",
        rule_id: back.rule_id,
        location: back.location,
        resolved_at: "2026-08-01",
      },
    ]);
  });

  it("is empty with an empty ledger", () => {
    expect(findReintroduced([concern()], new Map())).toEqual([]);
  });
});

describe("lineage keys of findings outside a resource", () => {
  const module = (name: string) =>
    `module "${name}" {\n  source = "git::https://example.com/${name}.git"\n}\n`;
  const at = (file: string, line: number) =>
    concern({ id: `${file}:${line}`, rule_id: "checkov:CKV_TF_1", location: { file, line } });

  /** the fingerprints of one finding per module block of `text`, in file order */
  function fingerprints(text: string, names: string[]): string[] {
    const hits = names.map((_, i) => at("main.tf", 1 + i * 3));
    return occurrenceKeys(
      hits,
      lineageResolver((file) => (file === "main.tf" ? text : null)),
    );
  }

  it("keeps a module's fingerprint when another module is inserted above it", () => {
    const before = fingerprints(module("a") + module("b") + module("c"), ["a", "b", "c"]);
    const after = fingerprints(module("z") + module("a") + module("b") + module("c"), [
      "z",
      "a",
      "b",
      "c",
    ]);
    // a, b and c are the last three of the four, whatever line they are on
    expect(after.slice(1)).toEqual(before);
  });

  it("names the block a finding sits in", () => {
    const text = `${module("net")}\nprovider "aws" {\n  region = "eu-west-2"\n}\n`;
    const keyOf = lineageResolver((file) => (file === "main.tf" ? text : null));
    const inModule = at("main.tf", 2);
    const inProvider = at("main.tf", 6);
    expect(keyOf(inModule)).toBe(lineageKeyOf(inModule, "module.net"));
    expect(keyOf(inProvider)).toBe(lineageKeyOf(inProvider, "provider.aws"));
  });

  it("includes the file, so a resource moved to another file is a new key", () => {
    // deliberate: a baseline or an alert names where the finding is as well as what it is, and the
    // scan delta, which follows moves, is the comparison that treats a moved resource as the same
    const logs = concern({ location: { file: "main.tf", line: 2 } });
    const moved = concern({ location: { file: "s3.tf", line: 2 } });
    const read = () => TWO_BUCKETS;
    expect(lineageResolver(read)(logs)).not.toBe(lineageResolver(read)(moved));
  });
});
