// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { findingKey } from "#src/mcp/terraform/scanDelta";
import { buildConcern } from "#src/mcp/terraform/types";

const concern = (file: string, line: number, rule = "CKV_AWS_18") =>
  buildConcern({
    source: "checkov",
    rule,
    file,
    line,
    severity: "high",
    category: "security",
    evidence: "access logging is off",
    remediation_hint: null,
  });

describe("findingKey", () => {
  it("stays the same when the finding only moves within its resource", () => {
    const before = findingKey({ concern: concern("s3/main.tf", 3), address: "aws_s3_bucket.logs" });
    const after = findingKey({ concern: concern("s3/main.tf", 9), address: "aws_s3_bucket.logs" });
    expect(after).toBe(before);
  });

  it("tells apart the resource, the module directory and the rule", () => {
    const key = findingKey({ concern: concern("s3/main.tf", 3), address: "aws_s3_bucket.logs" });
    expect(
      findingKey({ concern: concern("s3/main.tf", 3), address: "aws_s3_bucket.audit" }),
    ).not.toBe(key);
    expect(
      findingKey({ concern: concern("other/main.tf", 3), address: "aws_s3_bucket.logs" }),
    ).not.toBe(key);
    expect(
      findingKey({
        concern: concern("s3/main.tf", 3, "CKV_AWS_21"),
        address: "aws_s3_bucket.logs",
      }),
    ).not.toBe(key);
  });

  it("falls back to the enclosing block, then to the file, outside a resource", () => {
    const inBlock = findingKey({
      concern: concern("main.tf", 1),
      address: null,
      block: "terraform",
    });
    const inFile = findingKey({ concern: concern("main.tf", 1), address: null });
    expect(inBlock).toContain("terraform");
    expect(inFile).toContain("file:main.tf");
  });
});
