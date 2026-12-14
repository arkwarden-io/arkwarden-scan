// SPDX-License-Identifier: AGPL-3.0-or-later
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { checkArgumentsAgainstSchema, collectResourceArguments } from "#src/mcp/terraform/scanners";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function tree(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "scan-resource-args-"));
  dirs.push(dir);
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(dir, path, ".."), { recursive: true });
    writeFileSync(join(dir, path), text);
  }
  return dir;
}

describe("collectResourceArguments", () => {
  it("lists every resource block under the tree with the file it is declared in", () => {
    const dir = tree({
      "main.tf": 'resource "aws_s3_bucket" "logs" {\n  bucket = "logs"\n  tags = {}\n}\n',
      "modules/net/vpc.tf": 'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}\n',
      "variables.tf": 'variable "region" {}\n',
    });
    const found = collectResourceArguments(dir)
      .map((r) => ({ type: r.resourceType, name: r.name, file: r.file, args: r.args }))
      .sort((a, b) => a.file.localeCompare(b.file));
    expect(found).toEqual([
      { type: "aws_s3_bucket", name: "logs", file: "main.tf", args: ["bucket", "tags"] },
      { type: "aws_vpc", name: "main", file: "modules/net/vpc.tf", args: ["cidr_block"] },
    ]);
  });

  it("finds nothing in a tree without Terraform files", () => {
    expect(collectResourceArguments(tree({ "README.md": "# none\n" }))).toEqual([]);
  });
});

describe("checkArgumentsAgainstSchema", () => {
  it("does not judge a tree whose provider schema is not installed", () => {
    const dir = tree({ "main.tf": 'resource "aws_s3_bucket" "logs" {\n  nonsense = 1\n}\n' });
    expect(checkArgumentsAgainstSchema(dir)).toEqual({ checked: false, unknown_arguments: [] });
  });
});
