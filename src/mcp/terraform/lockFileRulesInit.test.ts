// SPDX-License-Identifier: AGPL-3.0-only
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { resetTerraformInitCache, runScanners } from "#src/mcp/terraform/scanners";

// Terraform is stubbed, and its `init` does what the real one does to a root: it writes the lock
// file. The lock-file rules judge what the repository holds, so they must not see that file.
const LOCK = ".terraform.lock.hcl";
const lockOf = (version: string) =>
  `provider "registry.terraform.io/hashicorp/aws" {\n  version = "${version}"\n  hashes = [\n` +
  `    "h1:aaa=",\n    "h1:bbb=",\n    "zh:ccc",\n    "zh:ddd",\n  ]\n}\n`;

vi.mock("#src/mcp/terraform/subprocess", async (importOriginal) => {
  const actual = await importOriginal<typeof import("#src/mcp/terraform/subprocess")>();
  return {
    ...actual,
    runTfAsync: async (args: string[], cwd: string) => {
      // a release from after the breach, which the lock-file rules report when it is committed
      if (args[0] === "init") writeFileSync(join(cwd, LOCK), lockOf("6.99.0"));
      return { status: 0, stdout: "{}", stderr: "", missing: false };
    },
  };
});

let dir: string;

beforeEach(() => {
  resetTerraformInitCache();
  dir = mkdtempSync(join(tmpdir(), "iw-lock-init-"));
  writeFileSync(
    join(dir, "main.tf"),
    'terraform {\n  required_providers {\n    aws = {\n      source  = "hashicorp/aws"\n' +
      '      version = "~> 6.0"\n    }\n  }\n}\n\nprovider "aws" {}\n',
  );
});

afterEach(() => rmSync(dir, { recursive: true, force: true }));

async function lockFindings(): Promise<string[]> {
  const only = {
    enabled: (id: string) => !["checkov", "tflint", "trivy"].includes(id),
    offReason: () => "off",
  };
  const outcomes = await runScanners(dir, { selection: only as never });
  expect(existsSync(join(dir, LOCK))).toBe(true);
  return outcomes
    .flatMap((o) => o.concerns.map((c) => c.rule_id))
    .filter((id) => /lock-file|provider-version-range/.test(id))
    .sort();
}

describe("the lock-file rules beside a scan's own init", () => {
  it("report a root with no lock file, and not the one init wrote", async () => {
    expect(await lockFindings()).toEqual([
      "arkwarden:missing-provider-lock-file",
      "arkwarden:provider-version-range",
    ]);
  });

  it("judge the committed lock file as committed", async () => {
    writeFileSync(join(dir, LOCK), lockOf("6.98.0"));
    expect(await lockFindings()).toEqual(["arkwarden:lock-file-post-breach-release"]);
  });
});
