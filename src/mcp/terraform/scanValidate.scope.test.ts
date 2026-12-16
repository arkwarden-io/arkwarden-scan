// SPDX-License-Identifier: AGPL-3.0-only
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

// terraform is not installed for these: they are about what a scan whose scope reaches no root says
vi.mock("#src/mcp/terraform/subprocess", async (importOriginal) => {
  const actual = await importOriginal<typeof import("#src/mcp/terraform/subprocess")>();
  const gone = { status: -1, stdout: "", stderr: "", missing: false };
  return { ...actual, runTf: () => gone, runTfAsync: async () => gone };
});

const { runScanners } = await import("#src/mcp/terraform/scanners");
const { resolveToolSelection } = await import("#src/utils/config/toolSelection");
const { parseToolSelection } = await import("#src/utils/config/toolSelection");

let dir: string;
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("runScanners with a scope that reaches no root module", () => {
  it("says no root was in scope, not that terraform's output could not be parsed", async () => {
    dir = mkdtempSync(join(tmpdir(), "iw-validate-scope-"));
    mkdirSync(dirname(join(dir, "env/main.tf")), { recursive: true });
    writeFileSync(join(dir, "env/main.tf"), 'provider "aws" {}\n');
    const outcomes = await runScanners(dir, {
      scope: [],
      selection: resolveToolSelection({ toolsEnabled: parseToolSelection("none") }),
    });
    const validate = outcomes.find((o) => o.source === "terraform-validate");
    expect(validate?.ran).toBe(false);
    expect(validate?.skipped_reason).toBe("no root module in scope, so nothing was validated");
  });
});
