// SPDX-License-Identifier: AGPL-3.0-only
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// Terraform is stubbed; what is observed is the argument list `init` is given.
const state = vi.hoisted(() => ({ inits: [] as string[][] }));

vi.mock("#src/mcp/terraform/subprocess", async (importOriginal) => {
  const actual = await importOriginal<typeof import("#src/mcp/terraform/subprocess")>();
  return {
    ...actual,
    runTfAsync: async (args: string[]) => {
      if (args[0] === "init") state.inits.push(args);
      return { status: 0, stdout: "{}", stderr: "", missing: false };
    },
  };
});

let dir: string;

beforeEach(() => {
  state.inits.length = 0;
  dir = mkdtempSync(join(tmpdir(), "iw-init-upgrade-"));
  mkdirSync(join(dir, "env/a"), { recursive: true });
  writeFileSync(
    join(dir, "env/a/main.tf"),
    'terraform {\n  required_providers {\n    aws = { source = "hashicorp/aws", version = "~> 6.0" }\n  }\n}\n',
  );
});

afterEach(() => rmSync(dir, { recursive: true, force: true }));

async function validate(upgrade: boolean | undefined): Promise<void> {
  vi.resetModules();
  const { scanValidate, resetTerraformInitCache } = await import("#src/mcp/terraform/scanners");
  resetTerraformInitCache();
  await scanValidate(dir, undefined, upgrade);
}

describe("the scanner's init when the caller asks for -upgrade", () => {
  it("passes -upgrade, so the bumped constraint is judged on the versions it names", async () => {
    await validate(true);
    expect(state.inits).toHaveLength(1);
    expect(state.inits[0]).toEqual([
      "init",
      "-backend=false",
      "-input=false",
      "-no-color",
      "-upgrade",
    ]);
  });

  it("keeps the lock file for every other mode", async () => {
    await validate(false);
    await validate(undefined);
    expect(state.inits).toHaveLength(2);
    for (const args of state.inits) expect(args).not.toContain("-upgrade");
  });
});
