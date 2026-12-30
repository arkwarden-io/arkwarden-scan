// SPDX-License-Identifier: AGPL-3.0-only
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { RunResult } from "#src/mcp/terraform/subprocess";

// what `terraform fmt` answers is the test's to choose
const answer = vi.hoisted(() => ({ result: undefined as RunResult | undefined }));
vi.mock("#src/mcp/terraform/subprocess", async (importOriginal) => {
  const actual = await importOriginal<typeof import("#src/mcp/terraform/subprocess")>();
  return { ...actual, runTfAsync: async () => answer.result as RunResult };
});

const { scanFmt } = await import("#src/mcp/terraform/scanners");

const result = (status: number, stdout = "", stderr = ""): RunResult => ({
  status,
  stdout,
  stderr,
  missing: false,
});

beforeEach(() => {
  answer.result = undefined;
});

describe("scanFmt", () => {
  it("is clean on exit 0 and lists the files that need formatting on exit 3", async () => {
    answer.result = result(0);
    expect(await scanFmt("/work")).toMatchObject({ ran: true, concerns: [] });
    answer.result = result(3, "main.tf\nmodules/a/b.tf\n");
    const outcome = await scanFmt("/work");
    expect(outcome.ran).toBe(true);
    expect(outcome.concerns.map((c) => c.location.file)).toEqual(["main.tf", "modules/a/b.tf"]);
  });

  it.each([
    ["timed out or killed", result(-1, "", "terraform timed out"), /timed out or was killed/],
    ["a parse error", result(2, "", "Error: Invalid block definition"), /exited 2.*Invalid block/],
    ["another exit code", result(1, "", ""), /exited 1/],
  ])("did not run when fmt %s, never ran with nothing to report", async (_name, r, reason) => {
    answer.result = r;
    const outcome = await scanFmt("/work");
    expect(outcome.ran).toBe(false);
    expect(outcome.concerns).toEqual([]);
    expect(outcome.skipped_reason).toMatch(reason);
  });

  it("says why when the program was not started, not that it timed out", async () => {
    const why = "terraform is on PATH only inside the checkout, so it is not run";
    answer.result = { ...result(-1, "", why), notStarted: true };
    const outcome = await scanFmt("/work");
    expect(outcome.ran).toBe(false);
    expect(outcome.skipped_reason).toBe(`\`terraform fmt\` did not run: ${why}`);
  });

  it("is a missing tool, not a pass, when terraform is not installed", async () => {
    answer.result = { status: -1, stdout: "", stderr: "", missing: true };
    expect((await scanFmt("/work")).ran).toBe(false);
  });
});
