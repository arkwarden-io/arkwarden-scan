// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  CHECKOV_PYTHON,
  CHECKOV_REQUIREMENTS,
  CHECKOV_VERSION,
  TOOL_PINS,
} from "#src/action/toolPins";

// The eval measures detection with the toolchain the Action installs, so the
// workflows that install scanners by hand keep the Action's pins.
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (file: string): string => readFileSync(join(root, file), "utf8");
const evalScan = read(".github/workflows/eval-scan.yml");
const supplyChain = read(".github/workflows/supply-chain.yml");

/** The value of a `NAME: "value"` (or unquoted) line in a workflow. */
function value(text: string, name: string): string | undefined {
  return new RegExp(`^\\s+${name}: "?([^"\\s]+)"?`, "m").exec(text)?.[1];
}

describe("eval-scan.yml", () => {
  it("installs Terraform, TFLint and Trivy at the Action's pins", () => {
    expect(value(evalScan, "TF_VERSION")).toBe(TOOL_PINS.terraform.version);
    expect(value(evalScan, "TF_SHA256")).toBe(TOOL_PINS.terraform.assets.amd64.sha256);
    expect(value(evalScan, "tflint_version")).toBe(`v${TOOL_PINS.tflint.version}`);
    expect(value(evalScan, "version")).toBe(`v${TOOL_PINS.trivy.version}`);
  });

  it("installs Checkov from the hash-pinned requirements file with the Action's uv and Python", () => {
    expect(value(evalScan, "UV_VERSION")).toBe(TOOL_PINS.uv.version);
    expect(value(evalScan, "UV_SHA256")).toBe(TOOL_PINS.uv.assets.amd64.sha256);
    expect(value(evalScan, "CHECKOV_PYTHON")).toBe(CHECKOV_PYTHON);
    const commands = evalScan.replace(/\\\n\s*/g, " ");
    const installs = commands.match(/^.*\b(?:pip|pipx) install\b.*$/gm) ?? [];
    expect(installs).toHaveLength(1);
    expect(installs[0]).toMatch(/\.\/uv pip install /);
    expect(installs[0]).toContain("--require-hashes");
    expect(installs[0]).toContain("--no-deps");
    expect(installs[0]).toContain(`-r "$GITHUB_WORKSPACE/${CHECKOV_REQUIREMENTS}"`);
    expect(evalScan).toContain(`expected checkov ${CHECKOV_VERSION}`);
  });
});

describe("eval-scan.yml, the verdict", () => {
  it("warns only on exit 3 (new findings): a lost detection or a crash, exit 1, fails the job", () => {
    expect(evalScan.match(/"\$status" -eq (\d+)/g)).toEqual(['"$status" -eq 3']);
    expect(evalScan).toContain('elif [ "$status" -ne 0 ]; then exit "$status"');
  });
});

describe("supply-chain.yml", () => {
  it("scans with the Action's Trivy", () => {
    expect(value(supplyChain, "TRIVY_VERSION")).toBe(`v${TOOL_PINS.trivy.version}`);
  });
});
