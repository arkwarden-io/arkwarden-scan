// SPDX-License-Identifier: AGPL-3.0-or-later
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONFIG_FILE } from "#src/brand";
import { applyBaseRefConfigPolicy } from "#src/utils/config/baseRefConfig";
import { log } from "#src/utils/log";

const dirs: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
    cwd,
    encoding: "utf-8",
  }).trim();

function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), "scan-config-policy-"));
  dirs.push(d);
  return d;
}

/** a checkout of a branch that raised the severity threshold `main` sets. */
function checkout(): string {
  const origin = tmp();
  git(origin, "init", "-q", "-b", "main");
  writeFileSync(join(origin, CONFIG_FILE), "severity_threshold: low\n");
  git(origin, "add", ".");
  git(origin, "commit", "-qm", "base");
  git(origin, "checkout", "-q", "-b", "feature");
  writeFileSync(join(origin, CONFIG_FILE), "severity_threshold: critical\n");
  git(origin, "commit", "-qam", "relax the gate");
  const cwd = tmp();
  git(cwd, "clone", "-q", "--branch", "feature", `file://${origin}`, ".");
  return cwd;
}

describe("applyBaseRefConfigPolicy", () => {
  it("keeps the base's gate keys and warns that it did", () => {
    const warning = vi.spyOn(log, "warning").mockImplementation(() => {});
    const values = applyBaseRefConfigPolicy({
      cwd: checkout(),
      headValues: { severity_threshold: "critical" },
      baseRef: "main",
      eventName: "pull_request",
    });
    expect(values.severity_threshold).toBe("low");
    expect(warning).toHaveBeenCalledTimes(1);
    expect(warning.mock.calls[0]?.[0]).toMatch(
      new RegExp(
        `^» ${CONFIG_FILE.replace(".", "\\.")}: gate-relevant config differs from the base ref`,
      ),
    );
  });
});
