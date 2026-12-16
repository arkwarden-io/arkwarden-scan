// SPDX-License-Identifier: AGPL-3.0-only
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TRUSTED_DIRS } from "@arkwarden/sandbox/trustedBinary";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { engineProgram, preferInstalledTools } from "#src/utils/engineProgram";

// The real file system, as a CI run sees it: a PATH whose first entry is inside the checkout.
describe.skipIf(process.platform === "win32")("engineProgram", () => {
  let checkout: string;
  let outside: string;
  const plant = (dir: string, name: string) => {
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, name), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  };

  beforeEach(() => {
    checkout = realpathSync(mkdtempSync(join(tmpdir(), "iw-engine-checkout-")));
    outside = realpathSync(mkdtempSync(join(tmpdir(), "iw-engine-tools-")));
    vi.stubEnv("GITHUB_ACTIONS", "true");
    vi.stubEnv("GITHUB_WORKSPACE", checkout);
    vi.stubEnv(
      "PATH",
      [join(checkout, "node_modules", ".bin"), outside, ...TRUSTED_DIRS].join(":"),
    );
  });
  afterEach(() => {
    preferInstalledTools(undefined);
    vi.unstubAllEnvs();
    rmSync(checkout, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });

  it("runs the root-owned copy, not one planted earlier on PATH inside the checkout", () => {
    plant(join(checkout, "node_modules", ".bin"), "sh");
    const resolved = engineProgram("sh");
    expect(resolved.startsWith("/")).toBe(true);
    expect(resolved.startsWith(checkout)).toBe(false);
  });

  it("takes a workflow-installed tool from a PATH entry outside the checkout", () => {
    plant(join(checkout, "node_modules", ".bin"), "iw-engine-tool-a");
    plant(outside, "iw-engine-tool-a");
    expect(engineProgram("iw-engine-tool-a")).toBe(join(outside, "iw-engine-tool-a"));
  });

  it("refuses a program whose only copy is inside the checkout", () => {
    plant(join(checkout, "node_modules", ".bin"), "iw-engine-tool-b");
    expect(() => engineProgram("iw-engine-tool-b")).toThrow(/only inside the checkout/);
  });

  it("leaves a program that is not installed as the bare name, so the spawn fails with ENOENT", () => {
    expect(engineProgram("iw-engine-tool-c")).toBe("iw-engine-tool-c");
  });

  it("runs the pinned install's copy, not the root-owned one a runner image carries", () => {
    plant(outside, "sh");
    preferInstalledTools(outside);
    expect(engineProgram("sh")).toBe(join(outside, "sh"));
    // a program the install lacks resolves as it always did
    expect(engineProgram("env")).not.toBe(join(outside, "env"));
    expect(engineProgram("env").startsWith("/")).toBe(true);
  });

  it("does not take an install directory the run's shell can write", () => {
    const inside = join(checkout, "tools");
    plant(inside, "sh");
    preferInstalledTools(inside);
    expect(engineProgram("sh").startsWith(checkout)).toBe(false);
  });

  it("keeps the bare name off CI", () => {
    vi.stubEnv("GITHUB_ACTIONS", "");
    vi.stubEnv("CI", "");
    plant(join(checkout, "node_modules", ".bin"), "iw-engine-tool-d");
    expect(engineProgram("iw-engine-tool-d")).toBe("iw-engine-tool-d");
  });
});
