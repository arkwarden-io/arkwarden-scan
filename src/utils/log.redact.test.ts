// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from "node:fs";
import * as core from "@actions/core";
import { afterEach, describe, expect, it, vi } from "vitest";
// Only log.ts is imported: the `akw_` prefix must be registered by loading it,
// through its own import of redact.ts, not by a test importing redact.ts.
import { scanLog as log, setLogSink } from "#src/utils/log";

vi.mock("@actions/core", () => ({
  info: vi.fn(),
  warning: vi.fn(),
  error: vi.fn(),
  debug: vi.fn(),
  isDebug: vi.fn(() => false),
  startGroup: vi.fn(),
  endGroup: vi.fn(),
}));

const TOKEN = "akw_0123456789abcdefABCDEF";

afterEach(() => {
  setLogSink("actions");
  vi.clearAllMocks();
});

describe("an akw_ token written through log.ts", () => {
  it("is masked on the actions sink", () => {
    log.info(`uploading with ${TOKEN}`);
    expect(vi.mocked(core.info).mock.calls.at(-1)?.[0]).toBe("uploading with akw_***");
  });

  it("is masked on the stderr sink", () => {
    const written: string[] = [];
    const spy = vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
      written.push(String(chunk));
      return true;
    });
    setLogSink("stderr");
    log.warning(`uploading with ${TOKEN}`);
    spy.mockRestore();
    expect(written.join("")).toContain("akw_***");
    expect(written.join("")).not.toContain(TOKEN);
  });
});

describe("package.json", () => {
  it('does not set "sideEffects": false, which would let a bundler drop the prefix registration', () => {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8"));
    expect(pkg.sideEffects).not.toBe(false);
  });
});
