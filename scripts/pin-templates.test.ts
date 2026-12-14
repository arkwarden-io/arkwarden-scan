// SPDX-License-Identifier: AGPL-3.0-or-later

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
// @ts-expect-error a plain .mjs script with no declarations
import { PINS, TEMPLATES, withPins } from "./pin-templates.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const A = "a".repeat(64);
const B = "b".repeat(64);
const hashes = { ARKWARDEN_SCAN_SHA256: A, CHECKOV_REQUIREMENTS_SHA256: B };

describe("pin-templates", () => {
  it.each(TEMPLATES as string[])("writes both pins into %s and nothing else", (rel) => {
    const text = readFileSync(join(root, rel), "utf8");
    const pinned = withPins(text, hashes) as string;
    expect(pinned).toContain(`ARKWARDEN_SCAN_SHA256: "${A}"`);
    expect(pinned).toContain(`CHECKOV_REQUIREMENTS_SHA256: "${B}"`);
    // idempotent, and every other line is untouched
    expect(withPins(pinned, hashes)).toBe(pinned);
    const changed = pinned.split("\n").filter((l, i) => l !== text.split("\n")[i]);
    expect(changed).toHaveLength(2);
  });

  it("fails when a template has no such variable", () => {
    expect(() => withPins("ARKWARDEN_SCAN_VERSION: 1\n", hashes)).toThrow(/ARKWARDEN_SCAN_SHA256/);
  });

  it("pins the two files the templates download", () => {
    expect(Object.values(PINS)).toEqual(["arkwarden-scan.mjs", "checkov-requirements.txt"]);
  });
});
