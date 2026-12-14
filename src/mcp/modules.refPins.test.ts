// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { classifyRef, refPins } from "#src/mcp/modules";

describe("refPins", () => {
  it("holds for a commit and a tag, and for nothing that can move", () => {
    expect(refPins("sha")).toBe(true);
    expect(refPins("tag")).toBe(true);
    for (const kind of ["branch", "none", "unknown"] as const) expect(refPins(kind)).toBe(false);
  });

  it("reads what classifyRef says", () => {
    expect(refPins(classifyRef("a".repeat(40)))).toBe(true);
    expect(refPins(classifyRef("main"))).toBe(false);
  });
});
