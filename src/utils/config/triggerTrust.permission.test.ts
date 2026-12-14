// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { needsPermissionLookup } from "#src/utils/config/triggerTrust";

describe("needsPermissionLookup", () => {
  it("asks for the repository permission of a member or a collaborator", () => {
    expect(needsPermissionLookup("MEMBER")).toBe(true);
    expect(needsPermissionLookup("COLLABORATOR")).toBe(true);
  });

  it("does not for an owner, an outsider or an event that does not say", () => {
    expect(needsPermissionLookup("OWNER")).toBe(false);
    expect(needsPermissionLookup("CONTRIBUTOR")).toBe(false);
    expect(needsPermissionLookup("NONE")).toBe(false);
    expect(needsPermissionLookup(undefined)).toBe(false);
  });
});
