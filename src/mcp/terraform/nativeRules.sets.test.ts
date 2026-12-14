// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import { NATIVE_RULES, OPT_IN_RULES, SCHEMA_BACKED_RULES } from "#src/mcp/terraform/nativeRules";

const ids = new Set(NATIVE_RULES.map((r) => r.id));

describe("the native rule sets", () => {
  it("name only native rules", () => {
    for (const id of [...OPT_IN_RULES, ...SCHEMA_BACKED_RULES]) expect(ids, id).toContain(id);
  });

  it("keep the opt-in rules apart from the schema-backed ones", () => {
    expect(OPT_IN_RULES.filter((id) => SCHEMA_BACKED_RULES.includes(id))).toEqual([]);
  });
});
