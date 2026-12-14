// SPDX-License-Identifier: AGPL-3.0-or-later

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { PACKAGE_NAME } from "./index.ts";

describe("package entry point", () => {
  it("exports the name package.json publishes", () => {
    const manifest = JSON.parse(
      readFileSync(new URL("../package.json", import.meta.url), "utf8"),
    ) as { name: string };
    expect(PACKAGE_NAME).toBe(manifest.name);
  });
});
