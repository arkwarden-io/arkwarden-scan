// SPDX-License-Identifier: AGPL-3.0-only
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");

describe("the README's workflow with ArkWarden Blastmap", () => {
  it("fails a pull request's check on a scan that could not cover everything", () => {
    const failOn = readme.match(/fail-on: \$\{\{ github\.event_name == 'pull_request' && .*\}\}/g);
    expect(failOn).toEqual([
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub expression, as the README writes it
      "fail-on: ${{ github.event_name == 'pull_request' && 'inconclusive' || 'never' }}",
    ]);
  });
});
