// SPDX-License-Identifier: AGPL-3.0-only
import {
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { BASELINE_FILE } from "#src/brand";
import { writeBaseline } from "#src/mcp/terraform/baseline";
import { writeTreeFile } from "#src/utils/treeFile";

describe.skipIf(process.platform === "win32")("writeTreeFile", () => {
  let tree: string;
  let outside: string;
  let victim: string;
  beforeEach(() => {
    tree = realpathSync(mkdtempSync(join(tmpdir(), "iw-tree-")));
    outside = realpathSync(mkdtempSync(join(tmpdir(), "iw-outside-")));
    victim = join(outside, "victim");
    writeFileSync(victim, "keep\n");
  });
  afterEach(() => {
    rmSync(tree, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });

  it("refuses a committed symlink, and leaves its target alone", () => {
    symlinkSync(victim, join(tree, "out.sarif"));
    expect(() => writeTreeFile(join(tree, "out.sarif"), "x", tree)).toThrow(/symlink/);
    expect(readFileSync(victim, "utf8")).toBe("keep\n");
  });

  it("refuses a dangling symlink, and creates nothing", () => {
    symlinkSync(join(outside, "new"), join(tree, "out.sarif"));
    expect(() => writeTreeFile(join(tree, "out.sarif"), "x", tree)).toThrow(/symlink/);
    expect(existsSync(join(outside, "new"))).toBe(false);
  });

  it("refuses a symlinked directory on the way", () => {
    symlinkSync(outside, join(tree, "reports"));
    expect(() => writeTreeFile(join(tree, "reports", "victim"), "x", tree)).toThrow(/symlink/);
    expect(readFileSync(victim, "utf8")).toBe("keep\n");
  });

  it("refuses a file with more than one link", () => {
    linkSync(victim, join(tree, "out.sarif"));
    expect(() => writeTreeFile(join(tree, "out.sarif"), "x", tree)).toThrow(/more than one link/);
    expect(readFileSync(victim, "utf8")).toBe("keep\n");
  });

  it("writes a plain file in the tree, and any path the user names outside it", () => {
    mkdirSync(join(tree, "reports"));
    writeTreeFile(join(tree, "reports", "out.sarif"), "in", tree);
    expect(readFileSync(join(tree, "reports", "out.sarif"), "utf8")).toBe("in");
    symlinkSync(victim, join(outside, "own-link"));
    writeTreeFile(join(outside, "own-link"), "own", tree);
    expect(readFileSync(victim, "utf8")).toBe("own");
  });

  it("guards the baseline the same way", () => {
    symlinkSync(victim, join(tree, BASELINE_FILE));
    expect(() => writeBaseline(tree, [], "2026-01-01")).toThrow(/symlink/);
    expect(readFileSync(victim, "utf8")).toBe("keep\n");
  });
});
