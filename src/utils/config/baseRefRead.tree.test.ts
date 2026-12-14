// SPDX-License-Identifier: AGPL-3.0-or-later
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { BaseRefUnavailableError, readTreeAtBaseRef } from "#src/utils/config/baseRefRead";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
    cwd,
    encoding: "utf-8",
  }).trim();

function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), "scan-base-tree-"));
  dirs.push(d);
  return d;
}

/** a checkout of `feature`, which changed the `policy/` directory that `main` holds. */
function checkout(): { cwd: string; base: string } {
  const origin = tmp();
  git(origin, "init", "-q", "-b", "main");
  mkdirSync(join(origin, "policy", "nested"), { recursive: true });
  writeFileSync(join(origin, "policy", "a.rego"), "package a\n");
  writeFileSync(join(origin, "policy", "nested", "b.rego"), "package b\n");
  git(origin, "add", ".");
  git(origin, "commit", "-qm", "base");
  const base = git(origin, "rev-parse", "HEAD");
  git(origin, "checkout", "-q", "-b", "feature");
  writeFileSync(join(origin, "policy", "a.rego"), "package changed\n");
  writeFileSync(join(origin, "policy", "c.rego"), "package c\n");
  git(origin, "add", ".");
  git(origin, "commit", "-qm", "change the policy");
  const cwd = tmp();
  git(cwd, "clone", "-q", "--branch", "feature", `file://${origin}`, ".");
  return { cwd, base };
}

describe("readTreeAtBaseRef", () => {
  it("reads every file under the directory as the base ref has it", () => {
    const { cwd, base } = checkout();
    const read = readTreeAtBaseRef(cwd, "main", "policy");
    expect(read.kind).toBe("tree");
    if (read.kind !== "tree") return;
    expect(read.ref).toBe(base);
    expect(read.files.sort((a, b) => a.path.localeCompare(b.path))).toEqual([
      { path: "policy/a.rego", raw: "package a\n" },
      { path: "policy/nested/b.rego", raw: "package b\n" },
    ]);
  });

  it("gives an empty tree for a directory the base ref does not have", () => {
    expect(readTreeAtBaseRef(checkout().cwd, "main", "absent")).toMatchObject({
      kind: "tree",
      files: [],
    });
  });

  it("is unavailable with no base ref", () => {
    expect(readTreeAtBaseRef(checkout().cwd, undefined, "policy")).toEqual({ kind: "unavailable" });
  });

  it("throws for a base branch that can be neither found nor fetched", () => {
    expect(() => readTreeAtBaseRef(checkout().cwd, "no-such-branch", "policy")).toThrow(
      BaseRefUnavailableError,
    );
  });
});
