// SPDX-License-Identifier: AGPL-3.0-only
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parseMergeGroupEvent, readMergeGroupEvent } from "#src/utils/github/mergeGroupEvent";

const BASE = "a".repeat(40);
const HEAD = "b".repeat(40);
const group = (extra: Record<string, unknown> = {}) => ({
  action: "checks_requested",
  merge_group: {
    base_ref: "refs/heads/main",
    base_sha: BASE,
    head_ref: "refs/heads/gh-readonly-queue/main/pr-7-aaaa",
    head_sha: HEAD,
    ...extra,
  },
});

describe("parseMergeGroupEvent", () => {
  it("reads the base branch (without refs/heads/), the base commit and the group head", () => {
    expect(parseMergeGroupEvent("merge_group", group())).toEqual({
      baseRef: "main",
      baseSha: BASE,
      headSha: HEAD,
    });
  });

  it("keeps a slash in a branch name", () => {
    expect(
      parseMergeGroupEvent("merge_group", group({ base_ref: "refs/heads/release/1.x" }))?.baseRef,
    ).toBe("release/1.x");
  });

  it("lower-cases the base commit", () => {
    expect(parseMergeGroupEvent("merge_group", group({ base_sha: "A".repeat(40) }))?.baseSha).toBe(
      BASE,
    );
  });

  it("is undefined on any other event", () => {
    expect(parseMergeGroupEvent("pull_request", group())).toBeUndefined();
    expect(parseMergeGroupEvent(undefined, group())).toBeUndefined();
  });

  it.each([
    ["no merge_group object", {}],
    ["a base_ref that is not a branch", group({ base_ref: "refs/tags/v1" })],
    ["a bare branch name", group({ base_ref: "main" })],
    ["no base_ref", group({ base_ref: undefined })],
    ["no base_sha", group({ base_sha: undefined })],
    ["a base_sha that is not a commit id", group({ base_sha: "main" })],
    ["a short base_sha", group({ base_sha: "abc123" })],
    ["a non-string base_sha", group({ base_sha: 5 })],
  ])("is undefined with %s", (_, payload) => {
    expect(parseMergeGroupEvent("merge_group", payload)).toBeUndefined();
  });

  it("leaves the group head out when the payload has none", () => {
    expect(parseMergeGroupEvent("merge_group", group({ head_sha: undefined }))).toEqual({
      baseRef: "main",
      baseSha: BASE,
    });
  });
});

describe("readMergeGroupEvent", () => {
  let dir: string | undefined;
  afterEach(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
    dir = undefined;
  });

  it("reads the runner's event file", () => {
    dir = mkdtempSync(join(tmpdir(), "mg-event-"));
    const path = join(dir, "event.json");
    writeFileSync(path, JSON.stringify(group()));
    expect(
      readMergeGroupEvent({ GITHUB_EVENT_NAME: "merge_group", GITHUB_EVENT_PATH: path }),
    ).toEqual({ baseRef: "main", baseSha: BASE, headSha: HEAD });
  });

  it("is undefined without a readable file, and off the merge_group event", () => {
    dir = mkdtempSync(join(tmpdir(), "mg-event-"));
    const path = join(dir, "event.json");
    writeFileSync(path, "{not json");
    expect(readMergeGroupEvent({ GITHUB_EVENT_NAME: "merge_group", GITHUB_EVENT_PATH: path })).toBe(
      undefined,
    );
    expect(readMergeGroupEvent({ GITHUB_EVENT_NAME: "merge_group" })).toBeUndefined();
    expect(
      readMergeGroupEvent({ GITHUB_EVENT_NAME: "push", GITHUB_EVENT_PATH: path }),
    ).toBeUndefined();
  });
});
