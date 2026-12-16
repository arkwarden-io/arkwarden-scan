// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  BaseRefUnavailableError,
  ensureBaseRef,
  readFileAtBaseRef,
} from "#src/utils/config/baseRefRead";

/**
 * A merge queue run (`merge_group`) checks out the group's head, a merge commit on a
 * `gh-readonly-queue/...` branch whose parent is `merge_group.base_sha`. The policy it is judged by
 * is read from that parent, not from the head (which holds the queued PR's own edits) and not from
 * the tip of the base branch (which is not the parent when a group is queued behind another).
 */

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
  const d = mkdtempSync(join(tmpdir(), "iw-merge-group-"));
  dirs.push(d);
  return d;
}

const commitPolicy = (dir: string, threshold: string, message: string): string => {
  writeFileSync(join(dir, ".arkwarden.yml"), `severity_threshold: ${threshold}\n`);
  git(dir, "add", ".");
  git(dir, "commit", "-qm", message);
  return git(dir, "rev-parse", "HEAD");
};

/**
 * An origin whose main holds `low`, with a queue behind it: the group ahead of this one (`medium`,
 * on its own queue branch, so `main` has not moved) and this group's head, which relaxes the policy
 * to `critical`.
 */
function queue(): { dir: string; mainTip: string; groupAhead: string; head: string } {
  const dir = tmp();
  git(dir, "init", "-q", "-b", "main");
  const mainTip = commitPolicy(dir, "low", "main");
  git(dir, "checkout", "-q", "-b", "gh-readonly-queue/main/pr-6-aaaa");
  const groupAhead = commitPolicy(dir, "medium", "group ahead");
  git(dir, "checkout", "-q", "-b", "gh-readonly-queue/main/pr-7-bbbb");
  const head = commitPolicy(dir, "critical", "this group: relax the policy");
  git(dir, "checkout", "-q", "main");
  return { dir, mainTip, groupAhead, head };
}

/** what actions/checkout leaves on a merge_group run: depth 1, the group's head, no origin/main. */
function queueCheckout(from: string): string {
  const cwd = tmp();
  git(
    cwd,
    "clone",
    "-q",
    "--depth=1",
    "--branch",
    "gh-readonly-queue/main/pr-7-bbbb",
    `file://${from}`,
    ".",
  );
  return cwd;
}

function mergeGroupEnv(baseSha: string, baseRef = "main"): NodeJS.ProcessEnv {
  const file = join(tmp(), "event.json");
  writeFileSync(
    file,
    JSON.stringify({
      action: "checks_requested",
      merge_group: {
        base_ref: `refs/heads/${baseRef}`,
        base_sha: baseSha,
        head_ref: "refs/heads/gh-readonly-queue/main/pr-7-bbbb",
        head_sha: "1".repeat(40),
      },
    }),
  );
  return { GITHUB_EVENT_NAME: "merge_group", GITHUB_EVENT_PATH: file };
}

const trackingMain = (cwd: string) => git(cwd, "rev-parse", "refs/remotes/origin/main");
const unreachable = (cwd: string) =>
  git(cwd, "remote", "set-url", "origin", "file:///nonexistent/origin.git");

describe("ensureBaseRef on a merge_group run", () => {
  it("pins origin/<base> to merge_group.base_sha when main's tip is the parent", () => {
    const q = queue();
    // the group is queued directly on main: its parent is main's tip
    const cwd = queueCheckout(q.dir);

    ensureBaseRef(cwd, "main", mergeGroupEnv(q.mainTip));

    expect(trackingMain(cwd)).toBe(q.mainTip);
  });

  it("pins it to the group queued ahead, which is not on the base branch", () => {
    const q = queue();
    const cwd = queueCheckout(q.dir);

    ensureBaseRef(cwd, "main", mergeGroupEnv(q.groupAhead));

    expect(trackingMain(cwd)).toBe(q.groupAhead);
    expect(trackingMain(cwd)).not.toBe(q.mainTip);
  });

  it("reads the policy from base_sha: not the head's relaxed one, not main's tip", () => {
    const q = queue();
    const cwd = queueCheckout(q.dir);
    ensureBaseRef(cwd, "main", mergeGroupEnv(q.groupAhead));

    expect(readFileAtBaseRef(cwd, "main", ".arkwarden.yml")).toMatchObject({
      kind: "file",
      raw: "severity_threshold: medium\n",
    });
  });

  it("replaces a tracking ref that points elsewhere", () => {
    const q = queue();
    const cwd = queueCheckout(q.dir);
    git(cwd, "fetch", "-q", "--depth=1", "origin", "+refs/heads/main:refs/remotes/origin/main");
    expect(trackingMain(cwd)).toBe(q.mainTip);

    ensureBaseRef(cwd, "main", mergeGroupEnv(q.groupAhead));

    expect(trackingMain(cwd)).toBe(q.groupAhead);
  });

  it("does not turn a full clone shallow", () => {
    const q = queue();
    const cwd = tmp();
    git(cwd, "clone", "-q", "--branch", "gh-readonly-queue/main/pr-7-bbbb", `file://${q.dir}`, ".");

    ensureBaseRef(cwd, "main", mergeGroupEnv(q.groupAhead));

    expect(git(cwd, "rev-parse", "--is-shallow-repository")).toBe("false");
    expect(trackingMain(cwd)).toBe(q.groupAhead);
  });

  it("needs no fetch when the clone already holds the commit", () => {
    const q = queue();
    const cwd = tmp();
    git(cwd, "clone", "-q", "--branch", "gh-readonly-queue/main/pr-7-bbbb", `file://${q.dir}`, ".");
    unreachable(cwd);

    ensureBaseRef(cwd, "main", mergeGroupEnv(q.groupAhead));

    expect(trackingMain(cwd)).toBe(q.groupAhead);
  });

  it("fails closed when base_sha cannot be fetched, whatever else origin/<base> holds", () => {
    const q = queue();
    const cwd = queueCheckout(q.dir);
    git(cwd, "fetch", "-q", "--depth=1", "origin", "+refs/heads/main:refs/remotes/origin/main");
    unreachable(cwd);

    expect(() => ensureBaseRef(cwd, "main", mergeGroupEnv(q.groupAhead))).toThrow(
      BaseRefUnavailableError,
    );
    // the tracking ref is not taken for the group's parent
    expect(trackingMain(cwd)).toBe(q.mainTip);
  });

  it("fails closed when origin does not hold base_sha", () => {
    const q = queue();
    const cwd = queueCheckout(q.dir);

    expect(() => ensureBaseRef(cwd, "main", mergeGroupEnv("9".repeat(40)))).toThrow(
      BaseRefUnavailableError,
    );
  });

  it("does not pin a base the event does not name", () => {
    const q = queue();
    const cwd = queueCheckout(q.dir);

    // the run asks for another branch: its tip is fetched as on a pull request
    ensureBaseRef(cwd, "gh-readonly-queue/main/pr-6-aaaa", mergeGroupEnv(q.mainTip));

    expect(git(cwd, "rev-parse", "refs/remotes/origin/gh-readonly-queue/main/pr-6-aaaa")).toBe(
      q.groupAhead,
    );
  });
});
