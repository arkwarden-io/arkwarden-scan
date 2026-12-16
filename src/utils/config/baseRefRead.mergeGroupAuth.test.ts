// SPDX-License-Identifier: AGPL-3.0-only
import { beforeEach, describe, expect, it, vi } from "vitest";

/**
 * The merge group's base commit is fetched with the same credential as a pull request's base
 * branch: a header on that one command, from the Action's `token` input, never an argument.
 */

const SHA = "d".repeat(40);
const runs: { args: string[]; env: Record<string, string> | undefined }[] = [];

vi.mock("#src/mcp/terraform/subprocess", () => ({
  run: (cmd: string, args: string[], _cwd: string, env?: Record<string, string>) => {
    runs.push({ args: [cmd, ...args], env });
    const fetched = runs.some((r) => r.args[1] === "fetch");
    const done = (status: number, stdout = "") => ({ status, stdout, stderr: "", missing: false });
    if (args[0] === "rev-parse" && args.includes("--is-shallow-repository"))
      return done(0, "true\n");
    if (args[0] === "cat-file") return done(fetched ? 0 : 1);
    if (args[0] === "show-ref")
      return done(runs.some((r) => r.args[1] === "update-ref") ? 0 : 1, `${SHA}\n`);
    if (args[0] === "rev-parse") return done(0, `${SHA}\n`);
    return done(0);
  },
}));

import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ensureBaseRef } from "#src/utils/config/baseRefRead";

let n = 0;
function env(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const file = join(mkdtempSync(join(tmpdir(), "mg-auth-")), "event.json");
  writeFileSync(
    file,
    JSON.stringify({ merge_group: { base_ref: "refs/heads/main", base_sha: SHA } }),
  );
  return { GITHUB_EVENT_NAME: "merge_group", GITHUB_EVENT_PATH: file, ...extra };
}
const fetchRun = () => runs.find((r) => r.args[1] === "fetch");
const basic = (token: string) =>
  `Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`;

beforeEach(() => {
  runs.length = 0;
});

describe("the merge group's base fetch", () => {
  it("fetches the commit by id, one commit deep, with the Action's token as a header", () => {
    ensureBaseRef(`/mg-repo-${++n}`, "main", env({ ARKWARDEN_BASE_FETCH_TOKEN: "ghs_action" }));

    const fetch = fetchRun();
    expect(fetch?.args.slice(-2)).toEqual(["origin", SHA]);
    expect(fetch?.args).toContain("--depth=1");
    expect(fetch?.env?.GIT_CONFIG_VALUE_0).toBe(basic("ghs_action"));
    expect(JSON.stringify(runs.map((r) => r.args))).not.toContain("ghs_action");
  });

  it("sends the credential on no other git command", () => {
    ensureBaseRef(`/mg-repo-${++n}`, "main", env({ ARKWARDEN_BASE_FETCH_TOKEN: "ghs_action" }));
    const others = runs.filter((r) => r.args[1] !== "fetch").map((r) => r.env);
    expect(JSON.stringify(others)).not.toContain("ghs_action");
  });

  it("lets a GITHUB_TOKEN the workflow set itself win", () => {
    ensureBaseRef(
      `/mg-repo-${++n}`,
      "main",
      env({ GITHUB_TOKEN: "ghs_workflow_env", ARKWARDEN_BASE_FETCH_TOKEN: "ghs_action" }),
    );
    expect(fetchRun()?.env?.GIT_CONFIG_VALUE_0).toBe(basic("ghs_workflow_env"));
  });
});
