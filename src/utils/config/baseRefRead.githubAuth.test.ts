// SPDX-License-Identifier: AGPL-3.0-only
import { resolveEnv } from "@arkwarden/core/secrets";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * The base fetch of a GitHub Actions pull request run: a checkout with `persist-credentials: false`
 * holds no credential and a private repository does not serve the base anonymously, so the
 * Action's `token` input authorises the one fetch, as a header on that command only.
 */

const runs: { args: string[]; env: Record<string, string> | undefined }[] = [];

vi.mock("#src/mcp/terraform/subprocess", () => ({
  run: (cmd: string, args: string[], _cwd: string, env?: Record<string, string>) => {
    runs.push({ args: [cmd, ...args], env });
    const fetched = runs.some((r) => r.args[1] === "fetch");
    if (args[0] === "rev-parse" && args.includes("--is-shallow-repository")) {
      return { status: 0, stdout: "true\n", stderr: "", missing: false };
    }
    if (args[0] === "rev-parse") {
      return fetched
        ? { status: 0, stdout: `${"c".repeat(40)}\n`, stderr: "", missing: false }
        : { status: 1, stdout: "", stderr: "", missing: false };
    }
    return { status: 0, stdout: "", stderr: "", missing: false };
  },
}));

import { ensureBaseRef } from "#src/utils/config/baseRefRead";

const fetchEnv = () => runs.find((r) => r.args[1] === "fetch")?.env;
let n = 0;
const nextDir = () => `/gh-repo-${++n}`;
const basic = (token: string) =>
  `Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString("base64")}`;

beforeEach(() => {
  runs.length = 0;
});

describe("ensureBaseRef with the Action's token", () => {
  it("sends it as an HTTP header on the fetch, never in the arguments", () => {
    ensureBaseRef(nextDir(), "main", { ARKWARDEN_BASE_FETCH_TOKEN: "ghs_action" });

    const env = fetchEnv();
    expect(env?.GIT_CONFIG_KEY_0).toBe("http.https://github.com/.extraheader");
    expect(env?.GIT_CONFIG_VALUE_0).toBe(basic("ghs_action"));
    expect(JSON.stringify(runs.map((r) => r.args))).not.toContain("ghs_action");
  });

  it("sends it on no other git command", () => {
    ensureBaseRef(nextDir(), "main", { ARKWARDEN_BASE_FETCH_TOKEN: "ghs_action" });
    const others = runs.filter((r) => r.args[1] !== "fetch").map((r) => r.env);
    expect(JSON.stringify(others)).not.toContain("ghs_action");
  });

  it("lets a GITHUB_TOKEN the workflow set itself win", () => {
    ensureBaseRef(nextDir(), "main", {
      GITHUB_TOKEN: "ghs_workflow_env",
      ARKWARDEN_BASE_FETCH_TOKEN: "ghs_action",
    });
    expect(fetchEnv()?.GIT_CONFIG_VALUE_0).toBe(basic("ghs_workflow_env"));
  });

  it("sends no credential without a token", () => {
    ensureBaseRef(nextDir(), "main", { ARKWARDEN_BASE_FETCH_TOKEN: "  " });
    expect(fetchEnv()).toBeUndefined();
  });
});

describe("the scanners' environment", () => {
  const saved = process.env.ARKWARDEN_BASE_FETCH_TOKEN;
  afterEach(() => {
    if (saved === undefined) delete process.env.ARKWARDEN_BASE_FETCH_TOKEN;
    else process.env.ARKWARDEN_BASE_FETCH_TOKEN = saved;
  });

  it("does not carry the base fetch token into a scanner or Terraform process", () => {
    process.env.ARKWARDEN_BASE_FETCH_TOKEN = "ghs_action";
    expect(JSON.stringify(resolveEnv("restricted"))).not.toContain("ghs_action");
  });
});
