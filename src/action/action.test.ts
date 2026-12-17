// SPDX-License-Identifier: AGPL-3.0-only
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { pullRequestOf, readPayload, untrustedReason, visibilityOf } from "#src/action/event";
import { readInputs, readRequireSandbox } from "#src/action/inputs";
import { findingDetail } from "#src/action/privacy";
import { guardActionStdio } from "#src/action/stdio";
import { Workflow } from "#src/action/workflow";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "action-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

const pr = (base: string, head: string | null) => ({
  repository: { full_name: base, visibility: "private" },
  pull_request: {
    number: 7,
    base: { ref: "main", sha: "a".repeat(40), repo: { full_name: base } },
    head: { sha: "b".repeat(40), repo: head === null ? null : { full_name: head } },
  },
});

describe("the event", () => {
  it("reads the payload, and null for a missing or broken file", () => {
    const file = join(dir, "event.json");
    writeFileSync(file, JSON.stringify({ repository: { private: true } }));
    expect(readPayload(file)).toEqual({ repository: { private: true } });
    writeFileSync(file, "not json");
    expect(readPayload(file)).toBeNull();
    writeFileSync(file, "[1]");
    expect(readPayload(file)).toBeNull();
    expect(readPayload(join(dir, "missing.json"))).toBeNull();
    expect(readPayload(undefined)).toBeNull();
  });

  it("reads visibility, and treats a repository it cannot place as public", () => {
    expect(visibilityOf({ repository: { visibility: "internal" } })).toBe("internal");
    expect(visibilityOf({ repository: { visibility: "private" } })).toBe("private");
    expect(visibilityOf({ repository: { private: true } })).toBe("private");
    expect(visibilityOf({ repository: { private: false } })).toBe("public");
    expect(visibilityOf({ repository: { visibility: "secret" } })).toBe("public");
    expect(visibilityOf({})).toBe("public");
    expect(visibilityOf(null)).toBe("public");
  });

  it("reads the pull request of a pull_request run only", () => {
    expect(pullRequestOf("pull_request", pr("o/r", "o/r"))).toMatchObject({
      number: 7,
      baseRef: "main",
      fromFork: false,
    });
    expect(pullRequestOf("pull_request", pr("o/r", "x/r"))?.fromFork).toBe(true);
    expect(pullRequestOf("pull_request", pr("o/r", null))?.fromFork).toBe(true);
    expect(pullRequestOf("pull_request_target", pr("o/r", "o/r"))).toBeNull();
    expect(pullRequestOf("push", pr("o/r", "o/r"))).toBeNull();
    expect(pullRequestOf("pull_request", { pull_request: { number: 1 } })).toBeNull();
  });

  it("trusts the repository's own code and nothing else on auto", () => {
    for (const event of ["push", "schedule", "workflow_dispatch", "merge_group"]) {
      expect(untrustedReason("auto", event, null)).toBeUndefined();
    }
    expect(untrustedReason("auto", "pull_request", pr("o/r", "o/r"))).toBeUndefined();
    expect(untrustedReason("auto", "pull_request", pr("o/r", "x/r"))).toContain("fork");
    expect(untrustedReason("auto", "pull_request_target", null)).toContain("pull_request_target");
    expect(untrustedReason("auto", "issue_comment", null)).toBeDefined();
    expect(untrustedReason("auto", undefined, null)).toContain("unknown");
    expect(untrustedReason("true", "pull_request", pr("o/r", "x/r"))).toBeUndefined();
    expect(untrustedReason("false", "push", null)).toContain("trust-tree");
  });
});

describe("the inputs", () => {
  it("has the documented defaults", () => {
    expect(readInputs({})).toEqual({
      workingDirectory: ".",
      flavor: "default",
      failOn: "inconclusive",
      installTools: true,
      trustTree: "auto",
      details: "auto",
      baseline: "pull-request",
      token: "",
      cloud: false,
      apiToken: "",
    });
  });

  it("reads INPUT_ names the way the runner writes them", () => {
    const inputs = readInputs({
      "INPUT_WORKING-DIRECTORY": " infra ",
      INPUT_FLAVOR: "FULL",
      "INPUT_FAIL-ON": "inconclusive",
      "INPUT_INSTALL-TOOLS": "No",
      "INPUT_TRUST-TREE": "yes",
      INPUT_DETAILS: "counts",
      INPUT_BASELINE: "pull-request",
      INPUT_TOKEN: " ghs_example ",
      INPUT_CLOUD: "true",
      "INPUT_API-TOKEN": " akw_example ",
    });
    expect(inputs).toEqual({
      workingDirectory: "infra",
      flavor: "full",
      failOn: "inconclusive",
      installTools: false,
      trustTree: "true",
      details: "counts",
      baseline: "pull-request",
      token: "ghs_example",
      cloud: true,
      apiToken: "akw_example",
    });
    expect(readInputs({ "INPUT_TRUST-TREE": "off" }).trustTree).toBe("false");
    expect(() => readInputs({ INPUT_CLOUD: "maybe" })).toThrow(/input cloud/);
  });

  it("reads require-sandbox on its own, off unless the workflow turns it on", () => {
    expect(readRequireSandbox({})).toBe(false);
    expect(readRequireSandbox({ "INPUT_REQUIRE-SANDBOX": "false" })).toBe(false);
    expect(readRequireSandbox({ "INPUT_REQUIRE-SANDBOX": " true " })).toBe(true);
    expect(readRequireSandbox({ "INPUT_REQUIRE-SANDBOX": "1" })).toBe(true);
    expect(readRequireSandbox({ "INPUT_REQUIRE-SANDBOX": "0" })).toBe(false);
  });

  it.each(["yes", "on", "maybe", "TRUEE"])(
    "refuses require-sandbox=%s, so a typo cannot leave the sandbox optional",
    (value) => {
      expect(() => readRequireSandbox({ "INPUT_REQUIRE-SANDBOX": value })).toThrow(
        /input require-sandbox: ".*" is not true, false, 1 or 0/,
      );
    },
  );

  it("declares require-sandbox off by default in action.yml", () => {
    expect(readFileSync("action.yml", "utf8")).toMatch(
      /\n {2}require-sandbox:\n[\s\S]*?default: "false"\n/,
    );
  });

  it.each([
    ["INPUT_FLAVOR", "max"],
    ["INPUT_FAIL-ON", "advisory"],
    ["INPUT_INSTALL-TOOLS", "maybe"],
    ["INPUT_TRUST-TREE", "sometimes"],
    ["INPUT_DETAILS", "all"],
    ["INPUT_BASELINE", "main"],
  ])("refuses %s=%s rather than guessing", (name, value) => {
    expect(() => readInputs({ [name]: value })).toThrow(/input/);
  });
});

describe("privacy", () => {
  it("names findings on a private or internal repository, only the introduced ones on a public one", () => {
    expect(findingDetail("private", "auto")).toBe("all");
    expect(findingDetail("internal", "auto")).toBe("all");
    expect(findingDetail("public", "auto")).toBe("introduced");
    expect(findingDetail("public", "full")).toBe("all");
    expect(findingDetail("private", "counts")).toBe("none");
    expect(findingDetail("public", "counts")).toBe("none");
  });
});

describe("the runner protocol", () => {
  const make = () => {
    const out: string[] = [];
    const files: Record<string, string> = {};
    const env = { GITHUB_OUTPUT: join(dir, "out"), GITHUB_STEP_SUMMARY: join(dir, "summary") };
    const wf = new Workflow(
      env,
      (t) => out.push(t),
      (path, text) => {
        files[path] = (files[path] ?? "") + text;
      },
    );
    return { wf, out, files, env };
  };

  it("never lets a log line start a workflow command", () => {
    const { wf, out } = make();
    wf.info("ok\n::add-mask::x\n  ::set-env name=A::b\nmid ##[error]y");
    const text = out.join("");
    expect(text).toContain("ok\n");
    expect(text).not.toMatch(/^\s*::/m);
    expect(text).not.toContain("##[");
  });

  it("keeps an annotation on one line, its properties escaped", () => {
    const { wf, out } = make();
    wf.annotate({
      level: "error",
      title: "a:b,c",
      file: "x,y.tf",
      line: 3,
      message: "one\n::two::\r%",
    });
    expect(out).toEqual([
      "::error title=a%3Ab%2Cc,file=x%2Cy.tf,line=3::one%0A:\u200b:two::%0D%25\n",
    ]);
    wf.annotate({ level: "notice", message: "plain" });
    expect(out[1]).toBe("::notice::plain\n");
    // the legacy form is read anywhere in a line, an annotation's included
    wf.annotate({ level: "warning", title: "t ##[error]", message: "a ##[group]b" });
    expect(out[2]).not.toContain("##[");
  });

  it("writes an output in a heredoc no value can close", () => {
    const { wf, files, env } = make();
    wf.setOutput("findings-gate", "pass\nfindings-count<<EOF\n9\nEOF");
    const text = files[env.GITHUB_OUTPUT] ?? "";
    const delimiter = text.split("\n")[0]?.split("<<")[1] ?? "";
    expect(delimiter).toMatch(/^ghadelimiter_[0-9a-f]{32}$/);
    expect(text).toBe(
      `findings-gate<<${delimiter}\npass\nfindings-count<<EOF\n9\nEOF\n${delimiter}\n`,
    );
  });

  it("appends to the summary, and logs an output with no runner file", () => {
    const { wf, files, env } = make();
    wf.summary("## hi\n");
    expect(files[env.GITHUB_STEP_SUMMARY]).toBe("## hi\n\n");
    const out: string[] = [];
    const bare = new Workflow({}, (t) => out.push(t));
    bare.setOutput("x", "1");
    bare.summary("ignored");
    expect(out.join("")).toBe("output x=1\n");
  });

  it("redacts a secret shape in a log line", () => {
    const { wf, out } = make();
    const token = `ghp_${"a".repeat(36)}`;
    wf.info(`token ${token}`);
    expect(out.join("")).not.toContain(token);
  });
});

describe("the stdio guard", () => {
  it("withholds what the scan prints and counts it", () => {
    const seen: string[] = [];
    const real = process.stdout.write;
    process.stdout.write = ((c: unknown) => {
      seen.push(String(c));
      return true;
    }) as typeof process.stdout.write;
    try {
      const guard = guardActionStdio("withhold");
      process.stdout.write("main.tf: CKV_AWS_20\n");
      process.stderr.write("trivy says\n");
      guard.trusted("counts only\n");
      guard.restore();
      expect(guard.withheld()).toBeGreaterThan(0);
    } finally {
      process.stdout.write = real;
    }
    expect(seen).toEqual(["counts only\n"]);
  });

  it("neutralises what the scan prints, whole lines at a time", () => {
    const seen: string[] = [];
    const real = process.stdout.write;
    process.stdout.write = ((c: unknown, cb?: unknown) => {
      seen.push(String(c));
      if (typeof cb === "function") cb();
      return true;
    }) as typeof process.stdout.write;
    try {
      const guard = guardActionStdio("neutralise");
      let called = false;
      process.stdout.write("::add-", () => {
        called = true;
      });
      process.stdout.write(Buffer.from("mask::x\nnext "));
      process.stdout.write("line");
      guard.restore();
      expect(called).toBe(true);
      expect(guard.withheld()).toBe(0);
    } finally {
      process.stdout.write = real;
    }
    const text = seen.join("");
    expect(text).toContain("next line");
    expect(text).not.toMatch(/^\s*::add-mask::/m);
  });
});

describe("action.yml", () => {
  const yml = readFileSync(new URL("../../action.yml", import.meta.url), "utf8");

  it("runs the committed bundle on node24", () => {
    expect(yml).toMatch(/using: node24\n\s+main: action\/dist\/index\.mjs/);
  });

  it("leaves the Cloud report off unless the workflow turns it on", () => {
    expect(yml).toMatch(/\n {2}cloud:\n[\s\S]*?default: "false"\n/);
  });

  it("defaults the base-fetch token to the workflow's own, so a private repository needs no setup", () => {
    expect(yml).toMatch(/\n {2}token:\n[\s\S]*?default: \$\{\{ github\.token \}\}\n/);
  });

  it("declares every input the Action reads and the outputs workflows rely on", () => {
    for (const name of [
      "working-directory",
      "flavor",
      "fail-on",
      "install-tools",
      "trust-tree",
      "details",
      "baseline",
      "require-sandbox",
      "cloud",
      "api-token",
      "token",
    ]) {
      expect(yml).toContain(`\n  ${name}:\n`);
    }
    for (const name of [
      "findings-count",
      "findings-new-count",
      "findings-required-count",
      "findings-gate",
      "findings-sarif-path",
    ]) {
      expect(yml).toContain(`\n  ${name}:\n`);
    }
  });
});
