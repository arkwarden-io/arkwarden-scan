// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import {
  chmodSync,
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
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CloudReportInput } from "#src/action/cloudReport";
import { failsStep, runAction, sarifFileFor, scanDirectory } from "#src/action/run";
import type { GateScan } from "#src/gate/findingsGate";
import type { GateScanResult } from "#src/mcp/terraform/gateScan";
import { lineageKeyOf } from "#src/mcp/terraform/lineage";
import { resetTreeTrust, untrustedTreeReason } from "#src/mcp/terraform/treeTrust";
import type { Concern } from "#src/mcp/terraform/types";
import { resolveToolSelection } from "#src/utils/config/toolSelection";
import { engineProgram, preferInstalledTools } from "#src/utils/engineProgram";
import { installScanLogger, log } from "#src/utils/log";

// the logger src/action/main.ts installs before it runs the Action
installScanLogger();

const RULE = "checkov:CKV_AWS_20";
const FILE = "secret-bucket.tf";

function concern(severity: Concern["severity"], extra: Partial<Concern> = {}): Concern {
  return {
    id: `${RULE}-${severity}`,
    source: "checkov",
    rule_id: RULE,
    severity,
    category: "security",
    evidence: "bucket open to the world",
    location: { file: FILE, line: 2 },
    remediation_hint: null,
    ...extra,
  };
}

let root: string;
let workspace: string;
const state: {
  result: GateScanResult | undefined;
  calls: Parameters<GateScan>[];
  chatter: string;
} = { result: undefined, calls: [], chatter: "" };

const scan: GateScan = async (ctx, review) => {
  state.calls.push([ctx, review]);
  if (state.chatter) log.info(state.chatter);
  return state.result;
};

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "action-run-"));
  workspace = join(root, "ws");
  mkdirSync(join(workspace, "infra"), { recursive: true });
  writeFileSync(join(workspace, "infra", FILE), 'resource "aws_s3_bucket" "b" {}\n');
  state.result = {
    concerns: [concern("high")],
    baseline: { keys: null },
    coverage: { gaps: [], counted: [] },
  };
  state.calls = [];
  state.chatter = "";
});
afterEach(() => {
  resetTreeTrust();
  rmSync(root, { recursive: true, force: true });
});

function event(payload: unknown): string {
  const file = join(root, `event-${Math.random()}.json`);
  writeFileSync(file, JSON.stringify(payload));
  return file;
}

const PRIVATE = { repository: { full_name: "o/r", visibility: "private" } };
const PUBLIC = { repository: { full_name: "o/r", visibility: "public" } };

async function act(
  inputs: Record<string, string> = {},
  payload: unknown = PRIVATE,
  extra: {
    env?: Record<string, string>;
    install?: never;
    setEnv?: (n: string, v: string) => void;
    report?: (input: CloudReportInput) => Promise<void>;
  } = {},
) {
  const stdout: string[] = [];
  const env: NodeJS.ProcessEnv = {
    GITHUB_WORKSPACE: workspace,
    GITHUB_EVENT_NAME: "push",
    GITHUB_OUTPUT: join(root, "output"),
    GITHUB_STEP_SUMMARY: join(root, "summary"),
    RUNNER_TEMP: join(root, "temp"),
    RUNNER_TOOL_CACHE: join(root, "toolcache"),
    PATH: "/usr/bin",
    "INPUT_INSTALL-TOOLS": "false",
    "INPUT_WORKING-DIRECTORY": "infra",
    ...(payload === "none" ? {} : { GITHUB_EVENT_PATH: event(payload) }),
    ...extra.env,
  };
  for (const [k, v] of Object.entries(inputs)) env[`INPUT_${k.toUpperCase()}`] = v;
  writeFileSync(env.GITHUB_OUTPUT as string, "");
  writeFileSync(env.GITHUB_STEP_SUMMARY as string, "");
  const code = await runAction({
    env,
    stdout: (t) => stdout.push(t),
    actionRoot: root,
    scan,
    ...(extra.install ? { install: extra.install } : {}),
    ...(extra.setEnv ? { setEnv: extra.setEnv } : {}),
    ...(extra.report ? { report: extra.report } : {}),
  });
  const outputs: Record<string, string> = {};
  const raw = readFileSync(env.GITHUB_OUTPUT as string, "utf8");
  for (const m of raw.matchAll(/^([\w-]+)<<(\S+)\n([\s\S]*?)\n\2$/gm))
    outputs[m[1] as string] = m[3] as string;
  return {
    code,
    log: stdout.join(""),
    summary: readFileSync(env.GITHUB_STEP_SUMMARY as string, "utf8"),
    outputs,
  };
}

describe("the Cloud report", () => {
  it("SCAN-06: an inconclusive scan reports nothing, and a counts-only run says only how many gaps", async () => {
    const GAP = "module ../../private-modules/payments-GAPCANARY could not be resolved";
    state.result = {
      concerns: [concern("high")],
      baseline: { keys: null },
      coverage: { gaps: [GAP], counted: ["1 module could not be resolved"] },
    };
    const fetchSpy = vi.fn(async (_url: unknown) => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchSpy);
    const payload = {
      repository: { full_name: "o/r", visibility: "public", default_branch: "main" },
    };
    const env = {
      GITHUB_REPOSITORY: "o/r",
      GITHUB_REF: "refs/heads/main",
      GITHUB_RUN_ID: "1",
      GITHUB_RUN_NUMBER: "1",
    };
    try {
      // the real reporter, so the skip reason is the one a job log would carry
      const r = await act(
        { "fail-on": "never", cloud: "true", "api-token": "akw_x", details: "counts" },
        payload,
        { env },
      );
      expect(fetchSpy).not.toHaveBeenCalled();
      expect(r.log).toContain(
        "not reported to ArkWarden Cloud: the scan did not cover everything (1 coverage gap)",
      );
      // not in the log, the annotations, the step summary or the action outputs
      for (const [where, text] of Object.entries({
        log: r.log,
        summary: r.summary,
        outputs: JSON.stringify(r.outputs),
      })) {
        expect(text, where).not.toContain("GAPCANARY");
        expect(text, where).not.toContain("private-modules");
      }
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("SCAN-14: with cloud unset no request leaves the process, a default-branch push included", async () => {
    const fetchSpy = vi.fn(async (_url: unknown) => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetchSpy);
    const payload = {
      repository: { full_name: "o/r", visibility: "private", default_branch: "main" },
    };
    const env = {
      GITHUB_REPOSITORY: "o/r",
      GITHUB_REF: "refs/heads/main",
      GITHUB_RUN_ID: "1",
      GITHUB_RUN_NUMBER: "1",
    };
    try {
      // the real reporter, not a stub: a default that turned cloud on would call fetch
      await act({ "fail-on": "never" }, payload, { env });
      expect(fetchSpy).not.toHaveBeenCalled();
      // control: the same run with cloud: true does reach for the network, so the check above can fail
      await act({ "fail-on": "never", cloud: "true", "api-token": "akw_x" }, payload, { env });
      expect(fetchSpy).toHaveBeenCalled();
      expect(String(fetchSpy.mock.calls[0]?.[0])).toMatch(/^https:\/\/arkwarden\.io\//);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("is not made unless the workflow sets cloud: true, and leaves the outputs as they were", async () => {
    const report = vi.fn(async () => {});
    const off = await act({ "fail-on": "never" }, PRIVATE, { report });
    expect(report).not.toHaveBeenCalled();
    const on = await act({ "fail-on": "never", cloud: "true" }, PRIVATE, { report });
    expect(report).toHaveBeenCalledTimes(1);
    expect(on.outputs).toEqual(off.outputs);
    expect(on.code).toBe(off.code);
  });

  it("hands the reporter the run, the api-token input and the directories", async () => {
    writeFileSync(join(root, "package.json"), JSON.stringify({ version: "9.8.7" }));
    const seen: CloudReportInput[] = [];
    await act({ cloud: "true", "api-token": "akw_x" }, PRIVATE, {
      report: async (input) => {
        seen.push(input);
      },
    });
    expect(seen).toHaveLength(1);
    const input = seen[0] as CloudReportInput;
    expect(input.apiToken).toBe("akw_x");
    expect(input.version).toBe("9.8.7");
    expect(input.cwd).toBe(join(realpathSync(workspace), "infra"));
    expect(input.run.verdict).toBe("fail");
  });
});

describe("outputs", () => {
  it("sets the five outputs with the meanings workflows read", async () => {
    const r = await act({ "fail-on": "never" });
    expect(r.code).toBe(0);
    expect(r.outputs).toEqual({
      "findings-gate": "fail",
      "findings-count": "1",
      "findings-new-count": "1",
      "findings-required-count": "0",
      "findings-sarif-path": join(workspace, "arkwarden.sarif"),
    });
    const sarif = JSON.parse(readFileSync(join(workspace, "arkwarden.sarif"), "utf8"));
    expect(sarif.version).toBe("2.1.0");
    expect(JSON.stringify(sarif)).toContain("CKV_AWS_20");
  });

  it("writes SARIF paths from the repository root, as the annotations name them", async () => {
    execFileSync("git", ["init", "-q", workspace]);
    const r = await act();
    const sarif = JSON.parse(readFileSync(join(workspace, "arkwarden.sarif"), "utf8"));
    const uri = sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
    expect(uri).toBe(`infra/${FILE}`);
    expect(r.log).toContain(`file=infra/${FILE},`);
  });

  describe("the SARIF file of each step", () => {
    const step = (name: string) => ({ env: { GITHUB_ACTION: name } });

    it("is named for the step, so two steps of one job keep their own reports", async () => {
      state.result = { concerns: [concern("high")], coverage: { gaps: [], counted: [] } };
      const first = await act({}, PRIVATE, step("scan-infra"));
      state.result = {
        concerns: [concern("medium", { rule_id: "checkov:CKV_OTHER", id: "other" })],
        coverage: { gaps: [], counted: [] },
      };
      const second = await act({ "fail-on": "never" }, PRIVATE, step("scan-modules"));

      const a = first.outputs["findings-sarif-path"] as string;
      const b = second.outputs["findings-sarif-path"] as string;
      expect(a).toBe(join(workspace, "arkwarden-scan-infra.sarif"));
      expect(b).toBe(join(workspace, "arkwarden-scan-modules.sarif"));
      expect(readFileSync(a, "utf8")).toContain("CKV_AWS_20");
      expect(readFileSync(a, "utf8")).not.toContain("CKV_OTHER");
      expect(readFileSync(b, "utf8")).toContain("CKV_OTHER");
    });

    it("keeps a step name from naming another directory or hiding the file", () => {
      expect(sarifFileFor({ GITHUB_ACTION: "../../x y" })).toBe("arkwarden-x_y.sarif");
      expect(sarifFileFor({ GITHUB_ACTION: "__arkwarden-io_arkwarden-scan_2" })).toBe(
        "arkwarden-arkwarden-io_arkwarden-scan_2.sarif",
      );
      expect(sarifFileFor({})).toBe("arkwarden.sarif");
      expect(sarifFileFor({ GITHUB_ACTION: "///" })).toBe("arkwarden.sarif");
    });
  });

  it("sets nothing when the workspace has no Terraform and no directory was named, and passes", async () => {
    state.result = undefined;
    const r = await act({ "fail-on": "inconclusive", "working-directory": "." });
    expect(r.code).toBe(0);
    expect(r.outputs).toEqual({});
    expect(r.summary).toContain("nothing was scanned");
  });

  it("calls a named working-directory that holds no Terraform inconclusive, with the outputs set", async () => {
    state.result = undefined;
    const r = await act();
    expect(r.outputs).toEqual({
      "findings-gate": "inconclusive",
      "findings-count": "0",
      "findings-new-count": "0",
      "findings-required-count": "0",
    });
    expect(r.log).toMatch(
      /::warning::nothing was scanned: no Terraform in working-directory infra/,
    );
    expect(r.summary).toContain("nothing was scanned");
    // the default fail-on fails an inconclusive gate; fail-on: fail does not
    expect(r.code).toBe(1);
    expect((await act({ "fail-on": "fail" })).code).toBe(0);
    const strict = await act({ "fail-on": "inconclusive" });
    expect(strict.code).toBe(1);
    expect(strict.log).toContain("the gate is inconclusive and fail-on is inconclusive");
    expect((await act({ "fail-on": "never" })).code).toBe(0);
  });

  it("treats a named directory that is the workspace itself as no directory named", async () => {
    state.result = undefined;
    const r = await act({ "fail-on": "inconclusive", "working-directory": "./" });
    expect(r.outputs).toEqual({});
    expect(r.code).toBe(0);
  });

  it("sets only findings-gate when the scan failed", async () => {
    state.result = { inconclusive: ["findings scan failed: boom"] };
    const r = await act();
    expect(r.outputs).toEqual({ "findings-gate": "inconclusive" });
  });

  it("counts suppressed findings out and judges against the baseline", async () => {
    const c = concern("critical");
    state.result = {
      concerns: [
        c,
        concern("medium", {
          id: "s",
          suppression: { source: "inline", reason: "x", expires: null },
        }),
      ],
      baseline: { keys: new Set([lineageKeyOf(c, null)]) },
      coverage: { gaps: [], counted: [] },
    };
    const r = await act();
    expect(r.outputs).toMatchObject({
      "findings-gate": "pass",
      "findings-count": "1",
      "findings-new-count": "0",
    });
    const ignored = await act({ baseline: "none" });
    expect(ignored.outputs).toMatchObject({ "findings-gate": "fail", "findings-new-count": "1" });
  });
});

describe("fail-on", () => {
  it("fails the step on a new high or critical finding by default", async () => {
    const r = await act();
    expect(r.code).toBe(1);
    expect(r.log).toContain("the gate is fail and fail-on is inconclusive");
  });

  it("fails nothing with never, so a later upload step still runs", async () => {
    expect((await act({ "fail-on": "never" })).code).toBe(0);
  });

  it("fails on fail, and on inconclusive only when asked", async () => {
    expect((await act({ "fail-on": "fail" })).code).toBe(1);
    state.result = {
      concerns: [],
      coverage: {
        gaps: ["trivy did not run: trivy not installed"],
        counted: ["trivy did not run: trivy not installed"],
      },
    };
    expect((await act({ "fail-on": "fail" })).code).toBe(0);
    const r = await act({ "fail-on": "inconclusive" });
    expect(r.code).toBe(1);
    expect(r.log).toContain("failing the step");
  });

  // The default lets a gate that did not run end in a green step: what each value does with a
  // crashed scan is pinned here, so a change to the default is a decision, not an accident.
  describe("a scan that failed (crashed, or its settings could not be read)", () => {
    beforeEach(() => {
      state.result = { inconclusive: ["findings scan failed: boom"] };
    });

    it.each([
      [undefined, 1],
      ["never", 0],
      ["fail", 0],
      ["inconclusive", 1],
    ])("exits with fail-on %s: %s", async (failOn, code) => {
      const r = await act(failOn === undefined ? {} : { "fail-on": failOn });
      expect(r.code).toBe(code);
      expect(r.outputs).toEqual({ "findings-gate": "inconclusive" });
    });

    it("says so as a warning annotation, not a notice", async () => {
      const r = await act();
      expect(r.log).toContain("::warning::arkwarden-scan: inconclusive");
      expect(r.log).not.toContain("::notice::");
    });
  });

  it("annotates a coverage gap as a warning, also beside the findings it names", async () => {
    state.result = {
      concerns: [],
      coverage: { gaps: ["trivy did not run: trivy not installed"], counted: [] },
    };
    expect((await act()).log).toContain("::warning::arkwarden-scan: inconclusive");
    state.result = {
      concerns: [concern("low")],
      coverage: { gaps: ["trivy did not run: trivy not installed"], counted: [] },
    };
    const named = await act({ details: "full" });
    expect(named.log).toContain("::warning::arkwarden-scan: inconclusive");
    expect(named.log).toContain("::warning title=low");
  });

  it("annotates a pass as a notice", async () => {
    state.result = { concerns: [], coverage: { gaps: [], counted: [] } };
    expect((await act({}, PUBLIC)).log).toContain("::notice::arkwarden-scan: pass");
  });

  it("decides from the verdict", () => {
    expect(failsStep(undefined, "inconclusive")).toBe(false);
    expect(failsStep("fail", "never")).toBe(false);
    expect(failsStep("pass", "inconclusive")).toBe(false);
    expect(failsStep("inconclusive", "fail")).toBe(false);
  });
});

describe("privacy", () => {
  const leaks = (text: string) =>
    [RULE, "CKV_AWS_20", FILE, "open to the world", "aws_s3_bucket"].filter((s) =>
      text.includes(s),
    );

  it("names findings in the summary, the annotations and the log on a private repository", async () => {
    state.chatter = `scanning ${FILE}`;
    const r = await act();
    expect(r.summary).toContain(RULE);
    expect(r.log).toContain(
      `::error title=high%3A checkov%3ACKV_AWS_20,file=infra/${FILE},line=2::`,
    );
  });

  it.each([
    ["public", PUBLIC],
    ["unknown", { repository: { full_name: "o/r" } }],
    ["no event file", "none"],
  ])("gives counts only on a %s repository, and still writes the SARIF", async (_, payload) => {
    state.chatter = `checkov: ${RULE} failed in ${FILE}`;
    const stderr = vi.spyOn(process.stderr, "write");
    const r = await act({}, payload);
    expect(leaks(r.log)).toEqual([]);
    expect(leaks(r.summary)).toEqual([]);
    expect(r.summary).toContain("not named here");
    expect(r.log).toContain("withheld");
    expect(r.log).toContain("::error::arkwarden-scan: fail");
    // nothing the scan printed reached the real stderr either
    expect(stderr.mock.calls.map((c) => String(c[0])).join("")).not.toContain(RULE);
    stderr.mockRestore();
    expect(readFileSync(join(workspace, "arkwarden.sarif"), "utf8")).toContain("CKV_AWS_20");
    expect(r.outputs["findings-count"]).toBe("1");
  });

  it("tells the scan whether its own log may name findings", async () => {
    await act({}, PUBLIC);
    expect(state.calls[0]?.[0].countsOnly).toBe(true);
    await act();
    expect(state.calls[1]?.[0].countsOnly).toBe(false);
    await act({ details: "full" }, PUBLIC);
    expect(state.calls[2]?.[0].countsOnly).toBe(false);
  });

  describe("on a public repository: the new findings named, the rest counted", () => {
    const backlog = concern("critical", {
      id: "old",
      rule_id: "checkov:CKV_BACKLOG",
      evidence: "the old weakness",
      location: { file: "old.tf", line: 1 },
    });
    const added = concern("high", {
      id: "new",
      rule_id: "checkov:CKV_ADDED",
      evidence: "the new weakness",
      location: { file: "new.tf", line: 2 },
    });
    const waived = concern("medium", {
      id: "waived",
      rule_id: "checkov:CKV_WAIVED",
      evidence: "the waived weakness",
      location: { file: "waived.tf", line: 3 },
      suppression: { source: "inline", reason: "accepted", expires: null },
    });
    const backlogged = (text: string) =>
      [
        "CKV_BACKLOG",
        "old.tf",
        "old weakness",
        "CKV_WAIVED",
        "waived.tf",
        "waived weakness",
      ].filter((s) => text.includes(s));
    beforeEach(() => {
      state.result = {
        concerns: [backlog, added, waived],
        baseline: { keys: new Set([lineageKeyOf(backlog, null)]) },
        coverage: { gaps: [], counted: [] },
      };
    });

    it("names the findings the baseline shows are new in the summary and the annotations", async () => {
      const r = await act({}, PUBLIC);
      expect(r.summary).toContain("CKV_ADDED");
      expect(r.log).toContain(
        "::error title=high%3A checkov%3ACKV_ADDED,file=infra/new.tf,line=2::",
      );
      expect(backlogged(r.summary)).toEqual([]);
      expect(backlogged(r.log)).toEqual([]);
      expect(r.summary).toContain("only the new findings");
      expect(r.outputs["findings-new-count"]).toBe("1");
    });

    it("names the findings a pull request introduces against its base", async () => {
      state.result = {
        concerns: [backlog, added],
        delta: {
          introduced: [{ concern: added }],
          resolved: [],
          unchanged: [{ concern: backlog }],
          baseSha: "a",
          headSha: "b",
        },
        coverage: { gaps: [], counted: [] },
      } as unknown as GateScanResult;
      const r = await act({}, PUBLIC);
      expect(r.summary).toContain("introduced by this change");
      expect(r.summary).toContain("CKV_ADDED");
      expect(backlogged(r.summary + r.log)).toEqual([]);
    });

    it("counts everything with details: counts, and names everything with details: full", async () => {
      const counted = await act({ details: "counts" }, PUBLIC);
      expect(counted.summary + counted.log).not.toContain("CKV_ADDED");
      expect(backlogged(counted.summary + counted.log)).toEqual([]);
      const full = await act({ details: "full" }, PUBLIC);
      expect(full.summary).toContain("CKV_BACKLOG");
      expect(full.summary).toContain("CKV_ADDED");
    });

    it("withholds the scanners' chatter and counts the scan's own log", async () => {
      state.chatter = `checkov: ${RULE} failed in ${FILE}`;
      const r = await act({}, PUBLIC);
      expect(r.log).toContain("withheld");
      expect(state.calls[0]?.[0].countsOnly).toBe(true);
    });
  });

  it("names findings on a public repository with details: full", async () => {
    const r = await act({ details: "full" }, PUBLIC);
    expect(r.summary).toContain(RULE);
  });

  it("gives counts only on a private repository with details: counts", async () => {
    const r = await act({ details: "counts" });
    expect(leaks(r.summary)).toEqual([]);
  });
});

describe("hostile text", () => {
  it("cannot start a workflow command from a finding or the scan's own output", async () => {
    state.result = {
      concerns: [
        concern("high", {
          rule_id: "x::warning::y",
          evidence: "line one\n::add-mask::secret\n##[error]z",
          location: { file: "a,b:c.tf", line: 1 },
        }),
      ],
      coverage: { gaps: [], counted: [] },
    };
    state.chatter = "::set-env name=A::b\nok";
    const stdout = vi.spyOn(process.stdout, "write");
    const r = await act({ details: "full" });
    const scanned = stdout.mock.calls.map((c) => String(c[0])).join("");
    stdout.mockRestore();
    for (const line of r.log.split("\n").filter(Boolean)) {
      // each line is either plain text or one command the Action built, on one line
      if (/^\s*::/.test(line)) expect(line).toMatch(/^::(error|warning|notice)( [^:]+)?::/);
    }
    expect(r.log).not.toContain("\n::add-mask::");
    expect(r.log).not.toContain("##[");
    expect(scanned).not.toMatch(/^\s*::set-env/m);
  });

  it("caps the annotations and points at the SARIF file", async () => {
    state.result = {
      concerns: Array.from({ length: 60 }, (_, i) =>
        concern("low", { id: `c${i}`, rule_id: `r${i}` }),
      ),
      coverage: { gaps: [], counted: [] },
    };
    const r = await act();
    expect(r.log.match(/^::warning /gm)).toHaveLength(50);
    expect(r.log).toContain("10 more new findings are in the SARIF file");
  });
});

describe("the working directory", () => {
  it("scans the directory named, inside the workspace", async () => {
    await act();
    expect(state.calls[0]?.[0].payload.cwd).toBe(join(workspace, "infra"));
  });

  it.each([["../"], ["/etc"], ["missing"], ["link"]])("refuses %s", async (dir) => {
    symlinkSync(root, join(workspace, "link"));
    const r = await act({ "working-directory": dir });
    expect(r.code).toBe(1);
    expect(r.log).toMatch(/^::error::working-directory/m);
    expect(state.calls).toHaveLength(0);
  });

  it("resolves a path that stays inside", () => {
    expect(scanDirectory(workspace, "infra/../infra")).toBe(join(workspace, "infra"));
  });

  it("refuses a bad input value", async () => {
    const r = await act({ flavor: "max" });
    expect(r.code).toBe(1);
    expect(r.log).toContain("::error::input flavor");
  });
});

describe("install-tools", () => {
  it("installs for the flavor under RUNNER_TOOL_CACHE, not RUNNER_TEMP, and puts the tools first on PATH", async () => {
    const install = vi.fn(async (o: { root: string; flavor: string }) => join(o.root, "bin"));
    const set: [string, string][] = [];
    await act({ "install-tools": "true", flavor: "full" }, PRIVATE, {
      install: install as never,
      setEnv: (n, v) => set.push([n, v]),
    });
    expect(install).toHaveBeenCalledWith(
      expect.objectContaining({
        flavor: "full",
        root: join(root, "toolcache", "arkwarden-scan-tools"),
      }),
    );
    expect(set).toEqual([
      ["PATH", `${join(root, "toolcache", "arkwarden-scan-tools", "bin")}:/usr/bin`],
    ]);
  });

  it("makes the scan run the installed tools, not a copy of them elsewhere on the runner", async () => {
    vi.stubEnv("GITHUB_ACTIONS", "true");
    try {
      const bin = join(root, "toolcache", "arkwarden-scan-tools", "bin");
      const install = vi.fn(async () => {
        mkdirSync(bin, { recursive: true });
        writeFileSync(join(bin, "sh"), "#!/bin/sh\nexit 0\n");
        chmodSync(join(bin, "sh"), 0o755);
        return bin;
      });
      await act({ "install-tools": "true" }, PRIVATE, {
        install: install as never,
        setEnv: () => {},
      });
      // a root-owned /usr/bin/sh exists on every runner: the pinned install's copy still wins
      expect(engineProgram("sh")).toBe(join(bin, "sh"));
    } finally {
      preferInstalledTools(undefined);
      vi.unstubAllEnvs();
    }
  });

  it("fails the step when the install fails, before scanning", async () => {
    const install = vi.fn(async () => {
      throw new Error("trivy 0.76.2: sha256 mismatch");
    });
    const r = await act({ "install-tools": "true" }, PRIVATE, { install: install as never });
    expect(r.code).toBe(1);
    expect(r.log).toContain("::error::install-tools: trivy 0.76.2: sha256 mismatch");
    expect(state.calls).toHaveLength(0);
  });
});

describe("the base fetch's token", () => {
  const TOKEN_ENV = "ARKWARDEN_BASE_FETCH_TOKEN";
  const withToken = (setEnv: (n: string, v: string) => void, inputs: Record<string, string> = {}) =>
    act({ token: "ghs_workflow", ...inputs }, PRIVATE, { setEnv });

  it("hands the token input to the base fetch, under a name only that fetch reads", async () => {
    const set = vi.fn();
    await withToken(set);
    expect(set).toHaveBeenCalledWith(TOKEN_ENV, "ghs_workflow");
    expect(set).not.toHaveBeenCalledWith("GITHUB_TOKEN", expect.anything());
    expect(set).not.toHaveBeenCalledWith("GH_TOKEN", expect.anything());
  });

  it("hands over nothing when the workflow gave no token", async () => {
    const set = vi.fn();
    await act({}, PRIVATE, { setEnv: set });
    expect(set).not.toHaveBeenCalled();
  });

  it("never prints it", async () => {
    const set = vi.fn();
    const r = await act({ token: "ghs_workflow" }, PRIVATE, { setEnv: set });
    expect(r.log + r.summary).not.toContain("ghs_workflow");
  });

  describe("when the base branch still cannot be fetched", () => {
    beforeEach(() => {
      // a checkout with no origin to fetch the base from: the same path as a refused token
      execFileSync("git", ["init", "-q", workspace]);
    });
    const pr = { GITHUB_EVENT_NAME: "pull_request", GITHUB_BASE_REF: "main" };

    it("warns why and how to fix it, and leaves the gate inconclusive", async () => {
      const r = await act({}, PRIVATE, { env: pr });
      expect(r.outputs).toEqual({ "findings-gate": "inconclusive" });
      expect(r.log).toMatch(/::warning::arkwarden-scan: inconclusive[^\n]*base branch "main"/);
      expect(r.log).toContain("`token` input");
      expect(r.log).toContain("fetch-depth: 0");
      expect(r.log).not.toContain("::notice::");
    });

    it("says the same in the summary of a public repository, which names no finding", async () => {
      const r = await act({}, PUBLIC, { env: pr });
      expect(r.summary).toContain('the base branch "main" is not available locally');
    });

    it("fails the step with fail-on: inconclusive", async () => {
      expect((await act({ "fail-on": "inconclusive" }, PRIVATE, { env: pr })).code).toBe(1);
    });
  });
});

describe("trust and review", () => {
  const prEvent = (head: string) => ({
    repository: { full_name: "o/r", visibility: "private" },
    pull_request: {
      number: 3,
      base: { ref: "main", sha: "a".repeat(40), repo: { full_name: "o/r" } },
      head: { sha: "b".repeat(40), repo: { full_name: head } },
    },
  });

  it("scans a fork's pull request with the static scanners only", async () => {
    await act({}, prEvent("fork/r"), { env: { GITHUB_EVENT_NAME: "pull_request" } });
    expect(untrustedTreeReason()).toContain("fork");
  });

  it("trusts a pull request from the same repository", async () => {
    await act({}, prEvent("o/r"), { env: { GITHUB_EVENT_NAME: "pull_request" } });
    expect(untrustedTreeReason()).toBeUndefined();
  });

  it("reviews the pull request against its base by default", async () => {
    await act({}, prEvent("o/r"), {
      env: { GITHUB_EVENT_NAME: "pull_request" },
    });
    // not a git checkout here, so the head is the event's
    expect(state.calls[0]?.[1]).toEqual({ baseSha: "a".repeat(40), headSha: "b".repeat(40) });
  });

  describe(".arkwarden.yml", () => {
    const trivyRuns = () =>
      resolveToolSelection(state.calls.at(-1)?.[0].payload ?? {}).enabled("trivy");
    beforeEach(() => {
      writeFileSync(
        join(workspace, "infra", ".arkwarden.yml"),
        "severity_threshold: medium\ntools_enabled: -trivy\nidentifier_style: snake_case\n",
      );
    });

    it("reads the scan keys on the repository's own push", async () => {
      await act();
      expect(state.calls[0]?.[0].payload).toMatchObject({
        severityThreshold: "medium",
        identifierStyle: "snake_case",
      });
      expect(trivyRuns()).toBe(false);
    });

    it.each([
      ["a fork's pull request", {}, prEvent("fork/r"), "pull_request"],
      ["trust-tree: false", { "trust-tree": "false" }, PRIVATE, "push"],
    ] as const)(
      "drops the tree's gate keys on %s: a hostile -trivy does not take",
      async (_, inputs, payload, eventName) => {
        await act(inputs, payload, { env: { GITHUB_EVENT_NAME: eventName } });
        expect(state.calls[0]?.[0].payload).toMatchObject({
          severityThreshold: "low",
          identifierStyle: "off",
        });
        expect(trivyRuns()).toBe(true);
      },
    );
  });

  describe("a merge queue run", () => {
    const mergeGroupEvent = {
      repository: { full_name: "o/r", visibility: "private" },
      action: "checks_requested",
      merge_group: {
        base_ref: "refs/heads/main",
        base_sha: "a".repeat(40),
        head_ref: "refs/heads/gh-readonly-queue/main/pr-3-bbbb",
        head_sha: "b".repeat(40),
      },
    };
    const env = { GITHUB_EVENT_NAME: "merge_group" };

    const git = (cwd: string, ...args: string[]) =>
      execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
        cwd,
        encoding: "utf-8",
      }).trim();

    /** the workspace as a queue checkout: one commit on top of a base that origin serves by id. */
    function queueWorkspace(): { baseSha: string; headSha: string } {
      const origin = join(root, "origin");
      mkdirSync(origin);
      git(origin, "init", "-q", "-b", "main");
      writeFileSync(join(origin, ".arkwarden.yml"), "severity_threshold: high\n");
      git(origin, "add", ".");
      git(origin, "commit", "-qm", "base");
      const baseSha = git(origin, "rev-parse", "HEAD");
      git(workspace, "init", "-q", "-b", "queue");
      git(workspace, "remote", "add", "origin", `file://${origin}`);
      git(workspace, "add", ".");
      git(workspace, "commit", "-qm", "the group");
      return { baseSha, headSha: git(workspace, "rev-parse", "HEAD") };
    }
    const groupAt = (baseSha: string) => ({
      ...mergeGroupEvent,
      merge_group: { ...mergeGroupEvent.merge_group, base_sha: baseSha },
    });

    it("reviews the group against merge_group.base_sha with baseline: pull-request", async () => {
      const q = queueWorkspace();
      const r = await act({ baseline: "pull-request", "fail-on": "never" }, groupAt(q.baseSha), {
        env,
      });
      expect(r.code).toBe(0);
      expect(state.calls[0]?.[1]).toEqual({ baseSha: q.baseSha, headSha: q.headSha });
    });

    it("takes the gate settings from merge_group.base_sha, not from the group's head", async () => {
      const q = queueWorkspace();
      // the queued change relaxes the policy
      writeFileSync(join(workspace, ".arkwarden.yml"), "severity_threshold: critical\n");
      git(workspace, "add", ".");
      git(workspace, "commit", "-qm", "relax the policy");
      await act({ "working-directory": "." }, groupAt(q.baseSha), { env });
      expect(state.calls[0]?.[0].payload).toMatchObject({ severityThreshold: "high" });
    });

    it("does not review the group with baseline: file", async () => {
      await act({ baseline: "file" }, mergeGroupEvent, { env });
      expect(state.calls[0]?.[1]).toBeUndefined();
    });

    it("hands the token input to the base fetch, as on a pull request", async () => {
      const setEnv = vi.fn();
      await act({ token: "ghs_queue" }, mergeGroupEvent, { env, setEnv });
      expect(setEnv).toHaveBeenCalledWith("ARKWARDEN_BASE_FETCH_TOKEN", "ghs_queue");
    });

    it("is inconclusive, and fails the step, when the group's base cannot be fetched", async () => {
      // the workspace is not a git checkout: nothing can be fetched
      const r = await act({}, mergeGroupEvent, { env });
      expect(r.outputs["findings-gate"]).toBe("inconclusive");
      expect(r.code).toBe(1);
      expect(r.log).toMatch(/base branch "main" is not available locally and could not be fetched/);
    });
  });

  it("does not review a push", async () => {
    await act();
    expect(state.calls[0]?.[1]).toBeUndefined();
  });
});
