// SPDX-License-Identifier: AGPL-3.0-only
import { Console } from "node:console";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { BASELINE_FILE } from "#src/brand";
import type { GateScan } from "#src/gate/findingsGate";
import type { GateScanResult } from "#src/mcp/terraform/gateScan";
import { lineageKeyOf } from "#src/mcp/terraform/lineage";
import type { Concern } from "#src/mcp/terraform/types";

// The gate reports talk to Azure DevOps and GitLab over HTTP; here they only have to be called,
// and to print the way the real ones do: their own logging commands, through the log given.
const reports = vi.hoisted(() => ({
  gitlab: vi.fn(async (_report: unknown, _deps: unknown) => {}),
  azure: vi.fn(
    async (
      report: { verdict: string },
      deps: { log?: { setOutput(n: string, v: string): void } },
    ) => {
      deps.log?.setOutput("findings_gate", report.verdict);
    },
  ),
}));
// the project's visibility, as each host's reader would learn it; private unless a test says
const visibility = vi.hoisted(() => ({
  gitlab: vi.fn(async (): Promise<string | undefined> => "private"),
  azure: vi.fn(async (): Promise<string | undefined> => "private"),
}));
vi.mock("#src/host/gitlab/gateReport", () => ({
  reportGateToGitLab: reports.gitlab,
  gitlabProjectVisibility: visibility.gitlab,
}));
vi.mock("#src/host/azureDevOps/gateReport", () => ({
  reportGateToAzureDevOps: reports.azure,
  azureDevOpsProjectVisibility: visibility.azure,
}));

const { EXIT, effectiveVerdict, exitCodeOf, runScanCli, usage } = await import("#src/cli/scan");
const { resetTreeTrust, untrustedTreeReason } = await import("#src/mcp/terraform/treeTrust");
const { configureTerraformSandbox, terraformSandboxed } = await import(
  "#src/mcp/terraform/tfSandbox"
);
const { installScanLogger, log } = await import("#src/utils/log");
const { resolveToolSelection } = await import("#src/utils/config/toolSelection");
// the logger src/cli/main.ts installs before it runs the command
installScanLogger();

function concern(
  rule: string,
  severity: Concern["severity"],
  extra: Partial<Concern> = {},
): Concern {
  return {
    id: rule,
    source: "checkov",
    rule_id: rule,
    severity,
    category: "security",
    evidence: `${rule} flagged`,
    location: { file: "main.tf", line: 3 },
    remediation_hint: null,
    ...extra,
  };
}

/** What the double scan answers, and what it saw. */
const state: {
  result: GateScanResult | undefined;
  chatter: string;
  calls: Parameters<GateScan>[];
  sandboxed: boolean[];
} = { result: undefined, chatter: "", calls: [], sandboxed: [] };

const scan: GateScan = async (ctx, review) => {
  state.calls.push([ctx, review]);
  state.sandboxed.push(terraformSandboxed());
  if (state.chatter) log.info(state.chatter);
  return state.result;
};

const clean = (gaps: string[] = []): GateScanResult => ({
  concerns: [],
  baseline: { keys: null },
  coverage: { gaps, counted: gaps },
});

const realStdout = process.stdout.write;
const realStderr = process.stderr.write;
const realConsole = globalThis.console;

let dir: string;
const out: string[] = [];
const err: string[] = [];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "scan-cli-"));
  out.length = 0;
  err.length = 0;
  state.result = clean();
  state.chatter = "";
  state.calls = [];
  state.sandboxed = [];
  reports.gitlab.mockClear();
  reports.azure.mockClear();
  visibility.gitlab.mockReset().mockResolvedValue("private");
  visibility.azure.mockReset().mockResolvedValue("private");
  for (const name of [
    "GITHUB_ACTIONS",
    "GITHUB_BASE_REF",
    "TF_BUILD",
    "GITLAB_CI",
    "BUILD_REASON",
  ]) {
    vi.stubEnv(name, undefined);
  }
  process.stdout.write = ((chunk: unknown) => {
    out.push(String(chunk));
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: unknown) => {
    err.push(String(chunk));
    return true;
  }) as typeof process.stderr.write;
  // the vitest console does not reach process.stdout; the real one does
  vi.stubGlobal("console", new Console(process.stdout, process.stderr));
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  process.stdout.write = realStdout;
  process.stderr.write = realStderr;
  globalThis.console = realConsole;
  configureTerraformSandbox(undefined);
  resetTreeTrust();
  rmSync(dir, { recursive: true, force: true });
});

const cli = (...args: string[]) => runScanCli({ args: [dir, ...args] }, { scan });

describe("exit codes", () => {
  it("keeps the gate failure, the pass and 'no verdict' apart", () => {
    expect(new Set([EXIT.OK, EXIT.GATE_FAILED, EXIT.NO_VERDICT]).size).toBe(3);
    expect(exitCodeOf("pass")).toBe(EXIT.OK);
    expect(exitCodeOf("fail")).toBe(EXIT.GATE_FAILED);
    expect(exitCodeOf("inconclusive")).toBe(EXIT.NO_VERDICT);
  });

  it("applies --fail-on: fail beats a gap, which is inconclusive unless let through", () => {
    expect(effectiveVerdict("fail", "inconclusive")).toBe("fail");
    expect(effectiveVerdict("fail", "fail")).toBe("fail");
    expect(effectiveVerdict("fail", "never")).toBe("pass");
    expect(effectiveVerdict("inconclusive", "inconclusive")).toBe("inconclusive");
    expect(effectiveVerdict("inconclusive", "fail")).toBe("pass");
    // a tree that was not scanned has no verdict of its own, and is not clean
    expect(effectiveVerdict(undefined, "inconclusive")).toBe("inconclusive");
    expect(effectiveVerdict(undefined, "fail")).toBe("pass");
    expect(effectiveVerdict(undefined, "never")).toBe("pass");
  });

  it("exits 1 on a new high finding, 0 on a medium one", async () => {
    state.result = { ...clean(), concerns: [concern("checkov:CKV_AWS_20", "high")] };
    expect(await cli("-q")).toBe(1);
    expect(err.join("")).toContain("failing the gate");
    state.result = { ...clean(), concerns: [concern("checkov:CKV_AWS_21", "medium")] };
    expect(await cli("-q")).toBe(0);
  });

  it("does not fail on a high finding the baseline already holds", async () => {
    const c = concern("checkov:CKV_AWS_20", "high");
    state.result = {
      ...clean(),
      concerns: [c],
      baseline: { keys: new Set([lineageKeyOf(c, null)]) },
    };
    expect(await cli("-q")).toBe(0);
  });

  it("does not fail on a suppressed finding", async () => {
    const c = concern("checkov:CKV_AWS_20", "high", {
      suppression: { source: "inline", reason: "accepted", expires: null },
    });
    state.result = { ...clean(), concerns: [c] };
    expect(await cli("-q")).toBe(0);
  });

  it("exits 2 with nothing to scan under the default --fail-on, and says so", async () => {
    state.result = undefined;
    expect(await cli()).toBe(2);
    expect(err.join("")).toContain("no Terraform found");
    expect(err.join("")).toContain("the gate is inconclusive");
  });

  it("exits 2 with nothing to scan when the directory is not named", async () => {
    state.result = undefined;
    expect(await runScanCli({ args: [] }, { scan })).toBe(2);
  });

  it("follows --fail-on for nothing to scan: fail and never let it through", async () => {
    state.result = undefined;
    expect(await cli("--fail-on", "inconclusive")).toBe(2);
    expect(await cli("--fail-on", "fail")).toBe(0);
    expect(await cli("--fail-on", "never")).toBe(0);
  });

  it("exits 2 when the scan itself failed", async () => {
    state.result = { inconclusive: ["findings scan failed: boom"] };
    expect(await cli("-q")).toBe(2);
    expect(out.join("")).toContain("did not complete");
  });
});

describe("--report-to never posts a pass for a tree that was not scanned", () => {
  beforeEach(() => {
    state.result = undefined;
  });

  it("posts inconclusive to GitLab, and exits 2", async () => {
    expect(await cli("--report-to", "gitlab")).toBe(2);
    expect(reports.gitlab).toHaveBeenCalledTimes(1);
    expect(reports.gitlab.mock.calls[0]?.[0]).toMatchObject({ verdict: "inconclusive" });
  });

  it("posts inconclusive to Azure DevOps, and exits 2", async () => {
    expect(await cli("--report-to", "azure-devops")).toBe(2);
    expect(reports.azure.mock.calls[0]?.[0]).toMatchObject({ verdict: "inconclusive" });
  });

  it("posts a pass only when --fail-on lets it through", async () => {
    expect(await cli("--report-to", "gitlab", "--fail-on", "fail")).toBe(0);
    expect(reports.gitlab.mock.calls[0]?.[0]).toMatchObject({ verdict: "pass" });
  });
});

describe("a scanner that never ran is not a clean gate", () => {
  const gap = "checkov did not run: checkov not installed";

  it("exits 2 on a clean scan with a gap, and names it on stderr even with --quiet", async () => {
    state.result = clean([gap]);
    expect(await cli("--quiet")).toBe(2);
    expect(err.join("")).toContain(gap);
  });

  it("still exits 1 when a finding fails the gate", async () => {
    state.result = { ...clean([gap]), concerns: [concern("checkov:CKV_AWS_20", "critical")] };
    expect(await cli("-q")).toBe(1);
  });

  it("--allow-missing-scanners exits 0 but still warns", async () => {
    state.result = clean([gap]);
    expect(await cli("-q", "--allow-missing-scanners")).toBe(0);
    expect(err.join("")).toContain("warning");
    expect(err.join("")).toContain(gap);
  });

  it("exits 0 when every scanner ran", async () => {
    expect(await cli("-q")).toBe(0);
  });
});

describe("flags", () => {
  it.each([
    [["--format", "xml"]],
    [["--severity-threshold", "urgent"]],
    [["--flavor", "max"]],
    [["--fail-on", "advisory"]],
    [["--report-to", "jenkins"]],
    [["--report-to", "gitlab", "--format", "json"]],
    [["--allow-missing-scanners", "--fail-on", "inconclusive"]],
    [["--write-baseline", "--severity-threshold", "high"]],
    [["--write-baseline", "--base", "main"]],
    [["--nope"]],
    [["a", "b"]],
  ])("refuses %j with exit 2 and the usage", async (flags) => {
    expect(await cli(...flags)).toBe(2);
    expect(err.join("")).toContain("usage:");
    expect(state.calls).toHaveLength(0);
  });

  it("refuses a directory that does not exist", async () => {
    expect(await runScanCli({ args: [join(dir, "missing")] }, { scan })).toBe(2);
  });

  it("refuses --cwd and a directory argument that disagree", async () => {
    expect(await runScanCli({ args: [dir, "--cwd", tmpdir()] }, { scan })).toBe(2);
  });

  it("prints the help and the version without scanning", async () => {
    expect(await runScanCli({ args: ["--help"] }, { scan })).toBe(0);
    expect(out.join("")).toContain("exit codes:");
    out.length = 0;
    expect(await runScanCli({ args: ["-v"] }, { scan })).toBe(0);
    expect(out.join("").trim()).toMatch(/^\d+\.\d+\.\d+/);
    expect(state.calls).toHaveLength(0);
  });

  it("documents every flag it parses", () => {
    for (const flag of [
      "--format",
      "--sarif",
      "--report-to",
      "--base",
      "--trust-tree",
      "--write-baseline",
      "--flavor",
    ]) {
      expect(usage()).toContain(flag);
    }
  });

  it("selects TFLint for flavor full, and Betterleaks only with a base", async () => {
    const { resolveToolSelection } = await import("#src/utils/config/toolSelection");
    // a value that starts with "-" has to be joined to its flag
    await cli("--flavor", "full", "--tools-enabled=-trivy");
    await cli();
    const [full, plain] = state.calls.map(([ctx]) => resolveToolSelection(ctx.payload));
    expect(full?.enabled("tflint")).toBe(true);
    expect(full?.enabled("trivy")).toBe(false);
    // betterleaks reads the base commit, so a run with no base leaves it out
    expect(full?.enabled("betterleaks")).toBe(false);
    expect(plain?.enabled("tflint")).toBe(false);
    expect(plain?.enabled("trivy")).toBe(true);
  });

  it("scans at low by default, and at the threshold given", async () => {
    await cli();
    await cli("--severity-threshold", "high");
    expect(state.calls.map(([ctx]) => ctx.payload.severityThreshold)).toEqual(["low", "high"]);
  });
});

describe("output", () => {
  it("prints JSON on --format json, with the verdict and the findings", async () => {
    state.result = { ...clean(), concerns: [concern("checkov:CKV_AWS_20", "high")] };
    expect(await cli("--format", "json")).toBe(1);
    const doc = JSON.parse(out.join(""));
    expect(doc).toMatchObject({ schema: "arkwarden-scan/result/v1", verdict: "fail" });
    expect(doc.findings[0]).toMatchObject({
      rule_id: "checkov:CKV_AWS_20",
      new: true,
      gating: true,
    });
  });

  it("does not write --sarif through a symlink the scanned tree holds", async () => {
    const elsewhere = mkdtempSync(join(tmpdir(), "scan-cli-victim-"));
    const victim = join(elsewhere, "victim");
    writeFileSync(victim, "keep");
    symlinkSync(victim, join(dir, "out.sarif"));
    expect(await cli("--sarif", join(dir, "out.sarif"))).toBe(2);
    expect(readFileSync(victim, "utf8")).toBe("keep");
    rmSync(elsewhere, { recursive: true, force: true });
  });

  it("prints SARIF on --format sarif and writes it on --sarif", async () => {
    state.result = { ...clean(), concerns: [concern("checkov:CKV_AWS_20", "medium")] };
    const file = join(dir, "out.sarif");
    expect(await cli("--format", "sarif", "--sarif", file)).toBe(0);
    const printed = JSON.parse(out.join(""));
    expect(printed.version).toBe("2.1.0");
    expect(JSON.parse(readFileSync(file, "utf8"))).toEqual(printed);
  });

  it("writes an empty SARIF report when there is nothing to scan", async () => {
    state.result = undefined;
    const file = join(dir, "out.sarif");
    expect(await cli("--sarif", file, "--fail-on", "fail")).toBe(0);
    expect(JSON.parse(readFileSync(file, "utf8")).runs[0].results).toEqual([]);
  });

  it("exits 2 when the SARIF file cannot be written", async () => {
    expect(await cli("--sarif", join(dir, "no", "such", "dir", "x.sarif"))).toBe(2);
  });

  it("drops the scorecard: no compliance or posture section in the report", async () => {
    state.result = { ...clean(), concerns: [concern("checkov:CKV_AWS_20", "medium")] };
    await cli();
    const text = out.join("");
    expect(text).toContain("Findings gate: pass");
    expect(text).not.toMatch(/Cyber Essentials|scorecard|compliance/i);
  });
});

describe("--tools-network", () => {
  it("sandboxes the scan's Terraform by default", async () => {
    await cli();
    expect(state.sandboxed).toEqual([true]);
  });

  it("turns the Terraform sandbox off for terraform=open", async () => {
    await cli("--tools-network", "terraform=open");
    expect(state.sandboxed).toEqual([false]);
  });

  it("does not turn it off for a scanner's own policy", async () => {
    await cli("--tools-network", "trivy=open");
    expect(state.sandboxed).toEqual([true]);
  });
});

describe("--trust-tree", () => {
  it("marks the tree untrusted by default", async () => {
    await cli("-q");
    expect(untrustedTreeReason()).toMatch(/--trust-tree/);
  });

  it("leaves it trusted when the flag is passed", async () => {
    await cli("-q", "--trust-tree");
    expect(untrustedTreeReason()).toBeUndefined();
  });
});

describe(".arkwarden.yml", () => {
  const trivyRuns = () =>
    resolveToolSelection(state.calls.at(-1)?.[0].payload ?? {}).enabled("trivy");
  beforeEach(() => {
    writeFileSync(
      join(dir, ".arkwarden.yml"),
      "severity_threshold: medium\ntools_enabled: -trivy\nrepeated_literal_threshold: 4\n",
    );
  });

  it("reads the scan keys with --trust-tree, and a flag wins over the file", async () => {
    await cli("--trust-tree");
    expect(state.calls[0]?.[0].payload).toMatchObject({
      severityThreshold: "medium",
      repeatedLiteralThreshold: 4,
    });
    expect(trivyRuns()).toBe(false);
    await cli("--trust-tree", "--severity-threshold", "high", "--tools-enabled", "trivy");
    expect(state.calls[1]?.[0].payload.severityThreshold).toBe("high");
    expect(trivyRuns()).toBe(true);
  });

  it("drops the tree's gate keys without --trust-tree: a hostile -trivy does not take", async () => {
    await cli();
    expect(state.calls[0]?.[0].payload).toMatchObject({
      severityThreshold: "low",
      repeatedLiteralThreshold: undefined,
    });
    expect(trivyRuns()).toBe(true);
  });

  it("writes a baseline at the lowest severity whatever the file says", async () => {
    await cli("--trust-tree", "--write-baseline");
    expect(state.calls[0]?.[0].payload.severityThreshold).toBe("info");
  });
});

describe("--write-baseline", () => {
  it("writes the baseline, keeps a resolved ledger across writes, and never applies the gate", async () => {
    state.result = {
      ...clean(),
      concerns: [concern("checkov:CKV_AWS_18", "high"), concern("checkov:CKV_AWS_20", "high")],
    };
    expect(await cli("--write-baseline")).toBe(0);
    state.result = { ...clean(), concerns: [concern("checkov:CKV_AWS_18", "high")] };
    expect(await cli("--write-baseline")).toBe(0);
    const written = JSON.parse(readFileSync(join(dir, BASELINE_FILE), "utf8"));
    expect(written.keys).toHaveLength(1);
    expect(written.resolved).toEqual([
      expect.objectContaining({ rule_id: "checkov:CKV_AWS_20", file: "main.tf" }),
    ]);
  });

  it("does not accept a finding a waiver hides, so its expiry raises it again", async () => {
    state.result = {
      ...clean(),
      concerns: [
        concern("checkov:CKV_AWS_18", "high"),
        concern("checkov:CKV_AWS_20", "high", {
          suppression: { source: "policy", reason: "legacy", expires: "2099-01-01" },
        }),
      ],
    };
    expect(await cli("--write-baseline")).toBe(0);
    const written = JSON.parse(readFileSync(join(dir, BASELINE_FILE), "utf8"));
    expect(written.keys).toHaveLength(1);
    expect(Object.values(written.index)).toEqual([
      expect.objectContaining({ rule_id: "checkov:CKV_AWS_18" }),
    ]);
  });

  it("scans at the lowest severity", async () => {
    await cli("--write-baseline");
    expect(state.calls[0]?.[0].payload.severityThreshold).toBe("info");
  });

  it("accepts --severity-threshold info", async () => {
    expect(await cli("--write-baseline", "--severity-threshold", "info")).toBe(0);
  });

  it("refuses when a scanner did not run, and keeps the old file", async () => {
    writeFileSync(join(dir, BASELINE_FILE), "before");
    state.result = clean(["checkov did not run: checkov not installed"]);
    expect(await cli("--write-baseline")).toBe(2);
    expect(err.join("")).toContain("checkov not installed");
    expect(readFileSync(join(dir, BASELINE_FILE), "utf8")).toBe("before");
  });

  it("refuses when there is nothing to scan", async () => {
    state.result = undefined;
    expect(await cli("--write-baseline")).toBe(2);
    expect(existsSync(join(dir, BASELINE_FILE))).toBe(false);
  });
});

describe("--report-to azure-devops: nothing from the scanned tree becomes a logging command", () => {
  const INJECTED = [
    "##vso[task.setvariable variable=PATH;]/tmp/evil",
    "##vso[task.prependpath]/tmp/evil",
    "##vso[task.complete result=Succeeded;]",
  ];
  beforeEach(() => {
    state.result = {
      ...clean(),
      concerns: [
        concern("checkov:CKV_AWS_20", "critical", {
          evidence: `open to the world\n${INJECTED[1]}\nand ok ${INJECTED[2]} then\n##[error]fake`,
          location: { file: `modules/${INJECTED[0]}.tf`, line: 3 },
        }),
      ],
    };
    state.chatter = `scanner says\n${INJECTED[0]}\nmid ${INJECTED[1]}`;
  });

  it("neutralises finding evidence, scanner chatter and the failure line", async () => {
    expect(await cli("--report-to", "azure-devops")).toBe(1);
    const stdout = out.join("");
    const stderr = err.join("");
    expect(stdout).toContain("CKV_AWS_20");
    expect(stderr).toContain("scanner says");
    expect(stdout).not.toMatch(/##\s*(?:vso)?\[(?!task\.setvariable variable=findings_gate)/i);
    expect(stderr).not.toMatch(/##\s*(?:vso)?\[/i);
  });

  it("still sends the logging commands it means to send", async () => {
    expect(await cli("--report-to", "azure-devops")).toBe(1);
    expect(out.join("")).toContain(
      "##vso[task.setvariable variable=findings_gate;isOutput=true;]fail",
    );
  });
});

/** A GitHub event payload stating the repository's visibility, for a run on GitHub Actions. */
function githubEvent(visibility: string | undefined): string {
  const file = join(dir, "event.json");
  writeFileSync(file, JSON.stringify({ repository: visibility ? { visibility } : {} }));
  return file;
}

describe("on GitHub Actions: nothing from the scanned tree becomes a workflow command", () => {
  beforeEach(() => {
    vi.stubEnv("GITHUB_ACTIONS", "true");
    vi.stubEnv("GITHUB_EVENT_PATH", githubEvent("private"));
    state.result = {
      ...clean(["root modules/x was not validated:\n::add-mask::secret\n##[set-output name=a]b"]),
      concerns: [
        concern("checkov:CKV_AWS_20", "medium", {
          evidence: "open to the world ##[add-matcher]evil.json",
          location: { file: "modules/a##[group]b.tf", line: 3 },
        }),
      ],
    };
    state.chatter = "scanner says\n::stop-commands::x";
  });

  it("breaks up every command the tree could start, on stdout and stderr", async () => {
    expect(await cli()).toBe(2);
    const stdout = out.join("");
    const stderr = err.join("");
    expect(stdout).toContain("CKV_AWS_20");
    expect(stderr).toContain("not validated");
    for (const text of [stdout, stderr]) {
      expect(text).not.toContain("##[");
      expect(text).not.toMatch(/^\s*::/m);
    }
  });
});

describe("--report-to gitlab: nothing from the scanned tree can fake a log section", () => {
  const ESC = String.fromCharCode(27);
  const INJECTED = [
    `${ESC}[0Ksection_start:1700000000:fake[collapsed=true]`,
    `x${ESC}[0Ksection_end:1700000000:fake`,
  ];
  beforeEach(() => {
    state.result = {
      ...clean(),
      concerns: [
        concern("checkov:CKV_AWS_20", "critical", {
          evidence: `open to the world\n${INJECTED[1]}\nand ok ${INJECTED[0]} then`,
          location: { file: `modules/${INJECTED[0]}.tf`, line: 3 },
        }),
      ],
    };
    state.chatter = `scanner says\n${INJECTED[0]}\nmid ${INJECTED[1]}`;
  });

  it("removes a section marker's lead-in from evidence, chatter and paths", async () => {
    expect(await cli("--report-to", "gitlab")).toBe(1);
    expect(out.join("")).toContain("CKV_AWS_20");
    expect(err.join("")).toContain("scanner says");
    expect(out.join("")).not.toContain(`${ESC}[0K`);
    expect(err.join("")).not.toContain(`${ESC}[0K`);
  });

  it("hands the verdict, band and report to the GitLab report", async () => {
    expect(await cli("--report-to", "gitlab")).toBe(1);
    expect(reports.gitlab).toHaveBeenCalledTimes(1);
    const [report] = reports.gitlab.mock.calls[0] as unknown as [
      { verdict: string; posture: string; concerns: number; markdown: string },
    ];
    expect(report).toMatchObject({ verdict: "fail", posture: "action-required", concerns: 1 });
    expect(report.markdown).toContain("CKV_AWS_20");
  });

  it("fails a passing gate whose report could not be posted, and names GitLab", async () => {
    state.result = clean();
    reports.gitlab.mockRejectedValueOnce(new Error("ARKWARDEN_GITLAB_TOKEN is not set"));
    expect(await cli("--report-to", "gitlab")).toBe(2);
    expect(err.join("")).toContain("could not report to GitLab: ARKWARDEN_GITLAB_TOKEN is not set");
  });

  it("keeps exit 1 on a failed gate whose report could not be posted", async () => {
    reports.gitlab.mockRejectedValueOnce(new Error("down"));
    expect(await cli("--report-to", "gitlab")).toBe(1);
  });
});

describe("--details: what a report says about the findings on a public project", () => {
  beforeEach(() => {
    state.result = {
      ...clean(["root modules/secret-root was not validated"]),
      concerns: [
        concern("checkov:CKV_AWS_20", "medium", { location: { file: "vault.tf", line: 3 } }),
      ],
    };
  });
  const named = (text: string) =>
    ["CKV_AWS_20", "vault.tf", "secret-root"].filter((s) => text.includes(s));
  const posted = (mock: { mock: { calls: unknown[][] } }) =>
    (mock.mock.calls[0] as [{ markdown: string; concerns: number }])[0];

  it.each([
    ["gitlab", "public"],
    ["gitlab", undefined],
    ["azure-devops", "public"],
    ["azure-devops", undefined],
  ] as const)("counts only on %s when the project is %s", async (host, seen) => {
    visibility.gitlab.mockResolvedValue(seen);
    visibility.azure.mockResolvedValue(seen);
    expect(await cli("--report-to", host)).toBe(2);
    const report = posted(host === "gitlab" ? reports.gitlab : reports.azure);
    expect(named(report.markdown)).toEqual([]);
    expect(report.markdown).toContain("--details full");
    expect(report.concerns).toBe(1);
    expect(named(out.join(""))).toEqual([]);
    expect(named(err.join(""))).toEqual([]);
  });

  it("names them on a private project, and on a public one with --details full", async () => {
    expect(await cli("--report-to", "gitlab")).toBe(2);
    expect(posted(reports.gitlab).markdown).toContain("CKV_AWS_20");
    reports.gitlab.mockClear();
    visibility.gitlab.mockResolvedValue("public");
    expect(await cli("--report-to", "gitlab", "--details", "full")).toBe(2);
    expect(posted(reports.gitlab).markdown).toContain("CKV_AWS_20");
    expect(err.join("")).toContain("secret-root");
  });

  it("learns the visibility before the scan, whose own log then counts too", async () => {
    const order: string[] = [];
    visibility.gitlab.mockImplementation(async () => {
      order.push("visibility");
      return "public";
    });
    const counted = vi.fn(scan);
    const spy: GateScan = async (ctx, review) => {
      order.push("scan");
      return counted(ctx, review);
    };
    await runScanCli({ args: [dir, "--report-to", "gitlab"] }, { scan: spy });
    expect(order).toEqual(["visibility", "scan"]);
    expect(state.calls[0]?.[0].countsOnly).toBe(true);
    visibility.gitlab.mockResolvedValue("private");
    state.calls = [];
    await cli("--report-to", "gitlab");
    expect(state.calls[0]?.[0].countsOnly).toBe(false);
  });

  it("counts only on a private project with --details counts", async () => {
    expect(await cli("--report-to", "gitlab", "--details", "counts")).toBe(2);
    expect(named(posted(reports.gitlab).markdown)).toEqual([]);
  });

  it("is a usage error with a value it does not know", async () => {
    expect(await cli("--report-to", "gitlab", "--details", "some")).toBe(2);
    expect(err.join("")).toContain("invalid --details: some (expected auto|counts|full)");
    expect(state.calls).toHaveLength(0);
  });
});

describe("on a public project: the new findings named, the rest counted", () => {
  const backlog = concern("checkov:CKV_BACKLOG", "critical", {
    location: { file: "old.tf", line: 1 },
  });
  const added = concern("checkov:CKV_ADDED", "high", { location: { file: "new.tf", line: 2 } });
  const waived = concern("checkov:CKV_WAIVED", "medium", {
    location: { file: "waived.tf", line: 3 },
    suppression: { source: "inline", reason: "accepted", expires: null },
  });
  const backlogged = (text: string) =>
    ["CKV_BACKLOG", "old.tf", "CKV_WAIVED", "waived.tf", "secret-root"].filter((s) =>
      text.includes(s),
    );
  beforeEach(() => {
    visibility.gitlab.mockResolvedValue("public");
    state.result = {
      ...clean(["root modules/secret-root was not validated"]),
      concerns: [backlog, added, waived],
      baseline: { keys: new Set([lineageKeyOf(backlog, null)]) },
    };
  });
  const posted = () =>
    (reports.gitlab.mock.calls[0] as unknown as [{ markdown: string; concerns: number }])[0];

  it("names the findings not in the baseline in the report, the thread and the log", async () => {
    expect(await cli("--report-to", "gitlab")).toBe(1);
    expect(posted().markdown).toContain("CKV_ADDED");
    expect(out.join("")).toContain("new.tf");
    expect(backlogged(posted().markdown)).toEqual([]);
    expect(backlogged(out.join("") + err.join(""))).toEqual([]);
    expect(posted().concerns).toBe(2);
  });

  it("names them on a public CI job without --report-to too", async () => {
    vi.stubEnv("GITLAB_CI", "true");
    expect(await cli()).toBe(1);
    expect(out.join("")).toContain("CKV_ADDED");
    expect(backlogged(out.join("") + err.join(""))).toEqual([]);
  });

  it("counts everything with --details counts, names everything with --details full", async () => {
    await cli("--report-to", "gitlab", "--details", "counts");
    expect(posted().markdown).not.toContain("CKV_ADDED");
    expect(backlogged(posted().markdown)).toEqual([]);
    reports.gitlab.mockClear();
    await cli("--report-to", "gitlab", "--details", "full");
    expect(posted().markdown).toContain("CKV_BACKLOG");
  });

  it("names nothing with no baseline and no base", async () => {
    state.result = { ...clean(), concerns: [backlog, added], baseline: { keys: null } };
    await cli("--report-to", "gitlab");
    expect(posted().markdown).not.toContain("CKV_ADDED");
    expect(posted().markdown).not.toContain("CKV_BACKLOG");
    expect(posted().markdown).toContain("no baseline or base");
  });
});

describe("--details without --report-to: what a CI job's log says about the findings", () => {
  beforeEach(() => {
    state.result = {
      ...clean(["root modules/secret-root was not validated"]),
      concerns: [
        concern("checkov:CKV_AWS_20", "medium", { location: { file: "vault.tf", line: 3 } }),
      ],
    };
    state.chatter = "checkov: checkov:CKV_AWS_20 failed in vault.tf";
  });
  const named = (text: string) =>
    ["CKV_AWS_20", "vault.tf", "secret-root"].filter((s) => text.includes(s));

  it.each([
    ["GitHub Actions, public", { GITHUB_ACTIONS: "true" }, "public"],
    ["GitHub Actions, unknown", { GITHUB_ACTIONS: "true" }, undefined],
    ["GitLab CI, public", { GITLAB_CI: "true" }, "public"],
    ["GitLab CI, unknown", { GITLAB_CI: "true" }, undefined],
    ["Azure Pipelines, public", { TF_BUILD: "True" }, "public"],
    ["Azure Pipelines, unknown", { TF_BUILD: "True" }, undefined],
  ] as const)("counts only on %s, and withholds the scanners' chatter", async (_, env, seen) => {
    for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
    vi.stubEnv("GITHUB_EVENT_PATH", githubEvent(seen));
    visibility.gitlab.mockResolvedValue(seen);
    visibility.azure.mockResolvedValue(seen);
    expect(await cli()).toBe(2);
    expect(named(out.join(""))).toEqual([]);
    expect(named(err.join(""))).toEqual([]);
    expect(out.join("")).toContain("--details full");
    expect(err.join("")).toContain("scanners' own log lines were withheld");
    expect(state.calls[0]?.[0].countsOnly).toBe(true);
  });

  it.each([
    ["GitHub Actions, private", { GITHUB_ACTIONS: "true" }, "private"],
    ["GitHub Actions, internal", { GITHUB_ACTIONS: "true" }, "internal"],
    ["GitLab CI, private", { GITLAB_CI: "true" }, "private"],
    ["Azure Pipelines, private", { TF_BUILD: "True" }, "private"],
  ] as const)("names them on %s", async (_, env, seen) => {
    for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
    vi.stubEnv("GITHUB_EVENT_PATH", githubEvent(seen));
    visibility.gitlab.mockResolvedValue(seen);
    visibility.azure.mockResolvedValue(seen);
    expect(await cli()).toBe(2);
    expect(out.join("")).toContain("CKV_AWS_20");
    expect(err.join("")).toContain("secret-root");
    expect(err.join("")).toContain("failed in vault.tf");
  });

  it("names them in a terminal, and counts them there with --details counts", async () => {
    expect(await cli()).toBe(2);
    expect(out.join("")).toContain("CKV_AWS_20");
    expect(err.join("")).toContain("failed in vault.tf");
    out.length = 0;
    err.length = 0;
    expect(await cli("--details", "counts")).toBe(2);
    expect(named(out.join(""))).toEqual([]);
    expect(named(err.join(""))).toEqual([]);
  });

  it("names them on a public CI project with --details full", async () => {
    vi.stubEnv("GITLAB_CI", "true");
    visibility.gitlab.mockResolvedValue("public");
    expect(await cli("--details", "full")).toBe(2);
    expect(out.join("")).toContain("CKV_AWS_20");
    expect(err.join("")).toContain("failed in vault.tf");
  });

  it("keeps the JSON and SARIF documents whole: they are outputs", async () => {
    vi.stubEnv("GITLAB_CI", "true");
    visibility.gitlab.mockResolvedValue("public");
    await cli("--format", "json");
    expect(out.join("")).toContain("CKV_AWS_20");
  });
});
