// SPDX-License-Identifier: AGPL-3.0-or-later

// The Action's self-test, run by .github/workflows/action-selftest.yml after a `uses: ./` step
// has proved the wiring. It runs the committed bundle (action/dist/index.mjs) as the runner would,
// each time with its own event payload, output file and job summary, so the repository's
// visibility can be set either way, and checks what reaches the log and the summary:
//
//   outputs     the `uses: ./` step's outputs (passed in as FINDINGS_*) mean what they should
//   private     a private repository: findings are named in the summary and the annotations
//   public      a public repository: counts only, nothing a finding says; the SARIF has it all
//   skip        a pull request that adds a #checkov:skip over the bucket it adds: the finding is
//               raised again and fails the gate, judged against the base (baseline: pull-request)
//
//   node .github/scripts/action-selftest.mjs <scenario>...
//
// The scanners must be on PATH or installable: the first scenario that runs the bundle installs
// them into RUNNER_TOOL_CACHE (install-tools), and the rest reuse that directory.

import { execFileSync, spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(import.meta.url), "..", "..", "..");
const bundle = join(root, "action", "dist", "index.mjs");
const fixture = join(root, "fixtures", "terraform-bad");
const temp = process.env.RUNNER_TEMP || mkdtempSync(join(tmpdir(), "action-selftest-"));
const toolsBin = join(process.env.RUNNER_TOOL_CACHE || tmpdir(), "arkwarden-scan-tools", "bin");

const failures = [];
function check(ok, message) {
  if (ok) console.log(`ok    ${message}`);
  else {
    console.log(`FAIL  ${message}`);
    failures.push(message);
  }
}

/** What a finding of the fixture says: none of it may reach a public log or summary. */
const FINDING_TEXT = [
  "CKV_AWS_20",
  "CKV2_AWS_6",
  "AWS-0086",
  "main.tf",
  "public-read",
  "aws_s3_bucket",
];
const leaked = (text) => FINDING_TEXT.filter((s) => text.includes(s));

/** Run the bundle the way the runner does; returns its log, summary, outputs and exit code. */
function runBundle({
  workspace,
  workingDirectory,
  payload,
  eventName = "push",
  inputs = {},
  env = {},
}) {
  const dir = mkdtempSync(join(temp, "run-"));
  const files = {
    event: join(dir, "event.json"),
    output: join(dir, "output"),
    summary: join(dir, "summary.md"),
  };
  writeFileSync(files.event, JSON.stringify(payload));
  writeFileSync(files.output, "");
  writeFileSync(files.summary, "");
  const installed = existsSync(toolsBin);
  const childEnv = { ...process.env };
  // the job's own event must not leak into a scenario
  for (const name of Object.keys(childEnv)) {
    if (/^(GITHUB_(BASE_REF|HEAD_REF|EVENT_|OUTPUT|STEP_SUMMARY|WORKSPACE))|^INPUT_/.test(name)) {
      delete childEnv[name];
    }
  }
  Object.assign(childEnv, {
    GITHUB_WORKSPACE: workspace,
    GITHUB_EVENT_PATH: files.event,
    GITHUB_EVENT_NAME: eventName,
    GITHUB_OUTPUT: files.output,
    GITHUB_STEP_SUMMARY: files.summary,
    RUNNER_TEMP: temp,
    PATH: installed ? `${toolsBin}${delimiter}${process.env.PATH}` : process.env.PATH,
    "INPUT_WORKING-DIRECTORY": workingDirectory,
    "INPUT_INSTALL-TOOLS": installed ? "false" : "true",
    // the scenarios read a failing gate's outputs; the step's own default is to fail on it
    "INPUT_FAIL-ON": "never",
    ...Object.fromEntries(Object.entries(inputs).map(([k, v]) => [`INPUT_${k.toUpperCase()}`, v])),
    ...env,
  });
  const run = spawnSync(process.execPath, [bundle], {
    env: childEnv,
    encoding: "utf8",
    maxBuffer: 1 << 26,
  });
  const outputs = {};
  for (const m of readFileSync(files.output, "utf8").matchAll(
    /^([\w-]+)<<(\S+)\n([\s\S]*?)\n\2$/gm,
  )) {
    outputs[m[1]] = m[3];
  }
  if (outputs["findings-gate"] === "inconclusive") {
    // no scenario expects it: show why, from the engine's own lines (never a finding's text)
    for (const line of `${run.stdout}${run.stderr}`.split("\n")) {
      if (/^(warning: » |::error::|arkwarden-scan: )/.test(line)) console.log(`      ${line}`);
    }
  }
  return {
    code: run.status,
    log: `${run.stdout}${run.stderr}`,
    summary: readFileSync(files.summary, "utf8"),
    outputs,
  };
}

/** A copy of the fixture as its own workspace, so each scenario writes its own SARIF. */
function fixtureWorkspace() {
  const ws = mkdtempSync(join(temp, "ws-"));
  cpSync(fixture, join(ws, "infra"), { recursive: true });
  return ws;
}

const REPO = { full_name: "arkwarden-io/selftest" };

const scenarios = {
  outputs() {
    const env = process.env;
    check(
      env.FINDINGS_GATE === "fail",
      `uses: ./ findings-gate is fail (got ${env.FINDINGS_GATE})`,
    );
    check(
      Number(env.FINDINGS_COUNT) > 0,
      `uses: ./ findings-count is above 0 (got ${env.FINDINGS_COUNT})`,
    );
    check(Number(env.FINDINGS_NEW_COUNT) > 0, "uses: ./ findings-new-count is above 0");
    check(env.FINDINGS_REQUIRED_COUNT === "0", "uses: ./ findings-required-count is 0");
    const sarif = env.FINDINGS_SARIF_PATH ?? "";
    check(sarif !== "" && existsSync(sarif), `uses: ./ findings-sarif-path exists (${sarif})`);
    if (sarif && existsSync(sarif)) {
      const doc = JSON.parse(readFileSync(sarif, "utf8"));
      check(
        doc.version === "2.1.0" && doc.runs?.[0]?.results?.length > 0,
        "the SARIF report has results",
      );
    }
    if (env.FAILING_OUTCOME !== undefined) {
      check(
        env.FAILING_OUTCOME === "failure",
        `fail-on: fail fails the step (got ${env.FAILING_OUTCOME})`,
      );
    }
  },

  private() {
    const ws = fixtureWorkspace();
    const r = runBundle({
      workspace: ws,
      workingDirectory: "infra",
      payload: { repository: { ...REPO, visibility: "private" } },
    });
    check(r.code === 0, `private: the step passes with fail-on never (exit ${r.code})`);
    check(r.outputs["findings-gate"] === "fail", "private: findings-gate is fail");
    check(r.summary.includes("CKV_AWS_20"), "private: the summary names the findings");
    check(
      /^::error title=[^\n]*,file=infra\/main\.tf,line=\d+::/m.test(r.log),
      "private: an error annotation points at the file",
    );
  },

  public() {
    const ws = fixtureWorkspace();
    const r = runBundle({
      workspace: ws,
      workingDirectory: "infra",
      payload: { repository: { ...REPO, visibility: "public" } },
    });
    check(r.outputs["findings-gate"] === "fail", "public: findings-gate is still fail");
    check(Number(r.outputs["findings-count"]) > 0, "public: findings-count is still set");
    check(
      leaked(r.summary).length === 0,
      `public: the summary names nothing (${leaked(r.summary).join(", ")})`,
    );
    check(
      leaked(r.log).length === 0,
      `public: the log names nothing (${leaked(r.log).join(", ")})`,
    );
    check(r.summary.includes("not named here"), "public: the summary says why");
    const sarif = r.outputs["findings-sarif-path"];
    check(
      Boolean(sarif) && readFileSync(sarif, "utf8").includes("CKV_AWS_20"),
      "public: the SARIF still has every finding",
    );
    const unknown = runBundle({
      workspace: ws,
      workingDirectory: "infra",
      payload: { repository: REPO },
    });
    check(
      leaked(unknown.summary).length === 0 && leaked(unknown.log).length === 0,
      "unknown visibility: counts only",
    );
    const full = runBundle({
      workspace: ws,
      workingDirectory: "infra",
      payload: { repository: { ...REPO, visibility: "public" } },
      inputs: { details: "full" },
    });
    check(
      full.summary.includes("CKV_AWS_20"),
      "public with details: full: the summary names the findings",
    );
    const failing = runBundle({
      workspace: ws,
      workingDirectory: "infra",
      payload: { repository: { ...REPO, visibility: "public" } },
      inputs: { "fail-on": "fail" },
    });
    check(failing.code === 1, `public with fail-on: fail: the step fails (exit ${failing.code})`);
  },

  skip() {
    const ws = mkdtempSync(join(temp, "repo-"));
    const git = (...args) => execFileSync("git", args, { cwd: ws, encoding: "utf8" }).trim();
    git("init", "-q", "-b", "main");
    git("config", "user.email", "selftest@example.com");
    git("config", "user.name", "selftest");
    git("config", "commit.gpgsign", "false");
    mkdirSync(join(ws, "infra"));
    writeFileSync(join(ws, "infra", "main.tf"), 'variable "region" {\n  type = string\n}\n');
    git("add", "-A");
    git("commit", "-q", "-m", "base");
    const baseSha = git("rev-parse", "HEAD");
    git("update-ref", "refs/remotes/origin/main", "HEAD");
    git("checkout", "-q", "-b", "change");
    writeFileSync(
      join(ws, "infra", "main.tf"),
      'variable "region" {\n  type = string\n}\n\nresource "aws_s3_bucket" "data" {\n' +
        '  # checkov:skip=CKV_AWS_20: reviewed\n  bucket = "selftest"\n  acl    = "public-read"\n}\n',
    );
    git("add", "-A");
    git("commit", "-q", "-m", "change");
    const headSha = git("rev-parse", "HEAD");
    const payload = {
      repository: { ...REPO, visibility: "private" },
      pull_request: {
        number: 1,
        base: { ref: "main", sha: baseSha, repo: REPO },
        head: { ref: "change", sha: headSha, repo: REPO },
      },
    };
    // the control: on a push nothing reviews the skip, so checkov honours it
    const pushed = runBundle({
      workspace: ws,
      workingDirectory: "infra",
      payload: { repository: { ...REPO, visibility: "private" } },
    });
    const pushedSarif = pushed.outputs["findings-sarif-path"];
    const pushedOpen = pushedSarif
      ? JSON.parse(readFileSync(pushedSarif, "utf8")).runs?.[0]?.results?.filter(
          (x) => String(x.ruleId).includes("CKV_AWS_20") && !(x.suppressions?.length > 0),
        )
      : [undefined];
    check(pushedOpen.length === 0, "skip (push, the control): checkov honours the skip comment");
    for (const baseline of ["pull-request", "file"]) {
      const r = runBundle({
        workspace: ws,
        workingDirectory: "infra",
        payload,
        eventName: "pull_request",
        inputs: { baseline },
        env: { GITHUB_BASE_REF: "main", GITHUB_HEAD_REF: "change" },
      });
      check(
        r.outputs["findings-gate"] === "fail",
        `skip (baseline ${baseline}): findings-gate is fail (got ${r.outputs["findings-gate"]})`,
      );
      const sarif = r.outputs["findings-sarif-path"];
      const doc = sarif ? JSON.parse(readFileSync(sarif, "utf8")) : { runs: [] };
      // raised again by the suppression review, not merely missed by checkov
      const raised = (doc.runs?.[0]?.results ?? []).filter(
        (x) =>
          String(x.ruleId).includes("CKV_AWS_20") &&
          !(x.suppressions?.length > 0) &&
          String(x.message?.text).includes("suppressed in this change"),
      );
      check(
        raised.length > 0,
        `skip (baseline ${baseline}): the skipped CKV_AWS_20 is raised again in the SARIF`,
      );
      check(r.summary.includes("CKV_AWS_20"), `skip (baseline ${baseline}): the summary names it`);
    }
  },
};

const wanted = process.argv.slice(2);
if (wanted.length === 0 || wanted.some((w) => !(w in scenarios))) {
  console.error(`usage: action-selftest.mjs <${Object.keys(scenarios).join("|")}>...`);
  process.exit(2);
}
for (const name of wanted) scenarios[name]();
if (failures.length > 0) {
  console.error(`\n${failures.length} check(s) failed`);
  process.exit(1);
}
