// SPDX-License-Identifier: AGPL-3.0-only
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { reportWireContract } from "@arkwarden/report-contract/contract";
import { WIRE_LIMITS } from "@arkwarden/report-contract/limits";
import { describe, expect, it } from "vitest";
import {
  askedWaitMs,
  buildReportBody,
  cloudReportSkip,
  encodeReportBody,
  type Fetch,
  mintOidcToken,
  type ReportContext,
  reportToCloud,
} from "#src/action/cloudReport";
import { Workflow } from "#src/action/workflow";
import type { FindingsGateRun } from "#src/gate/findingsGate";
import type { Concern } from "#src/mcp/terraform/types";

function concern(extra: Partial<Concern> = {}): Concern {
  return {
    id: "c-1",
    source: "checkov",
    rule_id: "checkov:CKV_AWS_20",
    severity: "high",
    category: "security",
    evidence: "bucket open to the world",
    location: { file: "main.tf", line: 2 },
    remediation_hint: null,
    ...extra,
  };
}

function gateRun(extra: Partial<FindingsGateRun> = {}): FindingsGateRun {
  const open = concern();
  return {
    scanned: true,
    verdict: "fail",
    concerns: [open],
    open: [open],
    judged: [open],
    newConcerns: [open],
    gating: [open],
    gaps: [],
    failed: false,
    hasBaseline: false,
    baselineNote: undefined,
    reviewed: false,
    band: "action-required",
    sarif: undefined,
    ...extra,
  };
}

const ENV: NodeJS.ProcessEnv = {
  GITHUB_EVENT_NAME: "push",
  GITHUB_REPOSITORY: "acme/infra",
  GITHUB_REF: "refs/heads/main",
  GITHUB_RUN_ID: "123",
  GITHUB_RUN_NUMBER: "7",
};
const PAYLOAD = { repository: { default_branch: "main" } };
const SHA = "a".repeat(40);
const CTX: ReportContext = { env: ENV, relDir: "", sha: SHA, version: "0.2.0" };

describe("cloudReportSkip", () => {
  it.each(["pull_request", "pull_request_target", "merge_group", "issue_comment", "workflow_run"])(
    "never reports a %s run",
    (event) => {
      expect(cloudReportSkip({ ...ENV, GITHUB_EVENT_NAME: event }, PAYLOAD, gateRun())).toMatch(
        /only push, schedule and workflow_dispatch/,
      );
    },
  );

  it.each(["push", "schedule", "workflow_dispatch"])(
    "reports a %s run on the default branch",
    (event) => {
      expect(
        cloudReportSkip({ ...ENV, GITHUB_EVENT_NAME: event }, PAYLOAD, gateRun()),
      ).toBeUndefined();
    },
  );

  it("does not report a push to another branch", () => {
    const env = { ...ENV, GITHUB_REF: "refs/heads/feature" };
    expect(cloudReportSkip(env, PAYLOAD, gateRun())).toMatch(/only the default branch \(main\)/);
    expect(cloudReportSkip({ ...env, GITHUB_REF: "refs/tags/v1" }, PAYLOAD, gateRun())).toMatch(
      /default branch/,
    );
  });

  it("does not report outside a workflow, or for an unknown repository", () => {
    expect(cloudReportSkip({}, null, gateRun())).toMatch(/not a workflow run/);
    expect(cloudReportSkip({ ...ENV, GITHUB_REPOSITORY: "" }, PAYLOAD, gateRun())).toMatch(
      /repository is unknown/,
    );
  });

  it("does not report a scan that saw nothing or failed, which would clear the findings", () => {
    expect(cloudReportSkip(ENV, PAYLOAD, gateRun({ scanned: false }))).toMatch(/no Terraform/);
    expect(cloudReportSkip(ENV, PAYLOAD, gateRun({ failed: true }))).toMatch(/scan failed/);
  });

  it("does not report a scan that did not cover everything, whose partial snapshot would replace the findings", () => {
    const gaps = ["trivy was not found, so its checks did not run", "module ../gone"];
    for (const verdict of ["inconclusive", "fail"] as const) {
      const skip = cloudReportSkip(ENV, PAYLOAD, gateRun({ verdict, gaps }));
      expect(skip).toBe(
        "the scan did not cover everything (2 coverage gaps), and a partial snapshot would replace the findings held in ArkWarden Cloud",
      );
      // the count only: a gap names files, modules and errors, and the job log may be public
      expect(skip).not.toMatch(/trivy|gone/);
    }
    expect(cloudReportSkip(ENV, PAYLOAD, gateRun({ gaps: ["one"] }))).toMatch(/\(1 coverage gap\)/);
  });

  it("still reports a scan with findings and no gaps", () => {
    expect(cloudReportSkip(ENV, PAYLOAD, gateRun({ verdict: "fail", gaps: [] }))).toBeUndefined();
  });
});

describe("buildReportBody", () => {
  it("sends the findings without source lines, and secrets redacted from the message", () => {
    const secret = `ghp_${"A".repeat(36)}`;
    const c = concern({
      evidence: `token ${secret} in the provider block`,
      description: `Anyone can read the bucket. ${secret}`,
      code_snippet: 'password = "hunter2"',
      remediation_hint: "Set acl to private",
    });
    const body = buildReportBody(gateRun({ concerns: [c] }), CTX);
    const sent = JSON.stringify(body);
    expect(sent).not.toContain("hunter2");
    expect(sent).not.toContain(secret);
    expect(body.findings[0]).not.toHaveProperty("code_snippet");
    expect(body.findings[0]).toMatchObject({
      concern_id: "c-1",
      rule_id: "checkov:CKV_AWS_20",
      severity: "high",
      assessability: "fail",
      file: "main.tf",
      line: 2,
      remediation_hint: "Set acl to private",
    });
    expect(body.findings[0]?.description).toMatch(/^Anyone can read the bucket\. /);
  });

  it("names each file from the repository root when a directory was scanned", () => {
    const body = buildReportBody(gateRun(), { ...CTX, relDir: "infra/prod" });
    expect(body.findings[0]?.file).toBe("infra/prod/main.tf");
    expect(body.run.review?.introduced_findings[0]?.file).toBe("infra/prod/main.tf");
  });

  it("sends a hint that is only a URL as the rule's page", () => {
    const url = "https://docs.example.com/CKV_AWS_20";
    const body = buildReportBody(gateRun({ concerns: [concern({ remediation_hint: url })] }), CTX);
    expect(body.findings[0]).not.toHaveProperty("remediation_hint");
    expect(body.findings[0]).not.toHaveProperty("description");
    expect(body.findings[0]?.doc_url).toBe(url);
  });

  it("keeps a suppressed finding, marked, and leaves it out of the posture", () => {
    const suppressed = concern({
      suppression: { source: "inline", reason: "accepted", expires: "2027-01-01" },
    });
    const body = buildReportBody(gateRun({ concerns: [suppressed] }), CTX);
    expect(body.findings[0]).toMatchObject({
      suppressed: true,
      suppression_reason: "accepted",
      suppression_source: "inline",
      suppression_expires: "2027-01-01",
    });
    expect(body.posture).toBe("clean");
    expect(buildReportBody(gateRun(), CTX).posture).toBe("action-required");
  });

  it("is a repository run: no mode and no model, the commit, the run and the engine", () => {
    const body = buildReportBody(gateRun(), CTX);
    expect(body.commit_sha).toBe(SHA);
    expect(body.run).not.toHaveProperty("mode");
    expect(body.run).not.toHaveProperty("model");
    expect(body.run).not.toHaveProperty("pr_number");
    expect(body.run).toMatchObject({
      run_number: 7,
      external_run_id: "123",
      trigger: "push",
      status: "success",
      engine: { name: "arkwarden-scan", version: "0.2.0" },
    });
  });

  it("states the gate's verdict as a branch block against the scanned commit", () => {
    const open = concern({ id: "old" });
    const added = concern({ id: "new", severity: "medium" });
    const run = gateRun({ verdict: "pass", judged: [open, added], newConcerns: [added] });
    expect(buildReportBody(run, CTX).run.review).toEqual({
      base_sha: SHA,
      head_sha: SHA,
      introduced: 1,
      resolved: 0,
      unchanged: 1,
      gate: "pass",
      comments_posted: 0,
      comments_withheld: 0,
      suggestions_proven: 0,
      suggestions_unproven: 0,
      introduced_findings: [{ rule_id: "checkov:CKV_AWS_20", severity: "medium", file: "main.tf" }],
    });
  });

  it("sends no gate block without a commit or a verdict, and no engine without a version", () => {
    expect(buildReportBody(gateRun(), { ...CTX, sha: undefined }).run).not.toHaveProperty("review");
    expect(buildReportBody(gateRun({ verdict: undefined }), CTX).run).not.toHaveProperty("review");
    expect(buildReportBody(gateRun(), { ...CTX, version: "" }).run).not.toHaveProperty("engine");
  });

  it("caps the findings at the Cloud's limit, and names the scanners whose findings were cut", () => {
    const many = Array.from({ length: WIRE_LIMITS.findings + 5 }, (_, i) =>
      concern({ id: `c-${i}` }),
    );
    const body = buildReportBody(gateRun({ concerns: many }), CTX);
    expect(body.findings).toHaveLength(WIRE_LIMITS.findings);
    expect(body.run.incomplete_sources).toEqual([many[0]?.source]);
    expect(buildReportBody(gateRun(), CTX).run).not.toHaveProperty("incomplete_sources");
  });

  it("names the sources the gate did not read in full, with the ones the cap cut", () => {
    const many = Array.from({ length: WIRE_LIMITS.findings + 1 }, () => concern());
    const body = buildReportBody(
      gateRun({ concerns: many, incompleteSources: ["trivy", "checkov"] }),
      CTX,
    );
    expect(body.run.incomplete_sources).toEqual(["checkov", "trivy"]);
  });

  it("does not assert an advisory native rule as a failure", () => {
    const c = concern({ source: "arkwarden", rule_id: "repeated-literal" });
    const body = buildReportBody(gateRun({ concerns: [c] }), CTX);
    expect(body.findings[0]?.assessability).toBe("not-code-verifiable");
    // the posture the Cloud derives from the same findings
    expect(body.posture).not.toBe("action-required");
  });

  it("asserts a wildcard the code shows as a failure, although its fix is a human decision", () => {
    const c = concern({
      rule_id: "checkov:CKV_AWS_63",
      evidence: 'Ensure no IAM policies documents allow "*" as a statement\'s actions',
      severity: "high",
    });
    const body = buildReportBody(gateRun({ concerns: [c] }), CTX);
    expect(body.findings[0]?.assessability).toBe("fail");
    expect(body.posture).toBe("action-required");
  });

  it("sends only the fields the report contract carries", () => {
    const contract = reportWireContract() as { fields: Record<string, string[]> };
    const body = buildReportBody(
      gateRun({
        concerns: [
          concern({
            remediation_hint: "fix it",
            suppression: { source: "policy", reason: "r", expires: "2027-01-01" },
          }),
        ],
      }),
      CTX,
    );
    const keysOutside = (group: string, value: object) =>
      Object.keys(value).filter((k) => !(contract.fields[group] ?? []).includes(k));
    expect(keysOutside("report", body)).toEqual([]);
    expect(keysOutside("run", body.run)).toEqual([]);
    expect(keysOutside("finding", body.findings[0] as object)).toEqual([]);
    expect(keysOutside("review", body.run.review as object)).toEqual([]);
  });
});

describe("encodeReportBody", () => {
  it("gzips the JSON", () => {
    const body = buildReportBody(gateRun(), CTX);
    expect(JSON.parse(gunzipSync(encodeReportBody(body)).toString("utf8"))).toEqual(body);
  });

  it("refuses a body the Cloud would not take", () => {
    expect(() => encodeReportBody({ x: "y".repeat(16_000_001) })).toThrow(/bytes of JSON/);
  });
});

interface Call {
  url: string;
  init: RequestInit;
}

function cloud(
  answers: Array<number | Error>,
  oidc: Response | Error = Response.json({ value: "oidc.jwt" }),
) {
  const calls: Call[] = [];
  const fetchFn: Fetch = async (url, init) => {
    calls.push({ url, init });
    if (url.startsWith("https://token.actions.example")) {
      if (oidc instanceof Error) throw oidc;
      return oidc.clone();
    }
    const answer = answers.shift() ?? 200;
    if (answer instanceof Error) throw answer;
    return new Response(answer === 200 ? '{"persisted":true}' : "refused", { status: answer });
  };
  return { calls, fetchFn };
}

const OIDC_ENV = {
  ...ENV,
  ACTIONS_ID_TOKEN_REQUEST_URL: "https://token.actions.example/id?api-version=2.0",
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: "request-token",
};

async function report(
  over: {
    env?: NodeJS.ProcessEnv;
    apiToken?: string;
    run?: FindingsGateRun;
    payload?: unknown;
    workspace?: string;
    cwd?: string;
  },
  fetchFn: Fetch,
) {
  const out: string[] = [];
  await reportToCloud(
    {
      run: over.run ?? gateRun(),
      env: over.env ?? OIDC_ENV,
      payload: (over.payload ?? PAYLOAD) as Record<string, unknown>,
      apiToken: over.apiToken ?? "",
      workspace: over.workspace ?? "/ws",
      cwd: over.cwd ?? "/ws",
      sha: SHA,
      version: "0.2.0",
      fetch: fetchFn,
      delaysMs: [0, 0],
    },
    new Workflow({}, (t) => out.push(t)),
  );
  return out.join("");
}

describe("mintOidcToken", () => {
  it("asks for the Cloud's audience with the runner's request token", async () => {
    const { calls, fetchFn } = cloud([]);
    expect(await mintOidcToken(OIDC_ENV, fetchFn)).toBe("oidc.jwt");
    const url = new URL(calls[0]?.url as string);
    expect(url.searchParams.get("audience")).toBe("arkwarden-api");
    expect(url.searchParams.get("api-version")).toBe("2.0");
    expect(((calls[0] as Call).init.headers as Record<string, string>).authorization).toBe(
      "Bearer request-token",
    );
  });

  it("is undefined when the job may not mint a token", async () => {
    const { calls, fetchFn } = cloud([]);
    expect(await mintOidcToken(ENV, fetchFn)).toBeUndefined();
    expect(calls).toHaveLength(0);
  });
});

describe("reportToCloud", () => {
  it("posts the gzipped report with the OIDC token and an idempotency key", async () => {
    const { calls, fetchFn } = cloud([200]);
    const log = await report({}, fetchFn);
    expect(log).toContain("reported 1 finding(s) to ArkWarden Cloud");
    const post = calls[1] as Call;
    expect(post.url).toBe("https://arkwarden.io/api/repo/acme/infra/report");
    const headers = post.init.headers as Record<string, string>;
    expect(headers.authorization).toBe("Bearer oidc.jwt");
    expect(headers["content-encoding"]).toBe("gzip");
    expect(headers["idempotency-key"]).toMatch(/^[0-9a-f-]{36}$/);
    const sent = JSON.parse(gunzipSync(post.init.body as Uint8Array).toString("utf8"));
    expect(sent.findings[0].rule_id).toBe("checkov:CKV_AWS_20");
  });

  it("names the folder it scanned and the modules it read outside it, so only those are replaced", async () => {
    const workspace = mkdtempSync(join(tmpdir(), "cloud-report-"));
    try {
      mkdirSync(join(workspace, "envs/prod"), { recursive: true });
      mkdirSync(join(workspace, "modules/db"), { recursive: true });
      writeFileSync(
        join(workspace, "envs/prod/main.tf"),
        `terraform {\n  backend "s3" {}\n}\nmodule "db" {\n  source = "../../modules/db"\n}\n`,
      );
      writeFileSync(join(workspace, "modules/db/main.tf"), `variable "a" {}\n`);
      const { calls, fetchFn } = cloud([200, 200]);
      const sent = async (cwd: string) => {
        await report({ apiToken: "akw_example", workspace, cwd }, fetchFn);
        return JSON.parse(gunzipSync(calls.at(-1)?.init.body as Uint8Array).toString("utf8")).run;
      };

      const folder = await sent(join(workspace, "envs/prod"));
      expect(folder.scanned_dir).toBe("envs/prod");
      expect(folder.scanned_module_dirs).toEqual(["modules/db"]);
      const whole = await sent(workspace);
      expect(whole).not.toHaveProperty("scanned_dir");
      expect(whole).not.toHaveProperty("scanned_module_dirs");
    } finally {
      rmSync(workspace, { recursive: true, force: true });
    }
  });

  it("uses api-token instead of minting an OIDC token", async () => {
    const { calls, fetchFn } = cloud([200]);
    await report({ apiToken: "akw_example" }, fetchFn);
    expect(calls).toHaveLength(1);
    expect(((calls[0] as Call).init.headers as Record<string, string>).authorization).toBe(
      "Bearer akw_example",
    );
  });

  it("sends nothing from a pull request, and says why", async () => {
    const { calls, fetchFn } = cloud([200]);
    const log = await report({ env: { ...OIDC_ENV, GITHUB_EVENT_NAME: "pull_request" } }, fetchFn);
    expect(calls).toHaveLength(0);
    expect(log).toContain("not reported to ArkWarden Cloud: only push");
  });

  it("sends nothing from an inconclusive scan, and says why", async () => {
    const { calls, fetchFn } = cloud([200]);
    const log = await report(
      { run: gateRun({ verdict: "inconclusive", gaps: ["checkov was not found"] }) },
      fetchFn,
    );
    expect(calls).toHaveLength(0);
    expect(log).toContain(
      "not reported to ArkWarden Cloud: the scan did not cover everything (1 coverage gap)",
    );
    expect(log).not.toContain("checkov was not found");
  });

  it("warns, and sends nothing, with no credential", async () => {
    const { calls, fetchFn } = cloud([200]);
    const log = await report({ env: ENV }, fetchFn);
    expect(calls).toHaveLength(0);
    expect(log).toMatch(/::warning::.*no credential.*id-token write permission/);
  });

  it("retries a server error with the same key, and not a refusal", async () => {
    const { calls, fetchFn } = cloud([503, new TypeError("fetch failed"), 200]);
    const log = await report({ apiToken: "akw_example" }, fetchFn);
    expect(calls).toHaveLength(3);
    const keys = calls.map((c) => (c.init.headers as Record<string, string>)["idempotency-key"]);
    expect(new Set(keys).size).toBe(1);
    expect(log).toContain("reported 1 finding(s)");

    const refused = cloud([402]);
    const refusedLog = await report({ apiToken: "akw_example" }, refused.fetchFn);
    expect(refused.calls).toHaveLength(1);
    expect(refusedLog).toMatch(/::warning::.*not accepted \(402\): refused/);
  });

  it("waits as long as a busy Cloud asks before trying again", async () => {
    const { calls, fetchFn } = cloud([200]);
    const at: number[] = [];
    const busy: Fetch = async (url, init) => {
      at.push(Date.now());
      return at.length === 1
        ? new Response("busy", { status: 503, headers: { "retry-after": "1" } })
        : fetchFn(url, init);
    };
    const log = await report({ apiToken: "akw_example" }, busy);
    expect(calls).toHaveLength(1);
    expect((at[1] as number) - (at[0] as number)).toBeGreaterThanOrEqual(990);
    expect(log).toContain("reported 1 finding(s)");
  });

  it("reads the asked wait of a 503 or 429, and caps it", async () => {
    const asked = (status: number, headers: Record<string, string> = {}, body = "") =>
      askedWaitMs(new Response(body, { status, headers }));
    expect(await asked(503, { "retry-after": "5" })).toBe(5_000);
    expect(await asked(429, {}, '{"retryAfterMs":7000}')).toBe(7_000);
    expect(await asked(429, { "retry-after": "3600" })).toBe(30_000);
    expect(await asked(503, {}, '{"retryAfterMs":3600000}')).toBe(30_000);
    expect(await asked(503, {}, "busy")).toBeUndefined();
    expect(await asked(500, { "retry-after": "5" })).toBeUndefined();
  });

  it("never throws: a failed token request or a Cloud that stays down is a warning", async () => {
    const down = cloud([503, 503, 503]);
    expect(await report({ apiToken: "akw_example" }, down.fetchFn)).toMatch(
      /::warning::.*not sent: ArkWarden Cloud answered 503/,
    );
    const noToken = cloud([], new Response("no", { status: 403 }));
    expect(await report({}, noToken.fetchFn)).toMatch(
      /::warning::.*OIDC token request answered 403/,
    );
  });

  it("keeps the token out of the log", async () => {
    const { fetchFn } = cloud([401]);
    const failing: Fetch = async (url, init) => {
      const r = await fetchFn(url, init);
      return url.includes("/report")
        ? new Response("bad token akw_secretvalue", { status: 401 })
        : r;
    };
    const log = await report({ apiToken: "akw_secretvalue" }, failing);
    expect(log).not.toContain("akw_secretvalue");
  });
});
