// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Action's report to ArkWarden Cloud, sent only when the workflow sets `cloud: true`.
 *
 * What is sent is the scan's findings and the gate's verdict, never the Terraform itself: each
 * finding's rule, severity, file and line, the scanner's message (secrets redacted) and its
 * suppression, but no source lines. The report is a full snapshot of the repository's default
 * branch (of `working-directory`, when one is set), so only a `push`, `schedule` or `workflow_dispatch` run on that branch reports; a pull
 * request, a merge group or any other event reports nothing, and so a fork can never send one.
 *
 * The credential is the workflow's GitHub Actions OIDC token (`permissions: id-token: write`,
 * with the ArkWarden GitHub App installed on the repository), or an ArkWarden organisation token
 * given as `api-token`. A report that cannot be sent is a warning, never a failed step: the
 * verdict and the outputs are the scan's, whatever the Cloud says.
 */

import { randomUUID } from "node:crypto";
import { posix, relative, sep } from "node:path";
import { gzipSync } from "node:zlib";
import { errorMessage } from "@arkwarden/core/errors";
import { parseRetryAfter, retry } from "@arkwarden/core/retry";
import type { ReviewBlock } from "@arkwarden/report-contract/contract";
import { capWire, clipField, WIRE_LIMITS } from "@arkwarden/report-contract/limits";
import { derivePosture } from "@arkwarden/report-contract/posture";
import type { Payload } from "#src/action/event";
import type { Workflow } from "#src/action/workflow";
import { CLI_BIN, CLOUD_URL, OIDC_AUDIENCE, PRODUCT_NAME } from "#src/brand";
import type { FindingsGateRun } from "#src/gate/findingsGate";
import { ruleDocUrl } from "#src/mcp/terraform/decisions";
import { bandVerdictReason, nativeRuleOf } from "#src/mcp/terraform/nativeRules";
import { isOutsideScanDir, treeLayout } from "#src/mcp/terraform/treeLayout";
import { type Concern, concernKeyOf, rebaseConcern } from "#src/mcp/terraform/types";
import { redactSecrets, registerSecret } from "#src/utils/redact";

/** The events whose run is a scan of the branch it ran on, rather than of someone's change. */
const REPORTED_EVENTS: readonly string[] = ["push", "schedule", "workflow_dispatch"];

/** The Cloud takes at most this many bytes as sent (gzipped), and this many once decompressed. */
const MAX_REPORT_BYTES = 4_000_000;
const MAX_REPORT_JSON_BYTES = 16_000_000;

/** The longest wait the Cloud can ask for between attempts; a longer one is cut to this. */
const MAX_ASKED_WAIT_MS = 30_000;

/** `run.engine`: which program produced the report. */
interface ReportEngine {
  name: string;
  version: string;
}

const obj = (v: unknown): Record<string, unknown> | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;

/**
 * Why this run must not report, or undefined when it may. Only a run that scanned the default
 * branch on its own account reports: its findings replace the repository's in the Cloud, so a scan
 * that left something unchecked (an inconclusive verdict) does not.
 */
export function cloudReportSkip(
  env: NodeJS.ProcessEnv,
  payload: Payload,
  run: FindingsGateRun,
): string | undefined {
  const event = env.GITHUB_EVENT_NAME ?? "";
  if (!REPORTED_EVENTS.includes(event)) {
    return `only push, schedule and workflow_dispatch runs are reported, and this is ${event ? `a ${event} run` : "not a workflow run"}`;
  }
  if (!/^[\w.-]+\/[\w.-]+$/.test(env.GITHUB_REPOSITORY ?? "")) {
    return "the repository is unknown (GITHUB_REPOSITORY)";
  }
  const defaultBranch = obj(payload?.repository)?.default_branch;
  if (typeof defaultBranch === "string" && env.GITHUB_REF !== `refs/heads/${defaultBranch}`) {
    return `only the default branch (${defaultBranch}) is reported`;
  }
  if (!run.scanned) return "there was no Terraform to scan";
  if (run.failed)
    return "the scan failed, and an empty report would clear the repository's findings";
  // a scanner that did not run, or a module it could not read: the findings are a part of the
  // repository's, and the report replaces all of them, so the Cloud keeps what it already holds.
  // Only the count is said: a gap names files, modules and init errors, and the job log of a
  // public repository is public, which is what the `details` setting keeps out.
  if (run.gaps.length > 0) {
    const n = run.gaps.length;
    return `the scan did not cover everything (${n} coverage gap${n === 1 ? "" : "s"}), and a partial snapshot would replace the findings held in ${PRODUCT_NAME} Cloud`;
  }
  return undefined;
}

/**
 * `not-code-verifiable` for a finding code cannot prove either way: a native rule below the
 * verified band. The same answer ArkWarden Refactor gives, so one repository reads the same from
 * either.
 */
function assessabilityOf(c: Concern) {
  const rule = nativeRuleOf(c.rule_id);
  return rule && bandVerdictReason(rule) !== null
    ? ("not-code-verifiable" as const)
    : ("fail" as const);
}

/** One finding as the report carries it: no source lines, the message with secrets redacted. */
function findingOf(c: Concern) {
  const hint = c.remediation_hint?.trim();
  const doc = ruleDocUrl(c);
  const description = c.description?.trim();
  return {
    concern_id: capWire(c.id, WIRE_LIMITS.concern_id),
    concern_key: concernKeyOf(c),
    source: clipField("finding", "source", c.source),
    rule_id: clipField("finding", "rule_id", c.rule_id),
    severity: c.severity,
    category: c.category,
    assessability: assessabilityOf(c),
    evidence: clipField("finding", "evidence", redactSecrets(c.evidence)),
    ...(description
      ? { description: clipField("finding", "description", redactSecrets(description)) }
      : {}),
    file: clipField("finding", "file", c.location.file),
    ...(c.location.line ? { line: c.location.line } : {}),
    // a hint that is only a URL is the rule's page, which `doc_url` carries
    ...(hint && !/^https?:\/\//i.test(hint)
      ? { remediation_hint: clipField("finding", "remediation_hint", redactSecrets(hint)) }
      : {}),
    ...(doc && doc.length <= WIRE_LIMITS.doc_url ? { doc_url: doc } : {}),
    ...(c.suppression
      ? {
          suppressed: true as const,
          suppression_reason: clipField(
            "finding",
            "suppression_reason",
            redactSecrets(c.suppression.reason),
          ),
          suppression_source: c.suppression.source,
          ...(c.suppression.expires
            ? {
                suppression_expires: clipField(
                  "finding",
                  "suppression_expires",
                  c.suppression.expires,
                ),
              }
            : {}),
        }
      : {}),
  };
}

/**
 * The gate's verdict as a `run.review` block of a run that belongs to no pull request: there is
 * no base, so `base_sha` repeats the head, the new findings are those not in the baseline, and
 * nothing was posted.
 */
function gateBlock(run: FindingsGateRun, sha: string, rebase: (c: Concern) => Concern) {
  if (!run.verdict) return undefined;
  const block: ReviewBlock = {
    base_sha: capWire(sha, WIRE_LIMITS.review_sha),
    head_sha: capWire(sha, WIRE_LIMITS.review_sha),
    introduced: run.newConcerns.length,
    resolved: 0,
    unchanged: Math.max(0, run.judged.length - run.newConcerns.length),
    gate: run.verdict,
    comments_posted: 0,
    comments_withheld: 0,
    suggestions_proven: 0,
    suggestions_unproven: 0,
    introduced_findings: run.newConcerns.slice(0, WIRE_LIMITS.review_findings).map((raw) => {
      const c = rebase(raw);
      return {
        rule_id: clipField("review_finding", "rule_id", c.rule_id),
        severity: c.severity,
        file: clipField("review_finding", "file", c.location.file),
      };
    }),
  };
  return block;
}

export interface ReportContext {
  env: NodeJS.ProcessEnv;
  /** the scanned directory relative to the repository root, `""` for the root itself */
  relDir: string;
  /** the local modules outside it that the scan read, from the repository root */
  moduleDirs?: readonly string[];
  /** the commit that was scanned */
  sha: string | undefined;
  /** this program's version */
  version: string;
}

/** The local modules `cwd` calls from outside itself, as paths from the repository root. */
function outsideModuleDirs(cwd: string, relDir: string): string[] {
  const outside = treeLayout(cwd)
    .roots.flatMap((root) => root.closure)
    .filter(isOutsideScanDir)
    .map((dir) => posix.join(relDir, dir))
    .filter((dir) => !isOutsideScanDir(dir))
    .map((dir) => (dir === "." ? "" : dir));
  return [...new Set(outside)].sort();
}

/**
 * The `/report` body: a full snapshot of the findings in the scanned directory and the modules it
 * calls, and the gate. Pure.
 */
export function buildReportBody(run: FindingsGateRun, ctx: ReportContext) {
  // the Cloud keys a finding by its path in the repository, not in the scanned directory
  const rebase = (c: Concern) => rebaseConcern(c, ctx.relDir);
  const concerns = run.concerns.slice(0, WIRE_LIMITS.findings).map(rebase);
  // what is past the cap, or from a scanner that did not check everything, is not fixed: naming
  // those scanners keeps the Cloud's stored findings
  const cut = [
    ...new Set([
      ...(run.incompleteSources ?? []),
      ...run.concerns.slice(WIRE_LIMITS.findings).map((c) => c.source),
    ]),
  ].sort();
  const runNumber = Number(ctx.env.GITHUB_RUN_NUMBER);
  const engine: ReportEngine = { name: CLI_BIN, version: ctx.version };
  const gate = ctx.sha ? gateBlock(run, ctx.sha, rebase) : undefined;
  return {
    ...(ctx.sha ? { commit_sha: capWire(ctx.sha, WIRE_LIMITS.commit_sha) } : {}),
    posture: derivePosture(
      run.concerns.map((c) => ({
        severity: c.severity,
        assessability: assessabilityOf(c),
        suppressed: c.suppression !== undefined,
      })),
    ),
    findings: concerns.map(findingOf),
    run: {
      ...(Number.isInteger(runNumber) && runNumber >= 0 ? { run_number: runNumber } : {}),
      ...(ctx.env.GITHUB_RUN_ID
        ? { external_run_id: clipField("run", "external_run_id", ctx.env.GITHUB_RUN_ID) }
        : {}),
      ...(ctx.env.GITHUB_EVENT_NAME
        ? { trigger: clipField("run", "trigger", ctx.env.GITHUB_EVENT_NAME) }
        : {}),
      status: "success" as const,
      // one directory of the repository was scanned: the Cloud keeps the findings outside it
      ...(ctx.relDir
        ? { scanned_dir: ctx.relDir, scanned_module_dirs: ctx.moduleDirs?.slice(0, 1000) ?? [] }
        : {}),
      ...(cut.length > 0 ? { incomplete_sources: cut } : {}),
      // no mode and no model: the Cloud records a full repository run, told apart by `engine`
      ...(engine.version.length > 0 && engine.version.length <= 64 ? { engine } : {}),
      ...(gate ? { review: gate } : {}),
    },
  };
}

/** The body as sent: gzipped JSON, or an error naming the size the Cloud would refuse. */
export function encodeReportBody(body: unknown): Buffer {
  const json = JSON.stringify(body);
  const jsonBytes = Buffer.byteLength(json);
  if (jsonBytes > MAX_REPORT_JSON_BYTES) {
    throw new Error(
      `the report is ${jsonBytes} bytes of JSON, over the ${MAX_REPORT_JSON_BYTES} the Cloud takes`,
    );
  }
  const gzipped = gzipSync(json);
  if (gzipped.length > MAX_REPORT_BYTES) {
    throw new Error(
      `the report is ${gzipped.length} bytes gzipped, over the ${MAX_REPORT_BYTES} the Cloud takes`,
    );
  }
  return gzipped;
}

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

/**
 * The job's GitHub Actions OIDC token for the Cloud's audience, or undefined when the job may
 * not mint one (no `permissions: id-token: write`).
 */
export async function mintOidcToken(
  env: NodeJS.ProcessEnv,
  fetchFn: Fetch,
): Promise<string | undefined> {
  const url = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!url || !requestToken) return undefined;
  const target = new URL(url);
  target.searchParams.set("audience", OIDC_AUDIENCE);
  const response = await fetchFn(target.toString(), {
    headers: { authorization: `Bearer ${requestToken}`, accept: "application/json" },
    signal: AbortSignal.timeout(30_000),
  });
  if (!response.ok) throw new Error(`the OIDC token request answered ${response.status}`);
  const value = obj(await response.json())?.value;
  if (typeof value !== "string" || value === "")
    throw new Error("the OIDC token response held no token");
  return value;
}

export interface CloudReportInput {
  run: FindingsGateRun;
  env: NodeJS.ProcessEnv;
  payload: Payload;
  /** the `api-token` input; empty for the OIDC path */
  apiToken: string;
  workspace: string;
  cwd: string;
  sha: string | undefined;
  version: string;
  fetch?: Fetch;
  /** the waits between attempts; tests pass zeros */
  delaysMs?: readonly number[];
}

/** A Cloud answer worth asking again: the server's trouble, not its verdict. */
class RetryableStatus extends Error {
  readonly status: number;
  /** the wait the Cloud asked for, which `retry` honours */
  readonly retryAfterMs: number | undefined;
  constructor(status: number, retryAfterMs: number | undefined) {
    super(`${PRODUCT_NAME} Cloud answered ${status}`);
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}

/**
 * The wait a busy (503) or throttling (429) answer asks for, from `Retry-After` or else the
 * body's `retryAfterMs`, at most {@link MAX_ASKED_WAIT_MS}; undefined when it names none.
 */
export async function askedWaitMs(response: Response): Promise<number | undefined> {
  if (response.status !== 429 && response.status !== 503) return undefined;
  let wait = parseRetryAfter(response.headers.get("retry-after"));
  if (wait === undefined) {
    const body = obj(await response.json().catch(() => undefined))?.retryAfterMs;
    if (typeof body === "number" && body >= 0) wait = body;
  }
  return wait === undefined ? undefined : Math.min(wait, MAX_ASKED_WAIT_MS);
}

/** Report the run to ArkWarden Cloud. Never throws: every failure is a warning in the log. */
export async function reportToCloud(input: CloudReportInput, wf: Workflow): Promise<void> {
  const skip = cloudReportSkip(input.env, input.payload, input.run);
  if (skip) {
    wf.info(`not reported to ${PRODUCT_NAME} Cloud: ${skip}`);
    return;
  }
  const fetchFn = input.fetch ?? ((url, init) => fetch(url, init));
  const warn = (message: string) =>
    wf.annotate({ level: "warning", message: `${PRODUCT_NAME} Cloud report: ${message}` });
  try {
    let credential = input.apiToken;
    if (credential) registerSecret(credential);
    else {
      credential = (await mintOidcToken(input.env, fetchFn)) ?? "";
      if (!credential) {
        warn(
          "not sent: no credential. Grant the job the id-token write permission (with the ArkWarden GitHub App installed), or set api-token",
        );
        return;
      }
      registerSecret(credential);
    }

    const relDir = relative(input.workspace, input.cwd).split(sep).join(posix.sep);
    const body = buildReportBody(input.run, {
      env: input.env,
      relDir,
      moduleDirs: relDir ? outsideModuleDirs(input.cwd, relDir) : [],
      sha: input.sha,
      version: input.version,
    });
    const payload = encodeReportBody(body);
    // one key for the report, resent on every attempt, so a retry of a report that landed is not
    // ingested twice
    const reportKey = randomUUID();
    const repository = input.env.GITHUB_REPOSITORY as string;
    const url = `${CLOUD_URL}/api/repo/${repository}/report`;
    const response = await retry(
      async () => {
        const r = await fetchFn(url, {
          method: "POST",
          headers: {
            authorization: `Bearer ${credential}`,
            "idempotency-key": reportKey,
            "content-type": "application/json",
            "content-encoding": "gzip",
          },
          body: new Uint8Array(payload),
          redirect: "error",
          signal: AbortSignal.timeout(30_000),
        });
        if (r.status >= 500 || r.status === 429) {
          const wait = await askedWaitMs(r);
          if (!r.bodyUsed) await r.body?.cancel();
          throw new RetryableStatus(r.status, wait);
        }
        return r;
      },
      {
        delaysMs: input.delaysMs ?? [2_000, 4_000],
        retryAfterCapMs: MAX_ASKED_WAIT_MS,
        label: "cloud report",
        shouldRetry: (error) => error instanceof RetryableStatus || error instanceof TypeError,
      },
    );
    if (!response.ok) {
      const detail = (await response.text().catch(() => "")).slice(0, 500);
      warn(`not accepted (${response.status})${detail ? `: ${detail}` : ""}`);
      return;
    }
    wf.info(`reported ${body.findings.length} finding(s) to ${PRODUCT_NAME} Cloud`);
  } catch (error) {
    warn(`not sent: ${errorMessage(error)}`);
  }
}
