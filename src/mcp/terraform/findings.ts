// SPDX-License-Identifier: AGPL-3.0-or-later
import { createHash } from "node:crypto";
import { type } from "arktype";
import { TOOL_NAME } from "#src/brand";
import { ruleDocUrl } from "#src/mcp/terraform/decisions";
import {
  findReintroduced,
  lineageResolver,
  type ReintroducedFinding,
} from "#src/mcp/terraform/lineage";
import { NATIVE_SOURCE, nativeRuleOf } from "#src/mcp/terraform/nativeRules";
import { toRepoRelative } from "#src/mcp/terraform/paths";
import { parseScannerJson } from "#src/mcp/terraform/scannerJson";
import {
  bareRuleOf,
  type Concern,
  concernId,
  concernKeyOf,
  cvssScoreForSeverity,
  isTerraformFile,
  lowerSeverity,
  type Severity,
  severityFromCvss,
} from "#src/mcp/terraform/types";
import { compareText } from "#src/utils/compareText";
import { redactSecrets } from "#src/utils/redact";

// --- reviewer findings (read_findings) ------------------------------------

/**
 * The subset of a terraform-reviewer (Assessor) `findings.json` finding that
 * ArkWarden consumes. The reviewer's contract is a deliberate SUPERSET of the
 * Concern model (same content-id formula, same severity enum) — see
 * ../terraform-reviewer/schemas/findings.schema.json. Extra fields
 * (lens/standard/control_id/confidence/state) are ignored except `state`.
 */
const ReviewerFinding = type({
  "category?": "string",
  "source?": "string",
  "rule_id?": "string",
  // verified (deterministic) | evidence (confirm manually) | human_only (out of scope).
  "state?": "string",
  "severity?": "string",
  "evidence?": "string",
  "location?": { "file?": "string", "line?": "number | null" },
  "remediation_hint?": "string | null",
});

const ReviewerFindingsReport = type({
  "schema_version?": "string",
  "findings?": ReviewerFinding.array().or("null"),
});

/**
 * Map a reviewer `source` to a Concern source. The scanners ArkWarden also runs
 * (checkov / tflint / trivy / terraform-fmt / terraform-validate) keep their
 * name, so re-running them reproduces the identical content id — those concerns
 * are ✗→✓ verifiable. Everything else (tfsec — whose rule ids differ from
 * trivy's — plus infracost, llm, …) collapses to `reviewer`: the original tool
 * stays visible in `rule_id`, but ArkWarden can't reproduce the id, so
 * `terraform_verify_remediation` will honestly report it unresolved.
 *
 * NB: trivy ✗→✓ verifiability assumes the reviewer's trivy `rule_id` equals
 * ArkWarden's (both `trivy:<AVDID>`). That holds today (the reviewer's SARIF
 * `ruleId` is the AVD id); if a future Trivy diverges SARIF ruleId from the
 * JSON AVDID, trivy-source findings would stop matching on re-scan.
 */
function mapReviewerSource(source: string | undefined): Concern["source"] {
  switch (source) {
    case "checkov":
    case "tflint":
    case "trivy":
    case "terraform-fmt":
    case "terraform-validate":
    // our own native pack: re-running a scan reproduces the identical id, so a
    // findings.json that carries it back to us stays ✗→✓ verifiable.
    case NATIVE_SOURCE:
      return source;
    default:
      return "reviewer";
  }
}

function mapReviewerCategory(category: string | undefined): Concern["category"] {
  switch (category) {
    case "security":
      return "security";
    case "style":
      return "style";
    case "cost":
      return "cost";
    default:
      return "correctness";
  }
}

/**
 * Map a reviewer `findings.json` body into Concern[]. Drops `human_only`
 * findings (out of scope — not auto-remediable). Paths are normalized to
 * repo-relative POSIX (same as the scanners) so ids and grouping stay portable.
 */
export function parseReviewerFindings(json: string, cwd = ""): Concern[] {
  const parsed = parseScannerJson(ReviewerFindingsReport, json, "reviewer findings");
  const out: Concern[] = [];
  for (const f of parsed.findings ?? []) {
    if (f.state === "human_only") continue;
    const file = toRepoRelative(f.location?.file, cwd);
    // Skip findings that don't point at a Terraform file — they aren't per-file
    // remediable. In particular the reviewer's infracost/cost findings are keyed
    // to a project *directory* (not a `.tf`), so they land here; cost is surfaced
    // during remediation by `infracost_diff` (E1), not by editing a directory.
    if (!isTerraformFile(file)) continue;
    const line = f.location?.line ?? null;
    const source = mapReviewerSource(f.source);
    const ruleId = f.rule_id || "finding";
    // ArkWarden's own parsers store `rule_id` namespaced (`${source}:${rule}`)
    // but hash only the bare rule into the content id. Strip a matching
    // `${source}:` prefix so a checkov/tflint/trivy/fmt finding from the reviewer
    // reproduces the SAME id ArkWarden's own scan would — keeping it ✗→✓
    // verifiable. `reviewer`-source findings keep the full rule_id in the hash
    // (they aren't reproducible anyway). Both namespaced and bare inputs work.
    const bareRule =
      source !== "reviewer" && ruleId.startsWith(`${source}:`)
        ? ruleId.slice(source.length + 1)
        : ruleId;
    out.push({
      id: concernId(source, bareRule, file, line),
      source,
      rule_id: ruleId,
      severity: lowerSeverity(f.severity),
      category: mapReviewerCategory(f.category),
      evidence: f.evidence || ruleId,
      location: { file, line },
      remediation_hint: f.remediation_hint ?? null,
    });
  }
  return out;
}

// --- SARIF ingestion (read_findings) --------------------------------------

const SarifLocation = type({
  "physicalLocation?": {
    "artifactLocation?": { "uri?": "string" },
    "region?": { "startLine?": "number" },
  },
});
const SarifSuppression = type({
  kind: "'inSource' | 'external'",
  "justification?": "string",
});
const SarifResult = type({
  "ruleId?": "string",
  "level?": "string",
  "message?": { "text?": "string" },
  "locations?": SarifLocation.array(),
  "properties?": {
    "security-severity?": "string",
    "reintroduced?": { resolved_at: "string" },
  },
  "suppressions?": SarifSuppression.array(),
  "partialFingerprints?": { "[string]": "string" },
});
const SarifRule = type({
  "id?": "string",
  "helpUri?": "string",
  "shortDescription?": { "text?": "string" },
});
const SarifRun = type({
  "tool?": { "driver?": { "name?": "string", "rules?": SarifRule.array() } },
  "results?": SarifResult.array(),
});
const SarifReport = type({
  "version?": "string",
  "$schema?": "string",
  "runs?": SarifRun.array(),
});
// the same shapes serve the emit side (buildSarifReport) as plain types.
type SarifReport = typeof SarifReport.infer;
type SarifRule = typeof SarifRule.infer;
type SarifResult = typeof SarifResult.infer;

/** true when a parsed JSON object looks like a SARIF report (the standard
 * scanner-output format) rather than a terraform-reviewer findings.json. */
export function isSarif(parsed: unknown): boolean {
  if (!parsed || typeof parsed !== "object") return false;
  const o = parsed as Record<string, unknown>;
  const schema = typeof o.$schema === "string" ? o.$schema.toLowerCase() : "";
  return Array.isArray(o.runs) && (schema.includes("sarif") || typeof o.version === "string");
}

/** map a SARIF driver name to a Concern source (so a re-run reproduces the id
 * for the scanners ArkWarden also runs; everything else → `reviewer`). */
function mapSarifDriver(name: string | undefined): Concern["source"] {
  switch ((name ?? "").toLowerCase()) {
    case "trivy":
      return "trivy";
    case "checkov":
      return "checkov";
    case "tflint":
      return "tflint";
    // a SARIF report we emitted ourselves — the driver name IS the native source,
    // so it round-trips as native rather than collapsing to `reviewer`.
    case NATIVE_SOURCE:
      return NATIVE_SOURCE;
    default:
      return "reviewer";
  }
}

/** SARIF `level` → severity (a `security-severity` property refines it). */
function sarifSeverity(level: string | undefined, securitySeverity: string | undefined): Severity {
  const score = securitySeverity ? Number.parseFloat(securitySeverity) : Number.NaN;
  if (Number.isFinite(score) && score > 0) return severityFromCvss(score);
  switch ((level ?? "").toLowerCase()) {
    case "error":
      return "high";
    case "warning":
      return "medium";
    case "note":
      return "low";
    default:
      return "info";
  }
}

/**
 * Parse a SARIF 2.1.0 report (the standard scanner-output format Trivy /
 * Checkov / tflint all emit) into Concern[]. The driver name picks the source so
 * a finding from a scanner ArkWarden re-runs reproduces the SAME content id
 * (✗→✓ verifiable); other tools collapse to `reviewer`. Rule docs come from the
 * matching `tool.driver.rules[].helpUri`. Non-Terraform files are dropped.
 */
export function parseSarifFindings(json: string, cwd = ""): Concern[] {
  let report: SarifReport;
  try {
    report = parseScannerJson(SarifReport, json, "SARIF");
  } catch {
    return [];
  }
  const out: Concern[] = [];
  for (const run of report.runs ?? []) {
    const source = mapSarifDriver(run.tool?.driver?.name);
    const ruleDocs = new Map<string, string>();
    for (const rule of run.tool?.driver?.rules ?? []) {
      if (rule.id && rule.helpUri) ruleDocs.set(rule.id, rule.helpUri);
    }
    for (const result of run.results ?? []) {
      const loc = result.locations?.[0]?.physicalLocation;
      const file = toRepoRelative(loc?.artifactLocation?.uri, cwd);
      if (!isTerraformFile(file)) continue;
      const start = loc?.region?.startLine;
      const line = typeof start === "number" && start > 0 ? start : null;
      const rawRule = result.ruleId || "finding";
      // strip a `${source}:` prefix if a tool already namespaced it, so the
      // content id matches ArkWarden's own scan of the same rule.
      const bareRule =
        source !== "reviewer" && rawRule.startsWith(`${source}:`)
          ? rawRule.slice(source.length + 1)
          : rawRule;
      const ruleId = source === "reviewer" ? rawRule : `${source}:${bareRule}`;
      out.push({
        id: concernId(source, bareRule, file, line),
        source,
        rule_id: ruleId,
        severity: sarifSeverity(result.level, result.properties?.["security-severity"]),
        // a native rule declares its own category (the governance rules are
        // `correctness`, not security) — keep it on the round-trip.
        category: source === "tflint" ? "style" : (nativeRuleOf(ruleId)?.category ?? "security"),
        evidence: result.message?.text || ruleId,
        location: { file, line },
        remediation_hint: ruleDocs.get(rawRule) ?? null,
      });
    }
  }
  return out;
}

/** dispatch a findings file to the right parser: SARIF (standard scanner
 * output) or a terraform-reviewer findings.json. */
export function parseFindingsFile(json: string, cwd = ""): Concern[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(json || "{}");
  } catch {
    return [];
  }
  return isSarif(parsed) ? parseSarifFindings(json, cwd) : parseReviewerFindings(json, cwd);
}

// --- SARIF emit (GitHub code-scanning) ------------------------------------

/** Concern severity → SARIF `level`. SARIF has only error/warning/note, so
 * critical+high collapse to `error`, medium → `warning`, low+info → `note`. The
 * finer grade survives in the `security-severity` property below. */
function severityToSarifLevel(s: Severity): "error" | "warning" | "note" {
  switch (s) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    default:
      return "note";
  }
}

/** Concern severity → the numeric `security-severity` GitHub reads to colour the
 * alert (0–10 CVSS-like scale). */
function securitySeverityScore(s: Severity): string {
  return cvssScoreForSeverity(s).toFixed(1);
}

/**
 * Each concern's lineage fingerprint, made unique within the report. The lineage
 * key names rule, file and enclosing resource, so two hits of one rule inside
 * one resource (two `ingress` blocks) share it — and code scanning reads results
 * with equal fingerprints as ONE alert. A repeat therefore gets an occurrence
 * suffix in line order, `key:2`, `key:3`, as GitHub's own `primaryLocationLineHash`
 * does. The first occurrence keeps the bare key, so an existing alert keeps its
 * identity; an ordinal moves only when a hit is added or removed ahead of
 * another in the same resource, never on a plain line shift.
 */
function occurrenceFingerprints(concerns: Concern[], lineageOf: (c: Concern) => string): string[] {
  const keys = concerns.map(lineageOf);
  const groups = new Map<string, number[]>();
  keys.forEach((key, i) => {
    groups.set(key, [...(groups.get(key) ?? []), i]);
  });
  const out = [...keys];
  for (const [key, indices] of groups) {
    if (indices.length < 2) continue;
    const ordered = indices.sort((a, b) => {
      const ca = concerns[a] as Concern;
      const cb = concerns[b] as Concern;
      return (
        (ca.location.line ?? 0) - (cb.location.line ?? 0) || compareText(ca.id, cb.id) || a - b
      );
    });
    ordered.forEach((index, n) => {
      if (n > 0) out[index] = `${key}:${n + 1}`;
    });
  }
  return out;
}

function reintroducedProperty(hit: ReintroducedFinding | undefined): {
  reintroduced?: { resolved_at: string };
} {
  return hit ? { reintroduced: { resolved_at: hit.resolved_at } } : {};
}

/** A result's place against the baseline the gate compared with (SARIF `baselineState`). */
type BaselineState = "new" | "unchanged" | "updated" | "absent";

/** What a baseline entry stands for: `nextBaseline` writes one per key. */
interface BaselineEntry {
  rule_id: string;
  file: string;
}

/** The base scan a report is compared with: a baseline file's `keys` and `index`. */
interface SarifBaseline {
  keys: Iterable<string>;
  index?: Readonly<Record<string, BaselineEntry>> | undefined;
}

/** A logical location naming the resource a result is about (SARIF `logicalLocation`). */
interface SarifLogicalLocation {
  kind: "resource";
  name: string;
  fullyQualifiedName: string;
}

// The emit side: the read shapes above, plus what only the builder writes.
type EmittedRule = SarifRule & { properties?: { tags: string[] } };
type EmittedResult = Omit<SarifResult, "locations" | "properties"> & {
  kind?: "pass";
  baselineState?: BaselineState;
  properties?: Record<string, unknown>;
  locations: {
    physicalLocation: {
      artifactLocation: { uri: string };
      region?: { startLine: number };
    };
    logicalLocations?: SarifLogicalLocation[];
  }[];
};
interface EmittedReport {
  version: "2.1.0";
  $schema: string;
  runs: {
    tool: { driver: { name: string; rules: EmittedRule[] } };
    baselineGuid?: string;
    results: EmittedResult[];
  }[];
}

/** The scanner's own title for a concern's check: the one the scanner gave, else
 *  the native rule's. Null when there is none, rather than a finding's message. */
function checkTitle(c: Concern): string | null {
  if (c.title?.trim()) return c.title.trim();
  return c.source === NATIVE_SOURCE ? (nativeRuleOf(c.rule_id)?.title ?? null) : null;
}

/** The CWE a concern's rule is filed under, where the rule is known to have one:
 *  a native rule that declares it, and every betterleaks match (a credential
 *  committed to the repository). */
function ruleCwe(c: Concern): string | null {
  if (c.source === "betterleaks") return "CWE-798";
  return c.source === NATIVE_SOURCE ? (nativeRuleOf(c.rule_id)?.cwe ?? null) : null;
}

/**
 * Emit a set of concerns as a SARIF 2.1.0 report for GitHub code-scanning (the
 * inverse of `parseSarifFindings` — close the loop so an ArkWarden scan can
 * populate the repo's Security tab via `github/codeql-action/upload-sarif`). One
 * `run` with the `arkwarden` driver, a deduped `rules` array (each rule's
 * `helpUri` from `ruleDocUrl`), and one `result` per concern carrying its
 * `level`, `security-severity`, message, and `file:line`. Deterministic (rules
 * sorted, fingerprints derived from content) so re-emitting an unchanged scan
 * yields a byte-identical report.
 *
 * Each result carries a lineage fingerprint (see `lineage.ts`): the finding's
 * rule, file and enclosing resource, with no line in it. GitHub computes its own
 * line hash on upload; this one lets any consumer follow ONE finding across
 * edits without mistaking two resources in one file for the same alert — and,
 * via an occurrence ordinal (`occurrenceFingerprints`), two hits of one rule
 * inside one resource. `lineageOf` must read the tree the concerns were scanned
 * from — without it the key degrades to per-file. `resolved` is the baseline's
 * resolved ledger; a result it matches is marked `reintroduced`.
 *
 * For a reader that spreads findings over an architecture, every result also
 * says which scanner reported it, under which bare rule and in which category
 * (`arkwarden/scanner`, `arkwarden/rule`, `arkwarden/category`), since the one
 * driver speaks for all of them. A rule's `shortDescription` is the scanner's
 * title for the check, and is left out when the scanner gives none; its tags
 * carry a CWE where the rule has one. The rest is optional:
 *
 * - `addressOf` names the resource each concern sits in (`resourceAddressResolver`
 *   over the same tree), written as a `resource` logical location;
 * - `pathPrefix` is the scan directory's path from the repository root
 *   (`scanPrefix(cwd)`, `infra/`). Concern files are relative to the scan
 *   directory, and a SARIF consumer reads a relative URI from the root, so a scan
 *   below the root must pass it;
 * - `baseline` is the base scan the gate compared with (a baseline file's `keys`
 *   and `index`). Its `baselineState` is all or nothing, since a reader can trust
 *   it only when it is complete: every result gets one (`unchanged` when its
 *   line-independent key is a base key, else `new`), every base key no concern
 *   matches is written as an `absent` result (`kind: "pass"`, `level: "none"`),
 *   and the run carries a `baselineGuid` derived from the base keys, so the same
 *   base gives the same id on every machine. When the index cannot name every
 *   absent key, none of it is written. The keys say only that a rule fired in a
 *   file, so `updated` is never written. Leave `baseline` out of a report for a
 *   consumer that does not read `baselineState`, which would take the `absent`
 *   results for open findings.
 *
 * The driver name and every `ruleId` are unchanged by all of this.
 */
export function buildSarifReport(
  concerns: Concern[],
  opts: {
    lineageOf?: (c: Concern) => string;
    resolved?: ReadonlyMap<string, string>;
    addressOf?: (c: Concern) => string | null;
    pathPrefix?: string;
    baseline?: SarifBaseline;
  } = {},
): EmittedReport {
  const lineageOf = opts.lineageOf ?? lineageResolver();
  const prefix = opts.pathPrefix ? `${opts.pathPrefix.replace(/\/+$/, "")}/` : "";
  const uriOf = (file: string) => `${prefix}${file}`;
  const reintroduced = new Map(
    findReintroduced(concerns, opts.resolved ?? new Map()).map((r) => [r.concern_id, r]),
  );
  // deduped rule metadata, keyed by the namespaced rule_id (the SARIF ruleId).
  const rulesById = new Map<string, EmittedRule>();
  for (const c of concerns) {
    const known = rulesById.get(c.rule_id);
    const title = checkTitle(c);
    if (known) {
      // the first concern of a rule may come from a scanner run that gave no title
      if (!known.shortDescription && title) known.shortDescription = { text: sarifTitle(title) };
      continue;
    }
    const helpUri = ruleDocUrl(c);
    const cwe = ruleCwe(c);
    rulesById.set(c.rule_id, {
      id: c.rule_id,
      ...(helpUri ? { helpUri } : {}),
      ...(title ? { shortDescription: { text: sarifTitle(title) } } : {}),
      ...(cwe ? { properties: { tags: [cwe] } } : {}),
    });
  }
  const fingerprints = occurrenceFingerprints(concerns, lineageOf);
  const compared = opts.baseline ? baselineComparison(concerns, opts.baseline) : null;
  const keys = compared?.keys;
  const results: EmittedResult[] = concerns.map((c, i) => {
    const address = opts.addressOf?.(c) ?? null;
    return {
      ruleId: c.rule_id,
      level: severityToSarifLevel(c.severity),
      message: { text: redactSecrets(c.evidence) },
      ...(keys ? { baselineState: keys.has(concernKeyOf(c)) ? "unchanged" : "new" } : {}),
      properties: {
        "security-severity": securitySeverityScore(c.severity),
        "arkwarden/scanner": c.source,
        "arkwarden/rule": bareRuleOf(c.source, c.rule_id),
        "arkwarden/category": c.category,
        ...reintroducedProperty(reintroduced.get(c.id)),
      },
      partialFingerprints: { [`${TOOL_NAME}/lineage/v1`]: fingerprints[i] as string },
      ...(c.suppression
        ? {
            suppressions: [
              {
                kind:
                  c.suppression.source === "inline" ? ("inSource" as const) : ("external" as const),
                justification: redactSecrets(c.suppression.reason),
              },
            ],
          }
        : {}),
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: uriOf(c.location.file) },
            ...(c.location.line ? { region: { startLine: c.location.line } } : {}),
          },
          ...(address
            ? {
                logicalLocations: [
                  { kind: "resource", name: address, fullyQualifiedName: address },
                ],
              }
            : {}),
        },
      ],
    };
  });
  for (const [key, entry] of compared?.absent ?? []) {
    if (!rulesById.has(entry.rule_id)) rulesById.set(entry.rule_id, { id: entry.rule_id });
    results.push({
      ruleId: entry.rule_id,
      kind: "pass",
      level: "none",
      baselineState: "absent",
      message: { text: `${entry.rule_id} is no longer reported in ${entry.file}.` },
      partialFingerprints: { [`${TOOL_NAME}/baseline/v1`]: key },
      locations: [{ physicalLocation: { artifactLocation: { uri: uriOf(entry.file) } } }],
    });
  }
  // code-unit order: a collator follows the machine's locale, and the report must not
  const rules = [...rulesById.values()].sort((a, b) => {
    const x = a.id ?? "";
    const y = b.id ?? "";
    return x < y ? -1 : x > y ? 1 : 0;
  });
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: { driver: { name: TOOL_NAME, rules } },
        ...(compared ? { baselineGuid: compared.guid } : {}),
        results,
      },
    ],
  };
}

/** A check title as a rule's `shortDescription`: one line, bounded, redacted. */
function sarifTitle(title: string): string {
  // redacted like the evidence (LLM02): it reaches the same durable artefact,
  // and the code does not vouch for every scanner's rule text.
  return redactSecrets(title.replace(/\s+/g, " ")).slice(0, 200);
}

/**
 * The comparison with a base scan, or null when it cannot be complete: the base
 * keys, the entries no concern matches (in key order: the `absent` results), and
 * the run's `baselineGuid`. Null when the index cannot name an absent key, since
 * an absent result with no rule or file is no use and a fix left out would make
 * the states incomplete.
 */
function baselineComparison(
  concerns: Concern[],
  baseline: SarifBaseline,
): { keys: ReadonlySet<string>; absent: [string, BaselineEntry][]; guid: string } | null {
  const keys = new Set(baseline.keys);
  const present = new Set(concerns.map((c) => concernKeyOf(c)));
  const absent: [string, BaselineEntry][] = [];
  for (const key of [...keys].sort()) {
    if (present.has(key)) continue;
    const entry = baseline.index?.[key];
    if (!entry) return null;
    absent.push([key, entry]);
  }
  return { keys, absent, guid: baselineGuid(keys) };
}

/** A GUID for a base scan, derived from its sorted keys (a name-based, version 5
 *  layout over SHA-256), never random: the same base always gives the same id. */
function baselineGuid(keys: ReadonlySet<string>): string {
  const hex = createHash("sha256")
    .update(`${TOOL_NAME}/baseline/v1\n${[...keys].sort().join("\n")}`)
    .digest("hex");
  const variant = ((Number.parseInt(hex.charAt(16), 16) & 0x3) | 0x8).toString(16);
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    `5${hex.slice(13, 16)}`,
    `${variant}${hex.slice(17, 20)}`,
    hex.slice(20, 32),
  ].join("-");
}
