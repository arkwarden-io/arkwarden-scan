// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The secrets a pull request adds, found by betterleaks — opt-in, by naming
 * `betterleaks` in `tools_enabled`.
 *
 * WHAT IS SCANNED. Only the lines the PR's commits add (`git` mode over
 * `<merge base>..HEAD`), so every hit is introduced by the PR by construction.
 * A secret added and then deleted in a later commit is still reported: it
 * stays in the branch history, readable by anyone who can read the repository.
 *
 * NOTHING LEAVES THE RUNNER. betterleaks v2 can check a found credential
 * against its provider; that sends the secret over the network, so it is
 * switched off explicitly (flags and environment both), and the report is
 * written redacted, so the secret is never in a file, a log or a comment.
 *
 * 2.0.3 OR LATER. v2 changed the command line and the report format, and its
 * final releases replaced the pre-releases' `--log-opts` with `--revision`. An
 * older binary is reported as not run rather than parsed wrongly.
 *
 * NO ALLOW COMMENTS. A `betterleaks:allow` or `gitleaks:allow` comment on the
 * line is written by the change under review, so both are switched off.
 */
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { relativeToPrefix, scanPrefix, toPosixRepoPath } from "#src/mcp/terraform/gitScope";
import { isSecretReference } from "#src/mcp/terraform/hardcodedSecrets";
import { run, runAsync } from "#src/mcp/terraform/subprocess";
import { buildConcern, type Concern } from "#src/mcp/terraform/types";

export interface SecretScan {
  ran: boolean;
  /** why it did not run */
  reason?: string;
  concerns: Concern[];
}

interface BetterleaksFinding {
  rule_id?: string;
  description?: string;
  confidence?: string;
  location?: { path?: string; start_line?: number; end_line?: number };
  attributes?: Record<string, string>;
}

/** One line of a file as commit `sha` has it, or null when it cannot be read. */
type LineAt = (sha: string, path: string, line: number) => string | null;

/** `name = "…"` or `"name": '…',` and nothing else, not even a comment */
const ONE_ASSIGNMENT =
  /^\s*(?:"[\w.-]+"|'[\w.-]+'|[\w.-]+)\s*[=:]\s*(?:"([^"\\]*)"|'([^'\\]*)')\s*,?\s*$/;

/** Whether commit `sha` itself adds any of lines `from`..`to` of `path`. */
type AddedBy = (sha: string, path: string, from: number, to: number) => boolean;

/** a `rev-list --parents` line naming a commit and two or more parents. */
const MERGE_COMMIT = /^[0-9a-f]{40,64}(?: [0-9a-f]{40,64}){2,}$/;

/**
 * The lines of a combined diff (`git diff-tree --cc -U0`) that are in none of the merge's parents,
 * as line numbers of the merged file.
 */
function linesNoParentHas(diff: string): Set<number> {
  const lines = new Set<number>();
  let parents = 0;
  let at = 0;
  for (const line of diff.split("\n")) {
    const hunk = /^(@@@+) .*\+(\d+)(?:,\d+)? @@@/.exec(line);
    if (hunk) {
      parents = (hunk[1] as string).length - 1;
      at = Number(hunk[2]);
      continue;
    }
    if (parents === 0) continue;
    const marks = line.slice(0, parents);
    if (marks.includes("-") || marks.startsWith("\\")) continue;
    if (marks === "+".repeat(parents)) lines.add(at);
    at++;
  }
  return lines;
}

/**
 * A merge commit's patches hold everything each side brings in, so a match in one counts only on a
 * line the merge itself writes: what the base branch already had is not this pull request's. Any
 * other commit adds what it is reported for. A commit git cannot read keeps the match.
 */
function addedByCommit(top: string): AddedBy {
  const cache = new Map<string, Set<number> | null>();
  return (sha, path, from, to) => {
    const key = `${sha}:${path}`;
    let added = cache.get(key);
    if (added === undefined) {
      const parents = run("git", ["rev-list", "--parents", "-n", "1", sha], top);
      added = null;
      if (parents.status === 0 && MERGE_COMMIT.test(parents.stdout.trim())) {
        const diff = run(
          "git",
          // `--text`: an attribute the change writes must not turn the diff off
          [
            "--literal-pathspecs",
            "diff-tree",
            "--cc",
            "-p",
            "-U0",
            "--no-commit-id",
            "--text",
            "--no-textconv",
            sha,
            "--",
            path,
          ],
          top,
        );
        if (diff.status === 0) added = linesNoParentHas(diff.stdout);
      }
      cache.set(key, added);
    }
    if (added === null) return true;
    for (let line = from; line <= to; line++) if (added.has(line)) return true;
    return false;
  };
}

/**
 * Whether a matched line only NAMES a secret store: it is one assignment whose
 * quoted value is an ARN, a GCP Secret Manager name, a Key Vault secret URI or
 * an SSM parameter path. betterleaks' generic rules match the shape of
 * `DB_PASSWORD = "arn:aws:secretsmanager:…"`, which is the remedy, not a leak.
 *
 * The report is redacted and does not say where on the line the match is, so
 * a line with anything else on it (a second value, an unquoted word, a
 * comment) is kept: the match may be that other thing, in any file type.
 */
function onlyNamesASecretStore(text: string): boolean {
  const m = ONE_ASSIGNMENT.exec(text.replace(/\r$/, ""));
  const value = m?.[1] ?? m?.[2];
  return value !== undefined && isSecretReference(value);
}

/**
 * Parse a betterleaks v2 JSON report into concerns, paths made relative to the
 * scan directory (`prefix` is its path in the repository), and whether the
 * scan completed: an incomplete one keeps the findings it made before it
 * stopped. Throws on a report that is not v2's.
 *
 * The report is redacted, so `lineAt` reads a match's line as the commit that
 * added it has it — not as HEAD has it, where the line may since say something
 * else — and a match that only names a secret store is dropped. A match whose
 * line cannot be read is kept.
 */
export function parseBetterleaksReport(
  json: string,
  prefix = "",
  lineAt?: LineAt,
  addedBy?: AddedBy,
): { concerns: Concern[]; complete: boolean } {
  const doc = JSON.parse(json) as unknown;
  if (Array.isArray(doc) || !doc || typeof doc !== "object" || !("findings" in doc)) {
    throw new Error("not a betterleaks v2 report — betterleaks v2 is required");
  }
  const { findings = [], scan } = doc as {
    findings?: BetterleaksFinding[];
    scan?: { state?: string };
  };
  const concerns: Concern[] = [];
  for (const f of findings) {
    const path = toPosixRepoPath(f.location?.path ?? "");
    const file = relativeToPrefix(path, prefix);
    if (file === null) continue;
    const rule = f.rule_id ?? "secret";
    const sha = f.attributes?.["git.sha"];
    const at = f.location?.start_line;
    if (sha && at && addedBy && !addedBy(sha, path, at, f.location?.end_line ?? at)) continue;
    const text = sha && at && lineAt ? lineAt(sha, path, at) : null;
    if (text !== null && onlyNamesASecretStore(text)) continue;
    const commit = sha?.slice(0, 7);
    concerns.push(
      buildConcern({
        source: "betterleaks",
        rule,
        file,
        line: f.location?.start_line ?? null,
        // a secret in the repository is exposed to everyone who can read it; a
        // match betterleaks itself rates low-confidence is reported, not gated
        severity: f.confidence === "low" ? "medium" : "critical",
        category: "security",
        evidence:
          `${f.description ?? rule}: a secret is added` +
          `${commit ? ` in commit ${commit}` : ""} (value redacted)`,
        title: f.description,
        remediation_hint:
          "Remove the secret from the change and from the branch history, and rotate it — " +
          "it is readable by everyone who can read the repository. Read it at run time from a " +
          "secret store or a sensitive variable instead.",
      }),
    );
  }
  return { concerns, complete: scan?.state === "complete" };
}

/** Scan the lines the commits after `mergeBase` add, from the scan directory `cwd`. */
export async function scanAddedSecrets(
  cwd: string,
  mergeBase: string,
  tmp: string,
): Promise<SecretScan> {
  const top = run("git", ["rev-parse", "--show-toplevel"], cwd).stdout.trim();
  const prefix = scanPrefix(cwd);
  if (!top) return { ran: false, reason: "not a git checkout", concerns: [] };
  const report = join(tmp, `betterleaks-${process.pid}.json`);
  try {
    const r = await runAsync(
      "betterleaks",
      [
        "git",
        top,
        `--revision=${mergeBase}..HEAD`,
        // a worktree or a clone made with --shared keeps its objects outside the
        // checkout, and betterleaks reads no commit of it without this
        "--allow-external-objects",
        // what a merge commit itself writes is added too; `addedByCommit` drops the rest
        "--include=merges",
        "--validate=false",
        "--analyze=false",
        "--redact",
        // an allow comment the pull request writes beside its own secret hides nothing
        "--no-allow-signatures",
        "--silent",
        "--exit-code=0",
        "-o",
        report,
      ],
      top,
      { BETTERLEAKS_VALIDATE: "false", BETTERLEAKS_ANALYZE: "false" },
    );
    if (r.missing) return { ran: false, reason: "betterleaks not installed", concerns: [] };
    // an incomplete scan exits 1 even with --exit-code=0, and still writes the
    // findings it made: keep those, and say the scan did not finish
    const why = (r.stderr || r.stdout).trim().split("\n").pop() ?? "";
    let parsed: ReturnType<typeof parseBetterleaksReport>;
    // one `git show` per blob, however many matches it holds
    const blobs = new Map<string, string[] | null>();
    const linesOf = (sha: string, path: string): string[] | null => {
      const key = `${sha}:${path}`;
      if (!blobs.has(key)) {
        const r = run("git", ["show", key], top);
        blobs.set(key, r.status === 0 ? r.stdout.split(/\r?\n/) : null);
      }
      return blobs.get(key) ?? null;
    };
    try {
      parsed = parseBetterleaksReport(
        readFileSync(report, "utf-8"),
        prefix,
        (sha, path, line) => linesOf(sha, path)?.[line - 1] ?? null,
        addedByCommit(top),
      );
      // one line matched once per parent of a merge is one finding
      parsed.concerns = [...new Map(parsed.concerns.map((c) => [c.id, c])).values()];
    } catch (error) {
      const reason = /unknown flag/.test(why)
        ? `betterleaks 2.0.3 or later is required (${why})`
        : r.status !== 0
          ? `betterleaks exited ${r.status}: ${why}`
          : `${error}`;
      return { ran: false, reason, concerns: [] };
    }
    if (!parsed.complete || r.status !== 0) {
      return { ran: false, reason: `the scan did not complete: ${why}`, concerns: parsed.concerns };
    }
    return { ran: true, concerns: parsed.concerns };
  } finally {
    rmSync(report, { force: true });
  }
}
