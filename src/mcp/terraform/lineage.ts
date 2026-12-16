// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Finding lineage: an identity per rule, file and enclosing resource that
 * survives line shifts, and the check that names a finding the team already
 * resolved when it returns.
 *
 * Two identities already exist and neither is this one. The content `id` keys on
 * the line, so any edit above a finding re-mints it. `concernKeyOf` drops the
 * line but keys on the FILE, so two buckets in one file that both lack
 * encryption collapse into one — wrong for anything that must tell the two
 * buckets apart: a code-scanning alert, a returning finding, and the baseline,
 * which would otherwise accept a new bucket's finding because the file's old one
 * was accepted.
 *
 * The lineage key adds the enclosing resource address (`aws_s3_bucket.logs`),
 * read from the source the same way resource-scoped waivers are matched. It is
 * stable across line shifts and distinct per resource. A finding in a `module`,
 * `provider`, `variable`, `output`, `locals` or `terraform` block is named by
 * that block (`module.net`), as the scan delta names it. A line outside any such
 * block (a stray comment) has no address, and its key degrades to the per-file
 * identity rather than guessing one.
 *
 * It is not quite per INSTANCE: two hits of one rule inside one resource (two
 * `ingress` blocks) share a key. Nothing in the source names them apart stably —
 * a nested-block path shifts when a sibling block is added, a line on any edit —
 * so the SARIF builder, where they must not collapse into one alert, tells them
 * apart with an occurrence ordinal instead.
 *
 * The reintroduction check follows the rule the dedupe ladder in Google's Mantis
 * toolkit uses for resolved findings (Apache-2.0): a finding that matches one
 * previously resolved is KEPT and flagged, never folded into the old record,
 * because "this came back" is the most useful thing a reader can be told about
 * it. It is informational: the finding still gates exactly as any new finding.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parseBlocks } from "#src/mcp/terraform/hcl";
import { resourceAddressAt } from "#src/mcp/terraform/suppressions";
import { bareRuleOf, type Concern } from "#src/mcp/terraform/types";
import { compareText } from "#src/utils/compareText";

/** reads a repo-relative file; null when absent or unreadable. */
export type ReadRepoFile = (relPath: string) => string | null;

/** A reader over `cwd` that never throws. */
export function repoFileReader(cwd: string): ReadRepoFile {
  return (rel) => {
    try {
      return readFileSync(join(cwd, rel), "utf-8");
    } catch {
      return null;
    }
  };
}

type LineageInput = Pick<Concern, "source" | "rule_id" | "location">;

/** The lineage key for a concern whose enclosing resource is `address`. */
export function lineageKeyOf(c: LineageInput, address: string | null): string {
  return createHash("sha1")
    .update(`${c.source}|${bareRuleOf(c.source, c.rule_id)}|${c.location.file}|${address ?? ""}`)
    .digest("hex")
    .slice(0, 16);
}

/** Named blocks a finding outside a resource is keyed on. */
const NAMED_BLOCKS = ["terraform", "provider", "variable", "output", "module", "locals"];

/** The enclosing named block at `line`: `module.net`, `provider.aws`, `variable.region`, `terraform`. */
export function namedBlockAt(content: string, line: number | null): string | null {
  if (line === null) return null;
  for (const block of parseBlocks(content, NAMED_BLOCKS)) {
    if (line < block.line || line > block.endLine) continue;
    return block.labels[0] ? `${block.keyword}.${block.labels[0]}` : block.keyword;
  }
  return null;
}

/**
 * The address of the resource or data block enclosing each concern's line
 * (`aws_s3_bucket.logs`), reading each file at most once. Null without a reader,
 * for a file the reader cannot read, and for a line outside any such block.
 */
export function resourceAddressResolver(
  read?: ReadRepoFile,
): (c: Pick<Concern, "location">) => string | null {
  const files = new Map<string, string | null>();
  return (c) => {
    if (!read) return null;
    let content = files.get(c.location.file);
    if (content === undefined) {
      content = read(c.location.file);
      files.set(c.location.file, content);
    }
    return content === null ? null : resourceAddressAt(content, c.location.line);
  };
}

/**
 * A lineage-key function that reads each file at most once. Without a reader
 * every key degrades to the per-file identity — still line-independent, just
 * coarser — so a caller with no filesystem gets a stable answer, not an error.
 */
export function lineageResolver(read?: ReadRepoFile): (c: LineageInput) => string {
  const files = new Map<string, string | null>();
  return (c) => {
    if (!read) return lineageKeyOf(c, null);
    let content = files.get(c.location.file);
    if (content === undefined) {
      content = read(c.location.file);
      files.set(c.location.file, content);
    }
    if (content === null) return lineageKeyOf(c, null);
    // a finding in a module call, a provider or a variable is named by that block (`module.net`),
    // so another block inserted above it does not change which of them holds the bare key
    const address =
      resourceAddressAt(content, c.location.line) ?? namedBlockAt(content, c.location.line);
    return lineageKeyOf(c, address);
  };
}

/**
 * Each concern's lineage key, made unique among `concerns`. The key names rule, file and enclosing
 * resource, so two hits of one rule inside one resource (two `ingress` blocks) share it — and a
 * SARIF reader takes equal fingerprints for ONE alert, a baseline for ONE accepted finding. A repeat
 * therefore gets an occurrence suffix in line order, `key:2`, `key:3`, as GitHub's own
 * `primaryLocationLineHash` does. The first occurrence keeps the bare key, so an existing alert
 * keeps its identity; an ordinal moves only when a hit is added or removed ahead of another in the
 * same resource, never on a plain line shift. One more hit of an accepted rule in an accepted
 * resource is a new key, so a baseline accepts a COUNT of findings there, not the resource's rule.
 */
export function occurrenceKeys(concerns: Concern[], lineageOf: (c: Concern) => string): string[] {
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

/** A finding the resolved ledger says the team already fixed. */
export interface ReintroducedFinding {
  concern_id: string;
  rule_id: string;
  location: Concern["location"];
  /** when the ledger first recorded it resolved */
  resolved_at: string;
}

/**
 * The concerns whose line-independent key the ledger records as resolved.
 *
 * Keyed on `keys` (one per concern, the occurrence keys of `occurrenceKeys`), the same identity
 * the baseline the ledger lives in gates on — so "resolved" and "accepted" can never disagree
 * about what counts as the same finding. Without `keys` it is the per-file lineage key.
 */
export function findReintroduced(
  concerns: Concern[],
  resolved: ReadonlyMap<string, string>,
  keys: readonly string[] = occurrenceKeys(concerns, (c) => lineageKeyOf(c, null)),
): ReintroducedFinding[] {
  if (resolved.size === 0) return [];
  const out: ReintroducedFinding[] = [];
  for (const [i, c] of concerns.entries()) {
    const resolvedAt = resolved.get(keys[i] as string);
    if (resolvedAt === undefined) continue;
    out.push({
      concern_id: c.id,
      rule_id: c.rule_id,
      location: c.location,
      resolved_at: resolvedAt,
    });
  }
  return out;
}
