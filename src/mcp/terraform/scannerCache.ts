// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Per-process cache for the READ-ONLY scan paths (the deferred 3.5 "tool-result
 * caching", scoped safely).
 *
 * The cache key is a CONTENT hash of the WHOLE tree plus the active toolchain,
 * which makes it self-invalidating: any file edit — a remediation fix above all —
 * changes the hash, so a stale result can never be returned for a changed tree.
 * (A pull request's review scans its base and head through this cache in one
 * process, so a key that left out a file a scanner reads would show the two as
 * the same scan.)
 *
 * WHAT IS WIRED IN, AND WHY THAT SET. `terraform_scan`, and `runAssessmentPipeline`
 * — which means terraform_assess, terraform_emit_sarif, terraform_emit_evidence,
 * terraform_emit_oscal and terraform_emit_vex, plus the assess CLI. The Assess mode
 * prompt drives assess → emit_sarif → optionally the evidence bundle in one run, so
 * before this the full scanner suite (fmt, validate+init, tflint, trivy, checkov,
 * native) executed 3–5 times over a tree that had not changed between them.
 *
 * WHAT IS DELIBERATELY NOT. The ✗→✓ verifier (`terraform_verify_remediation`)
 * ALWAYS re-scans fresh by calling `runScanners` directly, never through here — so
 * a cache can never make the verifier read a fixed tree as still-broken or
 * vice-versa. That is the one caller whose whole purpose is to observe a CHANGE,
 * and it is the reason this file exists as a separate seam rather than caching
 * inside `runScanners` itself. Adding a caller here means asserting it only ever
 * reports on a tree it did not modify.
 *
 * The returned array is SHARED with every later hit, so callers must treat it as
 * immutable. Today's post-processing does: `dedupe`, `attachSourceSnippets` and
 * `applySuppressions` all build new arrays and spread new Concern objects rather
 * than writing through to the originals.
 */
import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  type Dirent,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  readSync,
  type Stats,
  statSync,
} from "node:fs";
import { dirname, join, resolve, sep } from "node:path";
import { MAX_TF_FILE_BYTES } from "#src/mcp/modules";
import { planDigest } from "#src/mcp/terraform/plan";
import { type RunScannersOptions, runScanners } from "#src/mcp/terraform/scanners";
import { findCommittedStateFiles } from "#src/mcp/terraform/stateFiles";
import type { ScannerOutcome } from "#src/mcp/terraform/types";
import { TreeSnapshot } from "#src/mcp/treeSnapshot";

/**
 * How many tree states are retained.
 *
 * The key is a content hash, so a remediation run — which edits the tree, then
 * re-scans, over and over — produces a NEW key every time and never revisits an
 * old one. An unbounded map would therefore accumulate one full `ScannerOutcome[]`
 * per edit for the lifetime of the process, all of it unreachable: retained
 * garbage that grows with the length of the run and the size of the estate.
 *
 * A small bound keeps the property the cache exists for (repeated scans of an
 * UNCHANGED tree are instant, and a scan under a different toolchain signature
 * does not evict the one under the current signature) while making the ceiling
 * a constant instead of a function of how long the agent works.
 */
const MAX_ENTRIES = 8;

// insertion-ordered; the oldest key is the first one `keys()` yields, which is
// what makes the eviction below least-recently-USED rather than merely oldest —
// a hit re-inserts, moving that key to the end.
//
// The values are PROMISES, so two callers that ask for the same key at once (the
// assess pipeline and a scan, or two parallel tool calls) share one run instead
// of both running the whole suite.
const cache = new Map<string, Promise<ScannerOutcome[]>>();

/**
 * The scratch buffer every file is hashed through.
 *
 * One buffer for the whole walk, reused file after file. Hashing is a STREAMING
 * operation — `update` consumes each chunk and keeps only its own state — so
 * materialising a whole file to feed it was never necessary, and on the tree
 * this walks it is the difference between a constant 64 KiB and a fresh Buffer
 * per file sized to whatever that file happens to be. That mattered here more
 * than most places: this hash is the KEY, so it runs on every `terraform_scan`
 * including the ones that go on to hit the cache and do no other work at all.
 */
const HASH_CHUNK = Buffer.allocUnsafe(64 * 1024);

/** The Terraform files the scan's snapshot holds, so the readers that follow the key do not read
 *  them again. Every other file is hashed by streaming it. */
const SNAPSHOT_SUFFIXES = [".tf", ".tf.json", ".tofu", ".tfvars", ".tfvars.json"] as const;

/** Directories no scanner reads that a scan itself writes to or that hold other tools' trees:
 *  version control, `terraform init`'s output, the module cache and the dependency tree. Keying on
 *  them would make every scan miss the entry the one before it stored. The lock file is left out for
 *  the same reason: the scan's own `terraform init` writes one. */
const UNKEYED_DIRS: ReadonlySet<string> = new Set([
  ".git",
  ".terraform",
  ".terragrunt-cache",
  ".external_modules",
  "node_modules",
]);
const UNKEYED_FILES: ReadonlySet<string> = new Set([".terraform.lock.hcl"]);

/** The most a key reads. A tree past either bound is never cached: it is scanned every time, which
 *  is slower and never wrong. */
const MAX_KEYED_FILES = 50_000;
const MAX_KEYED_BYTES = 512 * 1024 * 1024;

/** Where a run's key stands: the digest, and whether a result may be kept under it. */
interface TreeKey {
  key: string;
  cacheable: boolean;
}

/**
 * A relative path a Terraform file names in a string: `"../modules/x"` (a module source, a
 * `file()` argument, a template), or `"${path.module}/../x"`. Matched anywhere in the text, so
 * more is found than a scanner reads, never less. The capture is the path from its first `.`.
 */
const RELATIVE_PATH = /(?:"|\$\{path\.(?:module|root)\}\/)(\.{1,2}(?:\/[^"\n$]*)?)/g;

/**
 * The content of EVERY file the scanners can read, hashed once, mixed with `extra` (the toolchain)
 * and the directory scanned.
 *
 * A scanner reads more than the Terraform files: a policy document through `file()`, a template,
 * a nested `.checkov.yaml` or `.tflint.hcl`, a Terraform file at any depth, a module the
 * configuration calls from a directory beside the one scanned (`source = "../modules/x"`). A key
 * over a chosen set of those served a pull request whose only change was a file outside it the scan
 * of the tree before it, so a review's base and head, which share this cache, read as identical. So
 * the key is the whole tree: every regular file, its path and bytes, with no depth or count bound,
 * and the same for each directory outside it that a Terraform file names by a relative path
 * (followed from there too). It names the directory scanned as well, so two directories never share
 * an entry, whatever they hold. Hashing CONTENT (not mtime) means an edit that rewrites a file in
 * place still busts it.
 *
 * A tree the key cannot vouch for is not cacheable: one past the size bounds, a file it cannot read,
 * or a symlink to a directory (what lies behind it is not in the digest). Its key is unique, so no
 * other scan is ever served it and it is never kept.
 */
function hashTree(cwd: string, extra: string, snap: TreeSnapshot): TreeKey {
  const h = createHash("sha256");
  const root = resolve(cwd);
  let cacheable = true;
  let count = 0;
  let total = 0;
  /** the directories hashed so far, absolute: a path inside one needs no second look */
  const covered: string[] = [];
  const queue: { dir: string; label: string }[] = [{ dir: root, label: "" }];
  const isCovered = (path: string): boolean =>
    covered.some((dir) => path === dir || path.startsWith(dir + sep));

  /** every file under `dir`, relative and sorted; marks the tree uncacheable when it cannot list one */
  const filesUnder = (dir: string): string[] => {
    const out: string[] = [];
    const visit = (at: string, rel: string): void => {
      let entries: Dirent[];
      try {
        entries = readdirSync(at, { withFileTypes: true });
      } catch {
        cacheable = false;
        return;
      }
      for (const e of entries) {
        if (!cacheable || count > MAX_KEYED_FILES) return;
        const path = rel ? `${rel}/${e.name}` : e.name;
        if (e.isDirectory()) {
          if (!UNKEYED_DIRS.has(e.name)) visit(join(at, e.name), path);
        } else if ((e.isFile() || e.isSymbolicLink()) && !UNKEYED_FILES.has(e.name)) {
          count++;
          out.push(path);
        }
      }
    };
    visit(dir, "");
    return out.sort();
  };

  /** hash one file's bytes; the file's bytes when it is a Terraform file the snapshot should hold */
  const hashFile = (abs: string, held: boolean): Buffer | null => {
    if (lstatSync(abs).isSymbolicLink()) {
      // the link's own text, and what it reaches: a file's bytes (below). A directory behind it is
      // not walked, and may be one the key leaves out (init's output, version control) or one
      // outside the tree: the content behind it is not in the digest, so no key stands for the tree
      h.update(readlinkSync(abs));
      h.update("\0");
      let target: Stats;
      try {
        target = statSync(abs);
      } catch {
        return null; // dangling: nothing is read through it
      }
      if (target.isDirectory()) {
        cacheable = false;
        return null;
      }
      if (!target.isFile()) return null;
    }
    total += statSync(abs).size;
    if (total > MAX_KEYED_BYTES) {
      cacheable = false;
      return null;
    }
    // A file the snapshot holds is hashed from it, so the layout, roots and native pack that read
    // it next do not read it again. Any other file is streamed: the digest is its bytes either way.
    const bytes = held ? snap.bytes(abs, MAX_TF_FILE_BYTES) : null;
    if (bytes) {
      h.update(bytes);
    } else {
      const fd = openSync(abs, "r");
      try {
        let n: number;
        // biome-ignore lint/suspicious/noAssignInExpressions: idiomatic read-until-EOF
        while ((n = readSync(fd, HASH_CHUNK, 0, HASH_CHUNK.length, null)) > 0) {
          h.update(n === HASH_CHUNK.length ? HASH_CHUNK : HASH_CHUNK.subarray(0, n));
        }
      } finally {
        closeSync(fd);
      }
    }
    h.update("\0");
    return bytes;
  };

  /** the paths outside every hashed directory that a Terraform file's text names */
  const outsideRefs = (text: string, fileDir: string): string[] => {
    const found = new Set<string>();
    for (const m of text.matchAll(RELATIVE_PATH)) {
      const named = m[1] as string;
      // `path.root` is the scanned directory, not the file's: both are looked at
      for (const path of [resolve(fileDir, named), resolve(root, named)]) {
        if (!isCovered(path)) found.add(path);
      }
    }
    return [...found].sort();
  };

  h.update(`dir\0${root}\0`);
  for (let next = queue.shift(); next && cacheable; next = queue.shift()) {
    covered.push(next.dir);
    const refs = new Set<string>();
    for (const rel of filesUnder(next.dir)) {
      if (!cacheable) break;
      const abs = join(next.dir, rel);
      h.update(`${next.label}${rel}\0`);
      try {
        const snapshot = SNAPSHOT_SUFFIXES.some((suffix) => rel.endsWith(suffix));
        const bytes = hashFile(abs, snapshot);
        if (rel.endsWith(".tf") || rel.endsWith(".tf.json")) {
          const text = (bytes ?? readFileSync(abs)).toString("utf8");
          for (const ref of outsideRefs(text, dirname(abs))) refs.add(ref);
        }
      } catch {
        // unreadable: the scanner may read what this walk cannot, so no key stands for the tree
        cacheable = false;
      }
    }
    for (const ref of [...refs].sort()) {
      if (!cacheable) break;
      if (isCovered(ref)) continue; // an earlier reference's directory holds it
      let target: Stats;
      try {
        target = statSync(ref);
      } catch {
        h.update(`missing\0${ref}\0`); // a path that appears later is a change too
        continue;
      }
      if (target.isDirectory()) {
        queue.push({ dir: ref, label: `${ref}/` });
        covered.push(ref);
        continue;
      }
      h.update(`file\0${ref}\0`);
      try {
        hashFile(ref, false);
      } catch {
        cacheable = false;
      }
    }
  }
  h.update(extra);
  if (!cacheable) h.update(`uncacheable\0${randomUUID()}`);
  return { key: h.digest("hex"), cacheable };
}

/** The cache key of the tree at `cwd` under the toolchain signature `extra`: see {@link hashTree}. */
export function treeHash(
  cwd: string,
  extra: string,
  snap: TreeSnapshot = new TreeSnapshot(),
): string {
  return hashTree(cwd, extra, snap).key;
}

/** Stable signature of the run's toolchain — the selected tools (the `enabled`
 *  method is dropped by JSON, leaving the gated/disabled config) plus whether a
 *  module-fetch credential is present (it can change private-module resolution).
 *
 *  The installed scanner VERSIONS are not in it, on purpose: the cache lives for one
 *  process and the integrity probe reads each version once per process, so a version
 *  cannot change under an entry. Keying on the probe would also make the first scan
 *  (no probe yet) miss the entry the second one stores. */
function toolchainSignature(opts: RunScannersOptions): string {
  return JSON.stringify({
    selection: opts.selection ?? null,
    fetch: opts.terraformEnv ? Object.keys(opts.terraformEnv).sort() : null,
    // external-module resolution changes WHICH code checkov scans, so a scan
    // with it on must never be served a cached scan that had it off (else the
    // b.4 internal findings would silently vanish — the laundering this guards).
    externalModules: opts.downloadExternalModules ?? false,
    // checkov's framework list changes WHICH files checkov even looks at — a
    // multi-language scan served a Terraform-only cache entry would silently
    // drop every non-Terraform finding (same laundering class as above).
    checkovFrameworks: opts.checkovFrameworks ? [...opts.checkovFrameworks].sort() : null,
    // the native repeated-literal rule keys its findings on this threshold, so
    // two scans differing only here produce different finding sets.
    repeatedLiteralThreshold: opts.repeatedLiteralThreshold ?? null,
    // and the opt-in identifier-style rule produces findings only when it is on
    identifierStyle: opts.identifierStyle ?? "off",
    // and the cloud-name rules on the `naming:` block
    naming: opts.naming ?? null,
    // and, for a name a variable builds, on the plan that supplies it: a scan of
    // one plan must never be served for another, or for none
    plan: opts.plan ? planDigest(opts.plan) : null,
    // a scoped scan holds only some directories' findings, and the variable
    // files decide which values trivy and checkov evaluate
    scope: opts.scope ?? null,
    varFiles: opts.varFiles ?? null,
    // egress policy changes both the subprocess env AND the outcome's
    // `egress_isolation` marker — a denied scan must not serve an open-scan
    // cache entry (or vice versa), else the run summary lies about isolation.
    network: opts.toolsNetwork
      ? {
          base: opts.toolsNetwork.base,
          perTool: [...opts.toolsNetwork.perTool.entries()].sort(),
          allow: [...opts.toolsNetwork.extraAllowedHosts].sort(),
        }
      : null,
  });
}

/**
 * `runScanners` with a per-process, tree-content-keyed cache — ONLY for the
 * read-only scan path. Identical signature to `runScanners`. Never call this from
 * the verifier; call `runScanners` there so it always re-scans fresh.
 */
export async function runScannersCached(
  cwd: string,
  opts: RunScannersOptions = {},
): Promise<ScannerOutcome[]> {
  // The committed-state-file rule reads the git index, not the `.tf` tree, so
  // the tracked state files join the key: staging or untracking one must not be
  // served the scan from before (a stale "clean" would reach signed evidence).
  const stateFiles = JSON.stringify(findCommittedStateFiles(cwd));
  // one read of the tree for the key and, on a miss, for the scan it keys
  const snap = new TreeSnapshot();
  const { key, cacheable } = hashTree(cwd, `${toolchainSignature(opts)}\0${stateFiles}`, snap);
  // a tree no key can vouch for is scanned fresh and its result kept for no one
  if (!cacheable) return runScanners(cwd, opts, snap);
  const hit = cache.get(key);
  if (hit) {
    // re-insert so a key still in use is not the one evicted next.
    cache.delete(key);
    cache.set(key, hit);
    return hit;
  }
  const pending = runScanners(cwd, opts, snap);
  cache.set(key, pending);
  if (cache.size > MAX_ENTRIES) {
    const oldest = cache.keys().next();
    if (!oldest.done) cache.delete(oldest.value);
  }
  let out: ScannerOutcome[];
  try {
    out = await pending;
  } catch (error) {
    if (cache.get(key) === pending) cache.delete(key);
    throw error;
  }
  // A scanner that FAILED to run (a Trivy timeout, an unreadable report, a
  // failed init) says nothing about the tree, so its outcome is not kept: the
  // next call tries again instead of replaying the failure for as long as the
  // tree stays unchanged. A scanner that is simply absent or switched off is
  // stable, and is kept like any other result.
  if (out.some(failedToRun) && cache.get(key) === pending) cache.delete(key);
  return out;
}

const FAILED_RUN =
  /exited \d+|without a report|could not parse|timed out|timeout|did not run|failed|killed|discarded/i;

/** whether an outcome is a scanner that tried and did not get a result. */
function failedToRun(outcome: ScannerOutcome): boolean {
  return !outcome.ran && FAILED_RUN.test(outcome.skipped_reason ?? "");
}

/** Drop the cache (test isolation / explicit invalidation). */
export function clearScannerCache(): void {
  cache.clear();
}
