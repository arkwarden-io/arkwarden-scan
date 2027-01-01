// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Which root module each directory and variable file belongs to.
 *
 * Two jobs need it. trivy and checkov evaluate variables, so a value set in a
 * `.tfvars` file — an open CIDR, a public flag — is a finding only when the
 * scan loads that file, and loads it for the root that uses it rather than for
 * every root in the tree. And a pull-request review only needs to scan the
 * roots a change can reach: a root none of whose files, local modules or
 * variable files changed has the same findings on both sides of the PR.
 *
 * Terraform loads `terraform.tfvars` and `*.auto.tfvars` from the root module's
 * own directory by itself. Any other variable file — `prod.tfvars` next to the
 * root, `envs/prod/vars/prod.tfvars`, `config/staging.tfvars` — is passed with
 * `-var-file`, so its root is not written anywhere a scan can read. It is
 * matched by the variables it sets, then by where it lives; a file that could
 * belong to several roots is left out and reported rather than guessed, and
 * `var_files` names its root explicitly.
 */
import { readdirSync, realpathSync } from "node:fs";
import { join, posix, relative, resolve } from "node:path";
import { classifyModuleSource, parseModuleBlocks } from "#src/mcp/modules";
import { jsonObjects, skipNonCode } from "#src/mcp/terraform/hcl";
import { resolveRoots } from "#src/mcp/terraform/paths";
import { TreeSnapshot } from "#src/mcp/treeSnapshot";
import { compareText } from "#src/utils/compareText";

/** The variable files Terraform loads by itself in a root module, in its order. */
const AUTO_TFVARS = /^(?:terraform\.tfvars|.+\.auto\.tfvars)(?:\.json)?$/;

/** A variable file assigned to a root by the `var_files` setting. */
export interface VarFileMapping {
  /** the root module's directory, relative to the scan directory ("" = itself) */
  root: string;
  /** the variable file, relative to the scan directory */
  file: string;
}

export interface RootLayout {
  /** the root module's directory, relative to the scan directory ("" = itself) */
  dir: string;
  /**
   * the root's directory and every local module directory it calls, transitively. A module
   * outside the scan directory is there too, as the `../` path from it (`../../modules/sg`),
   * the way a scanner names that module's files.
   */
  closure: string[];
  /** the variable files Terraform loads by itself, in its load order */
  autoVarFiles: string[];
  /** variable files passed with `-var-file`: from `var_files`, or matched to this root */
  varFiles: string[];
  /** the root's configuration and its modules', for finding files it reads by name */
  source: string;
  /** the files that symlinks in its closure stand for, by their path from the scan directory */
  linkTargets: string[];
}

export interface TreeLayout {
  roots: RootLayout[];
  /** every directory that holds Terraform configuration */
  tfDirs: string[];
  /** variable files no root could be matched to, and why */
  unmatched: { file: string; reason: string }[];
  /**
   * local modules that lie outside the scan directory and hold no Terraform configuration
   * there, by their `../` path and the directory that calls them. A change to such a module
   * cannot be attributed to the roots that call it.
   */
  unresolvedModules: { dir: string; from: string }[];
  /** `module` sources that are no local, registry, git or remote literal, so what they call is
   *  unknown, by the directory that calls them */
  unattributableSources: { source: string; from: string }[];
  /** the configuration files of called local modules in directories the walk skips */
  calledFiles: string[];
  /** the configuration files of called local modules outside the scanned directory (`../…`) */
  outsideFiles: string[];
  /** symlinks in called local modules the walk does not read: a module directory reached
   *  through one, or a configuration file that is one */
  linked: string[];
}

const CONFIG_SUFFIXES = [".tf", ".tf.json", ".tofu", ".tofu.json"] as const;

function dirOf(file: string): string {
  const d = posix.dirname(file);
  return d === "." ? "" : d;
}

/** `dir/rel` resolved; null when it climbs out of the scan directory. */
function joinRel(dir: string, rel: string): string | null {
  const joined = posix.normalize(dir ? `${dir}/${rel}` : rel);
  if (joined === "." || joined === "./") return "";
  if (joined === ".." || joined.startsWith("../")) return null;
  return joined.replace(/^\.\//, "").replace(/\/$/, "");
}

/**
 * A local module's directory from the directory that calls it, both relative to the scan
 * directory. Unlike {@link joinRel} it may climb out of it (`../../modules/sg`): a scanner
 * follows the source there, and names the module's files that way.
 */
function moduleDir(dir: string, source: string): string {
  const joined = posix.normalize(dir ? `${dir}/${source}` : source);
  return joined === "." ? "" : joined.replace(/^\.\//, "").replace(/\/$/, "");
}

/** True when a scan-directory-relative path lies outside the scan directory. */
export function isOutsideScanDir(path: string): boolean {
  return path === ".." || path.startsWith("../");
}

function read(snap: TreeSnapshot, cwd: string, rel: string): string {
  // capped: an oversize file reads as empty, the same as an unreadable one
  return snap.text(join(cwd, rel)) ?? "";
}

/** True when `dir` is `ancestor` or lies beneath it. */
export function isWithin(dir: string, ancestor: string): boolean {
  return ancestor === "" || dir === ancestor || dir.startsWith(`${ancestor}/`);
}

/** The keys written in a JSON text, repeated ones included. */
function writtenKeys(json: string): number {
  let keys = 0;
  for (const m of json.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)) if (m[1]) keys++;
  return keys;
}

function keyCount(value: unknown): number {
  let keys = 0;
  const queue = [value];
  for (let v = queue.pop(); v !== undefined; v = queue.pop()) {
    if (!v || typeof v !== "object") continue;
    if (!Array.isArray(v)) keys += Object.keys(v).length;
    for (const inner of Object.values(v)) queue.push(inner);
  }
  return keys;
}

/** Local module sources and declared variable names of one directory's configuration. */
function dirFacts(
  snap: TreeSnapshot,
  cwd: string,
  files: string[],
): { modules: string[]; unattributable: string[]; variables: Set<string> } {
  const modules: string[] = [];
  const unattributable: string[] = [];
  const addSource = (source: string) => {
    const kind = /[$%]\{/.test(source) ? "dynamic" : classifyModuleSource(source);
    if (kind === "local" && /^\.\.?\//.test(source)) modules.push(source);
    // an absolute path is local to the host, not to the tree
    else if (kind === "local" || kind === "unknown" || kind === "dynamic") {
      unattributable.push(source);
    }
  };
  const variables = new Set<string>();
  for (const file of files) {
    const text = read(snap, cwd, file);
    if (file.endsWith(".json")) {
      try {
        const parsed: unknown = JSON.parse(text);
        // Terraform merges a key written twice; JSON.parse keeps the last and hides the first
        if (writtenKeys(text) !== keyCount(parsed)) unattributable.push(`${file} (a repeated key)`);
        for (const doc of jsonObjects(parsed)) {
          for (const name of jsonObjects(doc.variable).flatMap(Object.keys)) variables.add(name);
          for (const call of jsonObjects(doc.module).flatMap((calls) => Object.values(calls))) {
            for (const { source } of jsonObjects(call)) {
              if (typeof source === "string") addSource(source);
              else unattributable.push(`${file} (a module call without a source)`);
            }
          }
        }
      } catch {
        // configuration that does not parse declares nothing we can use
      }
      continue;
    }
    for (const block of parseModuleBlocks(text)) {
      if (block.kind === "dynamic") unattributable.push(block.source);
      else addSource(block.source);
    }
    for (const m of text.matchAll(/(?:^|\n)[^\S\n]*variable\s+"?([A-Za-z0-9_-]+)"?/g)) {
      if (m[1]) variables.add(m[1]);
    }
  }
  return { modules, unattributable, variables };
}

/** The names a variable file assigns at its top level. */
export function varFileKeys(text: string, json: boolean): string[] {
  if (json) {
    try {
      const doc = JSON.parse(text) as unknown;
      return doc && typeof doc === "object" && !Array.isArray(doc) ? Object.keys(doc) : [];
    } catch {
      return [];
    }
  }
  const keys: string[] = [];
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const skip = skipNonCode(text, i);
    if (skip) {
      i = skip.end;
      continue;
    }
    const ch = text[i] as string;
    if ("{[(".includes(ch)) depth++;
    else if ("}])".includes(ch)) depth = Math.max(0, depth - 1);
    else if (depth === 0 && /[A-Za-z_]/.test(ch) && !/[\w-]/.test(text[i - 1] ?? "")) {
      const m = /^([A-Za-z_][\w-]*)[ \t]*=(?!=)/.exec(text.slice(i, i + 200));
      if (m?.[1]) {
        keys.push(m[1]);
        i += m[0].length - 1;
      }
    }
  }
  return keys;
}

const tokens = (path: string): string[] =>
  path
    .replace(/\.auto\.tfvars(?:\.json)?$|\.tfvars(?:\.json)?$/, "")
    .toLowerCase()
    .split(/[-_./]+/)
    .filter(Boolean);

/**
 * The root a `-var-file` file belongs to, or why none could be chosen. A
 * candidate declares at least half of the variables the file sets. Among
 * several, the deepest one the file lives inside wins, then the one whose path
 * shares the most words with the file's (`config/staging.tfvars` and
 * `envs/staging`), then a root at the top of the tree.
 */
function matchRoot(
  file: string,
  keys: string[],
  roots: { dir: string; variables: Set<string> }[],
): { root: string } | { reason: string } {
  if (keys.length === 0) return { reason: "it sets no variables" };
  const candidates = roots.filter((r) => {
    const declared = keys.filter((k) => r.variables.has(k)).length;
    return declared > 0 && declared * 2 >= keys.length;
  });
  if (candidates.length === 0) return { reason: "no root module declares its variables" };
  if (candidates.length === 1) return { root: (candidates[0] as { dir: string }).dir };
  const dir = dirOf(file);
  const inside = candidates
    .filter((r) => r.dir !== "" && isWithin(dir, r.dir))
    .sort((a, b) => b.dir.length - a.dir.length);
  if (inside[0]) return { root: inside[0].dir };
  const words = new Set(tokens(file));
  const scored = candidates
    .map((r) => ({ dir: r.dir, score: tokens(r.dir).filter((t) => words.has(t)).length }))
    .sort((a, b) => b.score - a.score);
  if (scored[0] && scored[0].score > 0 && scored[0].score !== scored[1]?.score) {
    return { root: scored[0].dir };
  }
  const top = candidates.find((r) => r.dir === "");
  if (top) return { root: "" };
  return {
    reason: `it fits several root modules (${candidates.map((r) => r.dir).join(", ")}) — name its root in var_files`,
  };
}

/** Terraform's load order: terraform.tfvars, terraform.tfvars.json, then *.auto.tfvars by name. */
function autoOrder(files: string[]): string[] {
  const first = files.filter((f) => posix.basename(f).startsWith("terraform.tfvars")).sort();
  const rest = files.filter((f) => !posix.basename(f).startsWith("terraform.tfvars"));
  return [...first, ...rest.sort((a, b) => compareText(posix.basename(a), posix.basename(b)))];
}

/**
 * Whether `dir`, relative to `cwd`, is reached through a symlink: below `cwd`, or below the
 * ancestor a `../` path climbs to. A missing directory is not.
 */
function isLinked(cwd: string, dir: string): boolean {
  const up = /^(?:\.\.(?:\/|$))*/.exec(dir)?.[0] ?? "";
  try {
    return (
      realpathSync(join(cwd, dir)) !== resolve(realpathSync(join(cwd, up)), dir.slice(up.length))
    );
  } catch {
    return false;
  }
}

/** The configuration files directly in `dir` that are symlinks, by name. */
function linkedFiles(dir: string): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((e) => e.isSymbolicLink() && CONFIG_SUFFIXES.some((s) => e.name.endsWith(s)))
      .map((e) => e.name)
      .sort();
  } catch {
    return [];
  }
}

/**
 * The files that the configuration and variable-file symlinks directly in `dir` lead to, as
 * paths from `cwd`. Names only, to match against changed files: nothing is read through a link.
 */
function linkTargets(cwd: string, dir: string): string[] {
  try {
    const base = realpathSync(cwd);
    return readdirSync(join(cwd, dir), { withFileTypes: true })
      .filter(
        (e) =>
          e.isSymbolicLink() &&
          [...CONFIG_SUFFIXES, ".tfvars", ".tfvars.json"].some((s) => e.name.endsWith(s)),
      )
      .flatMap((e) => {
        try {
          const target = realpathSync(join(cwd, dir, e.name));
          return [relative(base, target).replace(/\\/g, "/")];
        } catch {
          return []; // dangling: the base side's layout still has it
        }
      });
  } catch {
    return [];
  }
}

/** The tree's root modules, what each reaches, and the variable files each loads. */
export function treeLayout(
  cwd: string,
  explicit: readonly VarFileMapping[] = [],
  snap: TreeSnapshot = new TreeSnapshot(),
): TreeLayout {
  const filesByDir = new Map<string, string[]>();
  for (const suffix of CONFIG_SUFFIXES) {
    for (const file of snap.walk(cwd, suffix).files) {
      const dir = dirOf(file);
      filesByDir.set(dir, [...(filesByDir.get(dir) ?? []), file]);
    }
  }
  const tfDirs = [...filesByDir.keys()].sort();
  const facts = new Map(tfDirs.map((d) => [d, dirFacts(snap, cwd, filesByDir.get(d) ?? [])]));
  // a module outside the scan directory, or in a directory the walk skips (`venv`, `.cache`),
  // is not in the walk: its directory is listed on demand
  const calledFacts = new Map<string, { files: string[]; facts: ReturnType<typeof dirFacts> }>();
  const unresolved = new Map<string, string>();
  const linked = new Set<string>();
  const calledDir = (dir: string, from: string) => {
    let hit = calledFacts.get(dir);
    if (!hit) {
      const throughLink = isLinked(cwd, dir);
      if (throughLink) linked.add(dir);
      else for (const name of linkedFiles(join(cwd, dir))) linked.add(posix.join(dir, name));
      const files =
        isOutsideScanDir(dir) || !throughLink
          ? snap
              .filesIn(join(cwd, dir), CONFIG_SUFFIXES)
              .map((f) => posix.join(dir, f.split(/[\\/]/).pop() as string))
          : [];
      if (files.length === 0) {
        if (!unresolved.has(dir)) unresolved.set(dir, from);
        return undefined;
      }
      hit = { files, facts: dirFacts(snap, cwd, files) };
      calledFacts.set(dir, hit);
    }
    return hit;
  };
  const filesOf = (dir: string): string[] =>
    filesByDir.get(dir) ?? calledFacts.get(dir)?.files ?? [];
  const factsOf = (dir: string) => facts.get(dir) ?? calledFacts.get(dir)?.facts;
  const modulesOf = (dir: string): string[] => {
    const found: string[] = [];
    for (const source of factsOf(dir)?.modules ?? []) {
      const d = moduleDir(dir, source);
      if (facts.has(d) || calledDir(d, dir)) found.push(d);
    }
    return found;
  };
  // every call is followed, from a root or not, so a skipped module is found wherever it is called
  const pending = [...tfDirs];
  const visited = new Set(pending);
  for (let dir = pending.shift(); dir !== undefined; dir = pending.shift()) {
    for (const next of modulesOf(dir)) {
      if (!visited.has(next)) {
        visited.add(next);
        pending.push(next);
      }
    }
  }
  const skipped = [...calledFacts.keys()].filter((d) => !isOutsideScanDir(d));

  const rootDirs = resolveRoots(cwd, snap).map((r) => r.relDir);
  const closures = new Map<string, string[]>();
  for (const root of rootDirs) {
    const seen = new Set<string>([root]);
    const queue = [root];
    for (let dir = queue.shift(); dir !== undefined; dir = queue.shift()) {
      for (const next of modulesOf(dir)) {
        if (!seen.has(next)) {
          seen.add(next);
          queue.push(next);
        }
      }
    }
    closures.set(root, [...seen].sort());
  }
  const rootSet = new Set(rootDirs);
  const moduleDirs = new Set([...closures.values()].flat().filter((d) => !rootSet.has(d)));

  const varFiles = [
    ...snap.walk(cwd, ".tfvars").files,
    ...snap.walk(cwd, ".tfvars.json").files,
  ].sort();
  const auto = new Map<string, string[]>();
  const passed = new Map<string, string[]>();
  const unmatched: TreeLayout["unmatched"] = [];
  const add = (m: Map<string, string[]>, root: string, file: string) => {
    const list = m.get(root) ?? [];
    if (!list.includes(file)) m.set(root, [...list, file]);
  };

  const named = new Set<string>();
  for (const { root, file } of explicit) {
    const r = joinRel("", root);
    const f = joinRel("", file);
    if (r === null || f === null || !rootSet.has(r)) {
      unmatched.push({
        file,
        reason: `var_files names ${root || "."}, which is not a root module`,
      });
      continue;
    }
    named.add(f);
    add(passed, r, f);
  }

  const variablesOf = rootDirs.map((dir) => ({
    dir,
    variables: facts.get(dir)?.variables ?? new Set<string>(),
  }));
  for (const file of varFiles) {
    if (named.has(file)) continue;
    const dir = dirOf(file);
    if (rootSet.has(dir) && AUTO_TFVARS.test(posix.basename(file))) {
      add(auto, dir, file);
      continue;
    }
    // a module's own example values are not any root's
    if (moduleDirs.has(dir)) continue;
    const match = matchRoot(
      file,
      varFileKeys(read(snap, cwd, file), file.endsWith(".json")),
      variablesOf,
    );
    if ("root" in match) add(passed, match.root, file);
    else unmatched.push({ file, reason: match.reason });
  }

  const roots = rootDirs.map((dir) => {
    const closure = closures.get(dir) ?? [dir];
    return {
      dir,
      closure,
      autoVarFiles: autoOrder(auto.get(dir) ?? []),
      varFiles: passed.get(dir) ?? [],
      source: closure
        .flatMap((d) => filesOf(d))
        .map((f) => read(snap, cwd, f))
        .join("\n"),
      linkTargets: closure.flatMap((d) => linkTargets(cwd, d)),
    };
  });
  return {
    roots,
    tfDirs: [...tfDirs, ...skipped].sort(),
    unmatched,
    calledFiles: skipped.flatMap((d) => filesOf(d)),
    outsideFiles: [...calledFacts.keys()]
      .filter(isOutsideScanDir)
      .sort()
      .flatMap((d) => filesOf(d)),
    linked: [...linked].sort(compareText),
    unattributableSources: [...visited]
      .flatMap((from) => (factsOf(from)?.unattributable ?? []).map((source) => ({ source, from })))
      .sort((x, y) => compareText(x.from, y.from) || compareText(x.source, y.source)),
    unresolvedModules: [...unresolved]
      .map(([dir, from]) => ({ dir, from }))
      .sort((x, y) => compareText(x.dir, y.dir)),
  };
}

/** `root=file` lines (the `var_files` setting) as mappings; malformed lines are reported. */
export function parseVarFileMappings(raw: string | undefined): {
  mappings: VarFileMapping[];
  invalid: string[];
} {
  const mappings: VarFileMapping[] = [];
  const invalid: string[] = [];
  for (const entry of (raw ?? "").split(/[\n,]/)) {
    const line = entry.trim();
    if (!line) continue;
    const eq = line.indexOf("=");
    const root = line.slice(0, eq).trim();
    const file = line.slice(eq + 1).trim();
    if (eq === -1 || !file) invalid.push(line);
    else mappings.push({ root: root === "." ? "" : root, file });
  }
  return { mappings, invalid };
}

/** Settings files that can change any finding in the tree. */
const SCANNER_SETTINGS =
  /^(?:\.checkov\.ya?ml|\.trivyignore(?:\.yaml)?|trivy\.ya?ml|\.tflint\.hcl|\.arkwarden(?:\.baseline)?\.(?:ya?ml|json)|\.terraformrc|terraform\.rc)$/;

/**
 * The directories a pull request's scan must cover, from the layouts of both
 * sides and the files it changed (relative to the scan directory). A root is
 * reached when a changed file lies in a directory of its closure, is one of
 * its variable files, or is named in its configuration (a policy read with
 * `file()`, wherever it lives); every directory of a reached root's closure is kept.
 * A changed configuration file no root reaches keeps its own directory, as a
 * whole-tree scan would have scanned it. A changed file outside the scan directory
 * (`../../modules/sg/main.tf`) reaches the roots whose closure holds its directory.
 * Null — scan everything — when a scanner or ArkWarden settings file changed.
 */
export function scopeFor(
  layouts: readonly TreeLayout[],
  changed: Iterable<string>,
): string[] | null {
  const keep = new Set<string>();
  const tfDirs = new Set(layouts.flatMap((l) => l.tfDirs));
  for (const raw of changed) {
    const file = raw.replace(/\\/g, "/");
    const dir = dirOf(file);
    const name = posix.basename(file);
    const isConfig = CONFIG_SUFFIXES.some((s) => name.endsWith(s));
    let reached = false;
    for (const layout of layouts) {
      for (const root of layout.roots) {
        // a closure directory itself, not what lies beneath it: a module at the
        // top of the tree would otherwise reach every root for any file at all
        const hit =
          root.closure.includes(dir) ||
          root.autoVarFiles.includes(file) ||
          root.varFiles.includes(file) ||
          (!isConfig && root.source.includes(name));
        if (hit) {
          for (const d of root.closure) keep.add(d);
          reached = true;
        } else if (root.linkTargets.includes(file)) {
          // not `reached`: the file's own directory is still scanned, as the scanners
          // do not follow the link
          for (const d of root.closure) keep.add(d);
        }
      }
    }
    if (reached) continue;
    if (isConfig && tfDirs.has(dir)) keep.add(dir);
    // a settings file outside the scan directory is not one the scanners read
    else if (!isOutsideScanDir(file) && SCANNER_SETTINGS.test(name)) return null;
  }
  return [...keep].sort();
}

/**
 * The directories to leave out of a scan that should cover only `keep`: every
 * configuration directory that is neither kept nor above a kept one, and only
 * the topmost of those, since skipping a directory skips what is beneath it.
 */
export function skipDirsFor(tfDirs: readonly string[], keep: readonly string[]): string[] {
  const kept = new Set(keep);
  const skip = tfDirs.filter((d) => d !== "" && !kept.has(d) && !keep.some((k) => isWithin(k, d)));
  return skip.filter((d) => !skip.some((o) => o !== d && isWithin(d, o))).sort();
}
