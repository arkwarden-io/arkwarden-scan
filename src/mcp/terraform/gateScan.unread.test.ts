// SPDX-License-Identifier: AGPL-3.0-only
/** Configuration Terraform or OpenTofu loads is judged, or named as a gap: never a silent pass. */
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { type GateScanContext, type ScanScanners, scanGate } from "#src/mcp/terraform/gateScan";
import { localModuleClosure } from "#src/mcp/terraform/localModules";
import { scanNative } from "#src/mcp/terraform/nativeScan";
import { keepInScope } from "#src/mcp/terraform/scanners";
import { scopeFor, treeLayout } from "#src/mcp/terraform/treeLayout";
import { buildConcern, type Concern, isReviewedTerraformFile } from "#src/mcp/terraform/types";
import { parseToolSelection } from "#src/utils/config/toolSelection";

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function write(dir: string, files: Record<string, string>): string {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), content);
  }
  return dir;
}

function makeDir(files: Record<string, string> = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "arkwarden-unread-"));
  tempDirs.push(dir);
  return write(dir, files);
}

const makeCtx = (cwd: string): GateScanContext =>
  ({
    payload: { cwd, toolsEnabled: parseToolSelection("all") },
    tmpdir: makeDir(),
  }) as unknown as GateScanContext;

function scanners(source: "trivy" | "checkov" = "trivy", concerns: Concern[] = []): ScanScanners {
  const run = async (_cwd: string, options: { scope?: string[] }) =>
    keepInScope([{ source, ran: true, concerns }], options.scope);
  return {
    runScannersCached: run as never,
    runScanners: run as never,
    changedTerraformFiles: () => null,
  };
}

const finding = (file: string): Concern =>
  buildConcern({
    source: "trivy",
    rule: "AVD-AWS-0001",
    file,
    line: 1,
    severity: "high",
    category: "security",
    evidence: "flagged",
    remediation_hint: null,
  });

const TF = 'resource "aws_s3_bucket" "b" {\n  bucket = "x"\n}\n';
const gapsOf = async (cwd: string, source?: "trivy" | "checkov") =>
  (await scanGate(makeCtx(cwd), scanners(source)))?.coverage?.gaps.join("\n") ?? "";

/** A base commit and a head commit on top of it. */
function prRepo(base: Record<string, string>, head: Record<string, string>) {
  const cwd = makeDir(base);
  const git = (...args: string[]) =>
    execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
      cwd,
      encoding: "utf8",
    }).trim();
  git("init", "-q", "-b", "main");
  git("add", "-f", ".");
  git("commit", "-qm", "base");
  const baseSha = git("rev-parse", "HEAD");
  write(cwd, head);
  git("add", "-f", ".");
  git("commit", "-qm", "head");
  return { cwd, baseSha, headSha: git("rev-parse", "HEAD") };
}

describe("OpenTofu JSON syntax", () => {
  it("is reviewed", () => {
    expect(isReviewedTerraformFile("extra.tofu.json")).toBe(true);
  });

  it("alone is a tree the gate scans, and keeps its finding", async () => {
    const cwd = makeDir({ "extra.tofu.json": '{"resource": {}}' });
    const result = await scanGate(makeCtx(cwd), scanners("trivy", [finding("extra.tofu.json")]));
    expect(result?.concerns).toHaveLength(1);
    expect(result?.coverage?.gaps).toEqual([]);
  });

  it.each(["../mod", "./venv"])(
    "in a called module at %s is a gap when trivy did not run",
    async (source) => {
      const repo = makeDir({
        "root/main.tf": `module "x" {\n  source = "${source}"\n}\n`,
        [join("root", source, "extra.tofu.json")]: '{"resource": {}}',
      });
      expect(await gapsOf(join(repo, "root"), "checkov")).toMatch(
        /OpenTofu JSON.*extra\.tofu\.json/,
      );
    },
  );

  it("is a gap when trivy, the scanner that reads it, did not run", async () => {
    const cwd = makeDir({ "main.tf": TF, "extra.tofu.json": '{"resource": {}}' });
    expect(await gapsOf(cwd, "checkov")).toMatch(/OpenTofu JSON.*extra\.tofu\.json/);
  });
});

describe("symlinked configuration", () => {
  it("is inconclusive, not a scan of nothing, when it is all there is", async () => {
    const cwd = makeDir({ "main.hcltxt": TF });
    symlinkSync("main.hcltxt", join(cwd, "main.tf"));
    const result = await scanGate(makeCtx(cwd), scanners());
    expect(result?.inconclusive?.join("\n")).toMatch(/behind symlinks \(main\.tf\)/);
  });

  it("is a gap beside regular files", async () => {
    const cwd = makeDir({ "main.tf": TF, "kept.txt": TF });
    symlinkSync("kept.txt", join(cwd, "extra.tf"));
    expect(await gapsOf(cwd)).toMatch(/symlink.*extra\.tf/);
  });

  it("is a gap for a linked directory that holds configuration", async () => {
    const elsewhere = makeDir({ "nested/main.tf": TF });
    const cwd = makeDir({ "main.tf": TF });
    symlinkSync(elsewhere, join(cwd, "stack"));
    expect(await gapsOf(cwd)).toMatch(/symlink.*stack/);
  });

  it("is not a gap for a linked directory without configuration", async () => {
    const elsewhere = makeDir({ "notes.txt": "x" });
    const cwd = makeDir({ "main.tf": TF });
    symlinkSync(elsewhere, join(cwd, "docs"));
    expect(await gapsOf(cwd)).toBe("");
  });
});

describe("a called module in a directory the walk skips", () => {
  const CALL = 'module "x" {\n  source = "./venv"\n}\n';
  const SECRET = 'resource "aws_db_instance" "d" {\n  password = "Dummy-Passw0rd-123!"\n}\n';

  it("is read by the native rules and kept in the review scope", () => {
    const cwd = makeDir({ "main.tf": CALL, "venv/main.tf": SECRET });
    expect(scanNative(cwd).concerns.map((c) => c.location.file)).toContain("venv/main.tf");
    expect(scopeFor([treeLayout(cwd)], ["main.tf"])).toEqual(["", "venv"]);
  });

  it("keeps a scanner's finding there in a pull request review", async () => {
    const repo = prRepo({ "main.tf": TF }, { "main.tf": TF + CALL, "venv/main.tf": TF });
    const result = await scanGate(
      makeCtx(repo.cwd),
      scanners("trivy", [finding("venv/main.tf")]),
      repo,
    );
    expect(result?.concerns?.map((c) => c.location.file)).toEqual(["venv/main.tf"]);
  });
});

describe("symlinks in a called module the walk does not read", () => {
  const CALL = 'module "x" {\n  source = "./venv"\n}\n';

  async function gapsBothWays(cwd: string, head: Record<string, string>) {
    const plain = await gapsOf(cwd);
    const git = (...args: string[]) =>
      execFileSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], {
        cwd,
        encoding: "utf8",
      }).trim();
    git("init", "-q", "-b", "main");
    git("add", "-f", ".");
    git("commit", "-qm", "base");
    const baseSha = git("rev-parse", "HEAD");
    write(cwd, head);
    git("add", "-f", ".");
    git("commit", "-qm", "head");
    const review = { baseSha, headSha: git("rev-parse", "HEAD") };
    const reviewed = await scanGate(makeCtx(cwd), scanners(), review);
    return [plain, reviewed?.coverage?.gaps.join("\n") ?? ""];
  }

  it("is a gap when the called directory is itself a link", async () => {
    const elsewhere = makeDir({ "m.tf": TF });
    const cwd = makeDir({ "main.tf": CALL });
    symlinkSync(elsewhere, join(cwd, "venv"));
    for (const gaps of await gapsBothWays(cwd, { "other.tf": TF })) {
      expect(gaps).toMatch(/symlink.*venv/);
    }
  });

  it("is a gap for a linked file beside regular ones in a skipped-name module", async () => {
    const cwd = makeDir({ "main.tf": CALL, "venv/main.tf": TF, "payload.txt": TF });
    symlinkSync("../payload.txt", join(cwd, "venv/extra.tf"));
    for (const gaps of await gapsBothWays(cwd, { "other.tf": TF })) {
      expect(gaps).toMatch(/symlink.*venv\/extra\.tf/);
    }
  });

  it("is a gap for a linked file in a module outside the scanned directory", async () => {
    const repo = makeDir({
      "root/main.tf": 'module "x" {\n  source = "../mod"\n}\n',
      "mod/main.tf": TF,
      "payload.txt": TF,
    });
    symlinkSync("../payload.txt", join(repo, "mod/extra.tf"));
    expect(await gapsOf(join(repo, "root"))).toMatch(/symlink.*\.\.\/mod\/extra\.tf/);
  });
});

describe("a module source the review cannot attribute", () => {
  it("scans every root and records a gap", async () => {
    const repo = prRepo(
      { "main.tf": TF },
      { "main.tf": `${TF}module "x" {\n  source = var.where\n}\n` },
    );
    const result = await scanGate(makeCtx(repo.cwd), scanners(), repo);
    expect(result?.coverage?.gaps.join("\n")).toMatch(/module source.*var\.where/);
  });

  // biome-ignore-start lint/suspicious/noTemplateCurlyInString: Terraform's templates, not ours
  it.each([
    '"${"./modules/sg"}"',
    '"./modules/${"sg"}"',
    '"%{if true}./modules/sg%{endif}"',
    '"${var.where}"',
    // biome-ignore-end lint/suspicious/noTemplateCurlyInString: Terraform's templates, not ours
  ])("records the quoted template %s as unattributable", (source) => {
    const cwd = makeDir({
      "main.tf": `module "sg" {\n  source = ${source}\n}\n`,
      "modules/sg/main.tf": TF,
    });
    expect(treeLayout(cwd).unattributableSources).toEqual([{ source, from: "" }]);
  });

  it("does not count a registry source whose host has a port", () => {
    const cwd = makeDir({
      "main.tf": 'module "x" {\n  source = "app.terraform.io:443/o/n/aws"\n}\n',
    });
    expect(treeLayout(cwd).unattributableSources).toEqual([]);
  });

  it.each(['"\\u002e/modules/sg"', '("./modules/sg")', '(\n    # why\n    "./modules/sg"\n  )'])(
    "follows the source written %s",
    (source) => {
      const cwd = makeDir({
        "main.tf": `module "sg" {\n  source = ${source}\n}\n`,
        "modules/sg/main.tf": TF,
      });
      expect(scopeFor([treeLayout(cwd)], ["main.tf"])).toEqual(["", "modules/sg"]);
    },
  );
});

describe("a module call in JSON syntax", () => {
  const call = { source: "./modules/sg" };
  it.each([
    ["an object", { module: { sg: call } }],
    ["an array of calls", { module: [{ sg: call }] }],
    ["an array of bodies", { module: { sg: [call] } }],
    ["an array of files", [{ module: { sg: call } }]],
    ["nested arrays", { module: [[{ sg: [[call]] }]] }],
  ])("is followed when written as %s", (_name, doc) => {
    const cwd = makeDir({ "main.tf.json": JSON.stringify(doc), "modules/sg/main.tf": TF });
    expect(scopeFor([treeLayout(cwd)], ["main.tf.json"])).toEqual(["", "modules/sg"]);
    expect(localModuleClosure(cwd).calls.map((c) => [c.name, c.exists])).toEqual([["sg", true]]);
  });
});

describe("a JSON file that hides a module call", () => {
  it.each([
    [
      "behind a second module key",
      '{"module": {"sg": {"source": "./modules/sg"}}, "module": {"x": {"source": "a/b/aws"}}}',
      1,
    ],
    ["behind an escaped second key", '{"module": {}, "\\u006dodule": {}}', 1],
    ["behind a source that is no string", '{"module": {"sg": {"source": ["./modules/sg"]}}}', 1],
    ["(control) with a colon in a string", '{"locals": {"a": "x\\": y", "b": "\\":"}}', 0],
  ])("is unattributable: %s", (_name, json, gaps) => {
    const cwd = makeDir({ "main.tf.json": json, "modules/sg/main.tf": TF });
    expect(treeLayout(cwd).unattributableSources).toHaveLength(gaps);
  });
});

describe("a heredoc before a module call", () => {
  const withHeredoc = (heredoc: string) =>
    `locals {\n  note = ${heredoc}\n}\nmodule "sg" {\n  source = "./modules/sg"\n}\n` +
    'resource "aws_db_instance" "d" {\n  password = "Dummy-Passw0rd-123!"\n}\n';

  it.each([
    ["in a CRLF file", withHeredoc("<<EOT\nhello\nEOT").replace(/\n/g, "\r\n")],
    ["with a hyphen in its delimiter", withHeredoc("<<END-OF\n/*\nEND-OF")],
    ["with a non-ASCII delimiter", withHeredoc("<<ÉOT\n/*\nÉOT")],
    ["with a non-ASCII tail to its delimiter", withHeredoc("<<EOTé\n/*\nEOTé")],
  ])("%s hides neither the call nor the rest of the file", (_name, hcl) => {
    const cwd = makeDir({ "main.tf": hcl, "modules/sg/main.tf": TF });
    expect(scopeFor([treeLayout(cwd)], ["main.tf"])).toEqual(["", "modules/sg"]);
    const outcome = scanNative(cwd);
    expect(outcome.concerns.map((c) => c.rule_id).join()).toMatch(/hardcoded-secret/);
    expect(outcome.partial?.some((g) => g.check.endsWith("file-unterminated")) ?? false).toBe(
      false,
    );
  });

  it.each(["x = <<EOT\nnever closed\n", "/* never closed\n", 'resource "a" "b" {\n'])(
    "that never closes is a gap: %j",
    (hcl) => {
      const outcome = scanNative(makeDir({ "main.tf": hcl }));
      expect(outcome.partial?.some((g) => g.check.endsWith("file-unterminated"))).toBe(true);
    },
  );
});

describe("native rules and OpenTofu files", () => {
  it("fail a literal password in a .tofu file", () => {
    const cwd = makeDir({
      "main.tf": TF,
      "extra.tofu": 'resource "aws_db_instance" "d" {\n  password = "Dummy-NotReal-Passw0rd!"\n}\n',
    });
    const found = scanNative(cwd).concerns.filter((c) => c.location.file === "extra.tofu");
    expect(found.map((c) => c.rule_id.split(":").pop())).toContain("hardcoded-secret-argument");
  });
});

describe("a resource still declared in JSON syntax", () => {
  const bucket = (name: string) => `resource "aws_s3_bucket" "${name}" {\n  bucket = "x"\n}\n`;
  const json = '{"resource": {"aws_s3_bucket": {"old": {"bucket": "x"}}}}';

  it.each(["old.tf.json", "old.tofu.json"])(
    "in %s is not the source of a move that hides a new finding",
    async (file) => {
      const moved = "moved {\n  from = aws_s3_bucket.old\n  to   = aws_s3_bucket.new\n}\n";
      const repo = prRepo(
        { "main.tf": bucket("old") },
        { "main.tf": bucket("new") + moved, [file]: json },
      );
      const result = await scanGate(
        makeCtx(repo.cwd),
        scanners("trivy", [finding("main.tf")]),
        repo,
      );
      expect(result?.delta?.introduced.map((f) => f.address)).toEqual(["aws_s3_bucket.new"]);
    },
  );
});

// what terraform 1.16.6 plans for each: a move only when the address it ends on is one the head declares
describe("the kind of address a move ends on", () => {
  const bucket = (name: string, repeat = "") =>
    `resource "aws_s3_bucket" "${name}" {\n${repeat}  bucket = "x"\n}\n`;
  const move = (from: string, to: string) =>
    `moved {\n  from = aws_s3_bucket.${from}\n  to   = aws_s3_bucket.${to}\n}\n`;
  const count = "  count  = 1\n";
  const each = '  for_each = toset(["x"])\n';

  it.each([
    [
      "new: to a string key it does not repeat",
      bucket("old"),
      bucket("new") + move("old", 'new["g"]'),
      1,
    ],
    [
      "new: to a number key it does not repeat",
      bucket("old"),
      bucket("new") + move("old", "new[0]"),
      1,
    ],
    [
      "new: through a keyed address in between",
      bucket("old"),
      bucket("new") + move("old", 'mid["g"]') + move("mid", "new"),
      1,
    ],
    [
      "new: to no key where it repeats",
      bucket("old"),
      bucket("new", count) + move("old", "new"),
      1,
    ],
    [
      "new: from all instances to no key",
      bucket("old", count),
      bucket("new") + move("old", "new"),
      1,
    ],
    [
      "new: to a number it does not reach",
      bucket("old"),
      bucket("new", count) + move("old", "new[5]"),
      1,
    ],
    [
      "new: to a key it does not have",
      bucket("old"),
      bucket("new", each) + move("old", 'new["g"]'),
      1,
    ],
    [
      "new: to a key only an evaluation could confirm",
      bucket("old"),
      bucket("new", "  for_each = var.names\n") + move("old", 'new["x"]'),
      1,
    ],
    [
      "new: from all instances to one",
      bucket("old", count),
      bucket("new", each) + move("old", 'new["x"]'),
      1,
    ],
    [
      "new: from all instances to others",
      bucket("old", count),
      bucket("new", each) + move("old", "new"),
      1,
    ],
    [
      "new: from a number it does not reach",
      bucket("old", count),
      bucket("new") + move("old[7]", "new"),
      1,
    ],
    [
      "new: from a key only an evaluation could confirm",
      bucket("old", "  for_each = var.names\n"),
      bucket("new") + move('old["g"]', "new"),
      1,
    ],
    [
      "renamed: from the one instance of a conditional count",
      bucket("old", "  count = var.on ? 1 : 0\n"),
      bucket("new") + move("old[0]", "new"),
      0,
    ],
    ["renamed: plain", bucket("old"), bucket("new") + move("old", "new"), 0],
    [
      "renamed: to a key it repeats",
      bucket("old"),
      bucket("new", each) + move("old", 'new["x"]'),
      0,
    ],
    [
      "renamed: from one key to none",
      bucket("old", count),
      bucket("new") + move("old[0]", "new"),
      0,
    ],
    [
      "renamed: from one instance to one, through another",
      bucket("old", count),
      bucket("new", each) + move("old[0]", 'mid["m"]') + move('mid["m"]', 'new["x"]'),
      0,
    ],
    [
      "renamed: from all instances to all",
      bucket("old", count),
      bucket("new", count) + move("old", "new"),
      0,
    ],
  ])("%s", async (_name, base, head, introduced) => {
    const repo = prRepo({ "main.tf": base }, { "main.tf": head });
    const result = await scanGate(makeCtx(repo.cwd), scanners("trivy", [finding("main.tf")]), repo);
    expect(result?.delta?.introduced).toHaveLength(introduced);
  });
});
