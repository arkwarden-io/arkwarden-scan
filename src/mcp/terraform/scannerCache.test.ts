// SPDX-License-Identifier: AGPL-3.0-only
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

const { runScannersMock } = vi.hoisted(() => ({ runScannersMock: vi.fn(async () => []) }));
vi.mock("#src/mcp/terraform/scanners", () => ({ runScanners: runScannersMock }));

import { parseTerraformPlanFile } from "#src/mcp/terraform/plan";
import { clearScannerCache, runScannersCached, treeHash } from "#src/mcp/terraform/scannerCache";

const dirs: string[] = [];
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), "scancache-"));
  dirs.push(d);
  return d;
}

afterEach(() => {
  clearScannerCache();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("treeHash — the cache's self-invalidation property", () => {
  it("is stable for an unchanged tree + toolchain", () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), 'resource "aws_s3_bucket" "b" {}\n');
    expect(treeHash(d, "sig")).toBe(treeHash(d, "sig"));
  });

  it("CHANGES when a file's content changes (so a fix always busts the cache)", () => {
    const d = tmp();
    const f = join(d, "main.tf");
    writeFileSync(f, 'resource "aws_s3_bucket" "b" {}\n');
    const before = treeHash(d, "sig");
    writeFileSync(f, 'resource "aws_s3_bucket" "b" { acl = "private" }\n');
    expect(treeHash(d, "sig")).not.toBe(before);
  });

  it("changes when a new Terraform file appears", () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), "x = 1\n");
    const before = treeHash(d, "sig");
    writeFileSync(join(d, "extra.tf"), "y = 2\n");
    expect(treeHash(d, "sig")).not.toBe(before);
  });

  // the scanners read variable values and JSON-syntax configuration too: a PR
  // that only flips a value in terraform.tfvars must not be served the cached
  // scan of the tree before it.
  it.each([
    ["terraform.tfvars", "public = false\n", "public = true\n"],
    ["prod.auto.tfvars.json", '{"public": false}\n', '{"public": true}\n'],
    ["s3.tf.json", '{"resource": {}}\n', '{"resource": {"aws_s3_bucket": {}}}\n'],
    ["main.tofu", "x = 1\n", "x = 2\n"],
  ])("changes when %s changes, with the .tf files untouched", (name, before, after) => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), "x = 1\n");
    writeFileSync(join(d, name), before);
    const key = treeHash(d, "sig");
    writeFileSync(join(d, name), after);
    expect(treeHash(d, "sig")).not.toBe(key);
  });

  // a scanner reads more than the Terraform files: a policy document through file(), a template, a
  // manifest or a Dockerfile of an enabled framework, a nested scanner config. A key over a chosen
  // set of them served an edit to any other the scan from before it, and a review's base and head
  // share this cache. Every file of the tree is keyed, whatever frameworks are enabled.
  it.each([
    ["a file file() reads", "policy.json", '{"Effect": "Allow"}\n', '{"Effect": "Deny"}\n'],
    ["a template", "templates/user_data.tftpl", "echo a\n", "echo b\n"],
    ["a Terraform file nine directories down", "a/b/c/d/e/f/g/h/i/main.tf", "x = 1\n", "x = 2\n"],
    ["a nested scanner config", "mod/.checkov.yaml", "skip-check: [A]\n", "skip-check: [B]\n"],
    ["a nested TFLint config", "mod/.tflint.hcl", 'rule "a" {}\n', 'rule "b" {}\n'],
    ["a manifest", "deploy/app.yaml", "kind: Pod\n", "kind: Deployment\n"],
    ["a Dockerfile", "svc/Dockerfile", "FROM alpine\n", "FROM alpine\nUSER root\n"],
  ])(
    "re-scans when %s changes, with the Terraform files and the frameworks untouched",
    async (_what, name, before, after) => {
      runScannersMock.mockClear();
      const d = tmp();
      writeFileSync(join(d, "main.tf"), "x = 1\n");
      mkdirSync(join(d, dirname(name)), { recursive: true });
      writeFileSync(join(d, name), before);
      const opts = { checkovFrameworks: ["terraform", "terraform_json"] };
      await runScannersCached(d, opts);
      await runScannersCached(d, opts); // unchanged: a hit
      expect(runScannersMock).toHaveBeenCalledTimes(1);
      writeFileSync(join(d, name), after);
      await runScannersCached(d, opts);
      expect(runScannersMock).toHaveBeenCalledTimes(2);
    },
  );

  it("never keys two directories alike, whatever they hold", () => {
    const base = tmp();
    const head = tmp();
    for (const d of [base, head]) writeFileSync(join(d, "main.tf"), "x = 1\n");
    expect(treeHash(base, "sig")).not.toBe(treeHash(head, "sig"));
    expect(treeHash(base, "sig")).toBe(treeHash(base, "sig"));
  });

  // a module called from a directory beside the one scanned (`source = "../../modules/sg"`) is read
  // by the scanners but is not under the directory: it is keyed too, and followed from there
  describe("a module outside the directory scanned", () => {
    function estate(): { root: string; prod: string } {
      const root = tmp();
      const prod = join(root, "envs", "prod");
      // the repository the estate lives in: references are followed inside it
      execFileSync("git", ["init", "-q"], { cwd: root });
      mkdirSync(prod, { recursive: true });
      mkdirSync(join(root, "modules", "sg"), { recursive: true });
      mkdirSync(join(root, "modules", "unused"), { recursive: true });
      mkdirSync(join(root, "modules", "net"), { recursive: true });
      writeFileSync(join(prod, "main.tf"), 'module "sg" {\n  source = "../../modules/sg"\n}\n');
      writeFileSync(
        join(root, "modules", "sg", "main.tf"),
        'module "net" {\n  source = "../net"\n}\n',
      );
      writeFileSync(join(root, "modules", "sg", "rules.tf"), "x = 1\n");
      writeFileSync(join(root, "modules", "net", "main.tf"), "n = 1\n");
      writeFileSync(join(root, "modules", "unused", "main.tf"), "u = 1\n");
      return { root, prod };
    }

    it.each([
      ["the module", "modules/sg/rules.tf"],
      ["a module that module calls", "modules/net/main.tf"],
    ])("changes when %s changes", (_what, file) => {
      const { root, prod } = estate();
      const key = treeHash(prod, "sig");
      writeFileSync(join(root, file), "x = 2\n");
      expect(treeHash(prod, "sig")).not.toBe(key);
    });

    it("changes when a file the module reads appears beside it", () => {
      const { root, prod } = estate();
      const key = treeHash(prod, "sig");
      writeFileSync(join(root, "modules", "sg", "policy.json"), "{}\n");
      expect(treeHash(prod, "sig")).not.toBe(key);
    });

    it("ignores a directory no Terraform file names", () => {
      const { root, prod } = estate();
      const key = treeHash(prod, "sig");
      writeFileSync(join(root, "modules", "unused", "main.tf"), "u = 2\n");
      expect(treeHash(prod, "sig")).toBe(key);
    });

    it("changes when a module the configuration names appears where there was none", () => {
      const { root, prod } = estate();
      rmSync(join(root, "modules", "sg"), { recursive: true });
      const key = treeHash(prod, "sig");
      mkdirSync(join(root, "modules", "sg"));
      writeFileSync(join(root, "modules", "sg", "main.tf"), "x = 1\n");
      expect(treeHash(prod, "sig")).not.toBe(key);
    });

    it("re-scans when only the module changed", async () => {
      runScannersMock.mockReset();
      runScannersMock.mockResolvedValue([] as never);
      const { root, prod } = estate();
      await runScannersCached(prod);
      await runScannersCached(prod);
      expect(runScannersMock).toHaveBeenCalledTimes(1);
      writeFileSync(join(root, "modules", "sg", "rules.tf"), "x = 2\n");
      await runScannersCached(prod);
      expect(runScannersMock).toHaveBeenCalledTimes(2);
    });
  });

  it("does not key on init's output, so a scan is served the entry the one before it stored", () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), "x = 1\n");
    const key = treeHash(d, "sig");
    mkdirSync(join(d, ".terraform", "providers"), { recursive: true });
    writeFileSync(join(d, ".terraform", "providers", "p"), "binary");
    writeFileSync(join(d, ".terraform.lock.hcl"), "# lock\n");
    expect(treeHash(d, "sig")).toBe(key);
  });

  it("changes when the toolchain signature changes (different selected tools)", () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), "x = 1\n");
    expect(treeHash(d, "sigA")).not.toBe(treeHash(d, "sigB"));
  });
});

describe("runScannersCached — what is kept", () => {
  const ran = (source: "trivy" | "tflint") => ({ source, ran: true, concerns: [] });

  // the suites below expect the file-level default: a scan that finds nothing
  afterEach(() => {
    runScannersMock.mockReset();
    runScannersMock.mockResolvedValue([] as never);
  });

  it("does not keep a scan in which a scanner failed to run, so the next call retries it", async () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), 'resource "x" "y" {}\n');
    runScannersMock.mockReset();
    runScannersMock
      .mockResolvedValueOnce([
        {
          source: "trivy",
          ran: false,
          skipped_reason: "trivy exited 124 without a report: timed out",
          concerns: [],
        },
      ] as never)
      .mockResolvedValueOnce([ran("trivy")] as never);

    const first = await runScannersCached(d);
    const second = await runScannersCached(d);
    const third = await runScannersCached(d);

    expect(runScannersMock).toHaveBeenCalledTimes(2);
    expect(first[0]?.ran).toBe(false);
    expect(second[0]?.ran).toBe(true);
    expect(third).toBe(second);
  });

  it("keeps a scan in which a scanner is merely not installed", async () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), 'resource "x" "y" {}\n');
    runScannersMock.mockReset();
    runScannersMock.mockResolvedValue([
      { source: "checkov", ran: false, skipped_reason: "checkov not installed", concerns: [] },
      ran("tflint"),
    ] as never);

    const first = await runScannersCached(d);
    expect(await runScannersCached(d)).toBe(first);
    expect(runScannersMock).toHaveBeenCalledTimes(1);
  });

  it("shares one run between callers that ask for the same tree at the same time", async () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), 'resource "x" "y" {}\n');
    runScannersMock.mockReset();
    runScannersMock.mockResolvedValue([ran("tflint")] as never);

    const [a, b] = await Promise.all([runScannersCached(d), runScannersCached(d)]);

    expect(runScannersMock).toHaveBeenCalledTimes(1);
    expect(a).toBe(b);
  });

  it("re-scans when only a scanner's configuration file changed", async () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), 'resource "x" "y" {}\n');
    runScannersMock.mockReset();
    runScannersMock.mockImplementation(async () => [ran("tflint")] as never);

    await runScannersCached(d);
    writeFileSync(join(d, ".trivyignore"), "AVD-AWS-0001\n");
    await runScannersCached(d);

    expect(runScannersMock).toHaveBeenCalledTimes(2);
  });
});

describe("runScannersCached — the git index is part of the key", () => {
  it("re-scans when a state file is staged or untracked with no .tf change", async () => {
    const d = tmp();
    const git = (...args: string[]): void => {
      execFileSync("git", args, { cwd: d, stdio: "ignore" });
    };
    git("init", "-q");
    writeFileSync(join(d, "main.tf"), "x = 1\n");
    writeFileSync(join(d, "terraform.tfstate"), "{}");
    // earlier tests leave a mockResolvedValue behind that returns one shared
    // array; this test tells scans apart by identity, so each scan gets its own
    runScannersMock.mockReset();
    runScannersMock.mockImplementation(async () => [] as never);

    const untracked = await runScannersCached(d);
    expect(await runScannersCached(d)).toBe(untracked);
    expect(runScannersMock).toHaveBeenCalledTimes(1);

    git("add", "-f", "terraform.tfstate");
    const tracked = await runScannersCached(d);
    expect(runScannersMock).toHaveBeenCalledTimes(2);
    expect(tracked).not.toBe(untracked);

    // back to the untracked index: its own scan, never the tracked one
    git("rm", "-q", "--cached", "terraform.tfstate");
    expect(await runScannersCached(d)).toBe(untracked);
  });
});

describe("runScannersCached — the supplied plan is part of the key", () => {
  const planWith = (name: string) =>
    parseTerraformPlanFile(
      JSON.stringify({
        format_version: "1.2",
        resource_changes: [
          {
            address: "azurerm_storage_account.logs",
            type: "azurerm_storage_account",
            name: "logs",
            change: { actions: ["create"], before: null, after: { name }, after_unknown: {} },
          },
        ],
      }),
    );

  it("re-scans for a different plan or for none, and serves the same plan from the cache", async () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), 'resource "azurerm_storage_account" "logs" {}\n');
    runScannersMock.mockReset();
    runScannersMock.mockImplementation(async () => [] as never);

    const first = await runScannersCached(d, { plan: planWith("st-One") });
    // an equal plan parsed again is the same plan: served from the cache
    expect(await runScannersCached(d, { plan: planWith("st-One") })).toBe(first);
    expect(runScannersMock).toHaveBeenCalledTimes(1);

    // a plan that differs in one planned name is another scan
    await runScannersCached(d, { plan: planWith("st-Two") });
    expect(runScannersMock).toHaveBeenCalledTimes(2);

    // and so is the same tree with no plan: never served a plan's findings
    await runScannersCached(d);
    expect(runScannersMock).toHaveBeenCalledTimes(3);
  });
});

describe("runScannersCached — a tree the key cannot vouch for", () => {
  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "is scanned every time when a file in it cannot be read",
    async () => {
      runScannersMock.mockReset();
      runScannersMock.mockResolvedValue([] as never);
      const d = tmp();
      writeFileSync(join(d, "main.tf"), "x = 1\n");
      writeFileSync(join(d, "policy.json"), "{}\n");
      chmodSync(join(d, "policy.json"), 0o000);
      await runScannersCached(d);
      await runScannersCached(d);
      expect(runScannersMock).toHaveBeenCalledTimes(2);
    },
  );
});

describe("runScannersCached — content behind a directory link", () => {
  it.skipIf(process.platform === "win32")(
    "re-scans when only what a link to a directory reaches changed",
    async () => {
      runScannersMock.mockReset();
      runScannersMock.mockResolvedValue([] as never);
      const d = tmp();
      writeFileSync(join(d, "main.tf"), "x = 1\n");
      // a directory the key leaves out, reached through a link the walk does not follow
      mkdirSync(join(d, ".terraform", "shared"), { recursive: true });
      writeFileSync(join(d, ".terraform", "shared", "policy.json"), '{"Effect": "Allow"}\n');
      symlinkSync(join(d, ".terraform", "shared"), join(d, "policies"));
      await runScannersCached(d);
      writeFileSync(join(d, ".terraform", "shared", "policy.json"), '{"Effect": "Deny"}\n');
      await runScannersCached(d);
      expect(runScannersMock).toHaveBeenCalledTimes(2);
    },
  );
});

/** a tree no key stands for hashes differently every time, so nothing is ever served it */
const keptApart = (cwd: string): boolean => {
  const [first, second] = [treeHash(cwd, "sig"), treeHash(cwd, "sig")];
  return first !== second;
};
const kept = (cwd: string): boolean => !keptApart(cwd);

/** an interpolation, written so the linter does not take it for a template literal gone wrong */
const interp = (expression: string): string => ["$", "{", expression, "}"].join("");

/** a repository holding `envs/prod` (the directory scanned), with `files` written under it */
function repo(files: Record<string, string>): { root: string; prod: string } {
  const root = tmp();
  execFileSync("git", ["init", "-q"], { cwd: root });
  const prod = join(root, "envs", "prod");
  mkdirSync(prod, { recursive: true });
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), text);
  }
  return { root, prod };
}

describe("treeHash — a file the key cannot safely read", () => {
  it.skipIf(process.platform === "win32")("does not read a FIFO in the tree", () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), "x = 1\n");
    execFileSync("mkfifo", [join(d, "events")]);
    expect(keptApart(d)).toBe(true);
  });

  it.skipIf(!existsSync("/dev/zero"))("does not follow a link to a device", () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), "x = 1\n");
    symlinkSync("/dev/zero", join(d, "policy.json"));
    expect(keptApart(d)).toBe(true);
  });

  it.skipIf(!existsSync("/proc/self/status"))(
    "does not follow a link into /proc, whose files report a size of 0",
    () => {
      const d = tmp();
      writeFileSync(join(d, "main.tf"), "x = 1\n");
      symlinkSync("/proc/self/status", join(d, "policy.json"));
      expect(keptApart(d)).toBe(true);
    },
  );

  it.skipIf(!existsSync("/dev/zero"))("does not follow a reference into a device", () => {
    const { prod } = repo({});
    const toDevice = relative(prod, "/dev/zero");
    writeFileSync(join(prod, "main.tf"), `locals { z = file("${toDevice}") }\n`);
    expect(keptApart(prod)).toBe(true);
  });

  it("counts the bytes it reads against the bound, not the size a stat reports", () => {
    const d = tmp();
    writeFileSync(join(d, "main.tf"), "x = 1\n");
    writeFileSync(join(d, "data.json"), "y".repeat(100));
    const limit = { bytes: 50 };
    expect(treeHash(d, "sig", undefined, limit)).not.toBe(treeHash(d, "sig", undefined, limit));
    expect(kept(d)).toBe(true);
  });
});

describe("treeHash — the bounds on the walk", () => {
  it("is not cacheable past the file bound (the walk does not stop short and keep the key)", () => {
    const d = tmp();
    for (const name of ["a.tf", "b.tf", "c.tf", "d.tf"]) writeFileSync(join(d, name), "x = 1\n");
    const limit = { files: 3 };
    expect(treeHash(d, "sig", undefined, limit)).not.toBe(treeHash(d, "sig", undefined, limit));
    expect(kept(d)).toBe(true);
  });

  it("is not cacheable past the directory bound", () => {
    const d = tmp();
    for (const name of ["a", "b", "c", "d"]) mkdirSync(join(d, name));
    const limit = { dirs: 3 };
    expect(treeHash(d, "sig", undefined, limit)).not.toBe(treeHash(d, "sig", undefined, limit));
    expect(kept(d)).toBe(true);
  });

  it("is not cacheable past the directory bound through the directories references reach", () => {
    const { prod } = repo({
      "envs/prod/main.tf": 'module "a" {\n  source = "../../modules/a"\n}\n',
      "modules/a/main.tf": 'module "b" {\n  source = "./b"\n}\n',
      "modules/a/b/main.tf": "x = 1\n",
    });
    const limit = { dirs: 2 }; // the directory scanned and one module: the second module is past it
    expect(treeHash(prod, "sig", undefined, limit)).not.toBe(
      treeHash(prod, "sig", undefined, limit),
    );
    expect(kept(prod)).toBe(true);
  });
});

describe("treeHash — references stay inside the repository", () => {
  it.each([
    ["a module source", 'module "m" {\n  source = "OUTSIDE"\n}\n'],
    ["a path.module reference", `locals { p = "${interp("path.module")}/OUTSIDE/x.json" }\n`],
    ["a file() argument", 'locals { p = file("OUTSIDE/x.json") }\n'],
  ])("is not cacheable when %s leaves it", (_what, text) => {
    const { root, prod } = repo({});
    // a directory beside the repository, so outside it
    const outside = `${root}-outside`;
    dirs.push(outside);
    mkdirSync(outside);
    writeFileSync(join(outside, "x.json"), "{}\n");
    writeFileSync(
      join(prod, "main.tf"),
      text.replaceAll("OUTSIDE", `../../../${basename(outside)}`),
    );
    expect(keptApart(prod)).toBe(true);
  });

  it("is not cacheable when a reference leaves a directory that is no repository", () => {
    const root = tmp();
    mkdirSync(join(root, "envs", "prod"), { recursive: true });
    mkdirSync(join(root, "modules", "sg"), { recursive: true });
    writeFileSync(join(root, "modules", "sg", "main.tf"), "x = 1\n");
    writeFileSync(
      join(root, "envs", "prod", "main.tf"),
      'module "sg" {\n  source = "../../modules/sg"\n}\n',
    );
    expect(keptApart(join(root, "envs", "prod"))).toBe(true);
  });

  it.skipIf(process.platform === "win32")(
    "is not cacheable for a link to a file outside it",
    () => {
      const outside = tmp();
      writeFileSync(join(outside, "policy.json"), "{}\n");
      const { prod } = repo({ "envs/prod/main.tf": "x = 1\n" });
      symlinkSync(join(outside, "policy.json"), join(prod, "policy.json"));
      expect(keptApart(prod)).toBe(true);
    },
  );

  it("still keys a reference that stays inside it", () => {
    const { root, prod } = repo({
      "envs/prod/main.tf": 'module "sg" {\n  source = "../../modules/sg"\n}\n',
      "modules/sg/main.tf": "x = 1\n",
    });
    expect(kept(prod)).toBe(true);
    const key = treeHash(prod, "sig");
    writeFileSync(join(root, "modules", "sg", "main.tf"), "x = 2\n");
    expect(treeHash(prod, "sig")).not.toBe(key);
  });
});

describe("treeHash — the references it reads", () => {
  it.each([
    ["main.tofu", 'module "sg" {\n  source = "../../modules/sg"\n}\n'],
    ["main.tofu.json", '{"module": {"sg": {"source": "../../modules/sg"}}}\n'],
    ["main.tf.json", '{"module": {"sg": {"source": "../../modules/sg"}}}\n'],
  ])("follows a module named in %s", (name, text) => {
    const { root, prod } = repo({ "modules/sg/main.tf": "x = 1\n" });
    writeFileSync(join(prod, name), text);
    const key = treeHash(prod, "sig");
    writeFileSync(join(root, "modules", "sg", "main.tf"), "x = 2\n");
    expect(treeHash(prod, "sig")).not.toBe(key);
  });

  it("follows a file read through an escaped file() call in JSON syntax", () => {
    const { root, prod } = repo({ "shared/policy.json": "{}\n" });
    writeFileSync(
      join(prod, "main.tf.json"),
      `{"locals": {"p": "${interp('file(\\"../../shared/policy.json\\")')}"}}\n`,
    );
    const key = treeHash(prod, "sig");
    writeFileSync(join(root, "shared", "policy.json"), '{"a": 1}\n');
    expect(treeHash(prod, "sig")).not.toBe(key);
  });

  it.each([
    ["path.cwd", "locals { p = path.cwd }\n"],
    ["an absolute file() path", 'locals { p = file("/opt/policy.json") }\n'],
    ["a file() of a variable", "locals { p = file(var.policy) }\n"],
    [
      "a templatefile() of an expression",
      `locals { p = templatefile("${interp("var.dir")}/t.tpl", {}) }\n`,
    ],
    ["a file() of a computed path", 'locals { p = file(format("%s/x", path.module)) }\n'],
    ["an absolute module source", 'module "m" {\n  source = "/srv/modules/m"\n}\n'],
    ["a home-directory path", 'locals { p = "~/policy.json" }\n'],
  ])("is not cacheable for %s", (_what, text) => {
    const { prod } = repo({});
    writeFileSync(join(prod, "main.tf"), text);
    expect(keptApart(prod)).toBe(true);
  });

  it("is not cacheable for the same text in a .tofu file", () => {
    const { prod } = repo({});
    writeFileSync(join(prod, "main.tofu"), "locals { p = path.cwd }\n");
    expect(keptApart(prod)).toBe(true);
  });

  it("keeps a tree whose file() calls name literal paths in it", () => {
    const { prod } = repo({
      "envs/prod/policy.json": "{}\n",
      "envs/prod/main.tf": `locals { p = file("${interp("path.module")}/policy.json") }\n`,
    });
    expect(kept(prod)).toBe(true);
  });

  it.each([
    ["inside the directory scanned", "./.terraform/modules/m/main.tf"],
    ["in a directory beside it", "../shared/.terraform/x.json"],
    ["in the version control directory", "../../.git/config"],
  ])("is not cacheable when a reference reaches what the key leaves out (%s)", (_where, ref) => {
    const { prod } = repo({ "envs/shared/.terraform/x.json": "{}\n" });
    writeFileSync(join(prod, "main.tf"), `locals { p = file("${ref}") }\n`);
    expect(keptApart(prod)).toBe(true);
  });

  it("is not cacheable when a configuration file is too large to read for its references", () => {
    const { prod } = repo({});
    writeFileSync(join(prod, "main.tf"), `# ${"x".repeat(6 * 1024 * 1024)}\n`);
    expect(keptApart(prod)).toBe(true);
  });
});
