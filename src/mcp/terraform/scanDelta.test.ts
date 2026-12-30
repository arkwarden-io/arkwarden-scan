// SPDX-License-Identifier: AGPL-3.0-only
import { describe, expect, it } from "vitest";
import type { ReadRepoFile } from "#src/mcp/terraform/lineage";
import {
  computeScanDelta,
  type DeltaFinding,
  declaredAddresses,
  localModuleSources,
  type MovedBlock,
  parseMovedBlocks,
  repetitions,
  type ScanDeltaInput,
  undeclaredRenames,
} from "#src/mcp/terraform/scanDelta";
import type { Concern } from "#src/mcp/terraform/types";

const reader =
  (files: Record<string, string>): ReadRepoFile =>
  (rel) =>
    files[rel] ?? null;

function concern(
  file: string,
  line: number | null,
  rule = "AVD-AWS-0088",
  source: Concern["source"] = "trivy",
): Concern {
  return {
    id: `${source}|${rule}|${file}|${line}`,
    source,
    rule_id: `${source}:${rule}`,
    severity: "high",
    category: "security",
    evidence: "bucket has no server-side encryption",
    location: { file, line },
    remediation_hint: null,
  };
}

const bucket = (name: string) => `resource "aws_s3_bucket" "${name}" {\n  bucket = "${name}"\n}\n`;

/** a base/head pair: the files on each side, and the scanner's concerns on each. */
function delta(input: {
  base: Record<string, string>;
  head: Record<string, string>;
  baseConcerns: Concern[];
  headConcerns: Concern[];
  moved?: Record<string, MovedBlock[]>;
}) {
  const head = input.head;
  const inDir = (dir: string, files: Record<string, string> = head) =>
    Object.entries(files).filter(
      ([f]) => (f.includes("/") ? f.slice(0, f.lastIndexOf("/")) : "") === dir,
    );
  const args: ScanDeltaInput = {
    base: input.baseConcerns,
    head: input.headConcerns,
    readBase: reader(input.base),
    readHead: reader(head),
    moved: new Map(Object.entries(input.moved ?? {})),
    moduleSources: (dir) => new Map(inDir(dir).flatMap(([, src]) => [...localModuleSources(src)])),
    headAddresses: (dir) => new Set(inDir(dir).flatMap(([, src]) => declaredAddresses(src))),
    baseAddresses: (dir) =>
      new Set(inDir(dir, input.base).flatMap(([, src]) => declaredAddresses(src))),
    baseRepeated: (dir) =>
      new Map(inDir(dir, input.base).flatMap(([, src]) => [...repetitions(src, false)])),
    headRepeated: (dir) => new Map(inDir(dir).flatMap(([, src]) => [...repetitions(src, false)])),
  };
  const d = computeScanDelta(args);
  const view = (list: typeof d.introduced) =>
    list.map(
      (f) =>
        `${f.concern.location.file}:${f.concern.location.line} ${f.address}${f.possiblyPreexisting ? " (possibly pre-existing)" : ""}`,
    );
  return {
    introduced: view(d.introduced),
    resolved: view(d.resolved),
    unchanged: view(d.unchanged),
  };
}

describe("computeScanDelta — base/head pairs", () => {
  it("a new resource with a finding is introduced; the existing one is unchanged", () => {
    const base = { "main.tf": bucket("logs") };
    const head = { "main.tf": bucket("logs") + bucket("audit") };
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("main.tf", 1)],
        headConcerns: [concern("main.tf", 1), concern("main.tf", 4)],
      }),
    ).toEqual({
      introduced: ["main.tf:4 aws_s3_bucket.audit"],
      resolved: [],
      unchanged: ["main.tf:1 aws_s3_bucket.logs"],
    });
  });

  it("a fixed resource is resolved and nothing is introduced", () => {
    const base = { "main.tf": bucket("logs") + bucket("audit") };
    const head = { "main.tf": bucket("logs") + bucket("audit") };
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("main.tf", 1), concern("main.tf", 4)],
        headConcerns: [concern("main.tf", 1)],
      }),
    ).toEqual({
      introduced: [],
      resolved: ["main.tf:4 aws_s3_bucket.audit"],
      unchanged: ["main.tf:1 aws_s3_bucket.logs"],
    });
  });

  it("a line shift above an existing finding is not new", () => {
    const base = { "main.tf": bucket("logs") };
    const head = { "main.tf": `# a comment\n# and another\n\n${bucket("logs")}` };
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("main.tf", 1)],
        headConcerns: [concern("main.tf", 4)],
      }),
    ).toEqual({ introduced: [], resolved: [], unchanged: ["main.tf:4 aws_s3_bucket.logs"] });
  });

  it("a resource moved to another file of the same module is the same finding", () => {
    const base = { "infra/main.tf": bucket("logs") };
    const head = { "infra/main.tf": "", "infra/s3.tf": bucket("logs") };
    const d = delta({
      base,
      head,
      baseConcerns: [concern("infra/main.tf", 1)],
      headConcerns: [concern("infra/s3.tf", 1)],
    });
    expect(d.introduced).toEqual([]);
    expect(d.unchanged).toEqual(["infra/s3.tf:1 aws_s3_bucket.logs"]);
  });

  it("the same address in two module directories is two findings", () => {
    const base = { "a/main.tf": bucket("logs") };
    const head = { "a/main.tf": bucket("logs"), "b/main.tf": bucket("logs") };
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("a/main.tf", 1)],
        headConcerns: [concern("a/main.tf", 1), concern("b/main.tf", 1)],
      }).introduced,
    ).toEqual(["b/main.tf:1 aws_s3_bucket.logs"]);
  });

  it.each(['"ghost"', "0"])(
    "a move of an instance [%s] that does not exist hides nothing",
    (key) => {
      const base = { "main.tf": bucket("old") + bucket("other") };
      const moved = `moved {\n  from = aws_s3_bucket.old[${key}]\n  to   = aws_s3_bucket.new[${key}]\n}\n`;
      const head = { "main.tf": bucket("old") + bucket("new") + moved };
      expect(
        delta({
          base,
          head,
          moved: { "": parseMovedBlocks(moved) },
          baseConcerns: [concern("main.tf", 1)],
          headConcerns: [concern("main.tf", 4)],
        }).introduced,
      ).toEqual(["main.tf:4 aws_s3_bucket.new"]);
    },
  );

  it.each(['"ghost"', "0"])(
    "a move of an instance [%s] of a deleted resource that was never repeated hides nothing",
    (key) => {
      const moved = `moved {\n  from = aws_s3_bucket.old[${key}]\n  to   = aws_s3_bucket.new[${key}]\n}\n`;
      const d = delta({
        base: { "main.tf": bucket("old") },
        head: { "main.tf": bucket("new") + moved },
        moved: { "": parseMovedBlocks(moved) },
        baseConcerns: [concern("main.tf", 1)],
        headConcerns: [concern("main.tf", 1)],
      });
      expect(d.introduced).toEqual(["main.tf:1 aws_s3_bucket.new (possibly pre-existing)"]);
    },
  );

  it("a move of an instance of a resource the base repeated is followed", () => {
    const moved = "moved {\n  from = aws_s3_bucket.old[0]\n  to   = aws_s3_bucket.new\n}\n";
    const d = delta({
      base: { "main.tf": 'resource "aws_s3_bucket" "old" {\n  count = 1\n}\n' },
      head: { "main.tf": bucket("new") + moved },
      moved: { "": parseMovedBlocks(moved) },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("main.tf", 1)],
    });
    expect(d.introduced).toEqual([]);
  });

  it("reads which declarations are repeated, in both syntaxes", () => {
    const hcl = 'module "m" {\n  for_each = toset([\n    "x"\n  ])\n}\nresource "a" "b" {\n}\n';
    expect([...repetitions(hcl, false).keys()]).toEqual(["module.m"]);
    const json = '{"resource": {"a": {"b": {"count": 2}, "c": {}}}}';
    expect([...repetitions(json, true)]).toEqual([["a.b", "count 2"]]);
  });

  it("a rename declared with moved {} is not new", () => {
    const base = { "main.tf": bucket("logs") };
    const moved = "moved {\n  from = aws_s3_bucket.logs\n  to   = aws_s3_bucket.access_logs\n}\n";
    const head = { "main.tf": bucket("access_logs") + moved };
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("main.tf", 1)],
        headConcerns: [concern("main.tf", 1)],
        moved: { "": parseMovedBlocks(moved) },
      }),
    ).toEqual({
      introduced: [],
      resolved: [],
      unchanged: ["main.tf:1 aws_s3_bucket.access_logs"],
    });
  });

  it("a rename without moved {} is introduced but labelled possibly pre-existing", () => {
    const base = { "main.tf": bucket("logs") };
    const head = { "main.tf": bucket("access_logs") };
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("main.tf", 1)],
        headConcerns: [concern("main.tf", 1)],
      }),
    ).toEqual({
      introduced: ["main.tf:1 aws_s3_bucket.access_logs (possibly pre-existing)"],
      resolved: ["main.tf:1 aws_s3_bucket.logs"],
      unchanged: [],
    });
  });

  it("records which vanished resource a possibly pre-existing finding pairs with", () => {
    const d = computeScanDelta({
      base: [concern("main.tf", 1)],
      head: [concern("main.tf", 1)],
      readBase: reader({ "main.tf": bucket("logs") }),
      readHead: reader({ "main.tf": bucket("access_logs") }),
      moved: new Map(),
      headAddresses: () => new Set(["aws_s3_bucket.access_logs"]),
    });
    expect(d.introduced[0]?.renamedFrom).toEqual({
      address: "aws_s3_bucket.logs",
      file: "main.tf",
    });
  });

  it("a resource replaced by one of another type is not a rename", () => {
    // a `moved` block cannot change a resource's type, so no block could pair these
    const base = { "main.tf": 'resource "aws_launch_configuration" "ecs" {\n}\n' };
    const head = { "main.tf": 'resource "aws_launch_template" "ecs" {\n}\n' };
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("main.tf", 1)],
        headConcerns: [concern("main.tf", 1)],
      }),
    ).toEqual({
      introduced: ["main.tf:1 aws_launch_template.ecs"],
      resolved: ["main.tf:1 aws_launch_configuration.ecs"],
      unchanged: [],
    });
  });

  it("a genuinely new resource beside a fixed one that still exists is not labelled", () => {
    const base = { "main.tf": bucket("logs") };
    const head = { "main.tf": bucket("logs") + bucket("audit") };
    // logs was fixed (still declared), audit is new with the same rule
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("main.tf", 1)],
        headConcerns: [concern("main.tf", 4)],
      }).introduced,
    ).toEqual(["main.tf:4 aws_s3_bucket.audit"]);
  });

  it("a resource the base already declared is not the new end of a rename", () => {
    // `a` (with the finding) is deleted and `b`, which existed clean, gains the rule:
    // `moved { from = a, to = b }` would be rejected, since `b` is already in state
    const base = { "main.tf": bucket("a") + bucket("b") };
    const head = { "main.tf": bucket("b") };
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("main.tf", 1)],
        headConcerns: [concern("main.tf", 1)],
      }),
    ).toEqual({
      introduced: ["main.tf:1 aws_s3_bucket.b"],
      resolved: ["main.tf:1 aws_s3_bucket.a"],
      unchanged: [],
    });
  });

  it("count → for_each keeps the resource address, so nothing is new", () => {
    const base = {
      // biome-ignore lint/suspicious/noTemplateCurlyInString: HCL interpolation, not a JS template
      "main.tf": 'resource "aws_s3_bucket" "b" {\n  count  = 2\n  bucket = "b-${count.index}"\n}\n',
    };
    const moved =
      'moved {\n  from = aws_s3_bucket.b[0]\n  to   = aws_s3_bucket.b["logs"]\n}\n' +
      'moved {\n  from = aws_s3_bucket.b[1]\n  to   = aws_s3_bucket.b["audit"]\n}\n';
    const head = {
      "main.tf": `resource "aws_s3_bucket" "b" {\n  for_each = toset(["logs", "audit"])\n  bucket   = each.key\n}\n${moved}`,
    };
    expect(parseMovedBlocks(moved)).toEqual([]);
    expect(
      delta({
        base,
        head,
        baseConcerns: [concern("main.tf", 1)],
        headConcerns: [concern("main.tf", 1)],
        moved: { "": parseMovedBlocks(moved) },
      }),
    ).toEqual({ introduced: [], resolved: [], unchanged: ["main.tf:1 aws_s3_bucket.b"] });
  });

  it("counts instances: a third hit of one rule in one resource introduces one", () => {
    const sg = (n: number) =>
      `resource "aws_security_group" "web" {\n${'  ingress { cidr_blocks = ["0.0.0.0/0"] }\n'.repeat(n)}}\n`;
    const rule = "AVD-AWS-0107";
    expect(
      delta({
        base: { "main.tf": sg(2) },
        head: { "main.tf": sg(3) },
        baseConcerns: [concern("main.tf", 2, rule), concern("main.tf", 3, rule)],
        headConcerns: [
          concern("main.tf", 2, rule),
          concern("main.tf", 3, rule),
          concern("main.tf", 4, rule),
        ],
      }),
    ).toEqual({
      introduced: ["main.tf:4 aws_security_group.web"],
      resolved: [],
      unchanged: ["main.tf:2 aws_security_group.web", "main.tf:3 aws_security_group.web"],
    });
  });

  it("matches across scanners only by their own rule: a new checkov hit on a trivy-flagged bucket is new", () => {
    const files = { "main.tf": bucket("logs") };
    const d = delta({
      base: files,
      head: files,
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("main.tf", 1), concern("main.tf", 1, "CKV_AWS_19", "checkov")],
    });
    expect(d.introduced).toEqual(["main.tf:1 aws_s3_bucket.logs"]);
    expect(d.unchanged).toHaveLength(1);
  });

  it("a finding outside any resource keys on its file", () => {
    const files = { "providers.tf": 'provider "aws" {\n  region = "eu-west-2"\n}\n' };
    const fmt = (line: number | null) => concern("providers.tf", line, "fmt", "terraform-fmt");
    expect(
      delta({ base: files, head: files, baseConcerns: [fmt(null)], headConcerns: [fmt(null)] }),
    ).toEqual({ introduced: [], resolved: [], unchanged: ["providers.tf:null null"] });
  });
});

describe("parseMovedBlocks", () => {
  it("reads resource moves and drops instance keys and module moves", () => {
    const hcl = [
      "moved {\n  from = aws_s3_bucket.a\n  to = aws_s3_bucket.b\n}",
      "moved {\n  from = data.aws_iam_policy_document.x\n  to = data.aws_iam_policy_document.y\n}",
      "moved {\n  from = module.old\n  to = module.new\n}",
      'moved {\n  from = aws_instance.web[0]\n  to = aws_instance.app["a"]\n}',
    ].join("\n");
    expect(parseMovedBlocks(hcl)).toEqual([
      { from: "aws_s3_bucket.a", to: "aws_s3_bucket.b" },
      { from: "data.aws_iam_policy_document.x", to: "data.aws_iam_policy_document.y" },
      { from: "aws_instance.web", to: "aws_instance.app", fromKey: "0", toKey: '"a"' },
    ]);
  });

  it("follows a chain of moves", () => {
    const base = { "main.tf": bucket("a") };
    const head = { "main.tf": bucket("c") };
    const d = computeScanDelta({
      base: [concern("main.tf", 1)],
      head: [concern("main.tf", 1)],
      readBase: reader(base),
      readHead: reader(head),
      moved: new Map([
        [
          "",
          [
            { from: "aws_s3_bucket.b", to: "aws_s3_bucket.c" },
            { from: "aws_s3_bucket.a", to: "aws_s3_bucket.b" },
          ],
        ],
      ]),
    });
    expect(d.introduced).toEqual([]);
    expect(d.unchanged.map((f) => f.address)).toEqual(["aws_s3_bucket.c"]);
  });
});

describe("computeScanDelta — identity edges", () => {
  it("keys on the module directory: a fix in one module and a new hit in another are not the same finding", () => {
    const d = delta({
      base: { "a/main.tf": `${bucket("logs")}${bucket("keep")}`, "b/main.tf": "" },
      head: { "a/main.tf": bucket("logs"), "b/main.tf": bucket("audit") },
      baseConcerns: [concern("a/main.tf", 1)],
      headConcerns: [concern("b/main.tf", 1)],
    });
    expect(d.introduced).toEqual(["b/main.tf:1 aws_s3_bucket.audit"]);
    expect(d.resolved).toEqual(["a/main.tf:1 aws_s3_bucket.logs"]);
  });

  it("treats a backslash path as the same module directory", () => {
    const d = computeScanDelta({
      base: [concern("infra\\main.tf", 1)],
      head: [concern("infra/s3.tf", 1)],
      readBase: reader({ "infra\\main.tf": bucket("logs") }),
      readHead: reader({ "infra/s3.tf": bucket("logs") }),
    });
    expect(d.introduced).toEqual([]);
  });

  it("keys a file-level finding on its own file", () => {
    const fmt = (file: string) => concern(file, null, "fmt", "terraform-fmt");
    expect(
      delta({
        base: { "a.tf": "", "b.tf": "" },
        head: { "a.tf": "", "b.tf": "" },
        baseConcerns: [fmt("a.tf")],
        headConcerns: [fmt("b.tf")],
      }),
    ).toEqual({ introduced: ["b.tf:null null"], resolved: ["a.tf:null null"], unchanged: [] });
  });

  it("an unreadable file degrades to the file identity instead of throwing", () => {
    const d = computeScanDelta({
      base: [concern("gone.tf", 3)],
      head: [concern("gone.tf", 9)],
      readBase: () => null,
      readHead: () => null,
    });
    expect(d.unchanged.map((f) => f.address)).toEqual([null]);
  });

  it("returns every set sorted by file then line, whatever order the scanners reported", () => {
    const files = { "a.tf": `${bucket("x")}\n${bucket("y")}`, "b.tf": bucket("z") };
    const d = computeScanDelta({
      base: [],
      head: [concern("b.tf", 1), concern("a.tf", 5), concern("a.tf", 1)],
      readBase: reader({}),
      readHead: reader(files),
    });
    expect(
      d.introduced.map((f) => `${f.concern.location.file}:${f.concern.location.line}`),
    ).toEqual(["a.tf:1", "a.tf:5", "b.tf:1"]);
    const r = computeScanDelta({
      base: [concern("b.tf", 1), concern("a.tf", 5), concern("a.tf", 1)],
      head: [],
      readBase: reader(files),
      readHead: reader({}),
    });
    expect(r.resolved.map((f) => `${f.concern.location.file}:${f.concern.location.line}`)).toEqual([
      "a.tf:1",
      "a.tf:5",
      "b.tf:1",
    ]);
    const u = computeScanDelta({
      base: [concern("b.tf", 1), concern("a.tf", 1)],
      head: [concern("b.tf", 1), concern("a.tf", 1)],
      readBase: reader(files),
      readHead: reader(files),
    });
    expect(u.unchanged.map((f) => f.concern.location.file)).toEqual(["a.tf", "b.tf"]);
  });

  it("introduces the LAST instances by line when a resource gains one, even if reported out of order", () => {
    const sg = `resource "aws_security_group" "web" {\n${'  ingress { cidr_blocks = ["0.0.0.0/0"] }\n'.repeat(3)}}\n`;
    const rule = "AVD-AWS-0107";
    const d = computeScanDelta({
      base: [concern("main.tf", 2, rule)],
      head: [concern("main.tf", 4, rule), concern("main.tf", 2, rule), concern("main.tf", 3, rule)],
      readBase: reader({ "main.tf": sg }),
      readHead: reader({ "main.tf": sg }),
    });
    expect(d.unchanged.map((f) => f.concern.location.line)).toEqual([2]);
    expect(d.introduced.map((f) => f.concern.location.line)).toEqual([3, 4]);
  });

  it("stops on a cycle of moves and never moves an address no block names", () => {
    const moves = new Map([
      [
        "",
        [
          { from: "aws_s3_bucket.a", to: "aws_s3_bucket.b" },
          { from: "aws_s3_bucket.b", to: "aws_s3_bucket.a" },
        ],
      ],
    ]);
    const files = { "main.tf": `${bucket("a")}\n${bucket("c")}` };
    const d = computeScanDelta({
      base: [concern("main.tf", 5)],
      head: [concern("main.tf", 5)],
      readBase: reader(files),
      readHead: reader(files),
      moved: moves,
    });
    expect(d.unchanged.map((f) => f.address)).toEqual(["aws_s3_bucket.c"]);
    const cyc = computeScanDelta({
      base: [concern("main.tf", 1)],
      head: [concern("main.tf", 1)],
      readBase: reader(files),
      readHead: reader(files),
      moved: moves,
    });
    expect(cyc.introduced.length + cyc.unchanged.length).toBe(1);
  });
});

describe("computeScanDelta — moves across a module boundary", () => {
  const call = 'module "data" {\n  source = "./modules/data"\n}\n';

  it("a resource moved into a local module with a moved block is not new", () => {
    const d = delta({
      base: { "main.tf": bucket("raw") },
      head: { "main.tf": call, "modules/data/main.tf": bucket("raw") },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("modules/data/main.tf", 1)],
      moved: { "": [{ from: "aws_s3_bucket.raw", to: "aws_s3_bucket.raw", toModule: "data" }] },
    });
    expect(d).toEqual({
      introduced: [],
      resolved: [],
      unchanged: ["modules/data/main.tf:1 aws_s3_bucket.raw"],
    });
  });

  it("a resource moved out of a local module with a moved block is not new", () => {
    const d = delta({
      base: { "main.tf": call, "modules/data/main.tf": bucket("raw") },
      head: { "main.tf": `${call}${bucket("raw")}`, "modules/data/main.tf": "" },
      baseConcerns: [concern("modules/data/main.tf", 1)],
      headConcerns: [concern("main.tf", 4)],
      moved: { "": [{ from: "aws_s3_bucket.raw", fromModule: "data", to: "aws_s3_bucket.raw" }] },
    });
    expect(d.introduced).toEqual([]);
    expect(d.unchanged).toEqual(["main.tf:4 aws_s3_bucket.raw"]);
  });

  it("does not follow a move into a module call that is not local", () => {
    const d = delta({
      base: { "main.tf": bucket("raw") },
      head: {
        "main.tf": 'module "data" {\n  source = "acme/data/aws"\n}\n',
        "vendor/main.tf": bucket("raw"),
      },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("vendor/main.tf", 1)],
      moved: { "": [{ from: "aws_s3_bucket.raw", to: "aws_s3_bucket.raw", toModule: "data" }] },
    });
    expect(d.unchanged).toEqual([]);
  });

  it("the same move without a moved block is labelled possibly pre-existing", () => {
    const d = delta({
      base: { "main.tf": bucket("raw") },
      head: { "main.tf": call, "modules/data/main.tf": bucket("raw") },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("modules/data/main.tf", 1)],
    });
    expect(d.introduced).toEqual([
      "modules/data/main.tf:1 aws_s3_bucket.raw (possibly pre-existing)",
    ]);
  });
});

describe("undeclaredRenames", () => {
  const renamed = (
    from: string,
    fromFile: string,
    to: string,
    toFile: string,
    rule = "AVD-AWS-0088",
  ): DeltaFinding => ({
    concern: concern(toFile, 1, rule),
    address: to,
    possiblyPreexisting: true,
    renamedFrom: { address: from, file: fromFile },
  });

  it("groups every finding on one renamed resource into a single rename", () => {
    expect(
      undeclaredRenames([
        renamed("aws_s3_bucket.logs", "main.tf", "aws_s3_bucket.access_logs", "main.tf"),
        renamed("aws_s3_bucket.logs", "main.tf", "aws_s3_bucket.access_logs", "main.tf", "x"),
        renamed("aws_s3_bucket.logs", "main.tf", "aws_s3_bucket.access_logs", "main.tf", "y"),
      ]),
    ).toEqual([
      {
        from: { address: "aws_s3_bucket.logs", dir: "" },
        to: { address: "aws_s3_bucket.access_logs", dir: "" },
        findings: 3,
      },
    ]);
  });

  it("keeps two renames apart, and a move to another directory under the same name", () => {
    const out = undeclaredRenames([
      renamed("aws_s3_bucket.a", "main.tf", "aws_s3_bucket.b", "main.tf"),
      renamed("aws_s3_bucket.raw", "main.tf", "aws_s3_bucket.raw", "modules/data/main.tf"),
    ]);
    expect(
      out.map((r) => `${r.from.dir}:${r.from.address} -> ${r.to.dir}:${r.to.address}`),
    ).toEqual([
      ":aws_s3_bucket.a -> :aws_s3_bucket.b",
      ":aws_s3_bucket.raw -> modules/data:aws_s3_bucket.raw",
    ]);
  });

  it("ignores findings that are not possibly pre-existing, or carry no pairing", () => {
    const plain: DeltaFinding = { concern: concern("main.tf", 1), address: "aws_s3_bucket.x" };
    const unpaired: DeltaFinding = { ...plain, possiblyPreexisting: true };
    expect(undeclaredRenames([plain, unpaired])).toEqual([]);
  });
});

describe("computeScanDelta — findings in other named blocks", () => {
  const provider = 'provider "aws" {\n  region = "eu-west-1"\n}\n';
  const variable = (name: string) => `variable "${name}" {\n  type = string\n}\n`;

  it("a provider block moved to providers.tf is the same finding", () => {
    const d = delta({
      base: { "main.tf": `${provider}${bucket("logs")}` },
      head: { "main.tf": bucket("logs"), "providers.tf": provider },
      baseConcerns: [concern("main.tf", 2, "unpinned", "arkwarden")],
      headConcerns: [concern("providers.tf", 2, "unpinned", "arkwarden")],
    });
    expect(d.introduced).toEqual([]);
    expect(d.resolved).toEqual([]);
  });

  it("a variable moved to variables.tf is the same finding; another variable is not", () => {
    const d = delta({
      base: { "main.tf": variable("region") },
      head: { "main.tf": "", "variables.tf": `${variable("region")}${variable("zone")}` },
      baseConcerns: [concern("main.tf", 1, "untyped", "arkwarden")],
      headConcerns: [
        concern("variables.tf", 1, "untyped", "arkwarden"),
        concern("variables.tf", 4, "untyped", "arkwarden"),
      ],
    });
    expect(d.introduced).toEqual(["variables.tf:4 null"]);
    expect(d.unchanged).toEqual(["variables.tf:1 null"]);
  });
});

describe("computeScanDelta — tflint's missing provider constraint", () => {
  const missing = (file: string, line: number, provider: string): Concern => ({
    ...concern(file, line, "terraform_required_providers", "tflint"),
    evidence: `Missing version constraint for provider "${provider}" in \`required_providers\``,
  });

  it("is keyed on the provider, wherever tflint placed it this run", () => {
    const files = { "main.tf": `${bucket("a")}\n${bucket("b")}` };
    const d = delta({
      base: files,
      head: files,
      baseConcerns: [missing("main.tf", 1, "aws")],
      headConcerns: [missing("main.tf", 5, "aws")],
    });
    expect(d.introduced).toEqual([]);
    expect(d.resolved).toEqual([]);
  });

  it("a second unconstrained provider is new", () => {
    const files = { "main.tf": bucket("a") };
    const d = delta({
      base: files,
      head: files,
      baseConcerns: [missing("main.tf", 1, "aws")],
      headConcerns: [missing("main.tf", 1, "aws"), missing("main.tf", 1, "random")],
    });
    expect(d.introduced).toHaveLength(1);
  });
});

describe("computeScanDelta — possible renames", () => {
  it("does not pair across rules", () => {
    const d = delta({
      base: { "main.tf": bucket("logs") },
      head: { "main.tf": bucket("access_logs") },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("main.tf", 1, "AVD-AWS-0089")],
    });
    expect(d.introduced).toEqual(["main.tf:1 aws_s3_bucket.access_logs"]);
  });

  it("does not pair across module directories", () => {
    const d = delta({
      base: { "main.tf": bucket("logs") },
      head: { "main.tf": "", "other/main.tf": bucket("access_logs") },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("other/main.tf", 1)],
    });
    expect(d.introduced).toEqual(["other/main.tf:1 aws_s3_bucket.access_logs"]);
  });

  it("pairs each vanished resource at most once", () => {
    const d = delta({
      base: { "main.tf": bucket("logs") },
      head: { "main.tf": `${bucket("one")}\n${bucket("two")}` },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("main.tf", 1), concern("main.tf", 5)],
    });
    expect(d.introduced.filter((l) => l.includes("possibly"))).toHaveLength(1);
  });

  it("pairs whole resources one-to-one, by the most findings they share", () => {
    // base: a carries Y, b carries X and Y. head: c carries X and Y, d carries Y.
    // Paired per finding, b would pair with both c and d and c with both a and
    // b — three renames, and `moved` blocks Terraform rejects as duplicates.
    const d = computeScanDelta({
      base: [
        concern("main.tf", 1, "AVD-AWS-Y"),
        concern("main.tf", 4, "AVD-AWS-X"),
        concern("main.tf", 4, "AVD-AWS-Y"),
      ],
      head: [
        concern("main.tf", 1, "AVD-AWS-X"),
        concern("main.tf", 1, "AVD-AWS-Y"),
        concern("main.tf", 4, "AVD-AWS-Y"),
      ],
      readBase: reader({ "main.tf": bucket("a") + bucket("b") }),
      readHead: reader({ "main.tf": bucket("c") + bucket("d") }),
      moved: new Map(),
      headAddresses: () => new Set(["aws_s3_bucket.c", "aws_s3_bucket.d"]),
    });
    expect(
      undeclaredRenames(d.introduced).map(
        (r) => `${r.from.address} -> ${r.to.address} (${r.findings})`,
      ),
    ).toEqual(["aws_s3_bucket.b -> aws_s3_bucket.c (2)", "aws_s3_bucket.a -> aws_s3_bucket.d (1)"]);
    expect(d.introduced.every((f) => f.possiblyPreexisting)).toBe(true);
  });

  it("breaks a tie between equally good pairings by address order", () => {
    const d = delta({
      base: { "main.tf": bucket("a") + bucket("b") },
      head: { "main.tf": bucket("c") + bucket("d") },
      baseConcerns: [concern("main.tf", 1), concern("main.tf", 4)],
      headConcerns: [concern("main.tf", 1), concern("main.tf", 4)],
    });
    expect(d.introduced).toEqual([
      "main.tf:1 aws_s3_bucket.c (possibly pre-existing)",
      "main.tf:4 aws_s3_bucket.d (possibly pre-existing)",
    ]);
    const full = computeScanDelta({
      base: [concern("main.tf", 4), concern("main.tf", 1)],
      head: [concern("main.tf", 4), concern("main.tf", 1)],
      readBase: reader({ "main.tf": bucket("b") + bucket("a") }),
      readHead: reader({ "main.tf": bucket("d") + bucket("c") }),
      moved: new Map(),
      headAddresses: () => new Set(["aws_s3_bucket.c", "aws_s3_bucket.d"]),
    });
    expect(
      undeclaredRenames(full.introduced).map((r) => `${r.from.address} -> ${r.to.address}`),
    ).toEqual(["aws_s3_bucket.b -> aws_s3_bucket.d", "aws_s3_bucket.a -> aws_s3_bucket.c"]);
  });

  it("leaves a finding the vanished resource did not carry introduced, not renamed", () => {
    const d = delta({
      base: { "main.tf": bucket("logs") },
      head: { "main.tf": bucket("access_logs") },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("main.tf", 1), concern("main.tf", 1, "AVD-AWS-0089")],
    });
    expect(d.introduced).toEqual([
      "main.tf:1 aws_s3_bucket.access_logs (possibly pre-existing)",
      "main.tf:1 aws_s3_bucket.access_logs",
    ]);
  });

  it("never labels a finding outside any resource, nor pairs one with a vanished resource", () => {
    const d = delta({
      base: { "main.tf": bucket("logs") },
      head: { "main.tf": 'provider "aws" {\n  region = "x"\n}\n' },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("main.tf", 1)],
    });
    expect(d.introduced).toEqual(["main.tf:1 null"]);
  });

  it("does not pair with a resolved finding that had no resource", () => {
    const d = delta({
      base: { "main.tf": 'provider "aws" {\n  region = "x"\n}\n' },
      head: { "main.tf": bucket("logs") },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("main.tf", 1)],
    });
    expect(d.introduced).toEqual(["main.tf:1 aws_s3_bucket.logs"]);
  });
});

describe("parseMovedBlocks and declaredAddresses — edges", () => {
  it("keeps the module call of a side inside one, and ignores what is not a resource address", () => {
    const hcl = [
      "moved {\n  from = aws_s3_bucket.a\n  to = module.bucket.aws_s3_bucket.a\n}",
      "moved {\n  from = module.bucket.aws_s3_bucket.a\n  to = aws_s3_bucket.a\n}",
      "moved {\n  from = aws_s3_bucket.a.id\n  to = aws_s3_bucket.b\n}",
      "moved {\n  from = x.aws_s3_bucket.a\n  to = aws_s3_bucket.b\n}",
      "moved {\n  from = module.a.module.b.aws_s3_bucket.a\n  to = aws_s3_bucket.b\n}",
      "moved {\n  to = aws_s3_bucket.b\n}",
    ].join("\n");
    expect(parseMovedBlocks(hcl)).toEqual([
      { from: "aws_s3_bucket.a", to: "aws_s3_bucket.a", toModule: "bucket" },
      { from: "aws_s3_bucket.a", fromModule: "bucket", to: "aws_s3_bucket.a" },
    ]);
  });

  it("lists local module sources only", () => {
    const hcl = [
      'module "data" {\n  source = "./modules/data"\n}',
      'module "up" {\n  source = "../shared"\n}',
      'module "vpc" {\n  source  = "terraform-aws-modules/vpc/aws"\n  version = "6.0.0"\n}',
      'module "git" {\n  source = "git::https://example.com/m.git"\n}',
    ].join("\n");
    expect([...localModuleSources(hcl)]).toEqual([
      ["data", "./modules/data"],
      ["up", "../shared"],
    ]);
  });

  it("lists resource and data addresses, skipping a block without both labels", () => {
    const hcl =
      'resource "aws_s3_bucket" "a" {}\ndata "aws_iam_policy_document" "p" {}\nresource "broken" {}\n';
    expect(declaredAddresses(hcl)).toEqual(["aws_s3_bucket.a", "data.aws_iam_policy_document.p"]);
  });
});

describe("computeScanDelta — a move across a repeated module call", () => {
  const call = (repeat: string) => `module "m" {\n  source = "./m"\n${repeat}}\n`;
  const count = "  count  = 1\n";
  const move = (from: string, to: string) => `moved {\n  from = ${from}\n  to   = ${to}\n}\n`;
  const inside = (key = "") => `module.m${key}.aws_s3_bucket.b`;

  it.each([
    ["out of a counted call without its key is new", count, inside(), 1],
    ["out of a key the call does not have is new", count, inside("[3]"), 1],
    ["out of a key of a plain call is new", "", inside("[0]"), 1],
    ["out of its one instance is not", count, inside("[0]"), 0],
    ["out of a plain call is not", "", inside(), 0],
  ])("%s", (_name, repeat, from, introduced) => {
    const main = bucket("b") + call(repeat) + move(from, "aws_s3_bucket.b");
    const d = delta({
      base: { "main.tf": call(repeat), "m/main.tf": bucket("b") },
      head: { "main.tf": main, "m/main.tf": "" },
      baseConcerns: [concern("m/main.tf", 1)],
      headConcerns: [concern("main.tf", 1)],
      moved: { "": parseMovedBlocks(main) },
    });
    expect(d.introduced).toHaveLength(introduced);
  });

  it.each([
    ["into a counted call without a key is new", count, inside(), 1],
    ["into a key of a plain call is new", "", inside('["g"]'), 1],
    ["into a key the call does not have is new", count, inside("[1]"), 1],
    ["into its one instance is not", count, inside("[0]"), 0],
    ["into a plain call is not", "", inside(), 0],
  ])("%s", (_name, repeat, to, introduced) => {
    const main = call(repeat) + move("aws_s3_bucket.b", to);
    const d = delta({
      base: { "main.tf": bucket("b") },
      head: { "main.tf": main, "m/main.tf": bucket("b") },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("m/main.tf", 1)],
      moved: { "": parseMovedBlocks(main) },
    });
    expect(d.introduced).toHaveLength(introduced);
  });

  it.each([
    ["through another call of the same module is new", "n", 1],
    ["through one call is not", "m", 0],
  ])("a chain %s", (_name, back, introduced) => {
    const main =
      bucket("c") +
      call("") +
      call("").replace('"m"', '"n"') +
      move("aws_s3_bucket.a", "module.m.aws_s3_bucket.x") +
      move(`module.${back}.aws_s3_bucket.x`, "aws_s3_bucket.c");
    const d = delta({
      base: { "main.tf": bucket("a") },
      head: { "main.tf": main, "m/main.tf": "" },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("main.tf", 1)],
      moved: { "": parseMovedBlocks(main) },
    });
    expect(d.introduced).toHaveLength(introduced);
  });

  it("reads a long key list in linear time", () => {
    const names = `${'"a" '.repeat(50_000)}!`;
    const over = `  for_each = toset([${names}])\n`;
    const main =
      bucket("new").replace("{\n", `{\n${over}`) +
      move("aws_s3_bucket.old", 'aws_s3_bucket.new["a"]');
    const start = performance.now();
    delta({
      base: { "main.tf": bucket("old") },
      head: { "main.tf": main },
      baseConcerns: [concern("main.tf", 1)],
      headConcerns: [concern("main.tf", 1)],
      moved: { "": parseMovedBlocks(main) },
    });
    expect(performance.now() - start).toBeLessThan(2_000);
  });
});
