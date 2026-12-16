// SPDX-License-Identifier: AGPL-3.0-only
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { BaseFileSource } from "#src/utils/config/baseRefRead";

const baseRef = vi.hoisted(() => ({
  readFileAtBaseRef: vi.fn((): BaseFileSource => ({ kind: "unavailable" })),
}));
vi.mock("#src/utils/config/baseRefRead", () => baseRef);

import {
  BASELINE_FILENAME,
  baselineDelta,
  evaluateGate,
  loadBaselineForRun,
  loadResolvedLedger,
  nextBaseline,
  parseBaseline,
  parseBaselineFile,
  serializeBaseline,
  writeBaseline,
} from "#src/mcp/terraform/baseline";
import { lineageKeyOf, lineageResolver, repoFileReader } from "#src/mcp/terraform/lineage";
import type { Concern } from "#src/mcp/terraform/types";
import { compareText } from "#src/utils/compareText";

function concern(overrides: Partial<Concern> = {}): Concern {
  return {
    id: "abc123def456",
    source: "trivy",
    rule_id: "trivy:AVD-AWS-0088",
    severity: "high",
    category: "security",
    evidence: "S3 bucket is not encrypted",
    location: { file: "main.tf", line: 12 },
    remediation_hint: null,
    ...overrides,
  };
}

describe("nextBaseline — the resolved ledger", () => {
  const a = concern({ id: "a", rule_id: "trivy:A", location: { file: "a.tf", line: 1 } });
  const b = concern({ id: "b", rule_id: "trivy:B", location: { file: "b.tf", line: 2 } });

  it("records a previously accepted key that is gone, with what it stood for", () => {
    const first = nextBaseline([a, b], null, "2026-08-01");
    expect(first.resolved).toBeUndefined();
    expect(first.index?.[lineageKeyOf(a, null)]).toEqual({ rule_id: "trivy:A", file: "a.tf" });

    const second = nextBaseline([b], first, "2026-09-01");
    expect(second.keys).toEqual([lineageKeyOf(b, null)]);
    expect(second.resolved).toEqual([
      { key: lineageKeyOf(a, null), resolved_at: "2026-09-01", rule_id: "trivy:A", file: "a.tf" },
    ]);
  });

  it("keeps a ledger entry's original date across later writes", () => {
    const first = nextBaseline([a, b], null, "2026-08-01");
    const second = nextBaseline([b], first, "2026-09-01");
    const third = nextBaseline([b], second, "2026-10-01");
    expect(third.resolved?.[0]?.resolved_at).toBe("2026-09-01");
  });

  it("drops a ledger entry whose finding is back and re-accepted", () => {
    const first = nextBaseline([a, b], null, "2026-08-01");
    const second = nextBaseline([b], first, "2026-09-01");
    const third = nextBaseline([a, b], second, "2026-10-01");
    expect(third.resolved).toBeUndefined();
    expect(third.keys).toContain(lineageKeyOf(a, null));
  });

  it("round-trips through parseBaselineFile and tolerates a malformed ledger", () => {
    const written = nextBaseline([b], nextBaseline([a, b], null, "2026-08-01"), "2026-09-01");
    expect(parseBaselineFile(JSON.stringify(written))).toEqual(written);
    const garbage = JSON.stringify({
      version: 2,
      keys: ["k"],
      resolved: [{ key: 1 }, "x"],
      index: [],
    });
    expect(parseBaselineFile(garbage)).toEqual({ version: 2, keys: ["k"] });
  });

  it("writes the index and the ledger in key order, whatever order the scan found them in", () => {
    const rules = ["trivy:C", "trivy:D", "trivy:E", "trivy:F"];
    // reverse key order, so only an explicit sort puts them right
    const found = rules
      .map((rule_id) => concern({ rule_id, location: { file: `${rule_id}.tf`, line: 1 } }))
      .sort((x, y) => compareText(lineageKeyOf(y, null), lineageKeyOf(x, null)));
    const sorted = found.map((c) => lineageKeyOf(c, null)).reverse();

    const first = nextBaseline(found, null, "2026-08-01");
    expect(first.keys).toEqual(sorted);
    expect(Object.keys(first.index ?? {})).toEqual(sorted);

    const reversedPrevious = { ...first, keys: [...first.keys].reverse() };
    const second = nextBaseline([], reversedPrevious, "2026-09-01");
    expect(second.resolved?.map((e) => e.key)).toEqual(sorted);
  });

  it("writes no empty index, and resolves a key an index-less baseline accepted", () => {
    expect(nextBaseline([], null, "2026-08-01")).toStrictEqual({
      version: 2,
      created: "2026-08-01",
      keys: [],
    });
    // an older baseline file carries keys but no index
    expect(nextBaseline([], { version: 2, keys: ["k"] }, "2026-09-01")).toStrictEqual({
      version: 2,
      created: "2026-09-01",
      keys: [],
      resolved: [{ key: "k", resolved_at: "2026-09-01" }],
    });
  });

  it("parseBaselineFile keeps only well-typed ledger and index entries", () => {
    const raw = JSON.stringify({
      version: 2,
      created: 7,
      keys: ["k", 1],
      resolved: [
        null,
        { key: "only-key" },
        { resolved_at: "2026-09-01" },
        { key: "r", resolved_at: "2026-09-01", rule_id: 5, file: false },
      ],
      index: {
        a: { rule_id: "trivy:A" },
        b: { file: "b.tf" },
        c: null,
        d: { rule_id: "x", file: "d.tf" },
      },
    });
    expect(parseBaselineFile(raw)).toStrictEqual({
      version: 2,
      keys: ["k"],
      resolved: [{ key: "r", resolved_at: "2026-09-01" }],
      index: { d: { rule_id: "x", file: "d.tf" } },
    });
  });

  it("parseBaselineFile rejects what parseBaseline rejects, and survives a null index", () => {
    expect(parseBaselineFile("not json")).toBeNull();
    expect(parseBaselineFile(JSON.stringify({ version: 2, keys: "nope" }))).toBeNull();
    expect(
      parseBaselineFile(JSON.stringify({ version: 2, keys: ["k"], index: null })),
    ).toStrictEqual({
      version: 2,
      keys: ["k"],
    });
  });

  it("loadResolvedLedger is empty when there is no baseline", () => {
    const dir = mkdtempSync(join(tmpdir(), "baseline-ledger-"));
    try {
      expect(loadResolvedLedger(dir)).toEqual(new Map());
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("writeBaseline carries the ledger forward from the file on disk", () => {
    const dir = mkdtempSync(join(tmpdir(), "baseline-ledger-"));
    try {
      writeBaseline(dir, [a, b], "2026-08-01");
      writeBaseline(dir, [b], "2026-09-01");
      const onDisk = JSON.parse(readFileSync(join(dir, BASELINE_FILENAME), "utf-8"));
      expect(onDisk.resolved).toEqual([
        { key: lineageKeyOf(a, null), resolved_at: "2026-09-01", rule_id: "trivy:A", file: "a.tf" },
      ]);
      expect(loadResolvedLedger(dir)).toEqual(new Map([[lineageKeyOf(a, null), "2026-09-01"]]));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("serializeBaseline / parseBaseline", () => {
  it("round-trips the line-independent keys, sorted", () => {
    const a = concern({ id: "a", rule_id: "trivy:A", location: { file: "a.tf", line: 1 } });
    const b = concern({ id: "b", rule_id: "trivy:B", location: { file: "b.tf", line: 2 } });
    const file = serializeBaseline([b, a], "2026-06-16");
    expect(file.version).toBe(2);
    expect(file.keys).toEqual([lineageKeyOf(a, null), lineageKeyOf(b, null)].sort());
    const parsed = parseBaseline(JSON.stringify(file));
    expect(parsed?.has(lineageKeyOf(a, null))).toBe(true);
  });

  it("returns null for malformed or shapeless JSON", () => {
    expect(parseBaseline("not json")).toBeNull();
    expect(parseBaseline("{}")).toBeNull();
    expect(parseBaseline(JSON.stringify({ version: 2, keys: "nope" }))).toBeNull();
    expect(parseBaseline("null")).toBeNull();
  });

  it("drops non-string keys rather than letting them match nothing silently", () => {
    expect(parseBaseline(JSON.stringify({ version: 2, keys: ["a", 1, null, "b"] }))).toEqual(
      new Set(["a", "b"]),
    );
  });
});

describe("evaluateGate", () => {
  it("with no baseline, gates on any high/critical (default High)", () => {
    const high = concern({ id: "h", severity: "high" });
    const low = concern({
      id: "l",
      severity: "low",
      rule_id: "tflint:x",
      location: { file: "x.tf", line: 1 },
    });
    const gate = evaluateGate([high, low], null);
    expect(gate.hasBaseline).toBe(false);
    expect(gate.newConcerns).toHaveLength(2); // everything is "new"
    expect(gate.gating).toHaveLength(1); // only the high fails the gate
    expect(gate.pass).toBe(false);
  });

  it("passes when only low/medium are new", () => {
    const med = concern({ id: "m", severity: "medium" });
    expect(evaluateGate([med], null).pass).toBe(true);
  });

  it("fails only on NEW high/critical above a baseline", () => {
    const known = concern({ id: "known", severity: "critical" });
    const fresh = concern({
      id: "fresh",
      severity: "high",
      rule_id: "trivy:NEW",
      location: { file: "new.tf", line: 9 },
    });
    const baseline = new Set([lineageKeyOf(known, null)]);
    const gate = evaluateGate([known, fresh], baseline);
    expect(gate.newConcerns.map((c) => c.id)).toEqual(["fresh"]);
    expect(gate.gating.map((c) => c.id)).toEqual(["fresh"]);
    expect(gate.pass).toBe(false);
  });

  it("passes when the only high/critical findings are already in the baseline", () => {
    const known = concern({ id: "known", severity: "critical" });
    const gate = evaluateGate([known], new Set([lineageKeyOf(known, null)]));
    expect(gate.newConcerns).toHaveLength(0);
    expect(gate.pass).toBe(true);
    expect(gate.hasBaseline).toBe(true);
  });

  it("defaults to a High threshold: high and critical fail it, medium does not", () => {
    for (const severity of ["critical", "high"] as const) {
      expect(evaluateGate([concern({ severity })], null).pass).toBe(false);
    }
    for (const severity of ["medium", "low", "info"] as const) {
      expect(evaluateGate([concern({ severity })], null).pass).toBe(true);
    }
  });
});

describe("loadBaselineForRun — the baseline the gate applies", () => {
  const dirs: string[] = [];
  afterEach(() => {
    vi.unstubAllEnvs();
    baseRef.readFileAtBaseRef.mockReset();
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });
  const doc = (...keys: string[]) => JSON.stringify({ version: 2, keys });
  const checkout = (head?: string) => {
    const dir = mkdtempSync(join(tmpdir(), "baseline-run-"));
    dirs.push(dir);
    if (head !== undefined) writeFileSync(join(dir, BASELINE_FILENAME), head, "utf-8");
    return dir;
  };
  const onBase = (raw?: string) =>
    baseRef.readFileAtBaseRef.mockReturnValue(
      raw === undefined
        ? { kind: "absent", ref: "origin/main" }
        : { kind: "file", ref: "origin/main", raw },
    );
  const DIFFERS =
    `${BASELINE_FILENAME} differs from the base ref (origin/main) — gating against the BASE ` +
    "baseline so this change cannot accept its own findings. It takes effect once merged.";

  const UNREAD =
    `could not read the base ref (main) to resolve ${BASELINE_FILENAME}, so no baseline ` +
    "applies — a change cannot accept its own findings. A shallow clone causes this; " +
    "`fetch-depth: 0` restores the check.";

  it("applies NO baseline, never this ref's copy, when the base cannot be read", () => {
    baseRef.readFileAtBaseRef.mockReturnValue({ kind: "unavailable" });
    expect(loadBaselineForRun(checkout(doc("k1")), "main")).toStrictEqual({
      keys: null,
      note: UNREAD,
    });
  });

  it("applies no baseline when neither side can supply one", () => {
    baseRef.readFileAtBaseRef.mockReturnValue({ kind: "unavailable" });
    expect(loadBaselineForRun(checkout(), "main")).toStrictEqual({ keys: null, note: UNREAD });
    onBase();
    expect(loadBaselineForRun(checkout(), "main")).toStrictEqual({ keys: null });
  });

  it("gates against the base copy when the PR deletes the baseline", () => {
    onBase(doc("k1"));
    expect(loadBaselineForRun(checkout(), "main")).toStrictEqual({
      keys: new Set(["k1"]),
      note: DIFFERS,
    });
  });

  it("notices a PR that swaps one accepted key for another of the same count", () => {
    onBase(doc("k1", "k2"));
    expect(loadBaselineForRun(checkout(doc("k1", "k3")), "main")).toStrictEqual({
      keys: new Set(["k1", "k2"]),
      note: DIFFERS,
    });
  });

  it("notices a PR that drops an accepted key", () => {
    onBase(doc("k1", "k2"));
    expect(loadBaselineForRun(checkout(doc("k1")), "main")).toStrictEqual({
      keys: new Set(["k1", "k2"]),
      note: DIFFERS,
    });
  });

  it("is silent when both sides hold the same keys in any order", () => {
    onBase(doc("k2", "k1"));
    expect(loadBaselineForRun(checkout(doc("k1", "k2")), "main")).toStrictEqual({
      keys: new Set(["k1", "k2"]),
    });
  });

  it("reads the base ref from GITHUB_BASE_REF by default, trimmed", () => {
    vi.stubEnv("GITHUB_BASE_REF", " main ");
    onBase(doc("k1"));
    expect(loadBaselineForRun(checkout(doc("k1", "k2")))).toStrictEqual({
      keys: new Set(["k1"]),
      note: DIFFERS,
    });
    expect(baseRef.readFileAtBaseRef).toHaveBeenCalledWith(
      expect.any(String),
      "main",
      BASELINE_FILENAME,
    );
  });

  it("treats a blank GITHUB_BASE_REF as a non-PR run", () => {
    vi.stubEnv("GITHUB_BASE_REF", "  ");
    expect(loadBaselineForRun(checkout(doc("k1")))).toStrictEqual({ keys: new Set(["k1"]) });
    expect(baseRef.readFileAtBaseRef).not.toHaveBeenCalled();
  });
});

describe("baselineDelta", () => {
  it("splits the active set into added / fixed / unchanged by line-independent key", () => {
    const carried = concern({ rule_id: "trivy:A", location: { file: "a.tf", line: 1 } });
    const fresh = concern({ rule_id: "trivy:B", location: { file: "b.tf", line: 1 } });
    // baseline knew only `carried`; `fresh` is new, nothing was fixed.
    const delta = baselineDelta([carried, fresh], new Set([lineageKeyOf(carried, null)]));
    expect(delta).toEqual({ added: 1, fixed: 0, unchanged: 1 });
  });

  it("counts a baseline key absent from the active set as fixed", () => {
    const carried = concern({ rule_id: "trivy:A", location: { file: "a.tf", line: 1 } });
    const goneKey = lineageKeyOf(
      concern({ rule_id: "trivy:Z", location: { file: "z.tf", line: 1 } }),
      null,
    );
    const delta = baselineDelta([carried], new Set([lineageKeyOf(carried, null), goneKey]));
    expect(delta).toEqual({ added: 0, fixed: 1, unchanged: 1 });
  });

  it("matches on the key, so a line shift is neither a new finding nor a fix", () => {
    const before = concern({ rule_id: "trivy:A", location: { file: "a.tf", line: 5 } });
    const shifted = concern({ rule_id: "trivy:A", location: { file: "a.tf", line: 42 } });
    const delta = baselineDelta([shifted], new Set([lineageKeyOf(before, null)]));
    expect(delta).toEqual({ added: 0, fixed: 0, unchanged: 1 });
  });
});

describe("the baseline keys a finding on its resource, not only its file", () => {
  const TWO_BUCKETS = (n: string[]) =>
    n.map((name) => `resource "aws_s3_bucket" "${name}" {\n  bucket = "${name}"\n}\n`).join("\n");
  const at = (line: number) =>
    concern({
      id: `at-${line}`,
      rule_id: "checkov:CKV_AWS_18",
      location: { file: "main.tf", line },
    });
  const lineage = (text: string) => lineageResolver((rel) => (rel === "main.tf" ? text : null));

  it("fails a NEW resource that breaks a rule the baseline accepted in the same file", () => {
    const before = TWO_BUCKETS(["a"]);
    const accepted = serializeBaseline([at(1)], "2026-12-16", lineage(before));
    const after = TWO_BUCKETS(["a", "b"]);
    const gate = evaluateGate([at(1), at(5)], new Set(accepted.keys), "high", lineage(after));
    expect(gate.newConcerns.map((c) => c.id)).toEqual(["at-5"]);
    expect(gate.pass).toBe(false);
  });

  it("still accepts the same resource's finding after a line shift above it", () => {
    const accepted = serializeBaseline([at(1)], "2026-12-16", lineage(TWO_BUCKETS(["a"])));
    const shifted = `# a comment\n# another\n${TWO_BUCKETS(["a"])}`;
    const gate = evaluateGate([at(3)], new Set(accepted.keys), "high", lineage(shifted));
    expect(gate.newConcerns).toHaveLength(0);
    expect(gate.pass).toBe(true);
  });

  it("counts the hits of one resource: one more of an accepted rule is new", () => {
    const text = 'resource "aws_security_group" "g" {\n  a {}\n  b {}\n  c {}\n}\n';
    const hit = (line: number) =>
      concern({
        id: `g-${line}`,
        rule_id: "checkov:CKV_AWS_24",
        location: { file: "main.tf", line },
      });
    const accepted = serializeBaseline([hit(2), hit(3)], "2026-12-16", lineage(text));
    const gate = evaluateGate(
      [hit(2), hit(3), hit(4)],
      new Set(accepted.keys),
      "high",
      lineage(text),
    );
    expect(gate.newConcerns.map((c) => c.id)).toEqual(["g-4"]);
  });

  it("writeBaseline reads the scanned files, so what it writes is what the gate looks up", () => {
    const dir = mkdtempSync(join(tmpdir(), "baseline-resource-"));
    try {
      writeFileSync(join(dir, "main.tf"), TWO_BUCKETS(["a"]));
      const written = writeBaseline(dir, [at(1)], "2026-12-16");
      writeFileSync(join(dir, "main.tf"), TWO_BUCKETS(["a", "b"]));
      const gate = evaluateGate(
        [at(1), at(5)],
        new Set(written.keys),
        "high",
        lineageResolver(repoFileReader(dir)),
      );
      expect(gate.newConcerns.map((c) => c.id)).toEqual(["at-5"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads no baseline of another version, and says so", () => {
    expect(parseBaseline(JSON.stringify({ version: 1, keys: ["k"] }))).toBeNull();
    expect(parseBaseline(JSON.stringify({ keys: ["k"] }))).toBeNull();
    const dir = mkdtempSync(join(tmpdir(), "baseline-version-"));
    try {
      writeFileSync(join(dir, BASELINE_FILENAME), JSON.stringify({ version: 1, keys: ["k"] }));
      const loaded = loadBaselineForRun(dir, { kind: "not-a-pr" });
      expect(loaded.keys).toBeNull();
      expect(loaded.note).toContain("not a version 2 baseline");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
