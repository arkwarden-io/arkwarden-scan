// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from "vitest";
import {
  addressKey,
  instanceKeysOf,
  isModuleAddress,
  moduleHops,
  normaliseAddress,
  qualify,
  stripIndices,
  stripModuleHops,
} from "#src/mcp/terraform/refactor/addresses";

describe("normaliseAddress", () => {
  it("collapses whitespace around dots and inside", () => {
    expect(normaliseAddress("  module.x . aws_s3_bucket.logs ")).toBe(
      "module.x.aws_s3_bucket.logs",
    );
  });
});

describe("the module hops", () => {
  const nested = 'module.env["eu.west"].module.data[0].aws_s3_bucket.this';

  it("strips every hop, a quoted key with a dot included", () => {
    expect(stripModuleHops(nested)).toBe("aws_s3_bucket.this");
  });

  it("names the calls outermost first, without their keys", () => {
    expect(moduleHops(nested)).toEqual(["env", "data"]);
    expect(moduleHops("aws_s3_bucket.this")).toEqual([]);
  });

  it("tells a module call from a resource", () => {
    expect(isModuleAddress("module.a")).toBe(true);
    expect(isModuleAddress('module.a["k"].module.b')).toBe(true);
    expect(isModuleAddress("module.a.aws_s3_bucket.b")).toBe(false);
  });
});

describe("addressKey", () => {
  it("is the leaf without hops or an instance suffix", () => {
    expect(addressKey("module.db.aws_db_instance.main[0]")).toBe("aws_db_instance.main");
  });
});

describe("the instance keys", () => {
  it("are listed as written, quotes kept, and stripped all at once", () => {
    const address = 'module.data["logs"].aws_instance.a[0]';
    expect(instanceKeysOf(address)).toEqual(['"logs"', "0"]);
    expect(stripIndices(address)).toBe("module.data.aws_instance.a");
  });
});

describe("qualify", () => {
  it("keeps the same address in two roots apart", () => {
    expect(qualify("prod", "aws_s3_bucket.a")).not.toBe(qualify("dev", "aws_s3_bucket.a"));
  });
});
