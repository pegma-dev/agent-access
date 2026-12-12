import {
  DEFAULT_LIMITS,
  MAX_LIMITS,
  type AgentAccessLimits,
} from "@pegma/agent-access";
import { createMemoryStore } from "@pegma/storage-core";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { normalizeConfiguration } from "../packages/agent-access/src/validation.js";
import { configuration, fixture } from "../test/fixtures.js";

const keys = Object.keys(DEFAULT_LIMITS) as (keyof AgentAccessLimits)[];

function publicConfiguration(limits: unknown) {
  return fixture(createMemoryStore(), {
    ...configuration(),
    limits: limits as Partial<AgentAccessLimits>,
  });
}

describe("public grant limit configuration", () => {
  it("preserves every default and uses them when limits are omitted", () => {
    expect(DEFAULT_LIMITS).toEqual({
      deviceLifetimeSeconds: 600,
      authRequestLifetimeSeconds: 600,
      codeLifetimeSeconds: 120,
      accessLifetimeSeconds: 900,
      refreshFamilyLifetimeSeconds: 604800,
      pollIntervalSeconds: 5,
      maxRotations: 128,
      maxRows: 300,
      maxInputBytes: 16384,
      maxScopes: 16,
      maxConflictAttempts: 4,
    });
    expect(normalizeConfiguration(configuration()).limits).toEqual(
      DEFAULT_LIMITS,
    );
    expect(
      normalizeConfiguration({ ...configuration(), limits: {} }).limits,
    ).toEqual(DEFAULT_LIMITS);
  });

  it("exports frozen defaults and ceilings with the same keys", () => {
    expect(Object.isFrozen(DEFAULT_LIMITS)).toBe(true);
    expect(Object.isFrozen(MAX_LIMITS)).toBe(true);
    expect(Object.keys(MAX_LIMITS).sort()).toEqual([...keys].sort());
    for (const key of keys)
      expect(MAX_LIMITS[key]).toBeGreaterThanOrEqual(DEFAULT_LIMITS[key]);
    expect(MAX_LIMITS).toEqual({
      ...DEFAULT_LIMITS,
      accessLifetimeSeconds: 86400,
      refreshFamilyLifetimeSeconds: 31536000,
      maxRotations: 40000,
      maxRows: 80005,
    });
    expect(MAX_LIMITS.maxRotations * 2 + 5).toBeLessThanOrEqual(
      MAX_LIMITS.maxRows,
    );
  });

  it("accepts all ceilings together without changing omitted defaults", () => {
    const normalized = normalizeConfiguration({
      ...configuration(),
      limits: MAX_LIMITS,
    });
    expect(normalized.limits).toEqual(MAX_LIMITS);
    expect(Object.isFrozen(normalized.limits)).toBe(true);
    expect(() => publicConfiguration(MAX_LIMITS)).not.toThrow();
  });

  it.each(keys)("accepts exactly MAX_LIMITS.%s", (key) => {
    const limits = { [key]: MAX_LIMITS[key] };
    expect(
      normalizeConfiguration({ ...configuration(), limits }).limits,
    ).toEqual({
      ...DEFAULT_LIMITS,
      ...limits,
      ...(key === "maxRotations" ? { maxRows: MAX_LIMITS.maxRows } : {}),
    });
    expect(() => publicConfiguration(limits)).not.toThrow();
  });

  it.each([
    [40000, 80005],
    [100, 300],
    [1000, 2005],
  ])(
    "scales omitted rows for explicit maxRotations %i to %i",
    (maxRotations, maxRows) => {
      const limits = normalizeConfiguration({
        ...configuration(),
        limits: { maxRotations },
      }).limits;
      expect(limits).toEqual({ ...DEFAULT_LIMITS, maxRotations, maxRows });
      expect(() => publicConfiguration({ maxRotations })).not.toThrow();
    },
  );

  it.each([8, 300, 80005])(
    "honors explicit maxRows %i with the highest rotation setting",
    (maxRows) => {
      const supplied = { maxRotations: 40000, maxRows };
      expect(
        normalizeConfiguration({ ...configuration(), limits: supplied }).limits,
      ).toEqual({ ...DEFAULT_LIMITS, ...supplied });
      expect(() => publicConfiguration(supplied)).not.toThrow();
    },
  );

  it("scales rows for non-enumerable own rotation limits and honors non-enumerable own row limits", () => {
    const supplied = Object.defineProperty({}, "maxRotations", {
      value: 1000,
    });
    expect(
      normalizeConfiguration({ ...configuration(), limits: supplied }).limits,
    ).toMatchObject({ maxRotations: 1000, maxRows: 2005 });
    Object.defineProperty(supplied, "maxRows", { value: 8 });
    expect(
      normalizeConfiguration({ ...configuration(), limits: supplied }).limits,
    ).toMatchObject({ maxRotations: 1000, maxRows: 8 });
  });

  it.each(keys)("rejects one over MAX_LIMITS.%s", (key) => {
    expect(() =>
      publicConfiguration({ [key]: MAX_LIMITS[key] + 1 }),
    ).toThrowError(expect.objectContaining({ code: "invalid_request" }));
  });

  const invalidNumbers = [
    ["zero", 0],
    ["negative", -1],
    ["fraction", 1.5],
    ["NaN", Number.NaN],
    ["positive infinity", Number.POSITIVE_INFINITY],
    ["negative infinity", Number.NEGATIVE_INFINITY],
    ["unsafe integer", Number.MAX_SAFE_INTEGER + 1],
    ["string", "1"],
    ["boolean", true],
    ["null", null],
    ["undefined", undefined],
    ["object", {}],
    ["array", [1]],
    ["bigint", 1n],
  ] as const;

  for (const key of keys) {
    it.each(invalidNumbers)(`rejects ${key}: %s`, (_name, candidate) => {
      expect(() => publicConfiguration({ [key]: candidate })).toThrowError(
        expect.objectContaining({ code: "invalid_request" }),
      );
    });
  }

  it.each(["unknown", "__proto__", "constructor", "toString"])(
    "rejects an own unknown or prototype key: %s",
    (key) => {
      expect(() => publicConfiguration({ [key]: 1 })).toThrowError(
        expect.objectContaining({ code: "invalid_request" }),
      );
    },
  );

  it("rejects inherited overrides and accessors without invoking them", () => {
    const inherited: unknown = Object.create({ maxRotations: 129 });
    expect(() => publicConfiguration(inherited)).toThrowError(
      expect.objectContaining({ code: "invalid_request" }),
    );
    let invoked = false;
    const accessor = Object.defineProperty({}, "maxRotations", {
      enumerable: true,
      get() {
        invoked = true;
        return 129;
      },
    });
    expect(() => publicConfiguration(accessor)).toThrowError(
      expect.objectContaining({ code: "invalid_request" }),
    );
    expect(invoked).toBe(false);
  });

  it("accepts null prototypes and validates non-enumerable own data properties", () => {
    const limits = Object.create(null) as Partial<AgentAccessLimits>;
    Object.defineProperty(limits, "accessLifetimeSeconds", {
      value: MAX_LIMITS.accessLifetimeSeconds,
    });
    expect(
      normalizeConfiguration({ ...configuration(), limits }).limits,
    ).toEqual({
      ...DEFAULT_LIMITS,
      accessLifetimeSeconds: MAX_LIMITS.accessLifetimeSeconds,
    });
    expect(() => publicConfiguration(limits)).not.toThrow();
    expect(() =>
      publicConfiguration(Object.defineProperty({}, "unknown", { value: 1 })),
    ).toThrowError(expect.objectContaining({ code: "invalid_request" }));
  });

  it("rejects symbol keys, class instances, and cross-realm limit containers", () => {
    class Limits {
      readonly accessLifetimeSeconds = DEFAULT_LIMITS.accessLifetimeSeconds;
    }
    const foreign: unknown = runInNewContext(
      "({ accessLifetimeSeconds: 900 })",
    );
    for (const limits of [{ [Symbol("limit")]: 1 }, new Limits(), foreign])
      expect(() => publicConfiguration(limits)).toThrowError(
        expect.objectContaining({ code: "invalid_request" }),
      );
  });

  it("preserves the minimum row and input-byte limits", () => {
    expect(() =>
      publicConfiguration({ maxRows: 8, maxInputBytes: 512 }),
    ).not.toThrow();
    for (const limits of [{ maxRows: 7 }, { maxInputBytes: 511 }])
      expect(() => publicConfiguration(limits)).toThrowError(
        expect.objectContaining({ code: "invalid_request" }),
      );
  });
});
