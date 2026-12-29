import { describe, expect, it } from "vitest";
import {
  cn,
  errorMessage,
  formatMs,
  formatNumber,
  formatPercent,
  formatRate,
  initials,
  isUuid,
  parseJsonRecord,
  prettyJson,
  riskTone,
  safeJsonParse,
  shortId,
  splitList,
  titleCase,
} from "@/lib/utils";

describe("formatRate", () => {
  it("formats 0..1 fractions as percentages", () => {
    expect(formatRate(0.9567)).toBe("95.7%");
    expect(formatRate(1)).toBe("100.0%");
    expect(formatRate(0)).toBe("0.0%");
    expect(formatRate(0.05, 0)).toBe("5%");
  });

  it("returns an em dash for missing values", () => {
    expect(formatRate(null)).toBe("—");
    expect(formatRate(undefined)).toBe("—");
    expect(formatRate(Number.NaN)).toBe("—");
  });
});

describe("formatMs", () => {
  it("uses three decimals below 1 ms", () => {
    expect(formatMs(0.4567)).toBe("0.457 ms");
  });

  it("uses two decimals below 10 ms and whole milliseconds below 1 s", () => {
    expect(formatMs(5.678)).toBe("5.68 ms");
    expect(formatMs(17.2)).toBe("17 ms");
    expect(formatMs(200)).toBe("200 ms");
  });

  it("converts seconds from 1000 ms", () => {
    expect(formatMs(1500)).toBe("1.50 s");
  });

  it("returns an em dash for missing values", () => {
    expect(formatMs(null)).toBe("—");
    expect(formatMs(Number.NaN)).toBe("—");
  });
});

describe("formatNumber and formatPercent", () => {
  it("formats numbers with at most one fraction digit", () => {
    expect(formatNumber(1234.56)).toBe("1,234.6");
    expect(formatNumber(42)).toBe("42");
    expect(formatNumber(null)).toBe("—");
    expect(formatNumber(Number.NaN)).toBe("—");
  });

  it("formats already-scaled percentages", () => {
    expect(formatPercent(12.345)).toBe("12.3%");
    expect(formatPercent(12.345, 2)).toBe("12.35%");
    expect(formatPercent(undefined)).toBe("—");
  });
});

describe("parseJsonRecord", () => {
  it("treats blank input as an empty object", () => {
    expect(parseJsonRecord("   ")).toEqual({ ok: true, value: {} });
  });

  it("accepts JSON objects", () => {
    expect(parseJsonRecord('{"tool":"search","limit":3}')).toEqual({
      ok: true,
      value: { tool: "search", limit: 3 },
    });
  });

  it("rejects arrays, primitives and null", () => {
    for (const input of ["[1,2]", '"text"', "42", "true", "null"]) {
      const result = parseJsonRecord(input);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.error).toMatch(/JSON object/);
    }
  });

  it("reports JSON syntax errors", () => {
    const result = parseJsonRecord("{bad json");
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error.length).toBeGreaterThan(0);
  });
});

describe("safeJsonParse", () => {
  it("returns ok results and error details", () => {
    expect(safeJsonParse<{ a: number }>('{"a":1}')).toEqual({ ok: true, value: { a: 1 } });
    const failed = safeJsonParse("{");
    expect(failed.ok).toBe(false);
  });
});

describe("isUuid", () => {
  it("matches canonical UUIDs, including uppercase and surrounding whitespace", () => {
    expect(isUuid("11111111-1111-4111-8111-111111111111")).toBe(true);
    expect(isUuid("  ABCDEF12-3456-7890-ABCD-EF1234567890 ")).toBe(true);
  });

  it("rejects non-UUID values", () => {
    expect(isUuid("not-a-uuid")).toBe(false);
    expect(isUuid("11111111-1111-4111-8111-11111111111")).toBe(false);
    expect(isUuid("")).toBe(false);
    expect(isUuid(null)).toBe(false);
    expect(isUuid(undefined)).toBe(false);
  });
});

describe("text helpers", () => {
  it("title-cases snake_case and kebab-case values", () => {
    expect(titleCase("prompt_injection")).toBe("Prompt Injection");
    expect(titleCase("tool-poisoning")).toBe("Tool Poisoning");
    expect(titleCase(null)).toBe("—");
  });

  it("shortens long identifiers only", () => {
    expect(shortId("abcdefghij", 8)).toBe("abcdefgh…");
    expect(shortId("abc", 8)).toBe("abc");
    expect(shortId(null)).toBe("—");
  });

  it("splits comma-separated lists and drops blanks", () => {
    expect(splitList("alpha, beta ,, gamma ")).toEqual(["alpha", "beta", "gamma"]);
    expect(splitList("")).toEqual([]);
  });

  it("derives initials from the first two words", () => {
    expect(initials("Ada Lovelace")).toBe("AL");
    expect(initials("grace")).toBe("G");
    expect(initials("Alan Mathison Turing")).toBe("AM");
  });

  it("pretty prints JSON and survives circular values", () => {
    expect(prettyJson({ a: 1 })).toBe('{\n  "a": 1\n}');
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(prettyJson(circular)).toBe("[object Object]");
  });
});

describe("errorMessage", () => {
  it("unwraps Error instances, strings and unknown values", () => {
    expect(errorMessage(new Error("boom"))).toBe("boom");
    expect(errorMessage("plain")).toBe("plain");
    expect(errorMessage({ nope: true })).toBe("Unexpected error");
    expect(errorMessage(null)).toBe("Unexpected error");
  });
});

describe("riskTone, cn and misc", () => {
  it("maps risk levels to tones", () => {
    expect(riskTone("critical")).toBe("critical");
    expect(riskTone("high")).toBe("high");
    expect(riskTone("medium")).toBe("medium");
    expect(riskTone("low")).toBe("low");
    expect(riskTone("other")).toBe("neutral");
    expect(riskTone(null)).toBe("neutral");
  });

  it("merges class names", () => {
    expect(cn("px-2", false && "hidden", "px-4")).toBe("px-4");
  });
});
