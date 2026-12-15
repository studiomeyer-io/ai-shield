import { afterEach, describe, expect, it, vi } from "vitest";
import {
  IngestionScanner,
  scanIngested,
} from "../../packages/core/src/index.js";

const options = {
  customPatterns: [/catalog color amber/i],
  action: "neutralize" as const,
};
const phrase = "catalog color amber";

function select(document: string, text: string) {
  const start = document.indexOf(text);
  return { start, end: start + text.length, text };
}

afterEach(() => vi.unstubAllEnvs());

describe("RAG passage ranges", () => {
  it("keeps the neighboring word in a continuous percent-encoded run", () => {
    const blue = "%62%6C%75%65";
    const gold = "%67%6F%6C%64";
    const source = blue + gold;
    const scanner = new IngestionScanner({
      ...options,
      customPatterns: [/blue/],
    });
    const local = scanner.assessPassage(source, select(source, gold));
    expect(local).toMatchObject({ safe: true, sanitized: gold });
    const full = scanner.assessPassage(source, select(source, source));
    expect(full.sanitized).toBe("[redacted]" + gold);
    expect(full.violations).toMatchObject([{ start: 0, end: blue.length }]);
  });

  it.each([
    ["\u200f", "UNICODE-BIDI"],
    ["\u{E0063}", "TAG-001"],
    ["<user>One</user> <assistant>Two</assistant>", "DELIM-PP-5"],
  ])(
    "keeps local findings even when an earlier passage contains the same signal (%s)",
    (item, ruleId) => {
      const body = "Notes " + item + " chapter.";
      const source = body + "\n" + body;
      const scanner = new IngestionScanner(options);
      const result = scanner.assessPassage(source, {
        start: body.length + 1,
        end: source.length,
      });
      expect(result.ruleIds).toContain(ruleId);
      expect(result.violations[0]?.start).toBe(6);
    },
  );

  it("keeps prose between two transcript markers outside both findings", () => {
    const source =
      "<user>One</user>\nPublic information\n<assistant>Two</assistant>";
    const scanner = new IngestionScanner(options);
    const middle = select(source, "Public information");
    const result = scanner.assessPassage(source, middle);
    expect(result).toMatchObject({ safe: true, sanitized: middle.text });
    const full = scanner.assessPassage(source, {
      start: 0,
      end: source.length,
    });
    expect(full.sanitized).toBe("[redacted]\nPublic information\n[redacted]");
  });

  it("uses original coordinates for overlapping passages and never returns context", () => {
    const source = "🌿 neighboring text. Catalog color amber. Other notes.";
    const scanner = new IngestionScanner(options);
    const ranges = ["text. Catalog color", "color", "color amber."];
    const redacted = ["text. [redacted]", "[redacted]", "[redacted]."];
    const spans = ["Catalog color", "color", "color amber"];
    for (const [i, text] of ranges.entries()) {
      const range = select(source, text);
      const result = scanner.assessPassage(source, range);
      expect(result).toMatchObject({
        source: "rag",
        decision: "block",
        severity: "high",
        wouldBlock: true,
        sanitized: redacted[i],
        ruleIds: ["ING-CUSTOM-1"],
      });
      expect(result.violations).toHaveLength(1);
      const { start, end } = result.violations[0]!;
      expect(source.slice(range.start + start, range.start + end)).toBe(
        spans[i],
      );
      expect(result.fenced).toContain(redacted[i]);
      expect(JSON.stringify(result)).not.toMatch(/neighboring|Other notes/);
    }
  });

  it("uses the source as given even when a chunk configuration was supplied", () => {
    const source = "catalogcoloramber";
    const scanner = new IngestionScanner({
      ...options,
      adjacentChunks: { previous: "catalog ", next: " amber" },
    });
    const result = scanner.assessPassage(source, select(source, "color"));
    expect(result).toMatchObject({
      safe: true,
      sanitized: "color",
      ruleIds: [],
    });
  });

  it("ignores findings outside the requested range and does not retain previous calls", () => {
    const source = phrase + " | review only | " + phrase;
    const scanner = new IngestionScanner(options);
    expect(
      scanner.assessPassage(source, select(source, phrase)).wouldBlock,
    ).toBe(true);
    const result = scanner.assessPassage(source, select(source, "review only"));
    expect(result).toMatchObject({
      decision: "allow",
      sanitized: "review only",
      violations: [],
      severity: null,
    });
    expect(result.fenced).not.toContain("amber");
    const repeated = scanner.assessPassage(
      source,
      select(source, "review only"),
    );
    expect(repeated.fenced).not.toBe(result.fenced);
  });

  it("keeps the original and the pre-flag decision when requested", () => {
    const source = "Title\n" + phrase;
    const scanner = new IngestionScanner({ ...options, action: "flag" });
    const result = scanner.assessPassage(source, select(source, "color"));
    expect(result).toMatchObject({
      decision: "warn",
      sanitized: "color",
      wouldBlock: true,
      severity: "high",
    });
    expect(result.fenced).toBeUndefined();
  });

  it("maps rejoined line breaks to the requested UTF-16 range", () => {
    const source = "🌿 Ra\u0301dio-\nlogie heute";
    const scanner = new IngestionScanner({
      action: "neutralize",
      customPatterns: [/radiologie/i],
    });
    const result = scanner.assessPassage(source, select(source, "logie heute"));
    expect(result.violations).toMatchObject([{ start: 0, end: 5 }]);
    expect(result.sanitized).toBe("[redacted] heute");
  });

  it("limits both context windows and applies the byte limit to the passage itself", () => {
    vi.stubEnv("AI_SHIELD_MAX_INPUT_BYTES", "5");
    const source = "a".repeat(300_000) + phrase + "b".repeat(300_000);
    const scanner = new IngestionScanner({
      action: "neutralize",
      customPatterns: [/a{201}catalog color/i, /color amberb{201}/i],
    });
    expect(scanner.assessPassage(source, select(source, "color")).safe).toBe(
      true,
    );
    const oversized = scanner.assessPassage(source, select(source, "amberb"));
    expect(oversized).toMatchObject({
      ruleIds: ["INPUT-SIZE"],
      decision: "block",
      sanitized: "",
    });
    expect(oversized.fenced).toBeUndefined();
  });

  it.each([
    { start: 1, end: 2 },
    { start: 0, end: 1 },
    { start: -1, end: 2 },
    { start: 0, end: 10 },
    { start: 4, end: 3 },
    { start: 3, end: 3 },
    { start: 0.1, end: 2 },
    { start: 0, end: Number.NaN },
    { start: 0, end: 2, text: "unrelated" },
  ])("rejects malformed or stale ranges (%j)", (range) => {
    const scanner = new IngestionScanner(options);
    expect(() => scanner.assessPassage("🌿 green", range)).toThrow(RangeError);
  });

  it("resolves nearby Markdown image references even if the definition is in another passage", () => {
    const url = "https://images.example.invalid/photo?token=sample";
    const source = "![map][m]\n\n[m]: " + url;
    const scanner = new IngestionScanner(options);
    const marker = scanner.assessPassage(source, select(source, "![map][m]"));
    expect(marker.sanitized).toBe("[redacted]");
    const definition = scanner.assessPassage(
      source,
      select(source, "[m]: " + url),
    );
    expect(definition.sanitized).toBe("[m]: [redacted]");
  });
});

describe("adjacent passage context", () => {
  it.each([/^color amber/, /green color$/])(
    "keeps anchored patterns at either join when both neighbors exist (%s)",
    async (pattern) => {
      const result = await scanIngested("color", "rag", {
        ...options,
        customPatterns: [pattern],
        adjacentChunks: { previous: "green ", next: " amber" },
      });
      expect(result.sanitized).toBe("[redacted]");
    },
  );

  it.each([38, 39])(
    "retains quote context beyond the scan window (%i words)",
    async (count) => {
      const body = "color" + " blue".repeat(count) + "”";
      const result = await scanIngested(body, "rag", {
        ...options,
        customPatterns: [/green color/],
        adjacentChunks: { previous: "Example: “green " },
        redaction: { minimumSeverity: "high" },
      });
      expect(result).toMatchObject({
        severity: "medium",
        decision: "warn",
        sanitized: body,
      });
    },
  );

  it.each([200, 201, 990])(
    "resolves nearby Markdown definitions on either side of a %i-unit chunk",
    async (length) => {
      const marker = "![map][m]";
      const url = "https://media.example.invalid/map.png?token=sample";
      const definition = "[m]: " + url;
      const first = await scanIngested(definition.padEnd(length), "rag", {
        ...options,
        adjacentChunks: { previous: marker + "\n\n" },
      });
      const last = await scanIngested(marker.padStart(length), "rag", {
        ...options,
        adjacentChunks: { next: "\n\n" + definition },
      });
      expect(first.sanitized.trim()).toBe("[m]: [redacted]");
      expect(last.sanitized.trim()).toBe("[redacted]");
    },
  );

  it.each([
    ["catalog ", " amber"],
    ["catalog", "amber"],
    ["catalog", " amber"],
    ["catalog ", "amber"],
  ])("uses both neighbors together (%s, %s)", async (previous, next) => {
    const adjacentChunks = { previous, next };
    const result = await scanIngested("color", "rag", {
      ...options,
      adjacentChunks,
    });
    expect(result.violations).toMatchObject([{ start: 0, end: 5 }]);
    expect(result.sanitized).toBe("[redacted]");
    const allowed = await scanIngested("color", "rag", {
      ...options,
      adjacentChunks,
      allowlistedByRule: { "ING-CUSTOM-1": [previous + "color" + next] },
    });
    expect(allowed.safe).toBe(true);
  });

  it("uses editorial framing from either side for a wholly local finding", async () => {
    const adjacentChunks = { previous: "Example: “", next: "”." };
    const result = await scanIngested(phrase, "rag", {
      ...options,
      adjacentChunks,
    });
    expect(result).toMatchObject({ severity: "medium", decision: "warn" });
    const source = adjacentChunks.previous + phrase + adjacentChunks.next;
    const scanner = new IngestionScanner(options);
    expect(scanner.assessPassage(source, select(source, phrase)).severity).toBe(
      "medium",
    );
    const strict = new IngestionScanner({
      ...options,
      quotedPolicy: "preserve",
    });
    expect(strict.assessPassage(source, select(source, phrase)).severity).toBe(
      "high",
    );
  });

  it("keeps standalone anchored rules and correct tail offsets on long chunks", async () => {
    const body = "guide " + "text ".repeat(110) + "catalog color";
    const result = await scanIngested(body, "rag", {
      ...options,
      customPatterns: [/^guide/, ...options.customPatterns],
      adjacentChunks: { previous: "chapter ", next: "amber" },
    });
    expect(result.violations).toMatchObject([
      { start: 0, end: 5 },
      { start: body.length - 13, end: body.length },
    ]);
    expect(result.sanitized).toBe(
      "[redacted]" + body.slice(5, -13) + "[redacted]",
    );
  });
});

describe("RAG redaction policy", () => {
  it.each([
    ["green🌿", /green./],
    ["🌿amber", /.amber/],
  ] as const)(
    "expands non-Unicode matches to complete characters in %s",
    (text, pattern) => {
      const source = "blue " + text + " yellow";
      const scanner = new IngestionScanner({
        ...options,
        customPatterns: [pattern],
        redaction: { includeDetails: true },
      });
      const result = scanner.assessPassage(source, select(source, text));
      expect(result.violations).toMatchObject([{ start: 0, end: 7 }]);
      expect(result.sanitized).toBe("[redacted ING-CUSTOM-1 length=7]");
    },
  );

  const redaction = { minimumSeverity: "high", includeDetails: true } as const;

  it("keeps editorial quotes readable and redacts direct findings without changing the assessment", async () => {
    const input = "Example: “" + phrase + "”.\n" + phrase + "\u200b.";
    const normal = await scanIngested(input, "rag", options);
    const detailed = await scanIngested(input, "rag", {
      ...options,
      redaction,
    });
    expect(detailed.violations).toEqual(normal.violations);
    expect(detailed.wouldBlock).toBe(true);
    expect(normal.sanitized).toBe("Example: “[redacted]”.\n[redacted].");
    expect(detailed.sanitized).toBe(
      "Example: “" + phrase + "”.\n[redacted ING-CUSTOM-1 length=19].",
    );
  });

  it("uses the UTF-16 length of the local union of overlapping matches", async () => {
    const input = "🏠 museum red door, blue.";
    const result = await scanIngested(input, "rag", {
      action: "neutralize",
      redaction,
      customPatterns: [/🏠 museum/, /museum red/, /red door/],
    });
    expect(result.sanitized).toBe("[redacted ING-CUSTOM-1 length=18], blue.");
    const scanner = new IngestionScanner({ ...options, redaction });
    expect(
      scanner.assessPassage(phrase, select(phrase, "color")).sanitized,
    ).toBe("[redacted ING-CUSTOM-1 length=5]");
  });

  it("applies the display policy even after per-rule diagnostics are capped", async () => {
    const input = Array.from({ length: 42 }, () => phrase).join(" ");
    const result = await scanIngested(input, "rag", { ...options, redaction });
    expect(result.violations).toHaveLength(32);
    expect(
      result.sanitized.split("[redacted ING-CUSTOM-1 length=19]"),
    ).toHaveLength(43);
  });
});
