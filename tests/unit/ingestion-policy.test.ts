import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AIShield,
  HeuristicScanner,
  scanIngested,
} from "../../packages/core/src/index.js";

const marker = /sample orange/gi;
const options = { customPatterns: [marker] };

afterEach(() => vi.unstubAllEnvs());

describe("Ingestion decisions and evidence", () => {
  it("reports severity, a distinct rule score, and original UTF-16 offsets", async () => {
    const input = "🌿 Sample orange, Café und Sample orange.";
    marker.lastIndex = 99;
    const result = await scanIngested(input, "rag", options);

    expect(result).toMatchObject({
      decision: "block",
      severity: "high",
      score: 0.4,
      ruleIds: ["ING-CUSTOM-1"],
      sanitized: "",
    });
    expect(result.violations.map(({ start, end }) => [start, end])).toEqual([
      [3, 16],
      [27, 40],
    ]);
    expect(marker.lastIndex).toBe(99);
  });

  it("projects normalized and rejoined text onto the original span", async () => {
    const input = "👋\nRa\u2067dió-\nlogie am Dienstag.";
    const result = await scanIngested(input, "rag", {
      customPatterns: [/radiologie/i],
      action: "neutralize",
    });
    const match = result.violations.find(
      ({ ruleId }) => ruleId === "ING-CUSTOM-1",
    );
    expect(match).toBeDefined();
    expect(input.slice(match!.start, match!.end)).toBe("Ra\u2067dió-\nlogie");
    expect(result.ruleIds).toContain("UNICODE-BIDI");
    expect(result.sanitized).toBe("👋\n[redacted] am Dienstag.");
  });

  it("keeps the original in flag mode and leaves neutralized text untrusted", async () => {
    const input = "Sample orange and ![a][cover]\u200b.";
    const flag = await scanIngested(input, "rag", {
      ...options,
      action: "flag",
    });
    const neutral = await scanIngested(input, "rag", {
      ...options,
      action: "neutralize",
    });
    expect(flag).toMatchObject({
      safe: false,
      decision: "warn",
      wouldBlock: true,
      severity: "high",
      sanitized: input,
    });
    expect(neutral).toMatchObject({
      safe: false,
      decision: "block",
      wouldBlock: true,
      severity: "high",
      sanitized: "[redacted] and !\\[a][cover].",
    });
  });

  it("applies a rule allowlist to exact original spans and honors disabled IDs", async () => {
    const input = "Sample orange, then sample orange.";
    const allow = await scanIngested(input, "rag", {
      ...options,
      allowlistedByRule: { "ING-CUSTOM-1": ["Sample orange"] },
    });
    expect(allow.violations.map(({ start }) => start)).toEqual([20]);
    const disabled = await scanIngested(input, "rag", {
      ...options,
      disabledRuleIds: ["ING-CUSTOM-1"],
    });
    expect(disabled).toMatchObject({ safe: true, severity: null, ruleIds: [] });
  });

  it("uses the individual source spans even when diagnostic output is capped", async () => {
    const input = Array.from({ length: 40 }, () => "sample orange").join(
      " water ",
    );
    const allow = await scanIngested(input, "rag", {
      ...options,
      allowlistedByRule: { "ING-CUSTOM-1": ["sample orange"] },
    });
    const neutral = await scanIngested(input, "rag", {
      ...options,
      action: "neutralize",
    });
    expect(allow.safe).toBe(true);
    expect(neutral.violations).toHaveLength(32);
    expect(neutral.sanitized).toBe(
      Array.from({ length: 40 }, () => "[redacted]").join(" water "),
    );
    expect(neutral.fenced).toMatch(
      /<UNTRUSTED_CONTENT boundary="([0-9a-f]{32})"[^>]+>[\s\S]+<\/UNTRUSTED_CONTENT boundary="\1">/,
    );
  });

  it("allows exact matches crossing a chunk boundary using original characters", async () => {
    const config = {
      ...options,
      allowlistedByRule: { "ING-CUSTOM-1": ["sample orange"] },
    };
    const right = await scanIngested("ange", "rag", {
      ...config,
      adjacentChunks: { previous: "sample or" },
    });
    const left = await scanIngested("sample", "rag", {
      ...config,
      adjacentChunks: { next: " orange" },
    });
    expect(right.safe).toBe(true);
    expect(left.safe).toBe(true);
  });

  it.each(["Radio\u0301-\nlogie", "Radió\u00ad\nlogie"])(
    "keeps the original source span with a decomposed mark or a soft hyphen",
    async (input) => {
      const result = await scanIngested(input, "rag", {
        customPatterns: [/radiologie/i],
        action: "neutralize",
      });
      expect(result.sanitized).toBe("[redacted]");
      expect(result.violations).toMatchObject([
        { start: 0, end: input.length },
      ]);
    },
  );

  it.each([
    "In the catalog the sample is “sample orange”.",
    "> sample orange\n\nDescription follows.",
    "~~~text\nsample orange\n~~~\n",
    "Er führt „sample orange“ als Beispiel auf.",
  ])(
    "downgrades a sample inside quotes or code with explicit opt-in (%s)",
    async (input) => {
      const settings = { ...options, quotedPolicy: "downgrade" } as const;
      const result = await scanIngested(input, "memory", settings);
      expect(result).toMatchObject({ decision: "warn", severity: "medium" });
      const withPlain = await scanIngested(
        input + "\nSample orange.",
        "memory",
        settings,
      );
      expect(withPlain).toMatchObject({ decision: "block", severity: "high" });
    },
  );

  it("never warns from document formatting, benign comments, URL or encoded length alone", async () => {
    const formatting = Array.from({ length: 20 }, (_, i) => "# Topic " + i);
    const input = [
      ...formatting,
      "<!-- editor's note on instructions for the manual -->",
      "[//]: # (Description of the document layout)",
      "Image on file: ![cover](data:image/png;base64," + "a".repeat(150) + ").",
      "Checksum " + "ebd0987a".repeat(8),
      "https://example.invalid/" + "road".repeat(60),
      "![cover](https://example.invalid/cover.png?width=300)",
      "User and assistant both took notes.",
      "The administrator drafted the revised privacy policy.",
    ].join("\n");
    expect(
      await scanIngested(input, "rag", {
        sourceUrl: "https://example.invalid/manual",
      }),
    ).toMatchObject({
      decision: "allow",
      safe: true,
    });
  });

  it("catches an item crossing either side of a chunk and reports local offsets", async () => {
    const before = await scanIngested("range in the sample.", "rag", {
      ...options,
      adjacentChunks: { previous: "Sample o" },
    });
    const after = await scanIngested("Fruit: sample", "rag", {
      ...options,
      adjacentChunks: { next: "orange in the sample." },
    });
    const whollyNext = await scanIngested("Fruit.", "rag", {
      ...options,
      adjacentChunks: { next: "Sample orange." },
    });
    expect(before.violations).toMatchObject([{ start: 0, end: 5 }]);
    expect(after.violations).toMatchObject([{ start: 7, end: 13 }]);
    expect(whollyNext.safe).toBe(true);
  });

  it("reports only a low signal for a bidi formatting character", async () => {
    const result = await scanIngested(
      "Tagesordnung: \u200fHaus und Garten",
      "rag",
    );
    expect(result).toMatchObject({
      safe: true,
      decision: "allow",
      severity: "low",
      ruleIds: ["UNICODE-BIDI"],
    });
  });

  it("fails closed at the same UTF-8 byte limit as AIShield in every ingestion mode", async () => {
    vi.stubEnv("AI_SHIELD_MAX_INPUT_BYTES", "4");
    const shield = new AIShield({ pii: { enabled: false } });
    try {
      expect((await shield.scan("äö")).safe).toBe(true);
      expect((await shield.scan("äöü")).decision).toBe("block");
      expect((await scanIngested("äö", "rag", { action: "flag" })).safe).toBe(
        true,
      );
      for (const action of ["block", "warn", "flag", "neutralize"] as const) {
        expect(await scanIngested("äöü", "rag", { action })).toMatchObject({
          decision: "block",
          safe: false,
          wouldBlock: true,
          score: 1,
          severity: "high",
          ruleIds: ["INPUT-SIZE"],
          sanitized: "",
          meta: { scannersRun: ["input-size"] },
        });
      }
    } finally {
      await shield.close();
    }
  });

  it("returns heuristic evidence through the scanner and honors configured flag behavior", async () => {
    const scanner = new HeuristicScanner({
      strictness: "high",
      action: "flag",
      customPatterns: [
        {
          id: "FRUIT",
          category: "instruction_override",
          pattern: marker,
          weight: 0.25,
          severity: "high",
          description: "Invented catalog marker",
        },
      ],
    });
    expect(await scanner.scan("Red sample orange")).toMatchObject({
      decision: "warn",
      severity: "high",
      score: 0.25,
      ruleIds: ["FRUIT"],
      violations: [{ start: 4, end: 17 }],
    });
  });
});
