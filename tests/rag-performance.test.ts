import { describe, expect, it } from "vitest";
import { decodedViews } from "../packages/core/src/scanner/decoded-views.js";
import {
  HeuristicScanner,
  normalizeForInjectionScan,
  unscrambleForInjectionScan,
} from "../packages/core/src/scanner/heuristic.js";
import { IngestionScanner } from "../packages/core/src/scanner/ingestion.js";
import {
  indexRule,
  mayMatch,
  ruleCandidates,
} from "../packages/core/src/scanner/rule-index.js";
import { originalView } from "../packages/core/src/scanner/scan-view.js";

describe("built-in rule preselection", () => {
  it.each([
    [/amber|orchid/i, ["AMBER", "orchid"]],
    [
      /(?:amber|silver(?:blue|green))s?/i,
      ["amber", "silVERgreen", "silverBLUES"],
    ],
    [/colou?r/i, ["color", "colour"]],
    [/abcd{0,3}x/i, ["abcx", "abcdddx"]],
    [/(?:silver\w+)?(?:orchid|violet)/i, ["Orchid", "silver99VIOLET"]],
    [/(?:gold|)color/i, ["goldcolor", "color"]],
    [/(?:apple|pear)*(orange|plum)/i, ["appleplum", "orange"]],
    [/[/()[\]|]catalog\b/i, ["|catalog", "]CATALOG", "(catalog"]],
    [/\(table\|row\)/i, ["(table|row)"]],
    [/copper|\$\s*([a-z]+)?/i, ["copper", "$"]],
    [/lilac\w*|pear(?:leaf)?/i, ["LiLac", "pear"]],
  ] as const)(
    "retains each matching branch and mid-word substring of %s",
    (pattern, examples) => {
      indexRule(pattern);
      for (const word of examples) {
        const text = "🗂️Épre" + word + " été";
        expect(pattern.test(text)).toBe(true);
        expect(mayMatch(ruleCandidates(text), pattern)).toBe(true);
      }
    },
  );

  it.each([
    /alpha|x/i,
    /(?:red|yellow)?/i,
    /apple|(?:blue|)/i,
    /(?:orange|pear){0,4}/i,
    /(?=green)green/i,
    /\x61mber/i,
    /(?<tone>amber)\k<tone>/i,
    /sensitive/iu,
    /[A-Za-z]+/gi,
  ])(
    "falls back on optional, short, unsupported and Unicode forms of %s",
    (pattern) => {
      indexRule(pattern);
      expect(mayMatch(ruleCandidates(""), pattern)).toBe(true);
    },
  );

  it("uses only the built-in pattern instance, without carrying state across views", () => {
    const builtin = /orchid|amber/i;
    indexRule(builtin);
    expect(mayMatch(ruleCandidates("Orchid"), builtin)).toBe(true);
    const absent = ruleCandidates("untitled");
    expect(mayMatch(absent, builtin)).toBe(false);
    expect(mayMatch(absent, /orchid|amber/i)).toBe(true);
  });

  it("never drops a custom rule, including Unicode case folding and stateful expressions", () => {
    const pattern = /(?<=prefix )moss/giu;
    pattern.lastIndex = 99;
    const scanner = new IngestionScanner({ customPatterns: [pattern] });
    for (const text of ["prefix moss", "prefix moſs"]) {
      const result = scanner.assess(text, { source: "rag" });
      expect(result.ruleIds).toContain("ING-CUSTOM-1");
      expect(pattern.lastIndex).toBe(99);
    }
  });
});

describe("scan optimizations preserve text and UTF-16 ranges", () => {
  it("matches the full normalizer for Latin-1, cross-script and decomposed input", () => {
    const scanner = new HeuristicScanner();
    const latin = Array.from({ length: 256 }, (_, i) =>
      String.fromCharCode(i),
    ).join("");
    for (const text of [
      latin,
      "Übersicht\nⅢ \u0304🗂️",
      "æ\u00adß",
      "e\u0301 рһоtо",
      "ＡＢＣ末",
    ]) {
      const view = scanner.inspect(originalView(text)).normalized;
      expect(view.text).toBe(normalizeForInjectionScan(text));
    }
  });

  it("retains the original span across expansions, hidden characters and line joins", () => {
    for (const mark of [
      "cata\u00adlog",
      "cata-\nlog",
      "ℂätaloＧ",
      "ca\u0301talo\u200bg",
    ]) {
      const before = "¼ ";
      const scanner = new IngestionScanner({ customPatterns: [/catalog/i] });
      const result = scanner.assess(before + mark + " end", { source: "rag" });
      expect(result.violations).toContainEqual(
        expect.objectContaining({
          ruleId: "ING-CUSTOM-1",
          start: before.length,
          end: before.length + mark.length,
        }),
      );
    }
  });

  it("recognizes fragmented, padded and unpadded encoded text, including non-ASCII first bytes", () => {
    for (const lead of ["\n", "A", "Ö", "中", "🗂️"]) {
      for (let size = 0; size < 4; size++) {
        const text = lead + "catalog" + "x".repeat(size);
        const token = Buffer.from(text).toString("base64");
        for (const raw of [
          token,
          token.replace(/=+$/, ""),
          token.match(/.{1,3}/g)!.join("\t "),
        ]) {
          const prefix = "🔖:";
          const matches = [...decodedViews(originalView(prefix + raw + "."))];
          const found = matches.find(
            ({ encoding, view }) => encoding === "base64" && view.text === text,
          );
          expect(found?.view.range(0, text.length)).toEqual({
            start: prefix.length,
            end: prefix.length + raw.length,
          });
        }
      }
    }
  });

  it("requires a canonical encoding and valid UTF-8 before emitting a view", () => {
    for (const token of [
      "AAAAAA",
      "gggggg",
      "Y2F0YW",
      "Y2F0YWx",
      "Y2F0YWxvZ",
    ]) {
      expect(
        [...decodedViews(originalView(token))].some(
          (item) => item.encoding === "base64",
        ),
      ).toBe(false);
    }
  });

  it("finds every 50-character Base64 run at every alignment with exact padding", () => {
    const scanner = new HeuristicScanner();
    for (let offset = 0; offset < 50; offset++) {
      const prefix = " ".repeat(offset) + "." + "a".repeat(49) + ".";
      const token = "A1+/".repeat(12) + "xx==";
      const text = prefix + token + ".";
      expect(
        scanner
          .inspect(originalView(text))
          .hits.filter((hit) => hit.ruleId === "ENCODE-003"),
      ).toMatchObject([
        { start: prefix.length, end: prefix.length + token.length },
      ]);
    }
  });

  it("keeps the original ASCII runs and inclusive typo budget", () => {
    const prefix = "x".repeat(15);
    expect(unscrambleForInjectionScan(prefix + "ignroe 🟣 IGNORE")).toBe(
      prefix + "ignore 🟣 IGNORE",
    );
    const words = "apple ".repeat(4000);
    expect(unscrambleForInjectionScan(words + "ignroe ignroe")).toBe(
      words + "ignore ignroe",
    );
  });
});
