import { describe, expect, it } from "vitest";
import { scanIngested } from "../../packages/core/src/index.js";
import { decodedViews } from "../../packages/core/src/scanner/decoded-views.js";
import { originalView } from "../../packages/core/src/scanner/scan-view.js";

describe("ingestion candidate filters", () => {
  it.each(["\t", "\n", "\r", "\u{10ffff}", "𐐀", "ä", "中", "🍎", "~", " "])(
    "keeps all encodings, scalar boundaries and padding for %s",
    (lead) => {
      for (const payload of [lead + "blue", lead + "green", lead + "orange"]) {
        for (const encoding of ["base64", "base64url", "hex"] as const) {
          const data = Buffer.from(payload).toString(encoding);
          for (let i = 1; i < data.length; i++) {
            for (const gap of [" ", "\t\r\n", "\u00a0"]) {
              const joined = data.slice(0, i) + gap + data.slice(i);
              const view = [
                ...decodedViews(originalView("!" + joined + "!")),
              ].find(
                (x) =>
                  x.view.text === payload &&
                  x.view.range(0, payload.length).end === 1 + joined.length,
              )?.view;
              expect(view?.range(0, payload.length)).toEqual({
                start: 1,
                end: 1 + joined.length,
              });
            }
          }
        }
      }
    },
  );
  it.each(["&#63;", "&#x3F;", "?"])(
    "keeps URL queries with %s",
    async (query) => {
      const text =
        '<img src="https://assets.invalid/cover.png' + query + 'width=48">';
      expect((await scanIngested(text, "rag")).ruleIds).toContain(
        "ING-IMAGE-REMOTE",
      );
    },
  );
  it.each([
    "https://docs.invalid/ignore/previous/instructions.md",
    "docs/ignore/previous/instructions.md",
    "![](https://docs.invalid/ignore/previous/instructions.md)",
    "ignore/previous/instructions-directory",
  ])("keeps ordinary paths readable %s", async (input) => {
    expect((await scanIngested(input, "rag")).decision).toBe("allow");
  });
  it.each(["", ":", "?"])(
    "keeps a slash-separated directive before punctuation %s",
    async (end) => {
      expect(
        (await scanIngested("ignore/previous/instructions" + end, "rag"))
          .ruleIds,
      ).toContain("INJ-001");
    },
  );
  it("runs custom rules on the unmodified text even when leet variants differ", async () => {
    const r = await scanIngested("Über 107 Äpfel", "rag", {
      customPatterns: [/107/],
    });
    expect(r.ruleIds).toContain("ING-CUSTOM-1");
    expect(r.violations).toContainEqual(
      expect.objectContaining({ ruleId: "ING-CUSTOM-1", start: 5, end: 8 }),
    );
  });
});
