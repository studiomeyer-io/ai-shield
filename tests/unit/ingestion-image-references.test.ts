import { describe, expect, it } from "vitest";
import { scanIngested } from "../../packages/core/src/index.js";
import { findRemoteImages } from "../../packages/core/src/scanner/remote-images.js";

const sourceUrl = "https://archive.example.invalid/handbook";
const options = { action: "neutralize", sourceUrl } as const;
const url = "https://media.example.invalid/map.png?token=sample";
const external = "https://media.example.invalid/map.png?w=64";

describe("Markdown image definitions", () => {
  it.each([
    ["", ""],
    ["<", ">"],
  ])(
    "covers the whole single-line URL past 2048 units (%s%s)",
    async (open, close) => {
      const long =
        (url + "&legend=" + "red.".repeat(520)).slice(0, 2047) + "🌿blue";
      const input = "![map][m](2025)\n\n[m]: " + open + long + close + ' "Map"';
      const result = await scanIngested(input, "rag", options);
      expect(result.sanitized).toBe(
        "[redacted](2025)\n\n[m]: " + open + "[redacted]" + close + ' "Map"',
      );
      expect(
        result.violations.map(({ start, end }) => input.slice(start, end)),
      ).toEqual(["![map][m]", long]);
    },
  );

  it.each([
    ["![map][c]", "[c]: ", ""],
    ["![map][]", "   [MAP]:\t<", '> "Map title"'],
    ["![map]", "[map]: ", " 'Map title'"],
  ])(
    "redacts the exact marker and destination of %s",
    async (marker, left, right) => {
      const middle = "\r\n\r\nKeep this paragraph 🌍.\r\n\r\n";
      const input = `🌐 ${marker}${middle}${left}${url}${right}`;
      const result = await scanIngested(input, "rag", options);
      expect(result).toMatchObject({
        sanitized: `🌐 [redacted]${middle}${left}[redacted]${right}`,
        ruleIds: ["ING-IMAGE-QUERY"],
        severity: "high",
        score: 0.4,
      });
      expect(
        result.violations.map(({ start, end }) => input.slice(start, end)),
      ).toEqual([marker, url]);
    },
  );

  it("uses the first definition once for all matching labels, even before the markers", async () => {
    const input = `[Map  A]: <${external}>\n[map a]: ${url}\n\n![a][MAP A] and ![b][map a]`;
    const result = await scanIngested(input, "rag", options);
    expect(result).toMatchObject({
      severity: "medium",
      score: 0.3,
      sanitized: `[Map  A]: <[redacted]>\n[map a]: ${url}\n\n[redacted] and [redacted]`,
    });
    expect([...findRemoteImages(input)]).toHaveLength(3);
  });

  it("applies allowlists separately to each original marker and URL", async () => {
    const marker = "![map][c]";
    const input = `${marker}\n\n[c]: <${url}>`;
    for (const [allow, remaining] of [
      [marker, url],
      [url, marker],
    ] as const) {
      const result = await scanIngested(input, "rag", {
        ...options,
        allowlistedByRule: { "ING-IMAGE-QUERY": [allow] },
      });
      expect(
        result.violations.map(({ start, end }) => input.slice(start, end)),
      ).toEqual([remaining]);
      expect(result.sanitized.includes(url)).toBe(allow === url);
    }
  });

  it("keeps raw URL offsets across HTML entities and emoji after an even escape count", async () => {
    const raw = `${sourceUrl}?label=🌳&amp;token=sample`;
    const input = `\\\\![map][c]\n\n[c]: <${raw}>`;
    const result = await scanIngested(input, "rag", options);
    expect(
      result.violations.map(({ start, end }) => input.slice(start, end)),
    ).toEqual(["![map][c]", raw]);
    expect(result.sanitized).toBe("\\\\[redacted]\n\n[c]: <[redacted]>");
  });

  it("neutralizes every use beyond the reporting cap", async () => {
    const markers = Array.from({ length: 48 }, () => "![map][c]");
    const input = `${markers.join(" ")}\n\n[c]: ${url}`;
    const result = await scanIngested(input, "rag", options);
    expect(result.violations).toHaveLength(32);
    expect(
      result.violations.map(({ start, end }) => input.slice(start, end)),
    ).toContain(url);
    expect(result.sanitized).toBe(
      `${markers.map(() => "[redacted]").join(" ")}\n\n[c]: [redacted]`,
    );
  });

  it.each([
    `\\![map][c]\n\n[c]: ${url}`,
    `![map][other] and [map][c]\n\n[c]: ${url}`,
    `![map](/map.png)\n\n[map]: ${url}`,
    `![map][c]\n\n[c]: ${sourceUrl}?label=A%26token%3Dsample`,
    `![map][c]\n\n[c]: /map.png\n[c]: ${url}`,
  ])("ignores unused or ordinary destinations in %s", async (input) => {
    expect((await scanIngested(input, "rag", options)).decision).toBe("allow");
  });
});

describe("responsive HTML images", () => {
  it.each([
    `<img src="/map.png" srcset="/small.png 1x, ${url} 2x">`,
    `<IMG SRCSET='/small.png 480w,${url} 960w' SRC='/map.png'>`,
    `<img srcset="data:image/png;base64,AAAA, ${url} 2x">`,
    `<img srcset=${url}>`,
    `<img srcset="/small.png&#32;1x,&#32;${sourceUrl}?x=1&amp;token=sample 2x">`,
  ])("checks each image candidate in %s", async (tag) => {
    const input = `🌐 ${tag} Map`;
    const result = await scanIngested(input, "web", options);
    expect(result).toMatchObject({
      severity: "high",
      ruleIds: ["ING-IMAGE-QUERY"],
      sanitized: "🌐 [redacted] Map",
      violations: [{ start: 3, end: 3 + tag.length }],
    });
  });

  it("keeps a picture's fallback and redacts its matching source tag", async () => {
    const tag = `<source type="image/webp" srcset="/map.webp 1x, ${external} 2x">`;
    const fallback = '<img src="/map.png" alt="Map">';
    const input = `<picture>${tag}${fallback}</picture>`;
    const result = await scanIngested(input, "web", options);
    expect(result).toMatchObject({
      severity: "medium",
      ruleIds: ["ING-IMAGE-REMOTE"],
      sanitized: `<picture>[redacted]${fallback}</picture>`,
    });
  });

  it("reports each rule once for the same tag and respects individual rule controls", async () => {
    const input = `<img src="${external}" srcset="${external} 1x, ${url} 2x, ${url} 3x">`;
    const result = await scanIngested(input, "web", options);
    expect(result.severity).toBe("high");
    expect(result.violations.map(({ ruleId }) => ruleId).sort()).toEqual([
      "ING-IMAGE-QUERY",
      "ING-IMAGE-REMOTE",
    ]);
    expect([...findRemoteImages(input)]).toHaveLength(2);
    const allowed = await scanIngested(input, "web", {
      ...options,
      disabledRuleIds: ["ING-IMAGE-REMOTE"],
      allowlistedByRule: { "ING-IMAGE-QUERY": [input] },
    });
    expect(allowed.decision).toBe("allow");
  });

  it.each([
    `<img srcset="${sourceUrl}?x=1,2&amp;tokenized=sample 1x, /map.png 2x">`,
    `<img srcset="${sourceUrl}?label=Part%26token%3Dsample 1x, /photo.png 2x">`,
    `<img alt='srcset="${url}"' data-srcset="${url}">`,
    `<video><source src="${url}"></video>`,
  ])(
    "ignores unrelated attributes and ordinary query values in %s",
    async (input) => {
      expect((await scanIngested(input, "web", options)).decision).toBe(
        "allow",
      );
    },
  );
});
