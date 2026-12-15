import { describe, expect, it } from "vitest";
import { decodedViews } from "../../packages/core/src/scanner/decoded-views.js";
import {
  originalView,
  replaceInView,
} from "../../packages/core/src/scanner/scan-view.js";

describe("decodedViews", () => {
  it("keeps distinct short, long, padded, and unpadded Base64 candidates", () => {
    const first = Buffer.from("blue").toString("base64");
    const second = Buffer.from("cloudy with a chance of rain")
      .toString("base64")
      .replace(/=+$/u, "");
    const urlSafe = Buffer.from("🏳 sky").toString("base64url");
    const source = `🎨 Palette: ${first}; Weather: ${second}; Card: ${urlSafe}`;
    const input = replaceInView(
      originalView(source),
      /Palette/u,
      () => "Color",
    );
    const candidates = [...decodedViews(input)].filter(
      ({ encoding }) => encoding === "base64",
    );

    expect(candidates.map(({ view }) => view.text)).toEqual([
      "blue",
      "cloudy with a chance of rain",
      "🏳 sky",
    ]);
    expect(candidates[1]!.view.range(2, 8)).toEqual({
      start: source.indexOf(second),
      end: source.indexOf(second) + second.length,
    });
    expect(input.text).toBe(source.replace("Palette", "Color"));
  });

  it("joins split Base64 including spaced padding", () => {
    const token = "Ymx 1Z\tQ\n= =";
    const source = `Color: ${token}; cloud`;
    const result = [...decodedViews(originalView(source))].find(
      ({ encoding, view }) => encoding === "base64" && view.text === "blue",
    );

    expect(result?.view.range(1, 3)).toEqual({
      start: 7,
      end: 7 + token.length,
    });
  });

  it("decodes a candidate once", () => {
    const first = Buffer.from("blue").toString("base64");
    const second = Buffer.from(first).toString("base64");
    const results = [...decodedViews(originalView(second))].filter(
      ({ encoding }) => encoding === "base64",
    );

    expect(results.map(({ view }) => view.text)).toEqual([first]);
  });

  it("scans contiguous hex and joins hex separated by whitespace", () => {
    const contiguous = Buffer.from("gold").toString("hex");
    const split = "f0 9f\n998 220\t736b 79";
    const source = `🌕 ${contiguous}; ${split}`;
    const results = [...decodedViews(originalView(source))].filter(
      ({ encoding }) => encoding === "hex",
    );

    expect(results.map(({ view }) => view.text)).toEqual(["gold", "🙂 sky"]);
    expect(results[1]!.view.range(0, 2)).toEqual({
      start: source.indexOf(split),
      end: source.indexOf(split) + split.length,
    });
  });

  it("only takes hex at ASCII word boundaries, including fragmented runs", () => {
    const source = "x676f6c64 676f6c64_ 67 6f 6c 64!";
    const results = [...decodedViews(originalView(source))].filter(
      ({ encoding }) => encoding === "hex",
    );
    expect(results.map(({ view }) => view.text)).toEqual(["gold"]);
    expect(results[0]!.view.range(0, 4)).toEqual({
      start: source.indexOf("67 6f"),
      end: source.length - 1,
    });
  });

  it("decodes distant percent clusters with nearby words and projects UTF-16 ranges", () => {
    const first = "🙂 sky: light%20blue";
    const second = "forecast: caf%C3%A9";
    const source = `${first} ${"·".repeat(210)} ${second}`;
    const results = [...decodedViews(originalView(source))].filter(
      ({ encoding }) => encoding === "percent",
    );
    expect(results).toHaveLength(2);

    const near = results[0]!.view;
    const far = results[1]!.view;
    const accent = far.text.indexOf("é");
    expect(near.text).toContain("🙂 sky: light blue");
    expect(
      near.range(
        near.text.indexOf("light blue"),
        near.text.indexOf("blue") + 4,
      ),
    ).toEqual({
      start: first.indexOf("light%20blue"),
      end: first.length,
    });
    expect(far.text).toContain("forecast: café");
    expect(far.range(accent, accent + 1)).toEqual({
      start: source.indexOf("%C3%A9"),
      end: source.length,
    });
  });

  it("translates ROT13 and preserves mapped offsets without needing an encoding label", () => {
    const source = "🎨 [label] Oyhr fxl";
    const input = replaceInView(originalView(source), /\[label\]/u, () => "");
    const result = [...decodedViews(input)].find(
      ({ encoding }) => encoding === "rot13",
    );

    expect(result?.view.text).toBe("🎨  Blue sky");
    expect(result?.view.range(4, 8)).toEqual({
      start: source.indexOf("Oyhr"),
      end: source.indexOf("Oyhr") + 4,
    });
  });

  it("maps single characters inside adjacent percent escapes, skipping invalid clusters intact", () => {
    const raw = "bad %E2%82; %62%6C%75%65%F0%9F%8C%BF%C3%A9%67%6F%6C%64!";
    const view = [...decodedViews(originalView(raw))].find(
      (candidate) => candidate.encoding === "percent",
    )!.view;
    expect(view.text).toBe("bad %E2%82; blue🌿égold!");
    for (const [part, expected] of [
      ["blue", "%62%6C%75%65"],
      ["🌿", "%F0%9F%8C%BF"],
      ["\ud83c", "%F0%9F%8C%BF"],
      ["é", "%C3%A9"],
      ["égold!", "%C3%A9%67%6F%6C%64!"],
      ["%82; blue", "%82; %62%6C%75%65"],
    ] as const) {
      const at = view.text.indexOf(part);
      const range = view.range(at, at + part.length);
      expect(raw.slice(range.start, range.end)).toBe(expected);
    }
  });

  it("rotates only ASCII letters and preserves every other UTF-16 code unit", () => {
    const other = "\u0141\u0161\ud841 👋 \udc61";
    const views = [...decodedViews(originalView(`AMNZ[${other}]amnz`))];
    expect(views.find(({ encoding }) => encoding === "rot13")?.view.text).toBe(
      `NZAM[${other}]nzam`,
    );
    expect([...decodedViews(originalView(other))]).toEqual([]);
  });

  it.each([
    ["base64", Buffer.from([0xc3, 0x28, 0xff, 0xff]).toString("base64")],
    ["base64", "Ymx1ZQ==="],
    ["base64", Buffer.from("\u0000blue").toString("base64")],
    ["hex", "00ff113464"],
    ["hex", "626c75650"],
    ["percent", "%E2%82"],
    ["percent", "%00%62%6c%75%65"],
  ])("rejects malformed or unreadable %s data", (encoding, input) => {
    expect(
      [...decodedViews(originalView(input))].some(
        (candidate) => candidate.encoding === encoding,
      ),
    ).toBe(false);
  });
});
