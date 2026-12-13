import { isUtf8 } from "node:buffer";
import { replaceInView, type ScanView } from "./scan-view.js";

type TokenEncoding = "base64" | "hex";

interface DecodedView {
  view: ScanView;
  encoding: TokenEncoding | "percent" | "rot13";
}

const BASE64_TOKEN = /[A-Za-z0-9+/_-]+=*|=+/g;
const HEX_TOKEN = /[0-9A-Fa-f]+/g;
const PERCENT_RUN = /(?:%[0-9A-Fa-f]{2})+/g;
const PERCENT_CONTEXT = 96;
const NON_TEXT_CONTROL = /(?![\t\r\n])\p{Cc}/u;

/** Decode one layer of the already size-checked input for matching. */
export function* decodedViews(input: ScanView): Generator<DecodedView> {
  yield* tokenViews(input, "base64");
  yield* tokenViews(input, "hex");
  yield* percentViews(input);

  const rot13 = replaceInView(input, /[A-Za-z]/g, (letter) => {
    const code = letter.charCodeAt(0);
    const base = code < 97 ? 65 : 97;
    return String.fromCharCode(base + ((code - base + 13) % 26));
  });
  if (rot13.text !== input.text) yield { encoding: "rot13", view: rot13 };
}

function* tokenViews(
  input: ScanView,
  encoding: TokenEncoding,
): Generator<DecodedView> {
  for (const { start, end } of tokenRanges(input.text, encoding)) {
    const encoded = input.text.slice(start, end).replace(/\s+/gu, "");
    const text = decodeToken(encoded, encoding);
    if (text !== undefined) {
      yield { encoding, view: { text, range: () => input.range(start, end) } };
    }
  }
}

// Match each standalone token and each maximal whitespace-joined run. Each
// character is decoded at most twice per encoding, and padding ends a run.
function* tokenRanges(text: string, encoding: TokenEncoding) {
  const pattern = encoding === "base64" ? BASE64_TOKEN : HEX_TOKEN;
  let first: number | undefined;
  let previousEnd = 0;
  let fragmented = false;

  for (const match of text.matchAll(pattern)) {
    const token = match[0];
    const start = match.index;
    const end = start + token.length;
    if (
      encoding === "hex" &&
      (/\w/u.test(text[start - 1] ?? "") || /\w/u.test(text[end] ?? ""))
    )
      continue;

    const paddingOnly = token.startsWith("=");
    const joinsPrevious =
      first !== undefined &&
      start > previousEnd &&
      (text[previousEnd - 1] !== "=" || paddingOnly) &&
      !/\S/u.test(text.slice(previousEnd, start));

    if (joinsPrevious) {
      fragmented = true;
    } else {
      if (first !== undefined && fragmented)
        yield { start: first, end: previousEnd };
      first = paddingOnly ? undefined : start;
      fragmented = false;
    }

    previousEnd = end;
    if (!paddingOnly) yield { start, end };
  }
  if (first !== undefined && fragmented)
    yield { start: first, end: previousEnd };
}

function decodeToken(
  encoded: string,
  encoding: TokenEncoding,
): string | undefined {
  if (encoding === "hex" && (encoded.length < 8 || encoded.length % 2 !== 0))
    return;
  if (encoding === "base64" && encoded.length < 6) return;

  const bytes = Buffer.from(encoded, encoding);
  if (bytes.length < 4 || !isUtf8(bytes)) return;

  if (encoding === "base64") {
    const standard = bytes.toString("base64");
    const padded = /[-_]/u.test(encoded)
      ? standard.replaceAll("+", "-").replaceAll("/", "_")
      : standard;
    if (encoded !== padded && encoded !== padded.replace(/=+$/u, "")) return;
  }

  const text = bytes.toString("utf8");
  if (!NON_TEXT_CONTROL.test(text)) return text;
}

function* percentViews(input: ScanView): Generator<DecodedView> {
  let clusterStart: number | undefined;
  let clusterEnd = 0;
  for (const match of input.text.matchAll(PERCENT_RUN)) {
    const start = match.index;
    // Merge overlapping windows so the same context is never decoded twice.
    if (
      clusterStart !== undefined &&
      start - clusterEnd > PERCENT_CONTEXT * 2
    ) {
      const view = percentView(input, clusterStart, clusterEnd);
      if (view) yield { encoding: "percent", view };
      clusterStart = undefined;
    }
    clusterStart ??= start;
    clusterEnd = start + match[0].length;
  }
  if (clusterStart !== undefined) {
    const view = percentView(input, clusterStart, clusterEnd);
    if (view) yield { encoding: "percent", view };
  }
}

function percentView(
  input: ScanView,
  start: number,
  end: number,
): ScanView | undefined {
  const from = Math.max(0, start - PERCENT_CONTEXT);
  const until = Math.min(input.text.length, end + PERCENT_CONTEXT);
  const window: ScanView = {
    text: input.text.slice(from, until),
    range: (start, end) => input.range(from + start, from + end),
  };
  const view = replaceInView(window, PERCENT_RUN, (encoded) => {
    try {
      const decoded = decodeURIComponent(encoded);
      if (!NON_TEXT_CONTROL.test(decoded)) return decoded;
    } catch {
      // An incomplete or invalid UTF-8 sequence has no text projection.
    }
    return encoded;
  });
  if (view.text !== window.text) return view;
}
