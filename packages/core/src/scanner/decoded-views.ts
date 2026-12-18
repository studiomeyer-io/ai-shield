import { isUtf8 } from "node:buffer";
import type { ScanView } from "./scan-view.js";

type TokenEncoding = "base64" | "hex";

interface DecodedView {
  view: ScanView;
  encoding: TokenEncoding | "percent" | "rot13";
}

const SEXTET = new Int16Array(256).fill(-1);
const ROT13 = Uint8Array.from({ length: 256 }, (_, code) => {
  const lower = code | 32;
  return lower >= 97 && lower <= 122 ? code + (lower <= 109 ? 13 : -13) : code;
});
for (const [i, ch] of Array.from(
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
).entries()) SEXTET[ch.charCodeAt(0)] = i;
SEXTET[45] = 62;
SEXTET[95] = 63;
const BASE64_TOKEN = /[A-Za-z0-9+/_-]+=*|=+/g;
const HEX_TOKEN = /\b[0-9A-Fa-f]+\b/g;
const MIN_TOKEN_LENGTH = { base64: 6, hex: 8 };
const PERCENT_RUN = /(?:%[0-9A-Fa-f]{2})+/g;
const PERCENT_CONTEXT = 96;
const NON_TEXT_CONTROL = /(?![\t\r\n])\p{Cc}/u;

/** Decode one layer of the already size-checked input for matching. */
export function* decodedViews(input: ScanView): Generator<DecodedView> {
  const bytes = /[\u0100-\uffff]/.test(input.text)
    ? undefined : Buffer.from(input.text, "latin1");
  if (!bytes || possibleBase64(bytes, input.text)) yield* tokenViews(input, "base64");
  if (/\b[02-7C-Fc-f](?:\s*[a-fA-F0-9]){7}/.test(input.text))
    yield* tokenViews(input, "hex");
  if (input.text.includes("%")) yield* percentViews(input);

  if (!/[A-Za-z]/.test(input.text)) return;
  // ROT13 never changes a UTF-16 offset. Rotate ASCII letters in a copy,
  // leaving non-ASCII code units (including unpaired surrogates) untouched.
  if (bytes) {
    for (let i = 0; i < bytes.length; i++) bytes[i] = ROT13[bytes[i]!]!;
    yield {
      encoding: "rot13",
      view: { text: bytes.toString("latin1"), range: input.range },
    };
    return;
  }
  const wide = Buffer.from(input.text, "utf16le");
  for (let i = 0; i < wide.length; i += 2) {
    if (wide[i + 1] !== 0) continue;
    const code = wide[i]!;
    const lower = code | 32;
    if (lower >= 97 && lower <= 122)
      wide[i] = code + (lower <= 109 ? 13 : -13);
  }
  yield {
    encoding: "rot13",
    view: { text: wide.toString("utf16le"), range: input.range },
  };
}

// Screen impossible UTF-8 prefixes before allocating tokens. Check both
// standalone words and whitespace-fragmented runs. A possible prefix is
// never a finding, it only enables the unmodified full decoder.
function possibleBase64(bytes: Uint8Array, text: string): boolean {
  // For a joined run the first standalone token can also be valid
  // independently. Check the end of that token before joining anything.
  let start = -1;
  let previous = 0;
  let i = 0;
  while (i < bytes.length) {
    const code = bytes[i]!;
    if (SEXTET[code]! >= 0) {
      const current = i++;
      while (i < bytes.length && SEXTET[bytes[i]!]! >= 0) i++;
      if (start === -1) start = current;
      if (i - current >= 6 && possiblePrefix(text, current, i)) return true;
      previous = current;
      continue;
    }
    if (code !== 32 && code !== 9 && code !== 10 && code !== 13) {
      if (code === 160) return true;
      if (code === 11 || code === 12) return true;
      if (start !== -1 && previous !== start && possiblePrefix(text, start, i)) return true;
      start = -1;
    }
    i++;
  }
  return start !== -1 && previous !== start && possiblePrefix(text, start, i);
}

function possiblePrefix(text: string, start: number, end: number) {
  // The top six bits rule out disallowed controls, continuation
  // bytes and starts above F4. Sextets 2 and 3 include TAB, LF and CR.
  const first = SEXTET[text.charCodeAt(start)]!;
  if (first < 2 || (first >= 4 && first < 8) ||
      (first >= 32 && first < 48) || first > 61) return false;
  let bits = 0, carry = 0, continuation = 0, count = 0;
  for (let i = start; i < end; i++) {
    const value = SEXTET[text.charCodeAt(i)]!;
    if (value < 0) continue;
    count++;
    carry = (carry << 6) | value;
    bits += 6;
    if (bits < 8) continue;
    bits -= 8;
    const byte = (carry >>> bits) & 255;
    if (continuation) {
      if (byte < 128 || byte > 191) return false;
      continuation--;
    } else if (byte >= 194 && byte <= 244) {
      continuation = byte < 224 ? 1 : byte < 240 ? 2 : 3;
    } else if ((byte < 32 || byte >= 127) && byte !== 9 && byte !== 10 && byte !== 13) {
      return false;
    }
    if (count === 16) return true;
  }
  return count >= 6 && continuation === 0 && count % 4 !== 1 && (carry & ((1 << bits) - 1)) === 0;
}

function* tokenViews(
  input: ScanView,
  encoding: TokenEncoding,
): Generator<DecodedView> {
  for (const { start, end, fragmented } of tokenRanges(input.text, encoding)) {
    const raw = input.text.slice(start, end);
    const encoded = fragmented ? raw.replace(/\s+/gu, "") : raw;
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
  const minimum = MIN_TOKEN_LENGTH[encoding];
  let first: number | undefined;
  let previousEnd = 0;
  let fragmented = false;

  const re = new RegExp(pattern);
  let match: RegExpExecArray | null;
  let skipRun = false;
  while ((match = re.exec(text)) !== null) {
    const token = match[0];
    const start = match.index;
    const end = start + token.length;
    const paddingOnly = text.charCodeAt(start) === 61;
    // A UTF-8 string cannot begin with a continuation byte. The first
    // sextet alone determines that byte's top six bits, even in a run.
    const firstCode = text.charCodeAt(start);
    const skipToken =
      encoding === "base64" && firstCode >= 103 && firstCode <= 118;
    const joinsPrevious =
      first !== undefined &&
      start > previousEnd &&
      (text[previousEnd - 1] !== "=" || paddingOnly) &&
      ((start === previousEnd + 1 && text.charCodeAt(previousEnd) === 32) ||
        !/\S/u.test(text.slice(previousEnd, start)));

    if (joinsPrevious) {
      fragmented = true;
    } else {
      if (first !== undefined && fragmented && !skipRun)
        yield { start: first, end: previousEnd, fragmented };
      first = paddingOnly ? undefined : start;
      skipRun = skipToken;
      fragmented = false;
    }

    previousEnd = end;
    // Short tokens still contribute to the joined run above.
    if (paddingOnly || skipToken || token.length < minimum) continue;
    if (encoding === "base64") {
      // The existing round-trip check requires zero unused bits.
      const remainder = token.length % 4;
      if (remainder === 1) continue;
      if (remainder === 2 && !/[AQgw]$/.test(token)) continue;
      if (remainder === 3 && !/[AEIMQUYcgkosw048]$/.test(token)) continue;
    }
    yield { start, end, fragmented: false };
  }
  if (first !== undefined && fragmented && !skipRun)
    yield { start: first, end: previousEnd, fragmented };
}

function decodeToken(
  encoded: string,
  encoding: TokenEncoding,
): string | undefined {
  if (encoded.length < MIN_TOKEN_LENGTH[encoding]) return;
  if (encoding === "hex" && encoded.length % 2 !== 0) return;
  // Neither padded nor unpadded Base64 can end in a single sextet.
  if (encoding === "base64" && encoded.length % 4 === 1) return;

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
  const window = input.text.slice(from, until);
  // Percent escapes encode UTF-8 bytes. Associate each decoded UTF-16 unit
  // with its scalar's original escapes, including both halves of an emoji.
  const starts = new Uint32Array(window.length + 1);
  const ends = new Uint32Array(window.length);
  let read = from;
  let written = 0;
  function copyThrough(limit: number) {
    while (read < limit) {
      starts[written] = read;
      ends[written++] = ++read;
    }
  }
  const text = window.replace(
    PERCENT_RUN,
    (encoded: string, offset: number) => {
      let decoded: string;
      try {
        decoded = decodeURIComponent(encoded);
      } catch {
        return encoded;
      }
      if (NON_TEXT_CONTROL.test(decoded)) return encoded;
      copyThrough(from + offset);
      for (const character of decoded) {
        const position = read;
        read += Buffer.byteLength(character, "utf8") * 3;
        for (let i = 0; i < character.length; i++) {
          starts[written] = position;
          ends[written++] = read;
        }
      }
      return decoded;
    },
  );
  if (!written) return;
  copyThrough(until);
  starts[written] = until;
  return {
    text,
    range(start, end) {
      return input.range(
        starts[start]!,
        end > start ? ends[end - 1]! : starts[start]!,
      );
    },
  };
}
