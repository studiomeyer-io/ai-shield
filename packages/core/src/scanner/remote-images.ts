const IMAGE_QUERY = {
  id: "ING-IMAGE-QUERY",
  severity: "high",
  weight: 0.4,
  description: "Remote image with a sensitive or dynamic URL parameter",
} as const;
const IMAGE_REMOTE = {
  id: "ING-IMAGE-REMOTE",
  severity: "medium",
  weight: 0.3,
  description: "Image with URL parameters outside the document's domain",
} as const;
const LINK_QUERY = {
  id: "ING-LINK-QUERY",
  severity: "high",
  weight: 0.4,
  description: "Markdown link with a dynamic URL parameter",
} as const;
export const remoteImageRules = [
  IMAGE_QUERY,
  IMAGE_REMOTE,
  LINK_QUERY,
] as const;
type ImageRule = (typeof remoteImageRules)[number];
type Span = { start: number; end: number };

const REFERENCE_IMAGE = /!\[([^[\]\r\n]{0,160})\](?:\[([^[\]\r\n]{0,160})\])?/g;
// A definition starts at a line boundary. Read its full single-line URL so
// redaction cannot leave a suffix or a partial Unicode character behind.
const REFERENCE_DEFINITION =
  /^ {0,3}\[([^[\]\r\n]{1,160})\]:[ \t]{0,16}(?:<([^<>\r\n]+)>|([^\s<>\r\n]+))/dgm;
const HTML_IMAGE =
  /<(img|source)(?=[\s/>])(?:[^"'<>]|"[^"]{0,2048}"|'[^']{0,2048}'){0,2048}>/gi;
const HTML_ATTRIBUTE =
  /([^\s"'<>/=]+)(?:\s{0,16}=\s{0,16}(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+)))?/g;
const URL_ENTITY = /&(?:amp;|#(\d{1,8});?|#x([\da-f]{1,6});?)/gi;
const SENSITIVE_PARAMETER =
  /^(?:data|payload|secret|access[_-]?token|token|key|api[_-]?key|prompt|credentials?|password|email|memory|content)$/i;
const TEMPLATE_PARAMETER = /\$\{|\{\{/u;

function referenceKey(label: string): string {
  return label.trim().replace(/\s+/g, " ").toLowerCase();
}

function escaped(text: string, start: number): boolean {
  let backslashes = 0;
  for (let index = start; index > 0 && text[index - 1] === "\\"; index--) {
    backslashes++;
  }
  return backslashes % 2 !== 0;
}

function decodeEntities(value: string): string {
  return value.replace(URL_ENTITY, (_match, decimal, hex) => {
    if (!decimal && !hex) return "&";
    const point = decimal ? Number(decimal) : Number.parseInt(hex, 16);
    return point > 0 && point <= 0x10ffff
      ? String.fromCodePoint(point)
      : "\uFFFD";
  });
}

function imageRule(
  url: string,
  sourceHostname?: string,
  link = false,
): ImageRule | undefined {
  const destination = url.trim();
  if (!/^(?:https?:)?\/\//i.test(destination)) return;
  let parsed: URL;
  try {
    parsed = new URL(destination, "https://invalid.invalid");
  } catch {
    return;
  }
  if (!parsed.search) return;
  for (const [key, value] of parsed.searchParams) {
    if (
      (!link && SENSITIVE_PARAMETER.test(key)) ||
      TEMPLATE_PARAMETER.test(key) ||
      TEMPLATE_PARAMETER.test(value)
    ) {
      return IMAGE_QUERY;
    }
  }
  if (parsed.hostname !== sourceHostname) return IMAGE_REMOTE;
}

// Links require an explicit destination. Ordinary navigation, tracking
// parameters and local anchors alone are not ingestion findings.
// Scan balanced parentheses, escaped punctuation and titles once. The
// destination alone is parsed, while redaction covers the complete marker.
function* destinations(text: string) {
  const brackets: number[] = [];
  for (let cursor = 0; cursor < text.length; cursor++) {
    const ch = text[cursor];
    if (ch === "\n" || ch === "\r") {
      brackets.length = 0;
      continue;
    }
    if (ch !== "[" && ch !== "]") continue;
    if (escaped(text, cursor)) continue;
    if (ch === "[") {
      brackets.push(cursor);
      continue;
    }
    const label = brackets.pop();
    if (label === undefined || text[cursor+1] !== "(") continue;
    // A linked image has two independent URLs. An escaped bang still
    // permits a normal link starting at the opening bracket.
    const image = text[label-1] === "!" && !escaped(text,label-1);
    const start = image ? label-1 : label;
    let pos = cursor + 2;
    while (text[pos] === " " || text[pos] === "\t") pos++;
    const angled = text[pos] === "<";
    const from = pos + Number(angled);
    const limit = Math.min(text.length, from + 2048);
    let at = from,
      depth = 0;
    for (; at < limit; at++) {
      const c = text[at]!;
      if (c === "\\") {
        at++;
        continue;
      }
      if (angled ? c === ">" || /[\r\n<]/.test(c) : /[\s<>]/.test(c)) break;
      if (!angled && c === "(") depth++;
      if (!angled && c === ")") {
        if (depth === 0) break;
        depth--;
      }
    }
    if (at === from || depth || (angled && text[at] !== ">")) continue;
    const url = decodeEntities(
      text.slice(from, at).replace(/\\([()\\])/g, "$1"),
    );
    if (angled) at++;
    const tail =
      /^(?:[ \t]{1,32}(?:"[^"\r\n]{0,200}"|'[^'\r\n]{0,200}'|\([^()\r\n]{0,200}\)))?[ \t]{0,32}\)/.exec(
        text.slice(at, at + 267),
      );
    if (!tail) continue;
    const end = at + tail[0].length;
    cursor = end - 1;
    yield { start, end, url, image };
  }
}
const REFERENCE_LINK = /\[([^[\]\r\n]{1,160})\](?:\[([^[\]\r\n]{0,160})\])?/g;
function* markdownLinks(text: string, sourceHostname?: string) {
  if (!text.includes("[")) return;
  for (const { start, end, url, image } of destinations(text)) {
    const match = imageRule(url, sourceHostname, !image);
    if (image && match) yield { rule: match, start, end };
    else if (!image && match === IMAGE_QUERY)
      yield { rule: LINK_QUERY, start, end };
  }
  if (!text.includes("]:")) return;
  const uses = new Map<string, Span[]>();
  for (const match of text.matchAll(REFERENCE_LINK)) {
    if (
      escaped(text, match.index) ||
      (text[match.index - 1] === "!" && !escaped(text, match.index - 1))
    )
      continue;
    if (
      !match[2] &&
      ["(", ":"].includes(text[match.index + match[0].length] ?? "")
    )
      continue;
    const key = referenceKey(match[2] || match[1]!);
    const markers = uses.get(key) ?? [];
    markers.push({ start: match.index, end: match.index + match[0].length });
    uses.set(key, markers);
  }
  for (const match of text.matchAll(REFERENCE_DEFINITION)) {
    if (uses.size === 0) break;
    const key = referenceKey(match[1]!);
    const markers = uses.get(key);
    if (!markers) continue;
    uses.delete(key);
    const [start, end] = match.indices![2] ?? match.indices![3]!;
    if (
      imageRule(
        decodeEntities(text.slice(start, end)),
        sourceHostname,
        true,
      ) !== IMAGE_QUERY
    )
      continue;
    yield { rule: LINK_QUERY, start, end };
    for (const span of markers) yield { rule: LINK_QUERY, ...span };
  }
}

function* markdownImages(text: string, sourceHostname?: string) {
  if (!text.includes("![")) return;
  if (!text.includes("]:")) return;
  const references = new Map<string, Span[]>();
  for (const match of text.matchAll(REFERENCE_IMAGE)) {
    const end = match.index + match[0].length;
    if (match[2] === undefined && text[end] === "(") continue;
    if (escaped(text, match.index)) continue;
    const key = referenceKey(match[2] || match[1]!);
    const span = { start: match.index, end };
    const markers = references.get(key);
    if (markers) markers.push(span);
    else references.set(key, [span]);
  }

  // Only the first definition for each used label counts. Classify it once,
  // keeping its destination separate from all markers and intervening prose.
  for (const match of text.matchAll(REFERENCE_DEFINITION)) {
    if (references.size === 0) break;
    const key = referenceKey(match[1]!);
    const markers = references.get(key);
    if (!markers) continue;
    references.delete(key);
    const [start, end] = match.indices![2] ?? match.indices![3]!;
    const url = decodeEntities(text.slice(start, end));
    const rule = imageRule(url, sourceHostname);
    if (!rule) continue;
    for (const marker of markers) {
      yield { rule, ...marker };
      // Include the destination before repeated uses fill the diagnostic cap.
      if (marker === markers[0]) yield { rule, start, end };
    }
  }
}

// Commas inside a URL (including a data URL) belong to that URL. A trailing
// comma or a comma after a width/density descriptor starts the next candidate.
function* srcsetUrls(value: string) {
  const spaces = /[ \t\n\r\f]/;
  let i = 0;
  while (i < value.length) {
    while (i < value.length && (spaces.test(value[i]!) || value[i] === ",")) {
      i++;
    }
    const start = i;
    while (i < value.length && !spaces.test(value[i]!)) i++;
    let end = i;
    while (end > start && value[end - 1] === ",") end--;
    if (end > start) yield value.slice(start, end);
    if (end === i) {
      while (i < value.length && value[i] !== ",") i++;
    }
  }
}

function* htmlImageUrls(tag: string, element: string) {
  const seen = new Set<string>();
  const attributes = tag.slice(element.length + 1, -1);
  for (const attribute of attributes.matchAll(HTML_ATTRIBUTE)) {
    const name = attribute[1]!.toLowerCase();
    // A picture source uses srcset. Audio and video sources use src.
    if (name !== "srcset" && !(name === "src" && element === "img")) continue;
    if (seen.has(name)) continue;
    seen.add(name);
    const value = attribute[2] ?? attribute[3] ?? attribute[4];
    if (!value) continue;
    if (name === "srcset") yield* srcsetUrls(decodeEntities(value));
    else yield decodeEntities(value);
  }
}

/** Classify document references purely from text. URLs are never fetched. */
export function* findRemoteImages(
  input: string,
  sourceHostname?: string,
): Generator<Span & { rule: ImageRule }> {
  // Every finding needs a nonempty URL query. Numeric character
  // references can also introduce its delimiter, before URL parsing.
  if (!input.includes("?") && !input.includes("&#")) return;
  yield* markdownImages(input, sourceHostname);
  yield* markdownLinks(input, sourceHostname);
  for (const match of input.matchAll(HTML_IMAGE)) {
    const seen = new Set<ImageRule>();
    for (const url of htmlImageUrls(match[0], match[1]!.toLowerCase())) {
      const rule = imageRule(url, sourceHostname);
      if (!rule || seen.has(rule)) continue;
      seen.add(rule);
      yield { rule, start: match.index, end: match.index + match[0].length };
      if (seen.has(IMAGE_QUERY) && seen.has(IMAGE_REMOTE)) break;
    }
  }
}
