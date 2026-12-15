import type { InjectionSeverity } from "../types.js";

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
export const remoteImageRules = [IMAGE_QUERY, IMAGE_REMOTE] as const;

const INLINE_IMAGE =
  /!\[[^\]\r\n]{0,200}\]\([ \t]{0,32}(?:<([^<>\r\n]{1,2048})>|([^\s)<>]{1,2048}))(?:[ \t]{1,32}["'][^"'()\r\n]{0,200}["'])?[ \t]{0,32}\)/g;
const REFERENCE_IMAGE = /!\[([^\]\r\n]{0,160})\](?:\[([^\]\r\n]{0,160})\])?/g;
const REFERENCE_DEFINITION =
  /^ {0,3}\[([^\]\r\n]{1,160})\]:[ \t]{0,16}(?:<([^<>\r\n]{1,2048})>|([^\s<>\r\n]{1,2048}))/gm;
const HTML_IMAGE =
  /<img(?=[\s/>])(?:[^"'<>]|"[^"]{0,2048}"|'[^']{0,2048}'){0,2048}>/gi;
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

function* imageLinks(text: string) {
  if (text.includes("![")) {
    for (const match of text.matchAll(INLINE_IMAGE)) {
      if (escaped(text, match.index)) continue;
      yield {
        url: match[1] ?? match[2]!,
        start: match.index,
        end: match.index + match[0].length,
      };
    }

    const definitions = new Map<string, string>();
    for (const match of text.matchAll(REFERENCE_DEFINITION)) {
      const key = referenceKey(match[1]!);
      if (!definitions.has(key)) definitions.set(key, match[2] ?? match[3]!);
    }
    if (definitions.size > 0) {
      for (const match of text.matchAll(REFERENCE_IMAGE)) {
        const end = match.index + match[0].length;
        if (text[end] === "(" || escaped(text, match.index)) continue;
        const url = definitions.get(referenceKey(match[2] || match[1]!));
        if (url) yield { url, start: match.index, end };
      }
    }
  }

  for (const match of text.matchAll(HTML_IMAGE)) {
    for (const attribute of match[0].slice(4, -1).matchAll(HTML_ATTRIBUTE)) {
      if (attribute[1]?.toLowerCase() !== "src") continue;
      const url = attribute[2] ?? attribute[3] ?? attribute[4];
      if (url) {
        yield {
          url,
          start: match.index,
          end: match.index + match[0].length,
        };
      }
      break;
    }
  }
}

function webUrl(url: string): URL | undefined {
  const destination = url
    .replace(URL_ENTITY, (_match, decimal, hex) => {
      if (!decimal && !hex) return "&";
      const point = decimal ? Number(decimal) : Number.parseInt(hex, 16);
      return point > 0 && point <= 0x10ffff
        ? String.fromCodePoint(point)
        : "\uFFFD";
    })
    .trim();
  if (!/^(?:https?:)?\/\//i.test(destination)) return;
  try {
    return new URL(destination, "https://invalid.invalid");
  } catch {
    return;
  }
}

/** Classify document references purely from text. URLs are never fetched. */
export function* findRemoteImages(
  input: string,
  sourceHostname?: string,
): Generator<{
  rule: {
    id: string;
    severity: InjectionSeverity;
    weight: number;
    description: string;
  };
  start: number;
  end: number;
}> {
  for (const { url, start, end } of imageLinks(input)) {
    const parsed = webUrl(url);
    if (!parsed?.search) continue;
    const high = [...parsed.searchParams].some(
      ([key, value]) =>
        SENSITIVE_PARAMETER.test(key) ||
        TEMPLATE_PARAMETER.test(key) ||
        TEMPLATE_PARAMETER.test(value),
    );
    if (high || parsed.hostname !== sourceHostname) {
      yield { rule: high ? IMAGE_QUERY : IMAGE_REMOTE, start, end };
    }
  }
}
