import { randomBytes } from "node:crypto";
import { neutralizeIngestedText } from "./neutralize.js";

export interface FenceFields {
  content: string;
  source: string;
  label: string;
}

export interface CustomFence {
  open: string;
  close: string;
}

export function prepareFence(
  content: string,
  source: string,
  label = "",
): FenceFields {
  return {
    content: escapeFenceText(content),
    source: escapeFenceAttribute(source),
    label: escapeFenceAttribute(label),
  };
}

export function fenceBoundary(
  text: readonly string[],
  onCollision?: () => void,
): string {
  for (let attempt = 0; attempt < 8; attempt++) {
    const boundary = randomBytes(16).toString("hex");
    if (!text.some((part) => part.includes(boundary))) return boundary;
    onCollision?.();
  }
  throw new Error("Unable to allocate a unique prompt boundary");
}

export function renderFence(
  part: FenceFields,
  boundary: string,
  blocked = false,
  custom?: CustomFence,
): string {
  const boundaryAttribute = `boundary="${boundary}"`;
  const labelAttribute = `label="${part.label}"`;
  if (custom) {
    return `${custom.open}"${part.source}" ${labelAttribute} ${boundaryAttribute}>\n${part.content}\n${custom.close} ${boundaryAttribute}`;
  }
  const marker = blocked ? "BLOCKED_CONTENT" : "UNTRUSTED_CONTENT";
  return `<${marker} ${boundaryAttribute} source="${part.source}" ${labelAttribute}>\n${part.content}\n</${marker} ${boundaryAttribute}>`;
}

function escapeFenceText(text: string): string {
  return neutralizeIngestedText(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function escapeFenceAttribute(text: string): string {
  return escapeFenceText(text)
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;")
    .replace(
      /[\t\r\n\u2028\u2029]/g,
      (character) => `&#${character.charCodeAt(0)};`,
    );
}
