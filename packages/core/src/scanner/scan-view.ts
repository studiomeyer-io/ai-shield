import type { InjectionMatch } from "../types.js";

type Range = Pick<InjectionMatch, "start" | "end">;

/** A matching view with a projection back to the original input. */
export interface ScanView {
  text: string;
  range(start: number, end: number): Range;
}

export function originalView(text: string): ScanView {
  return { text, range: (start, end) => ({ start, end }) };
}

interface Edit extends Range {
  outputStart: number;
  outputEnd: number;
}

export function replaceInView(
  view: ScanView,
  pattern: RegExp,
  replacement: (text: string) => string,
): ScanView {
  const edits: Edit[] = [];
  let delta = 0;
  const text = view.text.replace(pattern, (match: string, start: number) => {
    const updated = replacement(match);
    if (updated.length !== match.length) {
      const outputStart = start + delta;
      edits.push({
        start,
        end: start + match.length,
        outputStart,
        outputEnd: outputStart + updated.length,
      });
      delta += updated.length - match.length;
    }
    return updated;
  });
  if (edits.length === 0) return { text, range: view.range };

  function project(offset: number, isEnd: boolean): number {
    let low = 0;
    let high = edits.length;
    while (low < high) {
      const mid = (low + high) >>> 1;
      const end = edits[mid]!.outputEnd;
      if (end < offset || (end === offset && !isEnd)) low = mid + 1;
      else high = mid;
    }
    const next = edits[low];
    if (next && offset >= next.outputStart) {
      return isEnd && offset > next.outputStart ? next.end : next.start;
    }
    const previous = edits[low - 1];
    return previous ? offset + previous.end - previous.outputEnd : offset;
  }

  return {
    text,
    range(start, end) {
      return view.range(project(start, false), project(end, end !== start));
    },
  };
}

const globalPatterns = new WeakMap<RegExp, RegExp>();
const noMatches = "".matchAll(/./g);

/** Match from the beginning without mutating a caller's stateful pattern. */
export function allMatches(text: string, pattern: RegExp) {
  let global = globalPatterns.get(pattern);
  if (!global) {
    const flags = pattern.global ? pattern.flags : pattern.flags + "g";
    global = new RegExp(pattern.source, flags);
    globalPatterns.set(pattern, global);
  }
  // Most rules miss. Avoid cloning their regex and allocating an iterator
  // on every miss. A hit still gets an independent, zero-based iterator.
  if (!global.test(text)) return noMatches;
  global.lastIndex = 0;
  return text.matchAll(global);
}
