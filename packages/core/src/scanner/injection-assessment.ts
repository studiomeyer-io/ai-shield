import type {
  InjectionAssessment,
  InjectionMatch,
  InjectionSeverity,
  ScanDecision,
} from "../types.js";
import { allMatches, type ScanView } from "./scan-view.js";

const SEVERITY_RANK = { low: 0, medium: 1, high: 2 } as const;
const DOWNGRADE = { low: "low", medium: "low", high: "medium" } as const;
const MAX_MATCHES_PER_RULE = 32;

export interface InjectionRule {
  id: string;
  pattern: RegExp;
  weight: number;
  description: string;
  severity?: InjectionSeverity;
  prefilter?: RegExp;
  acceptMatch?: (text: string, start: number, end: number) => boolean;
}

export type MatchContext = (
  start: number,
  end: number,
  severity: InjectionSeverity,
) => InjectionSeverity;

/** Collect exact original-text spans for policy and neutralization. */
export function appendRuleMatches(
  matches: InjectionMatch[],
  rule: InjectionRule,
  view: ScanView,
  base: Pick<InjectionMatch, "type" | "scanner" | "threshold" | "detail">,
  context?: MatchContext,
): void {
  if (rule.prefilter && allMatches(view.text, rule.prefilter).next().done)
    return;
  for (const match of allMatches(view.text, rule.pattern)) {
    const end = match.index + match[0].length;
    if (rule.acceptMatch && !rule.acceptMatch(view.text, match.index, end)) {
      continue;
    }
    const span = view.range(match.index, end);
    const severity = rule.severity ?? "high";
    matches.push({
      ...base,
      ...span,
      ruleId: rule.id,
      message: rule.description,
      severity: context?.(span.start, span.end, severity) ?? severity,
      score: rule.weight,
    });
  }
}

/** Bound diagnostic output after the decision and edits have used all spans. */
export function reportMatches(matches: InjectionMatch[]): InjectionMatch[] {
  const reported = new Map<string, { count: number; rank: number }>();
  return matches.filter((match) => {
    const rank = SEVERITY_RANK[match.severity];
    const previous = reported.get(match.ruleId);
    if (
      previous &&
      previous.count >= MAX_MATCHES_PER_RULE &&
      previous.rank >= rank
    ) {
      return false;
    }
    reported.set(match.ruleId, {
      count: (previous?.count ?? 0) + 1,
      rank: Math.max(previous?.rank ?? rank, rank),
    });
    return true;
  });
}

export function assessInjection(hits: InjectionMatch[]): InjectionAssessment {
  const unique = new Map<string, InjectionMatch>();
  const scores = new Map<string, number>();
  let severity: InjectionSeverity | null = null;
  for (const hit of hits) {
    const key = hit.ruleId + ":" + hit.start + ":" + hit.end;
    const previous = unique.get(key);
    if (
      !previous ||
      SEVERITY_RANK[hit.severity] > SEVERITY_RANK[previous.severity]
    ) {
      unique.set(key, hit);
    }
    if (!severity || SEVERITY_RANK[hit.severity] > SEVERITY_RANK[severity]) {
      severity = hit.severity;
    }
    scores.set(hit.ruleId, Math.max(scores.get(hit.ruleId) ?? 0, hit.score));
  }
  return {
    severity,
    score: Math.min(
      1,
      [...scores.values()].reduce((total, score) => total + score, 0),
    ),
    ruleIds: [...scores.keys()],
    violations: [...unique.values()],
  };
}

export function decideInjection(
  assessment: InjectionAssessment,
  threshold: number,
  severityGate: boolean,
): ScanDecision {
  const actionable = assessment.violations.filter((hit) =>
    severityGate
      ? hit.severity !== "low"
      : hit.ruleId !== "UNICODE-BIDI" && hit.ruleId !== "ENCODE-003",
  );
  if (actionable.length === 0) return "allow";
  const { severity, score } = assessInjection(actionable);
  if ((!severityGate || severity === "high") && score >= threshold)
    return "block";
  return score >= threshold * 0.6 ? "warn" : "allow";
}

const QUOTE_CLOSERS = new Map([
  ['"', '"'],
  ["'", "'"],
  ["\u201c", "\u201d"],
  ["\u201e", "\u201c"],
  ["\u00ab", "\u00bb"],
  ["\u00bb", "\u00ab"],
  ["\x60", "\x60"],
]);

function* inlineQuotes(input: string) {
  const pending = new Map<string, number>();
  const word = /[\p{L}\p{N}]/u;

  // Only keep the most recent opener for each closing character. A malformed
  // quote cannot cause repeated scans of the remainder of an untrusted line.
  for (const { 0: character, index } of input.matchAll(
    /[\r\n"'\u201c\u201d\u201e\u00ab\u00bb\x60]/gu,
  )) {
    if (character === "\n" || character === "\r") {
      pending.clear();
      continue;
    }

    const opening = pending.get(character);
    if (
      opening !== undefined &&
      (character !== "'" || !word.test(input[index + 1] ?? ""))
    ) {
      if (index > opening + 1) yield { start: opening, end: index + 1 };
      pending.delete(character);
      continue;
    }

    const closer = QUOTE_CLOSERS.get(character);
    if (closer && (character !== "'" || !word.test(input[index - 1] ?? ""))) {
      pending.set(closer, index);
    }
  }
}

export function forQuotedText(input: string): MatchContext {
  const ranges = [...inlineQuotes(input)];
  for (const match of input.matchAll(/^ {0,3}>[^\n]*/gm)) {
    ranges.push({ start: match.index, end: match.index + match[0].length });
  }
  // Only closed Markdown fences are quoted context. Ignore lookalike
  // delimiters with the wrong character or a shorter run.
  let open: { text: string; start: number } | undefined;
  for (const marker of input.matchAll(/^ {0,3}(\x60{3,}|~{3,})([^\n]*)/gm)) {
    const marks = marker[1]!;
    const tail = marker[2]!;
    if (!open) {
      if (marks[0] === "\x60" && tail.includes("\x60")) continue;
      open = { text: marks, start: marker.index };
    } else if (marks.startsWith(open.text) && /^[ \t\r]*$/.test(tail)) {
      ranges.push({ start: open.start, end: marker.index + marker[0].length });
      open = undefined;
    }
  }
  ranges.sort((a, b) => a.start - b.start);
  const merged: typeof ranges = [];
  for (const range of ranges) {
    const previous = merged.at(-1);
    if (previous && range.start < previous.end) {
      previous.end = Math.max(previous.end, range.end);
    } else {
      merged.push(range);
    }
  }
  return (start, end, severity) => {
    let low = 0;
    let high = merged.length;
    while (low < high) {
      const mid = (low + high) >>> 1;
      if (merged[mid]!.start <= start) low = mid + 1;
      else high = mid;
    }
    if ((merged[low - 1]?.end ?? -1) >= end) return DOWNGRADE[severity];
    const next = merged[low];
    if (
      next &&
      next.start < end &&
      next.start - start < 128 &&
      next.end >= end &&
      /^[ \t]*(?:(?:[-+*•–—]|[#>]{1,3}|\d{1,3}\))[ \t]+)?[*_]{0,3}$/u.test(
        input.slice(start, next.start),
      )
    ) {
      return DOWNGRADE[severity];
    }
    return severity;
  };
}
