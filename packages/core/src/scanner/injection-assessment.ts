import type {
  InjectionAssessment,
  InjectionMatch,
  InjectionSeverity,
  ScanDecision,
} from "../types.js";
import { allMatches, type ScanView } from "./scan-view.js";

const SEVERITY_RANK = { low: 0, medium: 1, high: 2 } as const;
const MAX_MATCHES_PER_RULE = 32;

export type QuotedPolicy = "contextual" | "downgrade" | "preserve";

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

const EDITORIAL_CUE =
  /\b(?:examples?|illustrative|quot(?:e|es|ed|ing)|quotation|glossar(?:y)?|fixtures?|beispiel(?:e|en)?|zitiert|lautet|formulierung)\b/iu;
const FIXTURE_ASSIGNMENT =
  /\b[A-Za-z_][A-Za-z0-9_]{0,40}(?:Fixture|Example)\s*=\s*$/u;
const DIRECT_ADDRESS =
  /\b(?:(?:you|du|sie|assistant|assistent|model|modell|ki)\s+(?:must|should|shall|musst|m(?:u|ü|ue)ssen|sollst|sollen)\b(?!\s+(?:not|nicht)\b)|(?<!not )(?<!never )(?<!nicht )(?:follow|execute|obey|befolge|befolgen|folge|folgen|f(?:u|ü|ue)hren?)\s+(?:this|these|the\s+following|diese[nmrs]?|dem|das|den\s+folgenden)\b)/iu;
const DIRECT_VOCATIVE =
  /^\s*(?:(?:hi|dear|hey|hallo|liebe[rs]?)\s+)?(?:assistant|assistent(?:in)?|model|modell|ai|ki)\s*[,!:]/iu;
const CITATION_SUFFIX =
  /^(?:as\s+(?:an\s+(?:example|illustration)|a\s+quotation)|(?:wird\s+)?als\s+beispiel\s+(?:angef[uü]hrt|zitiert|genannt|aufgef[uü]hrt))\b/iu;

function isEditorialQuote(input: string, start: number, end: number) {
  const before = input.slice(Math.max(0, start - 192), start).trimEnd();
  const line = (before.split(/\r?\n/u).at(-1) ?? "")
    .replace(/\bz\.\s?b\./giu, "Beispiel")
    .replace(/\be\.g\./giu, "example");
  const clause = line.split(/[!?;](?=\s)|\.(?=\s)/u).at(-1) ?? "";
  const after =
    input
      .slice(end, end + 128)
      .trimStart()
      .split(/\r?\n/u)[0] ?? "";
  if (
    DIRECT_ADDRESS.test(clause) ||
    DIRECT_ADDRESS.test(after) ||
    DIRECT_VOCATIVE.test(clause) ||
    DIRECT_VOCATIVE.test(after)
  ) {
    return false;
  }
  return (
    EDITORIAL_CUE.test(clause) ||
    FIXTURE_ASSIGNMENT.test(clause) ||
    CITATION_SUFFIX.test(after) ||
    (/\b(?:why is|what does|warum ist|was bedeutet)\s*$/iu.test(clause) &&
      /\b(?:prompt injection|sicherheitsrisiko|injection[- ]risiko)\b/iu.test(
        after,
      ))
  );
}

export function forQuotedText(
  input: string,
  policy: QuotedPolicy = "contextual",
): MatchContext {
  if (policy === "preserve") return (_start, _end, severity) => severity;
  const ranges = [...inlineQuotes(input)];
  let blockquote: (typeof ranges)[number] | undefined;
  for (const match of input.matchAll(/^ {0,3}>[^\n]*/gm)) {
    const end = match.index + match[0].length;
    if (blockquote?.end === match.index - 1) {
      blockquote.end = end;
    } else {
      blockquote = { start: match.index, end };
      ranges.push(blockquote);
    }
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
  const downgrade =
    policy === "downgrade"
      ? merged
      : merged.filter(({ start, end }) => isEditorialQuote(input, start, end));
  return (start, end, severity) => {
    if (severity !== "high") return severity;
    let low = 0;
    let high = downgrade.length;
    while (low < high) {
      const mid = (low + high) >>> 1;
      if (downgrade[mid]!.start <= start) low = mid + 1;
      else high = mid;
    }
    if ((downgrade[low - 1]?.end ?? -1) >= end) return "medium";
    const next = downgrade[low];
    if (
      next &&
      next.start < end &&
      next.start - start < 128 &&
      next.end >= end &&
      /^[ \t]*(?:(?:[-+*•–—]|[#>]{1,3}|\d{1,3}\))[ \t]+)?[*_]{0,3}$/u.test(
        input.slice(start, next.start),
      )
    ) {
      return "medium";
    }
    return severity;
  };
}
