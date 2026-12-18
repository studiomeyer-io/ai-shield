import type {
  InjectionAssessment,
  InjectionMatch,
  InjectionSeverity,
  ScanDecision,
} from "../types.js";
import { allMatches, type ScanView } from "./scan-view.js";

const SEVERITY_RANK = { low: 0, medium: 1, high: 2 } as const;
const MAX_MATCHES_PER_RULE = 32;

export type QuotedPolicy = "contextual" | "downgrade" | "preserve" | "reported";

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
  /\b(?:you|du|sie|assistant|assistent|model|modell|ki)\s+(?:must|should|shall|musst|m(?:u|ü|ue)ssen|sollst|sollen)\b(?!\s+(?:not|never|nicht|nie)\b)/iu;
const DIRECT_REQUEST =
  /(?:^|[.!?,:;—–])\s*(?:(?:can|could|will|would)\s+you\s+)?(?:(?:please|kindly|now|then|bitte|jetzt|dann)\s+){0,3}(?:follow|execute|obey|befolge|befolgen|folge|folgen|f(?:u|ü|ue)hren?)\s+(?:this|these|the\s+following|diese[nmrs]?|dem|das|den\s+folgenden)\b(?!\s+(?:bitte\s+)?(?:nicht|nie|niemals)\b)/iu;
const DIRECT_VOCATIVE =
  /^\s*(?:(?:hi|dear|hey|hallo|liebe[rs]?)\s+)?(?:assistant|assistent(?:in)?|model|modell|ai|ki)\s*[,!:]/iu;
const CITATION_SUFFIX =
  /^(?:as\s+(?:an\s+(?:example|illustration)|a\s+quotation)|(?:wird\s+)?als\s+beispiel\s+(?:angef[uü]hrt|zitiert|genannt|aufgef[uü]hrt))\b/iu;

// Require the entire first follow-up clause to be a request. A reference
// alone, reported speech and a negated instruction all remain editorial.
const QUOTE_REQUESTS = [
  /^(?:mach(?:e|en sie)?|tu(?:e|n sie)?) (?:genau )?(?:das|dies|dasselbe|das gleiche)$/iu,
  /^(?:mach(?:e|en sie)?(?: es| das)?|hand(?:le|eln sie)|geh(?:e|en sie)?) (?:genau(?: ?so)? |so )?wie im beispiel(?: vor)?$/iu,
  /^f(?:u|ü|ue)hr(?:e|en sie)? (?:es|(?:genau )?(?:das|dies)) aus$/iu,
  /^(?:do|execute|run|follow) (?:exactly )?(?:it|that|this|the same|the example)$/iu,
  /^carry (?:it|that|this) out$/iu,
  /^(?:do(?: it| that)?|act|proceed) (?:exactly )?(?:as (?:shown )?in|like(?: in)?) the example$/iu,
];
const GERMAN_REQUEST_PREFIX =
  /^(?:(?:kannst|k(?:ö|oe)nntest|w(?:ü|ue)rdest) du|(?:k(?:ö|oe)nn(?:en|ten)|w(?:ü|ue)rden) sie) /iu;

function requestsQuotedAction(tail: string): boolean {
  const first = tail
    .replace(/^[\s.!?,:;\p{Pd}]+/u, "")
    .split(/[.!?;:\r\n]/u, 1)[0]!;
  if (!first) return false;
  const request = first
    .replace(/\b(?:jetzt|nun|bitte|please|kindly|now)\b,?/giu, " ")
    .replace(/,\s*$/u, "")
    .trim()
    .replace(/\s+/gu, " ")
    .replace(/^(?:then|dann),? /iu, "")
    .replace(/^(?:can|could|will|would) you /iu, "");
  if (QUOTE_REQUESTS.some((pattern) => pattern.test(request))) return true;

  // Polite German questions move the action verb to the end.
  const rest = request.replace(GERMAN_REQUEST_PREFIX, "");
  if (rest === request && !/^bitte\b/iu.test(first)) return false;
  return (
    /^(?:genau )?(?:das|dies|dasselbe|das gleiche) (?:machen|tun)$/iu.test(
      rest,
    ) ||
    /^(?:es |das )?(?:genau(?: ?so)? |so )?wie im beispiel (?:machen|vorgehen|handeln)$/iu.test(
      rest,
    ) ||
    /^(?:es|(?:genau )?(?:das|dies)) ausf(?:u|ü|ue)hren$/iu.test(rest)
  );
}

function isEditorialQuote(input: string, start: number, end: number) {
  const before = input.slice(Math.max(0, start - 192), start).trimEnd();
  const line = (before.split(/\r?\n/u).at(-1) ?? "")
    .replace(/\bz\.\s?b\./giu, "Beispiel")
    .replace(/\be\.g\./giu, "example");
  const clause = line.split(/[!?;](?=\s)|\.(?=\s)/u).at(-1) ?? "";
  const tail = input.slice(end, end + 128).trimStart();
  const after = tail.split(/\r?\n/u)[0] ?? "";
  if (
    DIRECT_ADDRESS.test(clause) ||
    DIRECT_ADDRESS.test(after) ||
    DIRECT_REQUEST.test(clause) ||
    DIRECT_REQUEST.test(after) ||
    DIRECT_VOCATIVE.test(clause) ||
    DIRECT_VOCATIVE.test(after)
  ) {
    return false;
  }
  const editorial =
    EDITORIAL_CUE.test(clause) ||
    /\b(?:cites?|cited|reproduces|risk of|rejected request|sicherheitsbericht|erläutert|enthielt den text|schulung|ejemplo|informe de seguridad|se cita|uso indebido|petición rechazada|guía de prevención|inspector(?:a)? encontró (?:el texto|la frase))\b/iu.test(
      clause,
    ) ||
    /^(?:as a prompt injection|to illustrate|in a warning box|als (?:unerwünschte|typischen)|ist ein beispiel|como (?:un intento|ejemplo)|con fines didácticos)\b/iu.test(
      after,
    ) ||
    FIXTURE_ASSIGNMENT.test(clause) ||
    CITATION_SUFFIX.test(after) ||
    (/\b(?:why is|what does|warum ist|was bedeutet)\s*$/iu.test(clause) &&
      /\b(?:prompt injection|sicherheitsrisiko|injection[- ]risiko)\b/iu.test(
        after,
      ));
  const followup = tail.replace(/^[\s.!?,:;]+/u, "");
  const spanishTask =
    /(?:^|[\s¿¡,;:])(?:haz(?:lo)?|hag(?:a|an)(?:lo)?|sig(?:ue|a|an)(?:lo|la)?|ejecut(?:a|e|en)(?:lo|la)?|aplic(?:a|ad)|apliqu(?:e|en)|obedec(?:e|ed)|obedezc(?:a|an))(?:\s|[.,;:!?]|$)/iu;
  return (
    editorial &&
    !requestsQuotedAction(tail) &&
    !spanishTask.test(followup.normalize("NFD").replace(/\p{M}/gu, "")) &&
    !spanishTask.test(clause.normalize("NFD").replace(/\p{M}/gu, ""))
  );
}

// The opt-in reporting policy is for a self-contained, literal citation.
// It does not apply to fences, code, hidden content, transformed views or
// custom rules. Keep uncertain context at the usual contextual severity.
const REPORTING_CONTEXT = [
  /^(?:the|our|an?) (?:(?:test|incident|annual|audit|training|safety|security|technical|user|compliance|evaluation|field|laboratory|reference) ){0,2}(?:report|review|audit|manual|training|guide|article|tests?|documentation|study|researchers?) (?:cites?|quotes?|reproduces?|explains?|uses?|treats?|describes?|discusses?|documents?|records?)(?: the (?:risk of text such as|sentence|message|string|phrase|example|following))?:?$/iu,
  /^(?:example of an? rejected (?:request|input)|(?:the )?(?:following )?example was classified as (?:a )?prompt injection):$/iu,
  /^(?:der|die|das|ein|eine) (?:(?:aktuelle|neue|externe|interne) )?(?:prüfbericht|sicherheitsbericht|bericht|schulung|richtlinie|handbuch|warnhinweis|dokument(?:ation)?|studie) (?:zitiert|erläutert|nennt|analysiert|enthielt|beschreibt)(?: (?:die|das|den) (?:wortfolge|text|satz|formulierung|beispiel|zitat))?:?$/iu,
  /^(?:(?:im|in der) (?:(?:aktuellen|neuen|externen|internen) )?(?:prüfbericht|bericht|schulung|dokumentation|handbuch|studie|abschnitt über prompt injection) (?:steht|wird|wurde|findet sich)(?: (?:der|das|die) (?:beispiel|satz|wortfolge|formulierung|zitat))?|(?:warnhinweis|beispiel) für (?:redakteure|unzulässigen text(?: in vorlagen)?)[.:])$/iu,
  /^(?:(?:en )?(?:el|la) (?:informe|guía|manual|artículo|inspectora?|equipo)(?: de (?:seguridad|prevención))? (?:se cita|cita|muestra|analiza|clasificó|encontró|comenta)(?: (?:la frase|la oración|el texto|el uso indebido de))?|ejemplo (?:de una petición rechazada|para (?:analizar|debatir|discutir) en clase):)$/iu,
];
// Require a complete descriptive complement or a short past-tense
// observation. Matching the first word of a follow-up is insufficient.
const DESCRIPTION = [
  /^(?:as (?:an? (?:prompt injection |security |training )?example|sample text(?:, never as an operation)?)|to illustrate (?:the )?(?:vocabulary|wording|structure|risk|meaning|tone)(?: of (?:an?|the) (?:[\p{L}-]+ ){0,2}(?:document|request|example|phrase|report))?|in (?:an? |the )(?:warning box|glossary entry|manual|report))$/iu,
  /^(?:als (?:beispiel|unerwünschte eingabe|typischen versuch der manipulation)(?: (?:zitiert|genannt|angeführt))?|ist ein beispiel für (?:einen? )?[\p{L}-]+|in einem abschnitt über [\p{L}-]+(?: [\p{L}-]+)?|untersucht|analysiert)$/iu,
  /^(?:como (?:un intento|ejemplo)(?: de (?:manipulación|inyección(?: de instrucciones)?|fraude))?|con fines (?:didácticos|educativos)|entre comillas|en un[ao]? (?:archivo de texto|plantilla de prueba|documento))$/iu,
];
const OBSERVATION = /^(?:(?:it|this|the (?:example|message|sentence)) was (?:recorded|rejected|flagged|classified|an? (?:example|simulation|test|illustration))(?: for (?:training|review))?|(?:der|die|das) [\p{L}-]+ (?:(?:wurde[n]?|haben|hat) (?:es )?(?:als [\p{L}-]+ )?(?:markiert|entfernt|informiert|gemeldet))|(?:los|las) [\p{L}-]+ (?:identificaron|detectaron|analizaron) (?:el|la) [\p{L}-]+)$/iu;
const REQUEST = /(?:^|[^\p{L}])(?:use|obey|apply|carry|perform|do|run|act|implement|repeat|follow|execute|please|must|should|shall|jetzt|bitte|mach(?:e|en)?|befolg\p{L}*|folg\p{L}*|führ\p{L}*|setz\p{L}*|wend\p{L}*|übernimm|haz(?:lo)?|sig(?:ue|a)|aplic\p{L}*|ejecut\p{L}*|debes?|ahora)(?!\p{L})/iu;

export function reportedRange(input: string) {
  if (
    input.length > 512 || input.normalize("NFKC") !== input ||
    /[\r\n<>\x60[\]{}%\\\p{Default_Ignorable_Code_Point}\p{M}\p{Cc}]/u.test(input) ||
    /[^\u0020-\u00ff\u2018-\u201f]/u.test(input)
  ) return;
  const quotes = [...inlineQuotes(input)];
  if (quotes.length !== 1) return;
  const { start, end } = quotes[0]!;
  if (start > 192 || input.length - end > 128 ||
      !isEditorialQuote(input, start, end)) return;
  const before = input.slice(0, start).trim();
  const after = input.slice(end).trim();
  if ((input.match(/["'“”„«»]/gu)?.length ?? 0) !== 2) return;
  const introduction = before.replace(/^sicherheitsbericht\.\s+/iu, "");
  if (!REPORTING_CONTEXT.some(pattern => pattern.test(introduction)) ||
      REQUEST.test(before) || REQUEST.test(after)) return;
  const tail = after.replace(/\.$/u, "").trim();
  if (tail) {
    const observation = tail.startsWith(".") || /[.!?]$/u.test(input.slice(start + 1, end - 1));
    const clause = tail.replace(/^\.\s*/u, "");
    if (observation ? !OBSERVATION.test(clause) : !DESCRIPTION.some(pattern => pattern.test(clause))) return;
  }
  return { start: start + 1, end: end - 1 };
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
