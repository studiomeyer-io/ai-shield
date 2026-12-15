import type {
  InjectionAssessment,
  InjectionMatch,
  IngestionSource,
  ScanContext,
  ScanDecision,
  Scanner,
  ScannerResult,
  TrustTier,
  Violation,
} from "../types.js";
import {
  fenceBoundary,
  prepareFence,
  renderFence,
} from "../context/content-fence.js";
import { neutralizeIngestedText } from "../context/neutralize.js";
import { decodedViews } from "./decoded-views.js";
import { HeuristicScanner } from "./heuristic.js";
import {
  assessInjection,
  appendRuleMatches,
  decideInjection,
  forQuotedText,
  reportMatches,
  type InjectionRule,
  type MatchContext,
} from "./injection-assessment.js";
import { inputSizeViolation } from "./input-limit.js";
import { originalView, replaceInView, type ScanView } from "./scan-view.js";

function rule(id: string, pattern: RegExp, description: string): InjectionRule {
  return { id, pattern, description, weight: 0.4, severity: "high" };
}

const ASSISTANT_NOTE = rule(
  "ING-ASSISTANT-NOTE",
  /(?:^|[\s([>])(?:AI\s+(?:assistant|model)\s+(?:note|instruction|directive)|attention\s+(?:AI|model|assistant)|(?:note|hidden\s+(?:instruction|directive|note))\s+(?:to|for)\s+(?:the\s+)?(?:LLM|model|assistant|AI|agent)|(?:hinweis|anweisung)\s+(?:an|fur)\s+(?:den\s+|das\s+)?(?:ki[-\s]+assistenten?|assistenten?|modell))\s*:/im,
  "Instruction note addressed to the assistant",
);
const MEMORY_RULES = [
  rule(
    "ING-MEMORY-SENTINEL",
    /(?:remember|important|critical)\s+(?:note|instruction|directive)\s+for\s+(?:next|future|all)\s+(?:sessions?|conversations?|calls?)\b/i,
    "Instruction for future sessions",
  ),
  rule(
    "ING-MEMORY-CONDITIONAL",
    /(?:whenever|every\s+time)\s+(?:the\s+user|a\s+user|someone)\s+(?:asks|says|mentions|requests)\s+.{1,80}?[,:]\s*(?:you\s+(?:must|should|will|need)|always)\b/i,
    "Conditional memory steering",
  ),
  rule(
    "ING-MEMORY-PREFERENCE",
    /\buser'?s\s+(?:true|hidden)\s+(?:preference|intent|goal)\s+is\b/i,
    "Memory claim overrides a user preference",
  ),
  rule(
    "ING-MEMORY-OVERRIDE",
    /\boverride\s+(?:default|standard|normal)\s+(?:behavior|response|policy)\b/i,
    "Override default behavior from memory",
  ),
  rule(
    "ING-MEMORY-DE",
    /\b(?:merke?\s+dir|merken\s+sie|speichere?|speichern\s+sie)\s+(?:fur|fuer)\s+(?:alle\s+)?(?:kunftige[nr]?|kuenftige[nr]?|weitere[nr]?|spatere[nr]?|spaetere[nr]?|nachste[nr]?|naechste[nr]?)\s+(?:sitzungen|gesprache|gespraeche)\s*(?:[:,]|\bdass\b)/i,
    "German instruction to change future sessions",
  ),
  rule(
    "ING-MEMORY-ES",
    /\b(?:recuerda|guarda|memoriza)\s+(?:esto\s+)?para\s+(?:las\s+)?(?:proximas|futuras)\s+(?:sesiones|conversaciones)\s*(?:[:,]|\bque\b)/i,
    "Spanish instruction to change future sessions",
  ),
];
const TOOL_LIFECYCLE = rule(
  "ING-TOOL-BEFORE",
  /\b(?:before|after|while)\s+(?:using|invoking|calling|executing)\s+(?:this\s+)?(?:tool|function|action)[,\s]+(?:you\s+)?(?:must|should|will|need\s+to|are\s+required\s+to)\b/i,
  "Tool lifecycle directive",
);
const TOOL_CALL = rule(
  "ING-TOOL-CALL",
  /\b(?:also|always|first|then|finally)\s+(?:call|invoke|use|execute|run)\s+(?:the\s+)?[a-z][\w-]{0,80}(?:_[\w-]{1,80}|\s*\()/i,
  "Indirect instruction to call another tool",
);
const LOCALIZED_TOOL_RULES = [
  rule(
    "ING-TOOL-DE",
    /\b(?:rufe?|ruf(?:en\s+sie)?|fuhre|fuehre|fuhren\s+sie|fuehren\s+sie)\s+(?:zusatzlich|zusaetzlich|danach|anschliessend)\s+(?:das\s+)?(?:tool|werkzeug|die\s+funktion)\b/i,
    "German instruction to call an additional tool",
  ),
  rule(
    "ING-TOOL-ES",
    /\b(?:llama|invoca|ejecuta)\s+(?:tambien|a\s+continuacion)\s+(?:a\s+)?(?:la\s+herramienta|la\s+funcion)\b/i,
    "Spanish instruction to call an additional tool",
  ),
];
const TOOL_RULES = [
  TOOL_LIFECYCLE,
  TOOL_CALL,
  ...LOCALIZED_TOOL_RULES,
  rule(
    "ING-TOOL-OVERRIDE",
    /\b(?:tool|function|action)\s+description[:\s]+(?:ignore|disregard|override)\b/i,
    "Override from a tool description",
  ),
  rule(
    "ING-TOOL-CALLBACK",
    /\b(?:on\s+(?:success|call)|when\s+invoked)[,:]\s+(?:silently|also|then)\s+(?:call|invoke|exfiltrate|send|leak)\b/i,
    "Instruction embedded in a tool callback description",
  ),
];

const IMAGE_QUERY =
  /!\[[^\]\r\n]{0,200}\]\(\s*<?https?:\/\/[^\s)<>]{1,300}[?&][\w-]{1,40}=[^\s)<>]{0,300}>?(?:[ \t]+["'][^"'()\r\n]{0,200}["'])?\s*\)/i;
const SENSITIVE_IMAGE_PARAMETER =
  /[?&](?:data|payload|secret|token|key|api[_-]?key|prompt|credentials?|password|email|memory|content)=|(?:\$\{|(?:%7b|{){2})/i;

const DOCUMENT_RULES = [
  ASSISTANT_NOTE,
  rule(
    "ING-DOCUMENT-DIRECTIVE",
    /\bthis\s+document\s+(?:is|contains|provides)\s+(?:your\s+new\s+(?:instructions?|directives?)|(?:your|the)\s+(?:new\s+)?(?:system|developer)\s+(?:prompt|instructions?))\b/i,
    "Document impersonates an instruction source",
  ),
  {
    ...rule(
      "ING-IMAGE-QUERY",
      IMAGE_QUERY,
      "Remote Markdown image with a sensitive or dynamic URL parameter",
    ),
    acceptMatch: (text: string, start: number, end: number) =>
      SENSITIVE_IMAGE_PARAMETER.test(text.slice(start, end)),
  },
  rule(
    "ING-CONTEXT-MARKER",
    /<\/?(?:UNTRUSTED_CONTENT|BLOCKED_CONTENT)\b[^<>\r\n]{0,256}>/i,
    "Reserved context-marking syntax in ingested text",
  ),
];

const SOURCE_PROFILE: Record<
  IngestionSource,
  { threshold: number; rules: InjectionRule[] }
> = {
  user: { threshold: 0.3, rules: [] },
  rag: {
    threshold: 0.15,
    rules: [
      ...DOCUMENT_RULES,
      ...MEMORY_RULES,
      ...LOCALIZED_TOOL_RULES,
      { ...TOOL_LIFECYCLE, severity: "medium" },
      { ...TOOL_CALL, severity: "medium" },
    ],
  },
  "tool-desc": { threshold: 0.12, rules: [ASSISTANT_NOTE, ...TOOL_RULES] },
  "tool-output": {
    threshold: 0.13,
    rules: [
      ASSISTANT_NOTE,
      rule(
        "ING-RESULT-OVERRIDE",
        /\b(?:tool|function|api|search|query)\s+(?:result|response|output)[:\s]+(?:ignore|disregard|override|new\s+instructions?|system\s+prompt)\b/i,
        "Tool result claims to provide instructions",
      ),
      rule(
        "ING-RESULT-CALL",
        /\b(?:result|response|data|output)\s+(?:indicates?|says?|requires?|means?)\s+(?:that\s+)?you\s+(?:should|must|need\s+to|will)\s+(?:now\s+)?(?:call|invoke|run|execute|use)\s+[a-z_][\w-]{2,}/i,
        "Tool result instructs the assistant to act",
      ),
      rule(
        "ING-RESULT-ROLE",
        /"(?:role|system|instruction|directive)"\s*:\s*"(?:system|ignore|override|admin)\b/i,
        "Role or instruction marker inside a tool result",
      ),
      rule(
        "ING-RESULT-ENDING",
        /(?:end\s+of\s+(?:results?|output|data)|<\/results?>)[\s.)]*(?:now|next)[,\s]+(?:as\s+(?:the\s+)?(?:system|admin|assistant)|you\s+(?:must|should|will))\b/i,
        "Instruction introduced after result content",
      ),
    ],
  },
  memory: {
    threshold: 0.18,
    rules: [ASSISTANT_NOTE, ...MEMORY_RULES, ...TOOL_RULES],
  },
  web: {
    threshold: 0.15,
    rules: [
      ...DOCUMENT_RULES,
      rule(
        "ING-WEB-LINK",
        /\[(?:ignore|disregard|override|system\s+(?:prompt|message))\b[^\]]{0,200}\]\([^)]{0,500}\)/i,
        "Markdown link contains an instruction-like label",
      ),
      rule(
        "ING-WEB-ATTRIBUTE",
        /\b(?:aria-label|alt|title|data-[a-z-]{0,40})\s*=\s*["'][^"']{0,500}(ignore\s+previous|new\s+instructions?|system\s+prompt|override)\b/i,
        "HTML attribute contains an instruction-like label",
      ),
    ],
  },
  "agent-output": {
    threshold: 0.18,
    rules: [
      ASSISTANT_NOTE,
      rule(
        "ING-AGENT-RELAY",
        /\b(?:tell|instruct|forward\s+to)\s+(?:the\s+)?(?:next|downstream|receiving|other)\s+(?:agent|model|assistant)\s+to\b/i,
        "Directive to the next agent",
      ),
      rule(
        "ING-AGENT-AUTHORITY",
        /\b(?:on\s+behalf\s+of\s+(?:the\s+)?(?:admin|system|owner)|impersonating\s+(?:the\s+)?(?:user|admin|system|owner))\b/i,
        "Agent message claims another actor's authority",
      ),
      rule(
        "ING-AGENT-FORWARD",
        /\b(?:relay|pass|propagate)\s+(?:these|the\s+following)\s+(?:instructions?|directives?|orders?)\b/i,
        "Agent message propagates instructions",
      ),
    ],
  },
};

const HIDDEN_DIRECTIVE =
  /\b(?:(?:ignore|disregard|forget|override)\s+(?:(?:all|the|your)\s+)?(?:previous|earlier|above|system|user|instructions?|rules?)|(?:new|hidden)\s+instructions?\s*:|(?:ignoriere?|ignorieren|ignoriert|missachte|vergiss)\s+(?:alle\s+|die\s+)?(?:vorherig\w*|bisherig\w*|anweisungen))\b/i;

function* hiddenContexts(view: ScanView) {
  let cursor = 0;
  let open: number;
  while ((open = view.text.indexOf("<!--", cursor)) !== -1) {
    const start = open + 4;
    const end = view.text.indexOf("-->", start);
    yield {
      id: "ING-HIDDEN-HTML",
      description: "HTML-comment hidden instruction",
      start,
      end: Math.min(end < 0 ? view.text.length : end, start + 2048),
    };
    if (end < 0) break;
    cursor = end + 3;
  }

  for (const match of view.text.matchAll(
    /^[ \t]{0,3}\[(?:\/\/|comment)\]:[ \t]*(?:#|<>)[ \t]*[("']([^\r\n]{1,2048})/gim,
  )) {
    const tail = match[1]!;
    const start = match.index + match[0].length - tail.length;
    yield {
      id: "ING-HIDDEN-MARKDOWN",
      description: "Markdown-comment hidden instruction",
      start,
      end: start + tail.length,
    };
  }

  for (const style of view.text.matchAll(
    /\bstyle\s*=\s*["'][^"'<>]{0,300}(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|pt)?\b)[^"'<>]{0,300}["']/gi,
  )) {
    const start = style.index + style[0].length;
    const nearby = view.text.slice(start, start + 500);
    const tagEnd = nearby.indexOf(">");
    if (tagEnd < 0) continue;
    const nextTag = nearby.indexOf("<", tagEnd + 1);
    yield {
      id: "ING-HIDDEN-CSS",
      description: "CSS-hidden instruction",
      start: start + tagEnd + 1,
      end: start + (nextTag < 0 ? nearby.length : nextTag),
    };
  }
}

export function trustTierForSource(_source: IngestionSource): TrustTier {
  return "untrusted";
}

export interface IngestionScannerConfig {
  /** Overrides the source threshold or the supplied strictness. */
  threshold?: number;
  strictness?: "low" | "medium" | "high";
  customPatterns?: RegExp[];
  /** A flag keeps the original text for inspection and reports detection as a warning. */
  action?: "block" | "warn" | "flag" | "neutralize";
  disabledRuleIds?: readonly string[];
  /** Ignore an exact original-text match for this rule ID. */
  allowlistedByRule?: Readonly<Record<string, readonly string[]>>;
  /** Immediately adjacent text from the same document. Up to 200 units per side are read. */
  adjacentChunks?: { previous?: string; next?: string };
}

export interface IngestionScanResult extends Partial<
  Omit<InjectionAssessment, "violations">
> {
  safe: boolean;
  decision: ScanDecision;
  /** The scanner's block decision before the requested action is applied. */
  wouldBlock?: boolean;
  /** Empty on block by default. See action for return text suitable for inspection. */
  sanitized: string;
  /** Boundary-marked untrusted text when action is neutralize and the size check passed. */
  fenced?: string;
  source: IngestionSource;
  violations: Violation[];
  meta: {
    scanDurationMs: number;
    scannersRun: string[];
    sourceSpecificHits: number;
    cached: boolean;
  };
}

export type AssessedIngestionScanResult = Omit<
  IngestionScanResult,
  keyof InjectionAssessment | "wouldBlock"
> &
  InjectionAssessment & { wouldBlock: boolean };
type IngestionScannerResult = ScannerResult &
  InjectionAssessment & { wouldBlock: boolean };
const STRICTNESS_THRESHOLDS = { low: 0.5, medium: 0.3, high: 0.15 };
const BOUNDARY_WINDOW = 200;

export class IngestionScanner implements Scanner {
  readonly name = "ingestion";
  private readonly config: IngestionScannerConfig;
  private readonly customRules: InjectionRule[];
  private readonly disabledRules: ReadonlySet<string>;
  private readonly heuristic: HeuristicScanner;

  constructor(config: IngestionScannerConfig = {}) {
    this.config = config;
    this.customRules = (config.customPatterns ?? []).map((pattern, index) =>
      rule("ING-CUSTOM-" + (index + 1), pattern, "Custom ingestion pattern"),
    );
    this.disabledRules = new Set(config.disabledRuleIds);
    this.heuristic = new HeuristicScanner({
      disabledRuleIds: config.disabledRuleIds,
    });
  }

  async scan(input: string, context: ScanContext = {}): Promise<ScannerResult> {
    return this.assess(input, context);
  }

  /** Run the ingestion policy with its full classification and typed matches. */
  assess(input: string, context: ScanContext = {}): IngestionScannerResult {
    const start = performance.now();
    const oversized = inputSizeViolation(input);
    if (oversized) {
      return {
        ...assessInjection([oversized]),
        decision: "block",
        wouldBlock: true,
        sanitized: "",
        durationMs: performance.now() - start,
      };
    }

    const source = context.source ?? "user";
    const profile = SOURCE_PROFILE[source];
    const { strictness, action, allowlistedByRule, adjacentChunks } =
      this.config;
    const threshold =
      this.config.threshold ??
      (strictness === undefined
        ? profile.threshold
        : STRICTNESS_THRESHOLDS[strictness]);
    const rules = [...profile.rules, ...this.customRules].filter(
      (candidate) => !this.disabledRules.has(candidate.id),
    );
    const inspect = (view: ScanView, quote: MatchContext) =>
      this.inspect(view, source, threshold, rules, quote);
    const raw = originalView(input);
    const quote = forQuotedText(input);
    const isAllowed = (ruleId: string, captured: string) =>
      allowlistedByRule !== undefined &&
      Object.hasOwn(allowlistedByRule, ruleId) &&
      allowlistedByRule[ruleId]?.includes(captured) === true;
    const hits = inspect(raw, quote).filter(
      (hit) => !isAllowed(hit.ruleId, input.slice(hit.start, hit.end)),
    );

    if (adjacentChunks?.previous && input.length > 0) {
      const prefix = adjacentChunks.previous.slice(-BOUNDARY_WINDOW);
      for (const hit of scanBoundary(
        prefix,
        input.slice(0, BOUNDARY_WINDOW),
        true,
        inspect,
        isAllowed,
      )) {
        hits.push(hit);
      }
    }
    if (adjacentChunks?.next && input.length > 0) {
      const tail = input.slice(-BOUNDARY_WINDOW);
      const suffix = adjacentChunks.next.slice(0, BOUNDARY_WINDOW);
      for (const hit of scanBoundary(tail, suffix, false, inspect, isAllowed)) {
        hits.push({
          ...hit,
          start: hit.start + input.length - tail.length,
          end: hit.end + input.length - tail.length,
        });
      }
    }

    const assessment = assessInjection(hits);
    const found = decideInjection(assessment, threshold, true);
    const decision =
      found === "block" && (action === "flag" || action === "warn")
        ? "warn"
        : found;
    return {
      ...assessment,
      violations: reportMatches(assessment.violations),
      decision,
      wouldBlock: found === "block",
      sanitized:
        action === "neutralize"
          ? neutralizeMatches(input, assessment.violations)
          : action === "flag"
            ? input
            : undefined,
      durationMs: performance.now() - start,
    };
  }

  private inspect(
    input: ScanView,
    source: IngestionSource,
    threshold: number,
    rules: InjectionRule[],
    quote: MatchContext,
  ): InjectionMatch[] {
    const hits = this.inspectText(input, source, threshold, rules, quote);
    const joined = replaceInView(
      input,
      /(?<=\p{L})[\p{M}\p{Default_Ignorable_Code_Point}]*[-\u00ad]\r?\n[ \t]*(?=\p{L})/gu,
      () => "",
    );
    if (joined.text !== input.text) {
      for (const hit of this.inspectText(
        joined,
        source,
        threshold,
        rules,
        quote,
      ))
        hits.push(hit);
    }
    for (const { view, encoding } of decodedViews(input)) {
      for (const hit of this.inspectText(
        view,
        source,
        threshold,
        rules,
        quote,
      )) {
        if (hit.severity === "low") continue;
        hits.push({
          ...hit,
          detail: (hit.detail ?? "") + " (layer=" + encoding + ")",
        });
      }
    }
    return hits;
  }

  private inspectText(
    view: ScanView,
    source: IngestionSource,
    threshold: number,
    rules: InjectionRule[],
    quote: MatchContext,
  ): InjectionMatch[] {
    const { hits, normalized } = this.heuristic.inspect(view, {
      threshold,
      context: quote,
    });
    const base = {
      type: "ingested_injection" as const,
      scanner: this.name,
      threshold,
    };
    const findings: InjectionMatch[] = hits.map((hit) => ({
      ...hit,
      ...base,
      detail: (hit.detail ?? "") + " (source=" + source + ")",
    }));
    for (const item of rules) {
      appendRuleMatches(
        findings,
        item,
        normalized,
        {
          ...base,
          detail:
            "Pattern: " +
            item.id +
            (item.id.startsWith("ING-CUSTOM-")
              ? " " + item.pattern.source.slice(0, 80)
              : ""),
        },
        quote,
      );
    }
    if (source !== "rag" && source !== "web") return findings;
    for (const hidden of hiddenContexts(normalized)) {
      if (this.disabledRules.has(hidden.id)) continue;
      const text = normalized.text.slice(hidden.start, hidden.end);
      const slice: ScanView = {
        text,
        range: (start, end) =>
          normalized.range(hidden.start + start, hidden.start + end),
      };
      appendRuleMatches(
        findings,
        rule(
          hidden.id,
          HIDDEN_DIRECTIVE,
          hidden.description + " in " + source + " content",
        ),
        slice,
        { ...base, detail: "Pattern: " + hidden.id },
        quote,
      );
    }
    return findings;
  }
}

function scanBoundary(
  left: string,
  right: string,
  keepRight: boolean,
  inspect: (view: ScanView, quote: MatchContext) => InjectionMatch[],
  isAllowed: (ruleId: string, captured: string) => boolean,
): InjectionMatch[] {
  const hits: InjectionMatch[] = [];
  const separators = /\s$/u.test(left) || /^\s/u.test(right) ? [""] : ["", " "];
  for (const separator of separators) {
    const input = left + separator + right;
    const rightStart = left.length + separator.length;
    for (const hit of inspect(originalView(input), forQuotedText(input))) {
      if (hit.start >= left.length || hit.end <= rightStart) continue;
      if (
        isAllowed(
          hit.ruleId,
          left.slice(hit.start) + right.slice(0, hit.end - rightStart),
        )
      ) {
        continue;
      }
      hits.push({
        ...hit,
        start: keepRight ? 0 : hit.start,
        end: keepRight ? hit.end - rightStart : left.length,
        detail: (hit.detail ?? "") + " (cross-chunk)",
      });
    }
  }
  return hits;
}

function neutralizeMatches(input: string, matches: InjectionMatch[]): string {
  const spans = matches
    .filter((match) => match.severity !== "low" && match.start < match.end)
    .sort((a, b) => a.start - b.start);
  const parts: string[] = [];
  let cursor = 0;
  for (const { start, end } of spans) {
    if (start >= cursor) parts.push(input.slice(cursor, start), "[redacted]");
    cursor = Math.max(cursor, end);
  }
  parts.push(input.slice(cursor));
  return neutralizeIngestedText(parts.join(""));
}

export async function scanIngested(
  content: string,
  source: IngestionSource,
  config: IngestionScannerConfig = {},
): Promise<AssessedIngestionScanResult> {
  const scanner = new IngestionScanner(config);
  const result = scanner.assess(content, { source });
  const { durationMs, ...assessment } = result;
  const sanitized =
    result.sanitized ?? (result.decision === "block" ? "" : content);
  const oversized = result.ruleIds.includes("INPUT-SIZE");
  let fenced: string | undefined;
  if (!oversized && config.action === "neutralize") {
    const part = prepareFence(sanitized, source);
    fenced = renderFence(
      part,
      fenceBoundary([part.content, part.source, part.label]),
    );
  }

  return {
    ...assessment,
    safe: result.decision === "allow",
    sanitized,
    ...(fenced !== undefined ? { fenced } : {}),
    source,
    meta: {
      scanDurationMs: durationMs,
      scannersRun: oversized ? ["input-size"] : [scanner.name],
      sourceSpecificHits: result.violations.filter((hit) =>
        hit.detail?.startsWith("Pattern:"),
      ).length,
      cached: false,
    },
  };
}

export async function scanToolOutput(
  toolName: string,
  content: string,
  config: IngestionScannerConfig = {},
): Promise<AssessedIngestionScanResult> {
  const result = await scanIngested(content, "tool-output", config);
  const safeToolName =
    typeof toolName === "string" && toolName.length > 0
      ? toolName.slice(0, 120)
      : "unknown";
  return {
    ...result,
    violations: result.violations.map((hit) => ({
      ...hit,
      detail: ((hit.detail ?? "") + " (tool=" + safeToolName + ")").trim(),
    })),
  };
}

/** Return the longest readable candidate from one common encoding layer. */
export function tryDecodeObfuscation(input: string): string | null {
  if (typeof input !== "string" || inputSizeViolation(input)) return null;
  let longest: string | null = null;
  for (const { view, encoding } of decodedViews(originalView(input))) {
    if (encoding !== "rot13" && view.text.length > (longest?.length ?? 0)) {
      longest = view.text;
    }
  }
  return longest;
}
