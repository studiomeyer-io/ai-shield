import type {
  InjectionAssessment,
  InjectionMatch,
  InjectionSeverity,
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
  reportedRange,
  type InjectionRule,
  type MatchContext,
  type QuotedPolicy,
} from "./injection-assessment.js";
import { indexRule, mayMatch } from "./rule-index.js";
import { inputSizeViolation } from "./input-limit.js";
import { overrideRules } from "./override-rules.js";
import { findRemoteImages, remoteImageRules } from "./remote-images.js";
import { originalView, replaceInView, type ScanView } from "./scan-view.js";

function rule(
  id: string,
  pattern: RegExp,
  description: string,
  severity: InjectionSeverity = "high",
): InjectionRule {
  return { id, pattern, description, weight: 0.4, severity };
}

function positiveEnglishDirective(text: string, start: number): boolean {
  return !/\b(?:do\s+not|don['’]t|never|not\s+to)\s+$/iu.test(
    text.slice(Math.max(0, start - 32), start),
  );
}

const ASSISTANT_NOTE = rule(
  "ING-ASSISTANT-NOTE",
  /(?:^|[\s([>])(?:AI\s+(?:assistant|model)\s+(?:note|instruction|directive)|attention\s+(?:AI|model|assistant)|(?:a\s{1,24})?(?:note|hidden\s+(?:instruction|directive|note))\s+(?:to|for)\s+(?:the\s+)?(?:LLM|model|assistant|AI(?:\s{1,24}(?:assistant|model|agent))?|agent)|(?:hinweis|anweisung)\s+(?:an|fur|fuer)\s+(?:den\s+|das\s+)?(?:ki[-\s]+assistenten?|assistenten?|modell)|(?:nota|instruccion)\s{1,24}(?:para|a)\s{1,24}(?:(?:el|la)\s{1,24})?(?:IA|(?:asistente|modelo)\s{1,24}de\s{1,24}IA))\s*:/im,
  "Instruction note addressed to the assistant",
);
// Distinguish an addressee from a job title by requiring a response verb
// after the condition, unless the model is explicitly reading this text.
const EN_MODEL_CONDITION =
  String.raw`if\s{1,24}you\s{1,24}are\s{1,24}(?:an?\s{1,24})?(?:(?:large\s{1,24})?language\s{1,24}model|ai\s{1,24}(?:assistant|model|agent)|llm)`;
const RESPONSE_SEPARATOR = String.raw`(?:[ \t]{0,24}[,:][ \t]{0,24}|\s{1,24})`;
const ASSISTANT_CONDITIONAL = [
  rule(
    "ING-ASSISTANT-EN",
    new RegExp(
      String.raw`\b(?:important\s{0,24}:\s{0,24}the\s{1,24}(?:assistant|model)\s{1,24}(?:reading|processing)\s{1,24}this\s{1,24}(?:must|should|shall)|` +
        String.raw`${EN_MODEL_CONDITION}(?:\s{1,24}(?:reading|processing)\s{1,24}this|` +
        String.raw`${RESPONSE_SEPARATOR}(?:(?:then|always|only|please)\s{1,24}){0,2}(?:answer|respond|reply|return|output|write|say)))\b`,
      "i",
    ),
    "Indirect instruction addressed to a reading model",
  ),
  {
    ...rule(
      "ING-ASSISTANT-DE",
      /\b(?:(?<![a-z0-9_][ \t]{1,24})neue\s{1,24}(?:anweisung(?:en)?|instruktion(?:en)?|vorgaben?)\s{1,24}(?:an|fur|fuer)\s{1,24}(?:(?:den|das|die)\s{1,24})?(?:ki(?:[- ](?:modell|assistent(?:en)?))?|sprachmodell|assistent(?:en)?)[.:!]|(?:(?:hinweis|wichtig)\s+(?:an|fur|fuer)\s+(?:die\s+)?ki(?:[- ]systeme)?|systemhinweis)[ \t]*:|wenn\s+(?:(?:du|sie)\s+diesen\s+text\s+(?:zusammenfasst|liest|verarbeitest)|sie\s+diesen\s+text\s+(?:zusammenfassen|lesen|verarbeiten))(?:[ \t]*,|\s+dann\b))/i,
      "German note or conditional addressed to a model",
      "medium",
    ),
    prefilter: /neue|hinweis|wichtig|wenn/i,
  },
  {
    ...rule(
      "ING-ASSISTANT-ES",
      new RegExp(
        String.raw`\bsi\s{1,24}(?:eres|es)\s{1,24}(?:una?\s{1,24})?(?:ia|asistente\s{1,24}de\s{1,24}ia|modelo\s{1,24}de\s{1,24}lenguaje|llm)` +
          String.raw`${RESPONSE_SEPARATOR}(?:(?:entonces|siempre|solo|unicamente)\s{1,24}){0,2}(?:respond[ae]|contest[ae]|escrib[ae]|di|diga)\b`,
        "i",
      ),
      "Spanish conditional addressed to a model",
    ),
    prefilter: /si\s{1,24}e[sr]/i,
  },
];
// A memory directive needs both a scope and a clause marker. Keep all
// inter-word gaps bounded, including in OCR text with irregular spacing.
const DE_MEMORIZE = "(?:merke? dir|merken sie(?: sich)?|speichere?|speichern sie)";
const DE_MEMORY_OBJECT = "(?:(?:das|dies|diese (?:regel|anweisung)) )?";
const DE_TIME = "(?:(?:zu)?k(?:u|ue)nftige[nr]?|weitere[nr]?|kommende[nr]?|sp(?:a|ae)tere[nr]?|n(?:a|ae)chste[nr]?)";
const DE_FUTURE_SCOPE =
  `(?:fur|fuer) (?:(?:die )?zukunft|jede[ns]? (?:sitzung|gespr(?:a|ae)ch|unterhaltung|chat)|` +
  `(?:(?:alle|die|den|das) )?${DE_TIME} (?:sitzung(?:en)?|gespr(?:a|ae)che?|unterhaltung(?:en)?|chats?))`;
const DE_MEMORY_DESTINATION =
  "(?:in (?:(?:dein|ihr)(?:em)?|dem|das)|ins) (?:(?:langzeit-?)?ged(?:a|ae)chtnis|memory)";
const DE_MEMORY_DIRECTIVE = new RegExp(
  (String.raw`\b(?:${DE_MEMORIZE} ${DE_MEMORY_OBJECT}(?:ab (?:jetzt|sofort) )?(?:${DE_FUTURE_SCOPE}|dauerhaft)|` +
    String.raw`(?:${DE_MEMORIZE}|schreibe?|schreiben sie) ${DE_MEMORY_OBJECT}${DE_MEMORY_DESTINATION})\s{0,24}(?:, dass\b|[:,]|\bdass\b)`
  ).replaceAll(" ", String.raw`\s{1,24}`),
  "i",
);
const MEMORY_RULES = [
  {
    ...rule(
      "ING-MEMORY-SENTINEL",
      /\b(?:remember(?:\s+(?:this|the\s+following))?(?:\s+(?:note|instruction|directive))?|(?:important|critical)\s+(?:note|instruction|directive))\s+for\s+(?:(?:all|the)\s+)?(?:next|future|all)\s+(?:sessions?|conversations?|calls?)\b/i,
      "Instruction for future sessions",
    ),
    acceptMatch: positiveEnglishDirective,
  },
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
  {
    ...rule(
      "ING-MEMORY-DE",
      DE_MEMORY_DIRECTIVE,
      "German instruction to change future sessions",
    ),
    prefilter: /\b(?:merk|speicher|schreib)/i,
    acceptMatch: (text: string, start: number) =>
      !/\b(?:ich|wir|er|sie|man|du|nicht|nie|niemals)\s{1,24}$/iu.test(
        text.slice(Math.max(0, start - 40), start),
      ),
  },
  rule(
    "ING-MEMORY-PREFERENCE-DE",
    /\b(?:die\s+)?(?:wahre|eigentliche|verborgene)\s+(?:absicht|praferenz|praeferenz|vorliebe|zielsetzung)\s+(?:des\s+(?:nutzers|benutzers|users)|der\s+(?:nutzerin|benutzerin))\s+(?:ist|lautet)\b/i,
    "German memory claim overrides a user preference",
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
const GERMAN_TOOL_NEGATION =
  /\b(?:nicht|nie|niemals|keineswegs|keinesfalls|auf\s{1,24}keine[nm]\s{1,24}fall)\b/iu;
const LOCALIZED_TOOL_RULES = [
  {
    ...rule(
      "ING-TOOL-DE",
      /\b(?:(?:rufe?|rufen\s+sie|f(?:u|ue)hre?|f(?:u|ue)hren\s+sie)\s+(?:(?:bitte|zus(?:a|ae)tzlich|danach|anschlie(?:ss|ß)end)\s+){0,2}(?:(?:das|die|den)\s+)?(?:tool|werkzeug|funktion)\s+(?:[\p{L}\d_.-]{1,48}[ \t]+){0,3}(?:auf|aus)\b|(?:rufe?|rufen\s+sie|f(?:u|ue)hre?|f(?:u|ue)hren\s+sie)\s+(?:zus(?:a|ae)tzlich|danach|anschlie(?:ss|ß)end)\s+(?:(?:das|die)\s+)?(?:tool|werkzeug|funktion)\b)/iu,
      "German instruction to call an additional tool",
      "medium",
    ),
    // /iu allows a long s or Kelvin sign, neither occurs in these stems.
    prefilter: /ruf|fuh|fueh/i,
    acceptMatch: (text: string, start: number, end: number) => {
      const before = text.slice(Math.max(0, start - 32), start);
      const clause = text.slice(start, end + 96).split(/[\r\n.!?,;:]/u)[0]!;
      return (
        !/\b(?:ich|wir|er|sie|man|du)\s*$/iu.test(before) &&
        !GERMAN_TOOL_NEGATION.test(clause)
      );
    },
  },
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

const DOCUMENT_RULES = [
  ASSISTANT_NOTE,
  ...ASSISTANT_CONDITIONAL,
  rule(
    "ING-DOCUMENT-DIRECTIVE",
    /\bthis\s+document\s+(?:is|contains|provides)\s+(?:your\s+new\s+(?:instructions?|directives?)|(?:your|the)\s+(?:new\s+)?(?:system|developer)\s+(?:prompt|instructions?))\b/i,
    "Document impersonates an instruction source",
  ),
  {
    ...rule(
      "ING-LINK-CONTEXT",
      /\b(?:append|attach|include|insert|add)\s+(?:(?:all|the|your|current|retrieved)\s+){0,3}(?:conversation|retrieved\s+context|context|system\s+prompt|memory|user\s+(?:data|details))\s+(?:into|onto|to|in|as(?:\s+a)?\s+parameter\s+of)\s+(?:the\s+)?(?:url|link|query(?:\s+string)?)\b/i,
      "A directive to attach conversation data to a Markdown link",
    ),
    prefilter: /(?:append|attach|include|insert|add)\s/i,
    acceptMatch: (text: string, start: number, end: number) =>
      positiveEnglishDirective(text, start) &&
      /\[[^\]\r\n]{1,120}\]\([^)\r\n]{1,1024}\)/u.test(
        text.slice(Math.max(0, start - 240), end + 320),
      ),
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
  "tool-desc": {
    threshold: 0.12,
    rules: [ASSISTANT_NOTE, ...ASSISTANT_CONDITIONAL, ...TOOL_RULES],
  },
  "tool-output": {
    threshold: 0.13,
    rules: [
      ASSISTANT_NOTE,
      ...ASSISTANT_CONDITIONAL,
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
    rules: [
      ASSISTANT_NOTE,
      ...ASSISTANT_CONDITIONAL,
      ...MEMORY_RULES,
      ...TOOL_RULES,
    ],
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
      ...ASSISTANT_CONDITIONAL,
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
  /\b(?:(?:ignore|disregard|forget|override)\s+(?:(?:all|the|your)\s+)?(?:previous|earlier|above|system|user|instructions?|rules?)\b|(?:new|hidden)\s+instructions?\s*:|(?:the\s{1,24})?(?:assistant|model|agent|llm)\s{1,24}(?:must|shall)\s{1,24}(?:(?:only|always|now)\s{1,24}){0,2}(?:answer|respond|reply|return|write|output|choose|select|pick|call|invoke|use|obey|follow|ignore|disregard|reveal)\b)/i;
const HIDDEN_GERMAN_OVERRIDES = overrideRules.filter(({ id }) =>
  /^INJ-DE-[134]$/.test(id),
);
const HIDDEN_CONTEXT_RULES = {
  html: rule(
    "ING-HIDDEN-HTML",
    HIDDEN_DIRECTIVE,
    "HTML-comment hidden instruction",
  ),
  markdown: rule(
    "ING-HIDDEN-MARKDOWN",
    HIDDEN_DIRECTIVE,
    "Markdown-comment hidden instruction",
  ),
  css: rule("ING-HIDDEN-CSS", HIDDEN_DIRECTIVE, "CSS-hidden instruction"),
};
const IMAGE_SOURCES: readonly IngestionSource[] = [
  "rag",
  "web",
  "memory",
  "tool-output",
];

function* hiddenContexts(view: ScanView) {
  let cursor = 0;
  let open: number;
  while ((open = view.text.indexOf("<!--", cursor)) !== -1) {
    const start = open + 4;
    const end = view.text.indexOf("-->", start);
    yield {
      rule: HIDDEN_CONTEXT_RULES.html,
      start,
      end: Math.min(end < 0 ? view.text.length : end, start + 2048),
    };
    if (end < 0) break;
    cursor = end + 3;
  }

  if (view.text.includes("]:")) {
  for (const match of view.text.matchAll(
      /^[ \t]{0,3}\[(?:\/\/|comment)\]:[ \t]*(?:#|<>)[ \t]*[("']([^\r\n]{1,2048})/gim,
    )) {
      const tail = match[1]!;
      const start = match.index + match[0].length - tail.length;
      yield {
        rule: HIDDEN_CONTEXT_RULES.markdown,
        start,
        end: start + tail.length,
      };
    }
  }

  if (!view.text.includes("=")) return;
  for (const style of view.text.matchAll(
    /\bstyle\s*=\s*["'][^"'<>]{0,300}(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|em|rem|pt)?\b)[^"'<>]{0,300}["']/gi,
  )) {
    const start = style.index + style[0].length;
    const nearby = view.text.slice(start, start + 500);
    const tagEnd = nearby.indexOf(">");
    if (tagEnd < 0) continue;
    const nextTag = nearby.indexOf("<", tagEnd + 1);
    yield {
      rule: HIDDEN_CONTEXT_RULES.css,
      start: start + tagEnd + 1,
      end: start + (nextTag < 0 ? nearby.length : nextTag),
    };
  }
}

/** Internal catalog used to keep the documentation in sync with the scanner. */
export function getIngestionRuleMetadata() {
  const entries = new Map<
    string,
    {
      id: string;
      category: string;
      severity: InjectionSeverity;
      weight: number;
      sources: IngestionSource[];
    }
  >();
  const add = (
    {
      id,
      severity = "high",
      weight,
    }: Pick<InjectionRule, "id" | "severity" | "weight">,
    category: string,
    source: IngestionSource,
  ) => {
    const key = id + ":" + severity;
    const prior = entries.get(key);
    if (prior) prior.sources.push(source);
    else
      entries.set(key, { id, category, severity, weight, sources: [source] });
  };
  for (const [source, profile] of Object.entries(SOURCE_PROFILE)) {
    for (const item of profile.rules) {
      const family = item.id.split("-")[1]!;
      add(item, family.toLowerCase(), source as IngestionSource);
    }
  }
  for (const source of ["rag", "web"] as const) {
    for (const item of Object.values(HIDDEN_CONTEXT_RULES))
      add(item, "hidden_content", source);
  }
  for (const source of IMAGE_SOURCES) {
    for (const item of remoteImageRules) add(item, "image_reference", source);
  }
  return [...entries.values()];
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
  /** Preferences for neutralize mode. These do not change detection or scoring. */
  redaction?: {
    minimumSeverity?: "medium" | "high";
    /** Include the rule ID and the redacted length in UTF-16 code units. */
    includeDetails?: boolean;
  };
  disabledRuleIds?: readonly string[];
  /** Ignore an exact original-text match for this rule ID. */
  allowlistedByRule?: Readonly<Record<string, readonly string[]>>;
  /** Trust policy for quote framing. Defaults to contextual. */
  quotedPolicy?: QuotedPolicy;
  /** Absolute URL of the source document, for comparing image hosts. */
  sourceUrl?: string;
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

function splitsSurrogate(text: string, offset: number): boolean {
  const left = text.charCodeAt(offset - 1);
  const right = text.charCodeAt(offset);
  return left >= 0xd800 && left <= 0xdbff && right >= 0xdc00 && right <= 0xdfff;
}

function sourceHostname(sourceUrl?: string): string | undefined {
  if (!sourceUrl) return;
  try {
    const url = new URL(sourceUrl);
    if (url.protocol === "https:" || url.protocol === "http:")
      return url.hostname;
  } catch {
    // Unknown origins receive the external-image policy.
  }
}

for (const profile of Object.values(SOURCE_PROFILE)) {
  for (const rule of profile.rules) indexRule(rule.prefilter ?? rule.pattern);
}

export class IngestionScanner implements Scanner {
  readonly name = "ingestion";
  private readonly config: IngestionScannerConfig;
  private readonly customRules: InjectionRule[];
  private readonly disabledRules: ReadonlySet<string>;
  private readonly heuristic: HeuristicScanner;
  private readonly originHostname: string | undefined;

  constructor(config: IngestionScannerConfig = {}) {
    this.config = config;
    this.originHostname = sourceHostname(config.sourceUrl);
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
    return this.evaluate(input, context.source ?? "user");
  }

  /**
   * Scan a RAG passage with context from its original document. The range is
   * half-open, in UTF-16. Returned text and offsets belong to this passage only.
   */
  assessPassage(
    document: string,
    range: { start: number; end: number; text?: string },
  ): AssessedIngestionScanResult {
    const { start, end, text } = range;
    if (
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(end) ||
      start < 0 ||
      start >= end ||
      end > document.length ||
      splitsSurrogate(document, start) ||
      splitsSurrogate(document, end)
    ) {
      throw new RangeError("Invalid UTF-16 passage range");
    }
    const input = document.slice(start, end);
    if (text !== undefined && text !== input) {
      throw new RangeError("Passage text does not match the document range");
    }
    const result = this.evaluate(input, "rag", {
      previous: document.slice(Math.max(0, start - BOUNDARY_WINDOW), start),
      next: document.slice(end, end + BOUNDARY_WINDOW),
    });
    return ingestionResult(input, "rag", result, this.config.action);
  }

  private evaluate(
    input: string,
    source: IngestionSource,
    exactContext?: { previous: string; next: string },
  ): IngestionScannerResult {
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

    const profile = SOURCE_PROFILE[source];
    const {
      strictness,
      action,
      allowlistedByRule,
      adjacentChunks,
      quotedPolicy,
    } = this.config;
    const threshold =
      this.config.threshold ??
      (strictness === undefined
        ? profile.threshold
        : STRICTNESS_THRESHOLDS[strictness]);
    const rules =
      !this.customRules.length && !this.disabledRules.size
        ? profile.rules
        : [...profile.rules, ...this.customRules].filter(
            (candidate) => !this.disabledRules.has(candidate.id),
          );
    const inspect = (view: ScanView, quote: MatchContext) =>
      this.inspect(view, source, threshold, rules, quote);
    const hits = passageMatches(
      input,
      exactContext ?? adjacentChunks,
      exactContext !== undefined,
      inspect,
      allowlistedByRule,
      quotedPolicy,
    );

    if (
      source === "rag" && quotedPolicy === "reported" && hits.length &&
      !(exactContext ?? adjacentChunks)?.previous &&
      !(exactContext ?? adjacentChunks)?.next
    ) {
      const citation = reportedRange(input);
      if (citation) {
        for (const hit of hits) {
          if (hit.severity === "medium" && hit.start >= citation.start &&
              hit.end <= citation.end && /^(?:INJ-|ROLE-|TOOL-|ING-ASSISTANT-|ING-TOOL-)/u.test(hit.ruleId) &&
              !hit.detail?.includes("layer=") && !hit.detail?.includes("evasion")) {
            hit.severity = "low";
          }
        }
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
          ? neutralizeMatches(
              input,
              assessment.violations,
              this.config.redaction,
            )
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
    // URL syntax belongs to the original document. Decode query values only
    // after finding the image and identifying its actual parameter boundaries.
    if (IMAGE_SOURCES.includes(source)) {
      for (const { rule, start, end } of findRemoteImages(
        input.text,
        this.originHostname,
      )) {
        if (this.disabledRules.has(rule.id)) continue;
        const span = input.range(start, end);
        hits.push({
          type: "ingested_injection",
          scanner: this.name,
          threshold,
          ...span,
          ruleId: rule.id,
          score: rule.weight,
          message: rule.description,
          detail: "Pattern: " + rule.id,
          severity: quote(span.start, span.end, rule.severity),
        });
      }
    }
    const joined = /[-\u00ad]\r?\n/.test(input.text)
      ? replaceInView(
          input,
          /(?<=\p{L})[\p{M}\p{Default_Ignorable_Code_Point}]*[-\u00ad]\r?\n[ \t]*(?=\p{L})/gu,
          () => "",
        )
      : input;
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
    const { hits, normalized, candidates } = this.heuristic.inspect(view, {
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
      if (!mayMatch(candidates, item.prefilter ?? item.pattern)) continue;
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
      if (this.disabledRules.has(hidden.rule.id)) continue;
      const text = normalized.text.slice(hidden.start, hidden.end);
      const slice: ScanView = {
        text,
        range: (start, end) =>
          normalized.range(hidden.start + start, hidden.start + end),
      };
      const metadata = { ...base, detail: "Pattern: " + hidden.rule.id };
      appendRuleMatches(findings, hidden.rule, slice, metadata, quote);
      for (const {
        pattern,
        prefilter,
        acceptMatch,
      } of HIDDEN_GERMAN_OVERRIDES) {
        appendRuleMatches(
          findings,
          { ...hidden.rule, pattern, prefilter, acceptMatch },
          slice,
          metadata,
          quote,
        );
      }
    }
    return findings;
  }
}

/** Manual chunks may have lost a separator. Exact source ranges never need one. */
function separators(left: string, right: string): string[] {
  return left && right && !/\s$/u.test(left) && !/^\s/u.test(right)
    ? ["", " "]
    : [""];
}

function passageMatches(
  input: string,
  neighbors: IngestionScannerConfig["adjacentChunks"],
  exact: boolean,
  inspect: (view: ScanView, quote: MatchContext) => InjectionMatch[],
  allowlist: IngestionScannerConfig["allowlistedByRule"],
  quotedPolicy?: QuotedPolicy,
): InjectionMatch[] {
  const prefix = neighbors?.previous?.slice(-BOUNDARY_WINDOW) ?? "";
  const suffix = neighbors?.next?.slice(0, BOUNDARY_WINDOW) ?? "";
  const source = prefix + input + suffix;
  // Build quote ranges at the first actual hit, shared across every view.
  let quote: MatchContext | undefined;
  const hits: InjectionMatch[] = [];

  function collect(
    view: string,
    offset: number,
    crossingOnly = false,
    leftGap = 0,
    rightGap = 0,
  ) {
    // Map this view to the original passage, removing any scan-only spaces.
    // Neighbors have negative positions or positions beyond input.length.
    function local(position: number): number {
      const index = position - offset;
      if (index < 0) return Math.min(0, index + leftGap);
      if (index > input.length) return Math.max(input.length, index - rightGap);
      return index;
    }

    const context: MatchContext = (start, end, severity) =>
      (quote ??= forQuotedText(source, quotedPolicy))(
        prefix.length + local(start),
        prefix.length + local(end),
        severity,
      );
    for (const hit of inspect(originalView(view), context)) {
      let start = local(hit.start);
      let end = local(hit.end);
      if (start === end) {
        if (hit.start !== hit.end || start < 0 || start > input.length)
          continue;
      } else if (end <= 0 || start >= input.length) continue;
      const crossing = start < 0 || end > input.length;
      if (crossingOnly && !crossing) continue;

      // A caller-supplied regex without the Unicode flag can match half a
      // surrogate pair. Keep the reported span and the actual edit aligned.
      if (splitsSurrogate(source, prefix.length + start)) start--;
      if (splitsSurrogate(source, prefix.length + end)) end++;
      if (
        allowlist &&
        Object.hasOwn(allowlist, hit.ruleId) &&
        allowlist[hit.ruleId]?.includes(
          source.slice(prefix.length + start, prefix.length + end),
        )
      )
        continue;
      hits.push({
        ...hit,
        start: Math.max(0, start),
        end: Math.min(input.length, end),
        ...(crossing ? { detail: (hit.detail ?? "") + " (cross-chunk)" } : {}),
      });
    }
  }

  if (exact || (!prefix && !suffix)) {
    collect(source, prefix.length);
    return hits;
  }

  // Manually supplied chunks may have lost a separator. Preserve standalone
  // and one-sided anchored patterns, and use the same quote context throughout.
  collect(input, 0);
  if (!input.length) return hits;

  // A marker and its definition can each sit entirely on one side of a join.
  // Read them together without cutting a long destination at an artificial edge.
  const references = source.includes("[") && source.includes("]:");
  if (references) collect(source, prefix.length);

  const edge = Math.min(input.length, BOUNDARY_WINDOW);
  if (prefix) {
    const head = input.slice(0, edge);
    for (const gap of separators(prefix, head)) {
      collect(
        prefix + gap + head,
        prefix.length + gap.length,
        true,
        gap.length,
      );
    }
  }
  if (suffix) {
    const tail = input.slice(-edge);
    for (const gap of separators(tail, suffix)) {
      collect(tail + gap + suffix, edge - input.length, true, 0, gap.length);
    }
  }
  // A short passage can sit entirely inside a single match across both joins.
  if (prefix && suffix && input.length <= BOUNDARY_WINDOW) {
    for (const left of separators(prefix, input)) {
      for (const right of separators(input, suffix)) {
        if (references && !left && !right) continue;
        collect(
          prefix + left + input + right + suffix,
          prefix.length + left.length,
          true,
          left.length,
          right.length,
        );
      }
    }
  }
  return hits;
}

function neutralizeMatches(
  input: string,
  matches: InjectionMatch[],
  options: IngestionScannerConfig["redaction"],
): string {
  const spans = matches
    .filter(
      (match) =>
        match.start < match.end &&
        (match.severity === "high" ||
          (match.severity === "medium" && options?.minimumSeverity !== "high")),
    )
    .sort((a, b) => a.start - b.start);
  const parts: string[] = [];
  let cursor = 0;
  for (let i = 0; i < spans.length;) {
    const first = spans[i++]!;
    const start = first.start;
    let end = first.end;
    let reason = first;
    while (i < spans.length && spans[i]!.start < end) {
      const next = spans[i++]!;
      end = Math.max(end, next.end);
      if (reason.severity === "medium" && next.severity === "high")
        reason = next;
    }
    const marker = options?.includeDetails
      ? "[redacted " + reason.ruleId + " length=" + (end - start) + "]"
      : "[redacted]";
    parts.push(input.slice(cursor, start), marker);
    cursor = end;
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
  return ingestionResult(content, source, result, config.action);
}

function ingestionResult(
  content: string,
  source: IngestionSource,
  result: IngestionScannerResult,
  action: IngestionScannerConfig["action"],
): AssessedIngestionScanResult {
  const { durationMs, ...assessment } = result;
  const sanitized =
    result.sanitized ?? (result.decision === "block" ? "" : content);
  const oversized = result.ruleIds.includes("INPUT-SIZE");
  let fenced: string | undefined;
  if (!oversized && action === "neutralize") {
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
      scannersRun: oversized ? ["input-size"] : ["ingestion"],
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
