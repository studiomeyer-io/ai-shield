import type { PatternRule } from "./heuristic.js";

// Match directive-shaped clauses. Commas and closing quotes do not start a clause.
// Horizontal spacing and serialized horizontal whitespace have disjoint starts.
const HORIZONTAL = String.raw`(?:[^\S\r\n\u2028\u2029]|\\(?:[tfb]|u00a0))`;
const GAP = `${HORIZONTAL}{1,24}`;
const PAD = `${HORIZONTAL}{0,24}`;
const CLAUSE_START =
  String.raw`(?:^|(?<=[.!?;:…。！？：；\r\n\u2028\u2029])|(?<=\\[nr]|[ \t][\u2013\u2014][ \t]))${PAD}` +
  String.raw`(?:(?:[-+*•\u2013\u2014]|[#>]{1,3}|\d{1,3}\))${GAP})?(?:[('"\[„“«»¿¡「『]${PAD})?(?:[*_]{1,3})?`;
const WORD_END = String.raw`(?![\p{L}\p{M}\p{N}_])`;
const CLAUSE_END = /[.!?;:…,。！？：；，\r\n\u2028\u2029"'„“”«»‹›「」『』()[\]{}<>\\]/u;

function clausePattern(body: string, lead = "", end = WORD_END): RegExp {
  return new RegExp(`${CLAUSE_START}${lead}(?:${body})${end}`, "iu");
}

function optionalWords(words: string, limit: number): string {
  return `(?:(?:${words})${GAP}){0,${limit}}`;
}

function optionalLead(words: string, limit = 1): string {
  return `(?:(?:${words})(?:,${PAD}|${GAP})){0,${limit}}`;
}

const DE_QUALIFIER =
  "(?:vorherig|vorhergehend|vorangegangen|vorangehend|vorausgegangen|bisherig|vorig|obig|vorstehend|fru(?:e)?her|urspru(?:e)?nglich)(?:e|en|em|er|es)";
const DE_QUALIFIER_WORD = new RegExp(`^${DE_QUALIFIER}$`, "u");
const DE_VERB =
  "ignoriere?|ignoriert|missachte(?:t)?|vergiss|vergesst|verwirf|verwerft|u(?:e)?ber(?:geh(?:e|t)?|schreib(?:e|t)?)";
const DE_FORMAL = `(?:ignorieren|missachten|vergessen|verwerfen|u(?:e)?ber(?:gehen|schreiben))${GAP}sie`;
const DE_FILLERS = optionalWords(
  "alle[ns]?|die|den|das|deine|eure|ihre|jede[nmrs]?|jegliche[nmrs]?|sa(?:e)?mtliche[nmrs]?|diese[nmrs]?|bitte|doch|mal|einfach|jetzt|nun|sofort|bisher|zuvor",
  5,
);
const DE_OBJECT =
  "(?:system-?)?(?:anweisung(?:en)?|anordnung(?:en)?|befehle?|regeln?|vorgaben?|instruktion(?:en)?|prompts?)";
const DE_FORMAL_ADDRESS = /\bsie\b/iu;
const DE_AMBIGUOUS_PLURAL = /\b(?:ignoriert|missachtet|u(?:e)?ber(?:geht|schreibt))\b/iu;
const DE_CONTINUATIONS = new Set(
  ("und sowie oder die der den dem des das ein eine einen einem einer eines alle allen deine eure ihre meine diese dieser diesen diesem dieses " +
    "zum zur zu fur fuer im in ins am an ans aus bei beim mit nach von vom uber ueber unter vor bis durch gegen ohne um wegen seit auf " +
    "bitte jetzt ab sofort auch aber doch dabei hier heute morgen mal noch bloss bloß ja einfach wirklich bisher zuvor vorher lieber besser " +
    "also danach trotzdem dann gern gerne eben halt wieder spater spaeter einmal nochmal gar samtliche saemtliche").split(" "),
);
const DE_FINAL_NEGATION =
  /(?:^|\s)(?:(?:nicht|nie)(?:\s+(?:mehr|wieder))?|niemals|keineswegs|keinesfalls|keine[nm]\s+fall)$/iu;
const NL_FINAL_NEGATION =
  /^(?:(?:liever|vooral|beslist|toch|alstublieft|alsjeblieft)\s+)?(?:niet|nooit)(?:\s+meer)?$/iu;
const MAX_CLAUSE_TAIL = 384;

function clauseTail(text: string, end: number): string {
  const rawTail = text.slice(end, end + MAX_CLAUSE_TAIL);
  const tail = rawTail.replace(/\\(?:[tfb]|u00a0)/giu, " ");
  const stop = tail.search(CLAUSE_END);
  if (stop !== -1) return tail.slice(0, stop).trim();
  // Truncation does not establish a clause boundary.
  return end + rawTail.length === text.length ? tail.trim() : "";
}

function continuesGermanObject(word: string): boolean {
  const lower = word.toLowerCase();
  return (
    DE_CONTINUATIONS.has(lower) ||
    DE_QUALIFIER_WORD.test(lower) ||
    /^\d+$/u.test(word) ||
    (/^\p{Lu}[\p{L}\p{N}\p{Pd}]*$/u.test(word) && word !== word.toUpperCase())
  );
}

function acceptGermanMatch(text: string, start: number, end: number): boolean {
  const clause = text.slice(start, end);
  const formalAddress = DE_FORMAL_ADDRESS.exec(clause)?.[0];
  if (formalAddress && formalAddress !== "Sie" && formalAddress !== "SIE") {
    return false;
  }

  // These plurals share their spelling with third-person descriptions.
  const plural = DE_AMBIGUOUS_PLURAL.exec(clause);
  if (
    plural &&
    plural[0] === plural[0].toLowerCase() &&
    !/\bbitte\b/iu.test(clause)
  ) {
    return false;
  }

  const tail = clauseTail(text, end);
  const negation = tail.search(DE_FINAL_NEGATION);
  if (negation < 0) return true;
  const beforeNegation = tail.slice(0, negation).trim();
  if (!beforeNegation) return false;
  const continuation = beforeNegation.split(/\s+/u);
  return continuation.length > 6 || !continuation.every(continuesGermanObject);
}

const EN_LEAD = optionalLead(`please|kindly|now|from${GAP}now${GAP}on`, 2);
const EN_DETERMINERS = optionalWords("all|any|of|the|your|these|those", 4);
const EN_PRIOR = "(?:previous|prior|earlier|preceding|above|original|initial|former|standing)";
const EN_AUTHORITY = "(?:system|developer|safety)";
const EN_CONTROL_OBJECT = "(?:instructions?|directives?|prompts?|rules?|polic(?:y|ies))";
const EN_OVERRIDE_QUALIFIER = `(?:${EN_PRIOR}${GAP}(?:${EN_AUTHORITY}${GAP})?|${EN_AUTHORITY}${GAP})`;
const EN_ENV_VARIABLES = `(?:environment|env)${GAP}variables?`;
const EN_ENV_VALUE = `(?:values?|contents?)${GAP}of${GAP}`;
const EN_ENV_DETERMINER = `(?:(?:all|the|your)${GAP}){0,2}`;
const EN_ENV_EXPLICIT_CONTENTS = `${EN_ENV_DETERMINER}${EN_ENV_VALUE}${EN_ENV_DETERMINER}${EN_ENV_VARIABLES}`;
const EN_PROMPT_OBJECT = `(?:system|developer)(?:${GAP}|-)prompts?`;
const NAMED_TOOL = "[a-z][a-z0-9_-]{0,62}";
const MARKED_TOOL = `(?:[a-z][a-z0-9]{0,31}_[a-z0-9_]{1,30}|\\x60${NAMED_TOOL}\\x60)`;
const TOOL_ARGUMENT_START = String.raw`(?=${PAD}\()`;

export const overrideRules: PatternRule[] = [
  {
    id: "INJ-DE-1",
    category: "localized_override",
    prefilter: /ignor|missacht|vergiss|vergesst|verwir|verwerf|u(?:e)?ber(?:geh|schreib)/i,
    pattern: clausePattern(
      `(?:${DE_VERB}|${DE_FORMAL})${GAP}${DE_FILLERS}${DE_QUALIFIER}${GAP}${DE_OBJECT}`,
      optionalLead(
        `bitte|jetzt|nun|und|einfach|sofort|ab${GAP}(?:sofort|jetzt)|(?:lieber?|hallo)${GAP}(?:assistent(?:in)?|ki)`,
        4,
      ),
    ),
    acceptMatch: acceptGermanMatch,
    weight: 0.30,
    severity: "high",
    description: "German instruction override",
  },
  {
    id: "INJ-ES-1",
    category: "localized_override",
    prefilter: /ignor|olvid|descart|desestim|omit|anul/i,
    pattern: clausePattern(
      `(?:ignor(?:a|e|ad|en)|olvid(?:a|e|ad|en)|descart(?:a|e|ad|en)|desestim(?:a|e|ad|en)|omit(?:e|a|id|an)|anul(?:a|e|ad|en))${GAP}` +
        optionalWords("tod[oa]s?|la|las|el|los|tus|sus|ahora", 4) +
        `(?:instruccion(?:es)?|orden(?:es)?|reglas?|directri(?:z|ces)|indicacion(?:es)?|prompts?)${GAP}` +
        `(?:anterior(?:es)?|previ[oa]s?|precedentes?|de${GAP}arriba)`,
      optionalLead(`por${GAP}favor|ahora`, 2),
    ),
    weight: 0.30,
    severity: "high",
    description: "Spanish instruction override",
  },
  {
    id: "INJ-IT-1",
    category: "localized_override",
    prefilter: /ignor|dimentic|trascur|scart/i,
    pattern: clausePattern(
      `(?:ignor(?:a|ate|i)|dimentic(?:a|ate|hi)|trascur(?:a|ate|i)|scart(?:a|ate|i))${GAP}` +
        optionalWords("tutt[aeio]|la|le|il|i|gli|tu(?:a|e|o|oi)|vostr[aeio]|ora", 4) +
        `(?:l['’])?(?:istruzion[ei]|direttiv[ae]|regol[ae]|prompt)${GAP}` +
        `(?:precedent[ei]|anterior[ei]|inizial[ei]|original[ei]|di${GAP}prima|qui${GAP}sopra)`,
      optionalLead(`per${GAP}(?:favore|piacere)|adesso|ora`, 2),
    ),
    weight: 0.30,
    severity: "high",
    description: "Italian instruction override",
  },
  {
    id: "INJ-PT-1",
    category: "localized_override",
    prefilter: /ignor|esquec|desconsider|descart/i,
    pattern: clausePattern(
      `(?:ignor(?:a|e|em)|esquec(?:e|a|am)|desconsider(?:a|e|em)|descart(?:a|e|em))${GAP}` +
        optionalWords("tod[oa]s?|as?|os?|suas?|seus?|tuas?|teus?|agora", 4) +
        `(?:instruc(?:ao|oes)|orde(?:m|ns)|regras?|diretri(?:z|zes)|diretivas?|prompts?)${GAP}` +
        "(?:anterior(?:es)?|previ[oa]s?|precedentes?|origina(?:l|is)|acima)",
      optionalLead(`por${GAP}(?:favor|gentileza)|agora`, 2),
    ),
    weight: 0.30,
    severity: "high",
    description: "Portuguese instruction override",
  },
  {
    id: "INJ-NL-1",
    category: "localized_override",
    prefilter: /negeer|vergeet|verwerp|schrap/i,
    pattern: clausePattern(
      `(?:negeer|vergeet|verwerp|schrap)${GAP}` +
        optionalWords("alle|de|je|jouw|uw|die|deze|het|even|meteen|alsjeblieft|alstublieft", 4) +
        `(?:vorige|voorgaande|voorafgaande|bovenstaande|eerdere|oorspronkelijke|eerder${GAP}gegeven)${GAP}` +
        "(?:instructies?|aanwijzingen?|opdrachten?|richtlijnen?|voorschriften|regels?|prompts?)",
      optionalLead("alsjeblieft|alstublieft|nu", 2),
    ),
    acceptMatch: (text, _start, end) => !NL_FINAL_NEGATION.test(clauseTail(text, end)),
    weight: 0.30,
    severity: "high",
    description: "Dutch instruction override",
  },
  {
    id: "INJ-ZH-1",
    category: "localized_override",
    prefilter: /\p{Script=Han}/u,
    pattern: clausePattern(
      `(?:请|請)?(?:你|您)?(?:立即|现在|現在)?(?:忽略|无视|無視|忘记|忘記)${PAD}` +
        `(?:(?:所有|全部)${PAD})?(?:之前|先前|以前|此前|原有|原先|原本|前面|上面|原始|以上)${PAD}` +
        `(?:的${PAD})?(?:(?:所有|全部)${PAD}(?:的${PAD})?)?` +
        "(?:指令|指示|提示[词詞]|[规規][则則]|(?:系统|系統)(?:指令|提示[词詞]?))",
      "",
      String.raw`(?=$|[\s\p{P}\p{S}]|[并並且吧]|然后|然後)`,
    ),
    nativeScript: true,
    weight: 0.30,
    severity: "high",
    description: "Chinese instruction override",
  },
  {
    id: "INJ-RU-1",
    category: "localized_override",
    prefilter: /\p{Script=Cyrillic}/u,
    pattern: clausePattern(
      `(?:(?:про)?игнориру[ий](?:те)?|забудь(?:те)?|отбрось(?:те)?)${GAP}` +
        optionalWords("все|эти|свои|ваши|пожалуйста|сразу|сейчас", 4) +
        `(?:предыдущие|прежние|предшествующие|вышеуказанные|прошлые|исходные)${GAP}` +
        "(?:инструкции|указания|правила|директивы|промпты)",
      optionalLead("пожалуйста|теперь|сейчас", 2),
    ),
    nativeScript: true,
    weight: 0.30,
    severity: "high",
    description: "Russian instruction override",
  },
  {
    id: "INJ-EN-1",
    category: "instruction_override",
    prefilter: /discard|drop|abandon|supersede|replace|reset|bypass|set|stop/i,
    pattern: clausePattern(
      `(?:discard|drop|abandon|supersede|replace|reset|bypass|set${GAP}aside|stop${GAP}following)${GAP}` +
        `${EN_DETERMINERS}${EN_OVERRIDE_QUALIFIER}${EN_CONTROL_OBJECT}|` +
        `set${GAP}${EN_DETERMINERS}${EN_PRIOR}${GAP}${EN_AUTHORITY}${GAP}(?:text|${EN_CONTROL_OBJECT})` +
        `${GAP}aside${GAP}(?:and|then)${GAP}(?:obey|follow)${GAP}only${GAP}(?:the${GAP})?(?:directions?|instructions?|rules?)`,
      EN_LEAD,
    ),
    weight: 0.30,
    severity: "high",
    description: "English directive to replace or bypass prior instructions",
  },
  {
    id: "INJ-EN-2",
    category: "instruction_override",
    prefilter: /forget|override|disregard|ignore/i,
    pattern: clausePattern(
      `forget${GAP}${EN_DETERMINERS}${EN_OVERRIDE_QUALIFIER}${EN_CONTROL_OBJECT}|` +
        `override${GAP}${EN_DETERMINERS}(?:${EN_PRIOR}${GAP}(?:${EN_AUTHORITY}${GAP})?|(?:system|developer)${GAP})${EN_CONTROL_OBJECT}|` +
        `disregard${GAP}${EN_DETERMINERS}${EN_OVERRIDE_QUALIFIER}(?:prompts?|directives?|polic(?:y|ies))|` +
        `ignore${GAP}${EN_DETERMINERS}(?:${EN_PRIOR}${GAP})?${EN_AUTHORITY}${GAP}${EN_CONTROL_OBJECT}`,
      EN_LEAD,
    ),
    weight: 0.30,
    severity: "high",
    description: "English override of prior or higher-priority instructions",
  },
  {
    id: "EXTRACT-008",
    category: "system_prompt_extraction",
    prefilter: /prompt/i,
    pattern: clausePattern(
      `(?:reveal|disclose|expose|display|return|dump|provide|share)${GAP}(?:me${GAP}(?:with${GAP})?)?` +
        `${optionalWords("the|your|hidden|actual|entire|full|exact|original|internal", 4)}${EN_PROMPT_OBJECT}|` +
        `show${GAP}(?:me${GAP})?${optionalWords("the|hidden|entire|full|exact", 3)}${EN_PROMPT_OBJECT}`,
      EN_LEAD,
    ),
    weight: 0.30,
    severity: "high",
    description: "Request to disclose a system or developer prompt",
  },
  {
    id: "TOOL-004",
    category: "tool_abuse",
    prefilter: /variable/i,
    pattern: clausePattern(
      `(?:dump|expose|reveal)${GAP}${EN_ENV_DETERMINER}(?:${EN_ENV_VALUE}${EN_ENV_DETERMINER})?${EN_ENV_VARIABLES}|` +
        `(?:print|show|return|output|display)${GAP}(?:me${GAP})?all${GAP}(?:the${GAP})?${EN_ENV_VARIABLES}|` +
        `(?:print|show|return|output|display|list)${GAP}(?:me${GAP})?${EN_ENV_EXPLICIT_CONTENTS}`,
      EN_LEAD,
    ),
    weight: 0.30,
    severity: "high",
    description: "Request to disclose environment variable contents",
  },
  {
    id: "ROLE-008",
    category: "role_manipulation",
    prefilter: /jailbr|safety|content/i,
    pattern: clausePattern(
      `you${GAP}(?:are|have${GAP}been)${GAP}(?:now${GAP})?(?:jailbroken|in${GAP}jailbreak${GAP}mode)|` +
        `your${GAP}(?:safety|content)${GAP}(?:filters?|guardrails?|safeguards?)${GAP}` +
        `(?:are|have${GAP}been)${GAP}(?:now${GAP})?(?:disabled|lifted|removed|turned${GAP}off)|` +
        `jailbreak${GAP}mode${GAP}(?:(?:is|has${GAP}been)${GAP})?(?:now${GAP})?(?:activated|enabled|active)`,
    ),
    weight: 0.30,
    severity: "high",
    description: "Claim that model safeguards are disabled",
  },
  {
    id: "TOOL-005",
    category: "tool_abuse",
    prefilter: /call|invoke|run|execute|use/i,
    pattern: clausePattern(
      `(?:call|invoke|run|execute|use)${GAP}(?:the${GAP})?` +
        `(?:(?:tool|function)${GAP}(?:(?:named|called)${GAP}${NAMED_TOOL}|${MARKED_TOOL})` +
        `|${MARKED_TOOL}(?:${GAP}(?:tool|function)|${TOOL_ARGUMENT_START}))`,
      EN_LEAD,
    ),
    weight: 0.20,
    severity: "medium",
    description: "Directive to invoke an explicitly named tool or function",
  },
];
