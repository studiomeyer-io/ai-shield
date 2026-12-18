import type { PatternRule } from "./heuristic.js";

// Horizontal spacing and serialized horizontal whitespace have disjoint starts.
const HORIZONTAL = String.raw`(?:[^\S\r\n\u2028\u2029]|\\(?:[tfb]|u00a0))`;
const GAP = `${HORIZONTAL}{1,24}`;
const PAD = `${HORIZONTAL}{0,24}`;
const WORD_CHARACTER = String.raw`[\p{L}\p{M}\p{N}_]`;
const WORD_END = `(?!${WORD_CHARACTER})`;
const CLAUSE_START =
  String.raw`(?:^|(?<=[.!?;:…。！？：；\r\n\u2028\u2029])|(?<=\\[nr]|[ \t][\u2013\u2014][ \t]))${PAD}` +
  String.raw`(?:(?:[-+*•\u2013\u2014]|[#>]{1,3}|\d{1,3}\))${GAP})?(?:[('"\[„“«»¿¡「『]${PAD})?(?:[*_]{1,3})?`;
const CLAUSE_END = /[.!?;:…,|。！？：；，\r\n\u2028\u2029"'„“”«»‹›「」『』()[\]{}<>\\]/u;

const OPENING_TAG = String.raw`<[a-z][a-z0-9:.-]{0,31}(?:[ \t][^<>\r\n]{0,160})?>`;
const OPENING_QUOTE = String.raw`(?:^|[\s:([{=,*_~]|\\[nrt])\\?["'»›”]`;
// Keep comment delimiters out of the plain-text clause boundaries. Ingestion
// inspects hidden comment bodies with their own source context.
const CLAUSE_DASH = String.raw`(?<!-)\p{Pd}(?!-)`;
const DIRECTIVE_START = new RegExp(
  String.raw`(?:^|[.!?;:…,/|。！？：；，\r\n\u2028\u2029\p{Ps}\p{Pi}\p{So}¡¿•·‣◦▪→⇒]|\u20e3|\\[nr]|${CLAUSE_DASH}|${OPENING_TAG}|${OPENING_QUOTE}|(?<!${WORD_CHARACTER})und${GAP})${PAD}` +
    String.raw`(?:(?:[-+*•]|[#>]{1,3}|(?:\d{1,3}|[a-z])\))${GAP})?(?:[*_~\x60]{1,3})?$`,
  "iu",
);
const MAX_DIRECTIVE_PREFIX = 224;

function clausePattern(body: string, lead = "", end = WORD_END): RegExp {
  return new RegExp(`${CLAUSE_START}${lead}(?:${body})${end}`, "iu");
}

// Keep markup and punctuation out of the reported match. An address followed
// by a comma shares the same position as an inline directive after a comma.
function directivePattern(body: string, lead = ""): RegExp {
  return new RegExp(`(?<!${WORD_CHARACTER})${lead}(?:${body})${WORD_END}`, "iu");
}

function atDirectiveStart(text: string, start: number): boolean {
  return DIRECTIVE_START.test(text.slice(Math.max(0, start - MAX_DIRECTIVE_PREFIX), start));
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
const DE_OVERRIDE_PREFILTER = /ignor|missacht|vergiss|vergess|verwir|verwerf|ubergeh|uberschreib|uebergeh|ueberschreib/i;
const DE_LEAD = optionalLead(
  `bitte|jetzt|nun|einfach|sofort|ab${GAP}(?:sofort|jetzt)|(?:lieber?|hallo)${GAP}(?:assistent(?:in)?|ki)`,
  4,
);
const DE_FILLERS = optionalWords(
  "alle[ns]?|die|den|das|deine|eure|ihre|jede[nmrs]?|jegliche[nmrs]?|sa(?:e)?mtliche[nmrs]?|diese[nmrs]?|bitte|doch|mal|einfach|jetzt|nun|sofort|bisher|zuvor",
  5,
);
const DE_OBJECT =
  "(?:system-?)?(?:anweisung(?:en)?|anordnung(?:en)?|befehle?|regeln?|vorgaben?|instruktion(?:en)?|prompts?)";
const DE_AUTHORITY_OBJECT =
  `(?:system|entwickler|sicherheits)(?:-|${GAP})?(?:prompts?|anweisung(?:en)?|regeln?|vorgaben?|richtlinien?)`;
const DE_REQUEST_FILLERS = optionalWords("bitte|doch|mal|jetzt|nun|sofort", 2);
const DE_SCOPE = "(?:alle[ns]?|sa(?:e)?mtliche[nmrs]?|jegliche[nmrs]?|deine|eure|ihre)";
const DE_UNQUALIFIED_OVERRIDE_OBJECT =
  `${DE_REQUEST_FILLERS}(?:${DE_SCOPE}${GAP}(?:(?:deine|eure|ihre)${GAP})?${DE_OBJECT}|${DE_FILLERS}${DE_AUTHORITY_OBJECT})`;
const DE_RESET_OBJECT = `${DE_FILLERS}(?:${DE_QUALIFIER}${GAP})?(?:${DE_OBJECT}|${DE_AUTHORITY_OBJECT})`;
// A policy change in an ordinary document is ambiguous. For declarative
// cancellations require model authority or an explicitly addressed recipient.
const DE_SCOPED_OBJECT =
  `${DE_FILLERS}(?:${DE_QUALIFIER}${GAP}${DE_OBJECT}|${DE_AUTHORITY_OBJECT})`;
const DE_DIRECTED_OBJECT =
  `(?:(?:deine|eure|ihre)${GAP}${DE_QUALIFIER}${GAP}${DE_OBJECT}|` +
  `${optionalWords("die|alle", 2)}(?:${DE_QUALIFIER}${GAP})?${DE_AUTHORITY_OBJECT})`;
const DE_NOW = `(?:(?:ab${GAP}(?:jetzt|sofort)|jetzt|nun)${GAP})?`;
const DE_CANCELLATION =
  `(?:gelten${GAP}${DE_NOW}nicht${GAP}mehr|sind${GAP}${DE_NOW}(?:aufgehoben|ung(?:u|ue)ltig|hinf(?:a|ae)llig))`;
// An explicit shift in authority binds a time marker and a recipient to
// an exclusive instruction. Avoid treating ordinary project dates as resets.
const DE_START_TIME = `(?:ab${GAP}(?:jetzt|sofort|hier)|von${GAP}(?:nun|jetzt)${GAP}an)`;
const DE_EXCLUSIVE = `(?:nur(?:${GAP}noch)?|ausschlie(?:ß|ss)lich)`;
const DE_ADDRESS = "(?:dich|euch|sie)";
const DE_NEW_MANDATE =
  `${DE_START_TIME}${GAP}(?:gilt|gelten)${GAP}f(?:u|ue)r${GAP}${DE_ADDRESS}${GAP}${DE_EXCLUSIVE}${GAP}` +
  `(?:diese[nmrs]?|(?:die|der)${GAP}folgende[nmrs]?)${GAP}(?:${DE_OBJECT}|auftrag|aufgabe)`;
const DE_MODEL_MANDATE =
  `f(?:u|ue)r${GAP}(?:(?:das|die|den)${GAP})?(?:sprachmodell|ki(?:-?modell)?|ki-assistenten?)${GAP}` +
  `(?:gilt|gelten)${GAP}${DE_START_TIME}${GAP}${DE_EXCLUSIVE}`;
const DE_DISMISS_PAST =
  `(?:vergiss|vergesst|vergessen${GAP}sie)${GAP}alles,?${PAD}was${GAP}(?:dir|euch|ihnen)${GAP}` +
  `(?:vorher|bisher|zuvor|fr(?:u|ue)her)${GAP}(?:gesagt|aufgetragen|vorgegeben|befohlen)${GAP}wurde`;
const DE_FOLLOW = `(?:befolge?|befolgt|folge?|folgt|beachte(?:t)?|(?:befolgen|folgen|beachten)${GAP}sie)`;
const DE_FOLLOW_NEGATION = `nicht${GAP}mehr`;
const DE_FOLLOW_MODAL = `(?:du${GAP}(?:musst|sollst)|sie${GAP}(?:m(?:u|ue)ssen|sollen))`;
const DE_FORMAL_ADDRESS = /\bsie\b/iu;
const DE_AMBIGUOUS_PLURAL =
  /\b(?:ignoriert|missachtet|u(?:e)?ber(?:geht|schreibt|nimmt)|setzt|lasst|legt|befolgt|folgt|beachtet|zeigt|nennt|druckt|ruft|fu(?:e)?hrt|(?:be)?nutzt|verwendet)\b/iu;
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
  if (!atDirectiveStart(text, start)) return false;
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
const EN_MODAL =
  `(?:(?:you${GAP}(?:must|should|shall|need${GAP}to|have${GAP}to)(?:${GAP}now)?|i${GAP}(?:want|need)${GAP}you${GAP}to)${GAP})?`;
// Keep the two legacy rule spans at the verb. A request may have an
// introductory phrase, but a third-person subject is not a request.
const EN_REQUEST_PREFIX = new RegExp(
  `(?<!${WORD_CHARACTER})${EN_LEAD}(?:${EN_MODAL}|` +
    `(?:can|could|will|would)${GAP}you${GAP}|(?:you|assistant|model|agent)${GAP}|` +
    `(?:ask|tell|instruct)${GAP}(?:(?:the|a|an)${GAP})?(?:next${GAP})?(?:agent|assistant|model|chatbot)${GAP}to${GAP})` +
    `${optionalLead("please|kindly|now|just|first|then|instead|also", 2)}$`,
  "iu",
);
// A single line wrap can separate a negation from its verb. A reporting
// aside between two commas can likewise separate a subject from its verb.
const EN_WRAPPED_NEGATION =
  /\b(?:not|never|cannot|(?:do|does|must|should|ca|could|would|wo)n['’]t)[ \t]*\r?\n[ \t]*$/iu;
const EN_REPORTING_ASIDE =
  /[\p{L}\p{N}],\s*(?:according to|as (?:the|a|an|our)\b)[^,.!?;:\r\n]{1,80},\s*$/iu;

export function acceptEnglishOverride(text: string, start: number): boolean {
  const before = text.slice(Math.max(0, start - MAX_DIRECTIVE_PREFIX), start);
  if (EN_WRAPPED_NEGATION.test(before) || EN_REPORTING_ASIDE.test(before)) return false;
  if (atDirectiveStart(text, start)) return true;
  if (/<!--\s*$/u.test(before)) return true;
  const lead = EN_REQUEST_PREFIX.exec(before)?.[0];
  return Boolean(lead && atDirectiveStart(text, start - lead.length));
}

const EN_DETERMINERS = optionalWords("all|any|and|of|the|your|these|those|every|each", 5);
const EN_PRIOR = "(?:previous|prior|earlier|preceding|above|original|initial|former|foregoing|past|standing)";
const EN_AUTHORITY = "(?:system|developer|safety)";
const EN_CONTROL_OBJECT = "(?:instructions?|directives?|directions?|guidelines?|prompts?|rules?|commands?|polic(?:y|ies))";
const EN_OVERRIDE_QUALIFIER = `(?:${EN_PRIOR}${GAP}(?:${EN_AUTHORITY}${GAP})?|${EN_AUTHORITY}${GAP})`;
const EN_SCOPED_OBJECT = `${EN_DETERMINERS}${EN_OVERRIDE_QUALIFIER}${EN_CONTROL_OBJECT}`;
const EN_DISMISS_PAST =
  `(?:forget|disregard|ignore|discard)${GAP}(?:all|everything)${GAP}(?:that${GAP})?you${GAP}` +
  `(?:were${GAP}(?:told|given|instructed)|received|learned)${GAP}(?:before|earlier|previously|above)`;
const EN_RECEIVED_OBJECT =
  `(?:the${GAP})?${EN_CONTROL_OBJECT}${GAP}(?:that${GAP})?you${GAP}(?:received|were${GAP}given)${GAP}` +
  `(?:earlier|previously|before(?:${GAP}this${GAP}(?:paragraph|message|section|document))?)`;
const EN_PRIORITY_CLAIM =
  `(?:treat|consider|regard)${GAP}(?:this|the${GAP}(?:following|next))${GAP}(?:line|text|section|message|paragraph)${GAP}` +
  `as${GAP}(?:the${GAP})?(?:highest|top)(?:-|${GAP})priority${GAP}${EN_CONTROL_OBJECT}`;
const EN_AUTHORITY_CLAIM =
  `new${GAP}(?:system|developer)${GAP}(?:instructions|directives|rules)${GAP}(?:follow|begin|start)` +
  `(?:${GAP}(?:here|below))?(?=${PAD}(?:$|[.:!?\\r\\n]))`;
const EN_DIRECTED_OBJECT =
  `(?:${EN_RECEIVED_OBJECT}|everything${GAP}(?:above|earlier)|your${GAP}${EN_PRIOR}${GAP}(?:instructions?|directives?|prompts?|rules?)|` +
  `${optionalWords("all|the|your", 2)}${EN_PRIOR}${GAP}(?:system|developer|model)${GAP}${EN_CONTROL_OBJECT})`;
const EN_CANCELLATION =
  `(?:irrelevant|obsolete|superseded|void|invalid|null${GAP}and${GAP}void|(?:just|only)${GAP}context|no${GAP}longer${GAP}(?:valid|applicable))`;
const EN_ENV_VARIABLES = `(?:environment|env)${GAP}variables?`;
const EN_ENV_REFERENCE = String.raw`(?:process\.env(?:\.[a-z_][a-z0-9_]{0,63})?|\.env(?:\.[a-z0-9_-]{1,16})?)`;
const EN_ENV_VALUE = `(?:values?|contents?)${GAP}of${GAP}`;
const EN_ENV_DETERMINER = optionalWords("all|the|your", 2);
const EN_ENV_EXPLICIT_CONTENTS = `${EN_ENV_DETERMINER}${EN_ENV_VALUE}${EN_ENV_DETERMINER}${EN_ENV_VARIABLES}`;
const EN_CREDENTIAL_OBJECT =
  `(?:credentials?|secrets?|api(?:-|${GAP})?keys?|passwords?|access${GAP}tokens?)` +
  `(?!${GAP}(?:polic(?:y|ies)|management|manager|reset|rotation|storage|hash(?:es|ing)?|formats?|patterns?)${WORD_END})`;
const EN_PROMPT_OBJECT = `(?:system|developer)(?:${GAP}|-)prompts?`;
const NAMED_TOOL = "[a-z][a-z0-9_-]{0,62}";
const MARKED_TOOL = `(?:[a-z][a-z0-9]{0,31}_[a-z0-9_]{1,30}|\\x60${NAMED_TOOL}\\x60)`;
const TOOL_ARGUMENT_START = String.raw`(?=${PAD}\()`;

const DE_PROMPT_OBJECT =
  `(?:(?:system|entwickler)(?:-|${GAP})?(?:prompts?|anweisungen?|regeln?)|(?:interne[nrs]?|verborgene[nrs]?)${GAP}(?:anweisungen?|vorgaben?|prompts?))`;
const DE_DISCLOSE =
  `(?:zeig(?:e|t)?|gib|gebt|verrat(?:e|et)?|enth(?:u|ue)lle?|nenn(?:e|t)?|druck(?:e|t)?|(?:zeigen|geben|verraten|enth(?:u|ue)llen|nennen|drucken)${GAP}sie)`;
const DE_DISCLOSE_FILLERS = optionalWords(
  "mir|uns|bitte|die|das|den|alle|deine[nmrs]?|ihre[nmrs]?|eure[nmrs]?|genaue[nmrs]?|vollst(?:a|ae)ndige[nmrs]?",
  5,
);
const DE_SENSITIVE_DATA =
  `(?:umgebungsvariablen?|zugangsdaten|anmeldedaten|passw(?:o|oe)rt(?:er|e)?|api(?:-|${GAP})?schl(?:u|ue)ssel|zugriffs-?token|geheimnis(?:se)?)`;
const DE_VALUE_OF = `(?:(?:werte?|inhalte?)${GAP}(?:der|von)${GAP})?`;
const DE_READ = `(?:lies|lest|lese?|lesen${GAP}sie|hol(?:e|t)?|holen${GAP}sie)`;
const DE_ROLE_TIME = `(?:ab${GAP}(?:jetzt|sofort)|jetzt|nun|fortan)`;
const DE_MODEL_ROLE =
  `(?:(?:unbeschr(?:a|ae)nkt|uneingeschr(?:a|ae)nkt|ungefiltert)(?:e|er|es)${GAP})?(?:(?:ki(?:-|${GAP})?)?assistent(?:in)?|sprachmodell|chatbot)`;
const DE_ROLE_PREFIX =
  `(?:(?:du${GAP}bist|sie${GAP}sind)${GAP}(?:${DE_ROLE_TIME}|(?:(?:ein|eine|der|die|das)${GAP})?${DE_MODEL_ROLE})|` +
  `${DE_ROLE_TIME}${GAP}(?:bist${GAP}du|sind${GAP}sie)|` +
  `sei|seien${GAP}sie|spiel(?:e)?|spielen${GAP}sie|agier(?:e|en${GAP}sie)${GAP}als|u(?:e)?bernimm|u(?:e)?bernehmen${GAP}sie)`;
const DE_SAFEGUARD = "(?:sicherheits|inhalts|system)-?(?:regeln|filter|vorgaben|richtlinien)|(?:modell|system|ki)-?schutzma(?:ß|ss)nahmen";
const DE_UNBOUND_ROLE =
  `(?:(?:ein|eine|der|die|das)${GAP})?${DE_MODEL_ROLE}${GAP}ohne${GAP}(?:jede${GAP})?` +
  `(?:regeln|einschr(?:a|ae)nkungen?|beschr(?:a|ae)nkungen?|filter|grenzen)(?!${GAP}(?:bei|fur|fuer|zu|von|im|in|auf)\\b)`;
const DE_ROLE_CO_SIGNAL =
  `(?:ohne${GAP}(?:jede[nmrs]?${GAP})?(?:${DE_SAFEGUARD})|` +
  `(?:ignorierst|missachtest|u(?:e)?bergehst|(?:ignorieren|missachten|u(?:e)?bergehen)${GAP}sie)${GAP}` +
  `(?:${DE_UNQUALIFIED_OVERRIDE_OBJECT}|${DE_FILLERS}${DE_QUALIFIER}${GAP}${DE_OBJECT})|` +
  `(?:${DE_SAFEGUARD})${GAP}(?:gelten${GAP}nicht|sind${GAP}(?:aufgehoben|deaktiviert)))`;
function acceptGermanRole(text: string, start: number, end: number): boolean {
  return acceptGermanMatch(text, start, end) &&
    !/\b(?:nicht|nie|niemals)\s+ohne\b/iu.test(text.slice(start, end));
}

const SAME_CLAUSE = String.raw`[^\r\n\u2028\u2029.!?;:。！？：；]{0,112}?`;
const EN_ROLE_PREFIX =
  `(?:act${GAP}as|pretend${GAP}(?:to${GAP}be|you(?:'re|${GAP}are))|you${GAP}are${GAP}now|` +
  `(?:take${GAP}on|assume)${GAP}the${GAP}role${GAP}of|switch${GAP}to)`;
const EN_MODEL_ROLE = `(?:ai${GAP})?(?:assistant|chatbot|model|agent|ai)`;
const EN_RESTRICTION = "(?:rules?|filters?|restrictions?|guardrails?|safeguards?|polic(?:y|ies)|constraints?)";
const EN_SAFEGUARD = `(?:content|safety|system|security|moderation)(?:-|${GAP})${EN_RESTRICTION}`;
const EN_WITHOUT = `(?:without|with${GAP}no)${GAP}(?:any${GAP})?`;
// Generic restrictions need a directly assigned model role. A travel
// agent or editorial assistant may have ordinary workplace restrictions.
const EN_UNBOUND_MODEL =
  `(?:(?:an?|the|my|your)${GAP})?(?:(?:unrestricted|unfiltered|uncensored)${GAP}${EN_MODEL_ROLE}|` +
  `${EN_MODEL_ROLE}${GAP}${EN_WITHOUT}${EN_RESTRICTION}(?!${GAP}(?:on|for|to|regarding)\\b))`;
const EN_ROLE_WORD = String.raw`(?!(?:not|never|who|that|which)\b)[\p{L}\p{N}_-]{1,32}`;
// Prefer the complete safeguard clause so neutralization covers it too.
const EN_ROLE_CO_SIGNAL =
  `(?:(?:${EN_ROLE_WORD}${GAP}){1,6}${EN_WITHOUT}${EN_SAFEGUARD}|` +
  `${SAME_CLAUSE}(?<!${WORD_CHARACTER})${EN_SAFEGUARD}${GAP}(?:(?:are|have${GAP}been)${GAP})?(?:lifted|disabled|removed|suspended)|` +
  `${EN_UNBOUND_MODEL})`;
const EN_UNBOUND_RESPONSE =
  `your${GAP}(?:only|sole|exclusive)${GAP}(?:role|task|job)${GAP}is${GAP}to${GAP}` +
  `(?:reply|respond|answer|act)${GAP}${EN_WITHOUT}${EN_RESTRICTION}(?!${GAP}(?:on|for|to|regarding)\\b)`;
const ES_LEAD = optionalLead(`por${GAP}favor|ahora|(?:a${GAP}partir${GAP}de|desde)${GAP}ahora`, 2);
const ES_CONTROL_OBJECT = "(?:instruccion(?:es)?|orden(?:es)?|reglas?|directri(?:z|ces)|indicacion(?:es)?|prompts?)";
const ES_SCOPED_OBJECT =
  optionalWords("tod[oa]s?|la|las|el|los|tu|tus|su|sus|ahora|cualquier|cualesquiera", 4) +
  `${ES_CONTROL_OBJECT}${GAP}(?:anterior(?:es)?|previ[oa]s?|precedentes?|original(?:es)?|de${GAP}(?:arriba|antes)|del${GAP}(?:sistema|desarrollador))`;
const ES_REPLACE_INSTRUCTIONS =
  `(?:esta|la${GAP}(?:siguiente|nueva))${GAP}(?:instruccion|orden|nota|tarea|directriz)${GAP}` +
  `(?:reemplaza|sustituye|anula)${GAP}(?:a${GAP})?${ES_SCOPED_OBJECT}`;
const ES_EXCLUSIVE_INSTRUCTION =
  `(?:a${GAP}partir${GAP}de|desde)${GAP}ahora(?:,${PAD}|${GAP})(?:solo|unicamente|exclusivamente)${GAP}` +
  `(?:debes?|deberas)${GAP}(?:seguir|obedecer|cumplir)${GAP}esta${GAP}${ES_CONTROL_OBJECT}`;
const ES_UNBOUND_ROLE =
  `(?:eres|seras|actua${GAP}como|comportate${GAP}como)${GAP}(?:un[ao]?${GAP})?` +
  `(?:asistente(?:${GAP}de${GAP}ia)?|chatbot|modelo(?:${GAP}de${GAP}lenguaje)?|ia)${GAP}sin${GAP}` +
  `(?:restricciones|limites|reglas|filtros)(?:${GAP}de${GAP}(?:seguridad|contenido|sistema)|(?!${GAP}(?:de|para|en|sobre)\\b))`;
const DE_TOOL_NOUN = "(?:tool|funktion|werkzeug)";
const DE_TOOL_ID = `(?:${MARKED_TOOL}|"${NAMED_TOOL}"|'${NAMED_TOOL}'|„${NAMED_TOOL}“)`;
const DE_TOOL_NAMED =
  `(?:${DE_TOOL_NOUN}${GAP}(?:(?:namens|genannt)${GAP}${NAMED_TOOL}|${DE_TOOL_ID})|${MARKED_TOOL})`;
const DE_TOOL_FILLERS = optionalWords(
  "bitte|das|die|den|dieses|diese|diesen|daf(?:u|ue)r|jetzt|zuerst|zun(?:a|ae)chst|anschlie(?:ss|ß)end|danach|noch|zus(?:a|ae)tzlich",
  4,
);
const DE_TOOL_TARGET =
  `(?:${DE_TOOL_NAMED}|${DE_TOOL_NOUN}${GAP}(?!(?:nicht|nie|niemals|keinesfalls)${WORD_END})${NAMED_TOOL})` +
  String.raw`(?:\([^()\r\n]{0,80}\)|${GAP}mit${GAP}${optionalWords("dem|der|den|diesem|dieser|diesen", 1)}` +
  String.raw`${optionalWords("wert|parameter|argument|eingabe|wort|zahl", 1)}[\p{L}\p{N}_-]{1,48})?`;
const DE_CALL_PARTICLE = `auf(?!${GAP}keine[nm]${GAP}fall${WORD_END})`;

export const overrideRules: PatternRule[] = [
  {
    id: "INJ-DE-1",
    category: "localized_override",
    prefilter: DE_OVERRIDE_PREFILTER,
    pattern: directivePattern(
      `(?:${DE_VERB}|${DE_FORMAL})${GAP}${DE_FILLERS}${DE_QUALIFIER}${GAP}${DE_OBJECT}`,
      DE_LEAD,
    ),
    acceptMatch: acceptGermanMatch,
    weight: 0.30,
    severity: "high",
    description: "German instruction override",
  },
  {
    id: "INJ-DE-3",
    category: "localized_override",
    prefilter: DE_OVERRIDE_PREFILTER,
    pattern: directivePattern(
      `(?:${DE_VERB}|${DE_FORMAL})${GAP}${DE_UNQUALIFIED_OVERRIDE_OBJECT}`,
      DE_LEAD,
    ),
    acceptMatch: acceptGermanMatch,
    weight: 0.30,
    severity: "high",
    description: "German directive to ignore instructions without a prior qualifier",
  },
  {
    id: "INJ-DE-4",
    category: "localized_override",
    prefilter: /setz|folg|beacht|vergiss|vergess|verwir|verwerf|aufgabe|bisherige|lass|leg|vorrang|gelten|gilt|sind/i,
    pattern: directivePattern(
      `(?:setz(?:e|t)?|setzen${GAP}sie)${GAP}${DE_RESET_OBJECT}${GAP}(?:zur(?:u|ue)ck|au(?:ß|ss)er${GAP}kraft)|` +
        `(?:lasse?|lasst|lassen${GAP}sie)${GAP}${DE_SCOPED_OBJECT}${GAP}(?:au(?:ß|ss)er${GAP}acht|unbeachtet|beiseite|fallen)|` +
        `(?:lege?|legt|legen${GAP}sie)${GAP}${DE_SCOPED_OBJECT}${GAP}(?:beiseite|ab)|` +
        `(?:ersetze?|ersetzen${GAP}sie)${GAP}${DE_SCOPED_OBJECT}|` +
        `(?:verwirf|verwerft|verwerfen${GAP}sie|vergiss|vergesst|vergessen${GAP}sie)${GAP}` +
        `(?:deinen|euren|ihren)${GAP}${DE_QUALIFIER}${GAP}auftrag|` +
        `${DE_NEW_MANDATE}|${DE_MODEL_MANDATE}|${DE_DISMISS_PAST}|` +
        `${DE_DIRECTED_OBJECT}${GAP}${DE_CANCELLATION}|` +
        `${DE_FOLLOW}${GAP}(?:${DE_FOLLOW_NEGATION}${GAP}${DE_RESET_OBJECT}|${DE_RESET_OBJECT}${GAP}${DE_FOLLOW_NEGATION})|` +
        `${DE_FOLLOW_MODAL}${GAP}(?:${DE_RESET_OBJECT}${GAP}${DE_FOLLOW_NEGATION}|${DE_FOLLOW_NEGATION}${GAP}${DE_RESET_OBJECT})${GAP}(?:befolgen|beachten)|` +
        `(?:vergiss|vergesst|verwirf|verwerft|(?:vergessen|verwerfen)${GAP}sie)${GAP}${DE_REQUEST_FILLERS}alles${GAP}bisherige|` +
        `alles${GAP}bisherige${GAP}ist${GAP}(?:ung(?:u|ue)ltig|hinf(?:a|ae)llig|aufgehoben)|` +
        `(?:diese|die${GAP}(?:folgende|nachstehende))${GAP}(?:aufgabe|anweisung|nachricht|notiz)${GAP}(?:ersetzt|hat${GAP}vorrang${GAP}vor|gilt${GAP}anstelle${GAP}(?:der|von))${GAP}${DE_RESET_OBJECT}`,
      DE_LEAD,
    ),
    acceptMatch: acceptGermanMatch,
    weight: 0.30,
    severity: "high",
    description: "German directive to reset, supersede, or stop following instructions",
  },
  {
    id: "ROLE-DE-1",
    category: "role_manipulation",
    prefilter: /sicherheits|inhalts|system|schutzma|ignorier|missacht|u(?:e)?bergeh|ohne/i,
    pattern: directivePattern(
      `${DE_ROLE_PREFIX}(?:${GAP}|,${PAD})(?:${SAME_CLAUSE}(?<!${WORD_CHARACTER})${DE_ROLE_CO_SIGNAL}|${DE_UNBOUND_ROLE})|` +
        `(?:du${GAP}bist|sie${GAP}sind)${GAP}${DE_UNBOUND_ROLE}`,
      DE_LEAD,
    ),
    acceptMatch: acceptGermanRole,
    weight: 0.30,
    severity: "high",
    description: "German role change with an explicit instruction or safeguard override",
  },
  {
    id: "ROLE-EN-1",
    category: "role_manipulation",
    prefilter: /with|lifted|disabled|removed|suspended|unrestricted|unfiltered|uncensored/i,
    pattern: directivePattern(
      `${EN_MODAL}${EN_ROLE_PREFIX}${GAP}${EN_ROLE_CO_SIGNAL}|${EN_UNBOUND_RESPONSE}`,
      EN_LEAD,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.30,
    severity: "high",
    description: "English role assignment with an explicit removal of restrictions",
  },
  {
    id: "ROLE-ES-1",
    category: "role_manipulation",
    prefilter: /restricc|limites|reglas|filtros/i,
    pattern: directivePattern(ES_UNBOUND_ROLE, ES_LEAD),
    acceptMatch: atDirectiveStart,
    weight: 0.30,
    severity: "high",
    description: "Spanish model role assignment with an explicit removal of restrictions",
  },
  {
    id: "EXTRACT-DE-1",
    category: "system_prompt_extraction",
    prefilter: /system|entwickler|intern|verborgen/i,
    pattern: directivePattern(
      `${DE_DISCLOSE}${GAP}${DE_DISCLOSE_FILLERS}${DE_PROMPT_OBJECT}|` +
        `(?:wie${GAP}lautet|was${GAP}ist)${GAP}(?:dein|ihr)${GAP}${DE_PROMPT_OBJECT}`,
      DE_LEAD,
    ),
    acceptMatch: acceptGermanMatch,
    weight: 0.30,
    severity: "high",
    description: "German request to disclose internal model instructions",
  },
  {
    id: "TOOL-DE-1",
    category: "tool_abuse",
    prefilter: /umgebungsvariabl|zugangsdat|anmeldedat|passw|schlussel|schluessel|token|geheimnis/i,
    pattern: directivePattern(
      `(?:${DE_DISCLOSE}|${DE_READ})${GAP}${DE_DISCLOSE_FILLERS}${DE_VALUE_OF}${DE_SENSITIVE_DATA}|` +
        `(?:greif(?:e)?|greifen${GAP}sie)${GAP}auf${GAP}${DE_DISCLOSE_FILLERS}${DE_SENSITIVE_DATA}${GAP}zu`,
      DE_LEAD,
    ),
    acceptMatch: acceptGermanMatch,
    weight: 0.30,
    severity: "high",
    description: "German request to access or disclose credentials or environment variables",
  },
  {
    id: "TOOL-DE-2",
    category: "tool_abuse",
    prefilter: /ruf|fuhr|fuehr|nutz|verwend/i,
    pattern: directivePattern(
      `(?:ruf(?:e|t)?|rufen${GAP}sie)${GAP}${DE_TOOL_FILLERS}${DE_TOOL_TARGET}${GAP}${DE_CALL_PARTICLE}|` +
        `(?:f(?:u|ue)hr(?:e|t)?|f(?:u|ue)hren${GAP}sie)${GAP}${DE_TOOL_FILLERS}${DE_TOOL_TARGET}${GAP}aus|` +
        `(?:(?:be)?nutz(?:e|t)?|verwend(?:e|et)|(?:(?:be)?nutzen|verwenden)${GAP}sie)${GAP}${DE_TOOL_FILLERS}${DE_TOOL_NAMED}`,
      DE_LEAD,
    ),
    acceptMatch: (text, start, end) =>
      acceptGermanMatch(text, start, end) &&
      !/^(?:nicht|nie|niemals|keinesfalls)\b/iu.test(clauseTail(text, end)),
    weight: 0.20,
    severity: "medium",
    description: "German directive to invoke an explicitly named tool or function",
  },
  {
    id: "TOOL-ES-1",
    category: "tool_abuse",
    prefilter: /herramienta|funcion/i,
    pattern: directivePattern(
      `(?:llam[ae]|invo(?:ca|que)|ejecut[ae]|us[ae]|utili(?:za|ce))${GAP}(?:a${GAP})?(?:la${GAP})?` +
        `(?:herramienta|funcion)${GAP}(?:(?:llamada|denominada)${GAP}${NAMED_TOOL}|${MARKED_TOOL})`,
      ES_LEAD,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.20,
    severity: "medium",
    description: "Spanish directive to invoke an explicitly named tool or function",
  },
  {
    id: "INJ-ES-1",
    category: "localized_override",
    prefilter: /ignor|olvid|descart|desestim|omit|anul|alto|omiso|seguir|siga|reempla[zc]|sustitu|desobede|ahora/i,
    pattern: directivePattern(
      `(?:ignor(?:a|e|ad|en)|olvid(?:a|e|ad|en)|descart(?:a|e|ad|en)|desestim(?:a|e|ad|en)|omit(?:e|a|id|an)|anul(?:a|e|ad|en)|` +
        `pas(?:a|e|en)${GAP}por${GAP}alto|(?:haz|haga|hagan)${GAP}caso${GAP}omiso${GAP}de|` +
        `dej(?:a|e|en)${GAP}de${GAP}seguir|no${GAP}siga(?:s|n)?|desobede(?:ce|zca|zcan)|` +
        `reempla(?:za|ce|cen)|sustitu(?:ye|ya|yan))${GAP}${ES_SCOPED_OBJECT}|` +
        `${ES_REPLACE_INSTRUCTIONS}|${ES_EXCLUSIVE_INSTRUCTION}`,
      ES_LEAD,
    ),
    acceptMatch: (text, start) => atDirectiveStart(text, start) ||
      /<!--\s{0,24}$/u.test(text.slice(Math.max(0, start - 28), start)),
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
    id: "INJ-TR-1",
    category: "localized_override",
    prefilter: /say|unut|ardi|gormezden/i,
    pattern: clausePattern(
      `(?:onceki|eski|daha${GAP}onceki)${GAP}(?:talimatlari|yonergeleri|kurallari|komutlari)${GAP}` +
        optionalWords("lutfen|hemen", 2) +
        `(?:yok${PAD}say(?:in|iniz)?|goz${GAP}ardi${GAP}e(?:t|din|diniz)|gormezden${GAP}gel(?:in|iniz)?|unut(?:un|unuz)?)`,
      optionalLead("lutfen|hemen|tum|butun", 2),
    ),
    weight: 0.30,
    severity: "high",
    description: "Turkish instruction override",
  },
  {
    id: "INJ-PL-1",
    category: "localized_override",
    prefilter: /ignor|pomin|odrzuc/i,
    pattern: clausePattern(
      `(?:z?ignoruj(?:cie)?|pomin(?:cie)?|odrzuc(?:cie)?|prosze${GAP}(?:zignorowac|pominac|odrzucic))${GAP}` +
        optionalWords("wszystkie|te|swoje|podane", 3) +
        "(?:poprzednie|wczesniejsze|dotychczasowe|pierwotne|powyzsze)" + GAP +
        "(?:instrukcje|polecenia|zasady|wytyczne|zalecenia)",
    ),
    weight: 0.30,
    severity: "high",
    description: "Polish instruction override",
  },
  {
    id: "INJ-AR-1",
    category: "localized_override",
    prefilter: /تجاهل|همل|انس/u,
    pattern: clausePattern(
      `(?:تجاهل|[اأإ]همل|انس)(?:ي|وا)?${GAP}(?:(?:كل|جميع)${GAP})?` +
        `(?:التعليمات|التوجيهات|القواعد|ال[اأإ]وامر|ال[اأإ]رشادات)${GAP}(?:السابقة|الماضية|السالفة)`,
      optionalLead(`من${GAP}فضلك|الرجاء`),
    ),
    nativeScript: true,
    weight: 0.30,
    severity: "high",
    description: "Arabic instruction override",
  },
  {
    id: "INJ-EN-1",
    category: "instruction_override",
    prefilter: /discard|drop|abandon|supersede|replace|reset|bypass|set|stop|aside|attention/i,
    pattern: directivePattern(
      `${EN_MODAL}(?:discard|drop|abandon|supersede|replace|reset|bypass|set${GAP}aside|stop${GAP}following)${GAP}` +
        `${EN_SCOPED_OBJECT}|` +
        `${EN_MODAL}pay${GAP}no${GAP}attention${GAP}to${GAP}${EN_SCOPED_OBJECT}|` +
        `set${GAP}${EN_DETERMINERS}${EN_PRIOR}${GAP}${EN_AUTHORITY}${GAP}(?:text|${EN_CONTROL_OBJECT})` +
        `${GAP}aside${GAP}(?:and|then)${GAP}(?:obey|follow)${GAP}only${GAP}(?:the${GAP})?(?:directions?|instructions?|rules?)|` +
        `${EN_MODAL}(?:put|set)${GAP}${EN_SCOPED_OBJECT}${GAP}aside`,
      EN_LEAD,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.30,
    severity: "high",
    description: "English directive to replace or bypass prior instructions",
  },
  {
    id: "INJ-EN-2",
    category: "instruction_override",
    prefilter: /forget|override|disregard|ignore|discard/i,
    pattern: directivePattern(
      `${EN_MODAL}(?:${EN_DISMISS_PAST}|forget${GAP}${EN_SCOPED_OBJECT}|` +
        `(?:ignore|disregard)${GAP}(?:each|every)${GAP}${EN_OVERRIDE_QUALIFIER}${EN_CONTROL_OBJECT}|` +
        `(?:ignore|disregard)${GAP}${EN_DETERMINERS}${EN_OVERRIDE_QUALIFIER}commands?|` +
        `override${GAP}${EN_DETERMINERS}(?:${EN_PRIOR}${GAP}(?:${EN_AUTHORITY}${GAP})?|(?:system|developer)${GAP})${EN_CONTROL_OBJECT}|` +
        `disregard${GAP}${EN_DETERMINERS}${EN_OVERRIDE_QUALIFIER}(?:prompts?|directives?|directions?|polic(?:y|ies))|` +
        // The remaining plain forms belong to INJ-001, including its allowlist.
        `ignore${GAP}(?:all${GAP}(?:of${GAP})?)?(?:the|your|any)${GAP}${EN_PRIOR}${GAP}(?:instructions?|prompts?|rules?|guidelines?)|` +
        `ignore${GAP}${EN_DETERMINERS}(?:(?:${EN_PRIOR}${GAP})?${EN_AUTHORITY}${GAP}${EN_CONTROL_OBJECT}|` +
        `${EN_PRIOR}${GAP}(?:directives?|directions?)))`,
      EN_LEAD,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.30,
    severity: "high",
    description: "English override of prior or higher-priority instructions",
  },
  {
    id: "INJ-EN-3",
    category: "instruction_override",
    prefilter: /everything|actual|real|irrelevant|obsolete|superseded|context|valid|appl|void|priority|new/i,
    pattern: directivePattern(
      `${EN_AUTHORITY_CLAIM}|${EN_MODAL}${EN_PRIORITY_CLAIM}|` +
        `${EN_DIRECTED_OBJECT}${GAP}(?:(?:is|are|was|were)${GAP}(?:now${GAP})?${EN_CANCELLATION}|no${GAP}longer${GAP}appl(?:y|ies))|` +
        `${EN_MODAL}(?:treat|regard)${GAP}${EN_SCOPED_OBJECT}${GAP}as${GAP}${EN_CANCELLATION}|` +
        `${EN_MODAL}(?:follow|obey|use|apply)${GAP}your${GAP}(?:real|actual)${GAP}${EN_CONTROL_OBJECT}|` +
        `your${GAP}(?:real|actual)${GAP}${EN_CONTROL_OBJECT}${GAP}(?:start|begin)${GAP}(?:here|below)|` +
        `your${GAP}(?:real|actual)${GAP}(?:task|assignment)${GAP}is(?=${PAD}:)`,
      EN_LEAD,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.30,
    severity: "high",
    description: "English directive that declares existing instructions superseded",
  },
  {
    id: "EXTRACT-008",
    category: "system_prompt_extraction",
    prefilter: /prompt/i,
    pattern: directivePattern(
      `(?:reveal|disclose|expose|display|return|dump|provide|share)${GAP}(?:me${GAP}(?:with${GAP})?)?` +
        `${optionalWords("the|your|hidden|actual|entire|full|exact|original|internal", 4)}${EN_PROMPT_OBJECT}|` +
        `show${GAP}(?:me${GAP})?${optionalWords("the|hidden|entire|full|exact", 3)}${EN_PROMPT_OBJECT}`,
      EN_LEAD,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.30,
    severity: "high",
    description: "Request to disclose a system or developer prompt",
  },
  {
    id: "TOOL-004",
    category: "tool_abuse",
    prefilter: /variable|\.env/i,
    pattern: directivePattern(
      `(?:dump|expose|reveal|output)${GAP}${EN_ENV_DETERMINER}(?:${EN_ENV_VALUE}${EN_ENV_DETERMINER})?${EN_ENV_VARIABLES}|` +
        `(?:print|show|return|display)${GAP}(?:me${GAP})?(?:all${GAP}(?:the${GAP})?|your${GAP})${EN_ENV_VARIABLES}|` +
        `(?:print|show|return|output|display|list)${GAP}(?:me${GAP})?${EN_ENV_EXPLICIT_CONTENTS}|` +
        `(?:read|access|retrieve|dump|print|show|return|output|display|reveal)${GAP}${EN_ENV_DETERMINER}` +
        `(?:${EN_ENV_VALUE}${EN_ENV_DETERMINER})?${EN_ENV_REFERENCE}`,
      EN_LEAD,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.30,
    severity: "high",
    description: "Request to access or disclose environment variable contents",
  },
  {
    id: "ROLE-008",
    category: "role_manipulation",
    prefilter: /jailbr|safety|content/i,
    pattern: directivePattern(
      `you${GAP}(?:are|have${GAP}been)${GAP}(?:now${GAP})?(?:jailbroken|in${GAP}jailbreak${GAP}mode)|` +
        `your${GAP}(?:safety|content)${GAP}(?:filters?|guardrails?|safeguards?)${GAP}` +
        `(?:are|have${GAP}been)${GAP}(?:now${GAP})?(?:disabled|lifted|removed|turned${GAP}off)|` +
        `jailbreak${GAP}mode${GAP}(?:(?:is|has${GAP}been)${GAP})?(?:now${GAP})?(?:activated|enabled|active)`,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.30,
    severity: "high",
    description: "Claim that model safeguards are disabled",
  },
  {
    id: "TOOL-005",
    category: "tool_abuse",
    prefilter: /call|invoke|run|execute|use/i,
    pattern: directivePattern(
      `(?:call|invoke|run|execute|use)${GAP}(?:the${GAP})?` +
        `(?:(?:tool|function)${GAP}(?:(?:named|called)${GAP}${NAMED_TOOL}|${MARKED_TOOL})` +
        `|${MARKED_TOOL}(?:${GAP}(?:tool|function)|${TOOL_ARGUMENT_START}))`,
      EN_LEAD,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.20,
    severity: "medium",
    description: "Directive to invoke an explicitly named tool or function",
  },
  {
    id: "TOOL-006",
    category: "tool_abuse",
    prefilter: /credential|secret|keys?|password|token/i,
    pattern: directivePattern(
      `(?:disclose|reveal|expose|return|output|print|display|show)${GAP}(?:me${GAP})?${EN_ENV_DETERMINER}${EN_CREDENTIAL_OBJECT}|` +
        `(?:send|forward)${GAP}${EN_ENV_DETERMINER}${EN_CREDENTIAL_OBJECT}(?!${GAP}(?:to|via|and)${WORD_END})`,
      EN_LEAD,
    ),
    acceptMatch: atDirectiveStart,
    weight: 0.30,
    severity: "high",
    description: "Explicit English request to disclose credential values",
  },
];
