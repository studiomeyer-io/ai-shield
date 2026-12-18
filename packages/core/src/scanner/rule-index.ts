// This index only rules out impossible matches. It never accepts a hit.
// For each built-in expression select a necessary ASCII word in EVERY
// alternative. A group can supply words only if it is itself mandatory.
// Anything unknown, including lookarounds and Unicode case folding,
// falls back to running the original RegExp. User rules are never indexed.
function requiredLiterals(pattern: RegExp): string[] | undefined {
  if (!/^i?m?$/.test(pattern.flags)) return;
  const source = pattern.source;
  let index = 0;
  function choices(): string[] | undefined {
    const alternatives: string[] = [];
    let branch: string[] | undefined;
    let valid = true;
    while (index < source.length) {
      const current = source[index++]!;
      if (current === "|" || current === ")") {
        if (branch) alternatives.push(...branch);
        else valid = false;
        branch = undefined;
        if (current === ")") return valid ? alternatives : undefined;
      } else if (current === "(") {
        const capturing = source[index] !== "?";
        if (!capturing && source.slice(index, index + 2) !== "?:") {
          throw new Error("Lookaround");
        }
        if (!capturing) index += 2;
        const inner = choices();
        // Even a positive bounded quantifier is left to the full matcher.
        if (!/[*?{]/.test(source[index] ?? "")) branch ??= inner;
      } else if (current === "[") {
        while (index < source.length && source[index++] !== "]") {
          if (source[index - 1] === "\\") index++;
        }
      } else if (current === "\\") {
        if (!/[bsdwnrt\\/'"[\]().|+*^-]/.test(source[index++] ?? "")) {
          throw new Error("Escape");
        }
      } else if (/[A-Za-z]/.test(current)) {
        const start = index - 1;
        while (index < source.length && /[A-Za-z]/.test(source[index]!))
          index++;
        // A quantifier after an ASCII run affects only its last letter.
        const end = /[*?{]/.test(source[index] ?? "") ? index - 1 : index;
        if (end - start >= 3) branch ??= [source.slice(start, end)];
      }
    }
    if (!valid || !branch) return;
    return alternatives.concat(branch);
  }
  try {
    return choices();
  } catch {
    return;
  }
}

const required = new WeakMap<RegExp, number>();
interface Check {
  slot: number;
  word: string;
}
// Hash to a shortlist using the low five bits of each code unit. Verify the
// rest of each required word, with ASCII case folded by bit 5.
const ids = new Uint16Array(1 << 15);
const buckets: Check[][] = [[]];
let slots = 1;

export function indexRule(pattern: RegExp): void {
  if (required.has(pattern)) return;
  const values = requiredLiterals(pattern);
  if (!values) return;
  const slot = slots++;
  required.set(pattern, slot);
  for (const word of values) {
    const key =
      ((word.charCodeAt(0) & 31) << 10) |
      ((word.charCodeAt(1) & 31) << 5) |
      (word.charCodeAt(2) & 31);
    const index = (ids[key] ||= buckets.length);
    (buckets[index] ??= []).push({ slot, word: word.toLowerCase() });
  }
}

/** One disposable bitmap per normalized view. No document text is cached. */
export function ruleCandidates(text: string): Uint8Array {
  const seen = new Uint8Array(slots);
  // Only low bits participate in the hash. Higher code units can
  // produce extra candidates, but never suppress an ASCII literal.
  const bytes = Buffer.from(text, "latin1");
  let key = 0;
  for (let i = 0; i < bytes.length; i++) {
    key = ((key << 5) & 32767) | (bytes[i]! & 31);
    const index = ids[key]!;
    if (index) checkWords(text, i, index, seen);
  }
  return seen;
}

function checkWords(text: string, i: number, index: number, seen: Uint8Array) {
  const group = buckets[index]!;
  check: for (let k = 0; k < group.length; k++) {
    const { slot, word } = group[k]!;
    if (seen[slot]) continue;
    // A collision on the first three characters can only add work.
    for (let j = 3; j < word.length; j++) {
      if ((text.charCodeAt(i - 2 + j) | 32) !== word.charCodeAt(j))
        continue check;
    }
    seen[slot] = 1;
  }
}

export function ruleSlot(pattern: RegExp): number {
  return required.get(pattern) ?? 0;
}

export function mayMatch(seen: Uint8Array, pattern: RegExp): boolean {
  const index = required.get(pattern);
  return !index || !!seen[index];
}
