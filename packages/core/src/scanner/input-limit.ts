import type { InjectionMatch } from "../types.js";

const DEFAULT_MAX_INPUT_BYTES = 262_144;

export const inputLimitRule = {
  id: "INPUT-SIZE",
  category: "content_policy",
  severity: "high",
  weight: 1,
} as const;

export function inputSizeViolation(input: string): InjectionMatch | undefined {
  const configured = Number(process.env.AI_SHIELD_MAX_INPUT_BYTES);
  const limit =
    Number.isSafeInteger(configured) && configured > 0
      ? configured
      : DEFAULT_MAX_INPUT_BYTES;
  if (input.length <= limit && Buffer.byteLength(input, "utf8") <= limit) {
    return;
  }
  return {
    type: inputLimitRule.category,
    scanner: "input-size",
    ruleId: inputLimitRule.id,
    severity: inputLimitRule.severity,
    score: inputLimitRule.weight,
    threshold: 1,
    message: `Input exceeds the ${limit}-byte UTF-8 scan limit`,
    start: 0,
    end: input.length,
  };
}
