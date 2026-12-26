import type { ModelPricing } from "../types.js";

// ============================================================
// Model Pricing Table — Updated June 2026
// Prices in USD per 1M tokens.
// Includes `cachedInputPer1M` for providers that support prompt caching
// (Anthropic cache reads land at ~10% of standard input rate).
//
// Note: with the Opus 4.7 generation Anthropic dropped the Opus input/output
// rate from $15/$75 to $5/$25 and serves the 1M context window at standard
// pricing (no long-context premium). Earlier tables that still list Opus at
// $15/$75 over-estimate Opus cost by ~3x.
// ============================================================

export const MODEL_PRICING: Record<string, ModelPricing> = {
  // Standard text rates in USD per million, using the higher long-context tier.
  // https://cloud.google.com/model-garden/pricing
  "gemini-2.5-flash": { inputPer1M: 0.3, outputPer1M: 2.5 },
  "gemini-2.5-flash-lite": { inputPer1M: 0.1, outputPer1M: 0.4 },
  "gemini-2.5-pro": { inputPer1M: 2.5, outputPer1M: 15 },
  // OpenAI
  "gpt-5.2": { inputPer1M: 2.5, outputPer1M: 10.0 },
  "gpt-5.1": { inputPer1M: 2.5, outputPer1M: 10.0 },
  "gpt-5": { inputPer1M: 2.5, outputPer1M: 10.0 },
  "gpt-4.1": { inputPer1M: 2.0, outputPer1M: 8.0 },
  "gpt-4o": { inputPer1M: 2.5, outputPer1M: 10.0 },
  "gpt-4o-mini": { inputPer1M: 0.15, outputPer1M: 0.6 },
  "o3": { inputPer1M: 10.0, outputPer1M: 40.0 },
  "o3-mini": { inputPer1M: 1.1, outputPer1M: 4.4 },
  "o4-mini": { inputPer1M: 1.1, outputPer1M: 4.4 },

  // Anthropic — June 2026 line-up (Fable 5, Opus 4.8/4.7/4.6, Sonnet 4.6, Haiku 4.5)
  "claude-fable-5": {
    inputPer1M: 10.0,
    outputPer1M: 50.0,
    cachedInputPer1M: 1.0,
  },
  "claude-opus-4-8": {
    inputPer1M: 5.0,
    outputPer1M: 25.0,
    cachedInputPer1M: 0.5,
  },
  "claude-opus-4-7": {
    inputPer1M: 5.0,
    outputPer1M: 25.0,
    cachedInputPer1M: 0.5,
  },
  "claude-opus-4-6": {
    inputPer1M: 5.0,
    outputPer1M: 25.0,
    cachedInputPer1M: 0.5,
  },
  "claude-sonnet-4-6": {
    inputPer1M: 3.0,
    outputPer1M: 15.0,
    cachedInputPer1M: 0.3,
  },
  "claude-sonnet-4-5": {
    inputPer1M: 3.0,
    outputPer1M: 15.0,
    cachedInputPer1M: 0.3,
  },
  "claude-haiku-4-5": {
    inputPer1M: 1.0,
    outputPer1M: 5.0,
    cachedInputPer1M: 0.1,
  },

  // Aliases
  "gpt-5.2-turbo": { inputPer1M: 2.5, outputPer1M: 10.0 },
  fable: { inputPer1M: 10.0, outputPer1M: 50.0, cachedInputPer1M: 1.0 },
  opus: { inputPer1M: 5.0, outputPer1M: 25.0, cachedInputPer1M: 0.5 },
  sonnet: { inputPer1M: 3.0, outputPer1M: 15.0, cachedInputPer1M: 0.3 },
  haiku: { inputPer1M: 1.0, outputPer1M: 5.0, cachedInputPer1M: 0.1 },
};

const models = Object.keys(MODEL_PRICING).sort((a, b) => b.length - a.length);

export function knownPrice(model: string): ModelPricing | undefined {
  const name = model.replace(/^models\//, "");
  const key = models.find(
    (k) =>
      name === k ||
      (name.startsWith(k + "-") &&
        /^(?:\d{4}-\d{2}-\d{2}|\d{8}|\d{3})$/.test(name.slice(k.length + 1))),
  );
  return key ? MODEL_PRICING[key] : undefined;
}

// Conservative estimate for unlisted text models. Operators can override it.
export function getModelPricing(model: string): ModelPricing {
  return knownPrice(model) ?? { inputPer1M: 15, outputPer1M: 75 };
}

export function estimateCost(
  model: string,
  inputTokens: number,
  outputTokens: number,
  pricing = getModelPricing(model),
): number {
  const { inputPer1M, outputPer1M } = pricing;
  if (
    ![inputTokens, outputTokens, inputPer1M, outputPer1M].every(
      (n) => Number.isFinite(n) && n >= 0,
    )
  )
    throw new RangeError("Invalid token count or price");
  const amount =
    (inputTokens / 1_000_000) * inputPer1M +
    (outputTokens / 1_000_000) * outputPer1M;
  if (!Number.isFinite(amount)) throw new RangeError("Invalid cost");
  return amount;
}
