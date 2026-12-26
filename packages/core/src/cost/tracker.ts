import type {
  BudgetConfig,
  ModelPricing,
  BudgetCheckResult,
  BudgetPeriod,
  CostRecord,
} from "../types.js";
import { estimateCost, knownPrice } from "./pricing.js";

// ============================================================
// Cost Tracker — Token counting + budget enforcement
// Uses Redis for distributed budget tracking (optional)
// Falls back to in-memory for standalone use
// ============================================================

/** Minimal Redis interface (compatible with ioredis) */
export interface RedisLike {
  get(key: string): Promise<string | null>;
  incrbyfloat(key: string, increment: number): Promise<string>;
  expire(key: string, seconds: number): Promise<number>;
}

/** In-memory fallback store */
class MemoryStore implements RedisLike {
  private data = new Map<string, { value: string; expiresAt?: number }>();

  async get(key: string): Promise<string | null> {
    const entry = this.data.get(key);
    if (!entry) return null;
    if (entry.expiresAt && Date.now() > entry.expiresAt) {
      this.data.delete(key);
      return null;
    }
    return entry.value;
  }

  async incrbyfloat(key: string, increment: number): Promise<string> {
    // No await between reading and committing the increment.
    const previous = this.data.get(key);
    const current =
      previous && (!previous.expiresAt || previous.expiresAt > Date.now())
        ? Number(previous.value)
        : 0;
    const newValue = (current + increment).toString();
    const entry = this.data.get(key);
    this.data.set(key, { value: newValue, expiresAt: entry?.expiresAt });
    return newValue;
  }

  async expire(key: string, seconds: number): Promise<number> {
    const entry = this.data.get(key);
    if (!entry) return 0;
    entry.expiresAt = Date.now() + seconds * 1000;
    return 1;
  }
}

export interface CostTrackerOptions {
  pricing?: Record<string, ModelPricing>;
  unknownPrice?: ModelPricing;
  /**
   * Cap on in-memory CostRecord retention (ring-buffer).
   * Default: 10_000. Set to 0 to disable record retention entirely
   * (use this in long-running processes that only care about budget
   * counters, not per-request records).
   * Override via env: AI_SHIELD_MAX_RECORDS.
   */
  maxRecords?: number;
}

export class CostTracker {
  private readonly holds = new WeakMap<
    BudgetCheckResult,
    { entityId: string; model: string; keys: string[]; amount: number }
  >();
  private readonly prices: Map<string, ModelPricing>;
  private readonly unknownPrice?: ModelPricing;
  private store: RedisLike;
  private budgets: Map<string, BudgetConfig>;
  private records: CostRecord[] = [];
  private maxRecords: number;

  constructor(
    budgets: Record<string, BudgetConfig> = {},
    redis?: RedisLike,
    options: CostTrackerOptions = {},
  ) {
    this.prices = new Map(Object.entries(options.pricing ?? {}));
    this.unknownPrice = options.unknownPrice;
    for (const budget of Object.values(budgets)) {
      if (!Number.isFinite(budget.hardLimit) || budget.hardLimit < 0)
        throw new RangeError("Invalid hard limit");
    }
    this.store = redis ?? new MemoryStore();
    this.budgets = new Map(Object.entries(budgets));
    const envCap = Number(process.env.AI_SHIELD_MAX_RECORDS);
    this.maxRecords =
      options.maxRecords ??
      (Number.isFinite(envCap) && envCap >= 0 ? envCap : 10_000);
  }

  /** Check if a request is within budget BEFORE sending to LLM */
  async checkBudget(
    entityId: string,
    model: string,
    estimatedInputTokens: number,
    estimatedOutputTokens: number = 500,
  ): Promise<BudgetCheckResult> {
    const price = this.prices.get(model) ?? knownPrice(model);
    const amount = estimateCost(
      model,
      estimatedInputTokens,
      estimatedOutputTokens,
      price ?? this.unknownPrice,
    );
    const result: BudgetCheckResult = {
      allowed: true,
      currentSpend: 0,
      remainingBudget: Infinity,
    };
    if (!price) result.warning = "Unknown model, using fallback pricing";
    const keys: string[] = [];
    // Each INCRBYFLOAT is atomic. Until every counter accepts the reservation
    // concurrent requests see it as spent. Rejected reservations are refunded.
    try {
      for (const id of new Set([entityId, "global"])) {
        const budget = this.budgets.get(id);
        if (!budget) continue;
        const key = this.budgetKey(id, budget.period);
        const total = Number(await this.store.incrbyfloat(key, amount));
        keys.push(key);
        if (!Number.isFinite(total) || total < 0)
          throw new Error("Invalid budget counter");
        await this.store.expire(key, this.periodSeconds(budget.period) * 2);
        const before = Math.max(0, total - amount);
        const remaining = Math.max(0, budget.hardLimit - before);
        if (remaining < result.remainingBudget) {
          result.currentSpend = before;
          result.remainingBudget = remaining;
        }
        if (total > budget.hardLimit) {
          result.allowed = false;
          result.warning = "Hard budget limit reached";
          return result;
        }
        if (total > budget.softLimit)
          result.warning = [result.warning, "Approaching budget limit"]
            .filter(Boolean)
            .join(". ");
      }
      this.holds.set(result, { entityId, model, keys, amount });
      return result;
    } finally {
      if (!this.holds.has(result))
        await Promise.all(
          keys.map((key) => this.store.incrbyfloat(key, -amount)),
        );
    }
  }

  /** Record actual cost AFTER receiving response */
  async recordCost(
    entityId: string,
    model: string,
    inputTokens: number,
    outputTokens: number,
    reservation?: BudgetCheckResult,
  ): Promise<CostRecord> {
    const cost = estimateCost(
      model,
      inputTokens,
      outputTokens,
      this.prices.get(model) ?? knownPrice(model) ?? this.unknownPrice,
    );
    const hold = reservation && this.holds.get(reservation);
    if (
      reservation &&
      (!hold || hold.entityId !== entityId || hold.model !== model)
    )
      throw new Error("Invalid or settled reservation");
    if (reservation) this.holds.delete(reservation);
    const record: CostRecord = {
      entityId,
      model,
      inputTokens,
      outputTokens,
      cost,
      timestamp: new Date(),
    };

    if (hold) {
      for (const key of hold.keys)
        await this.store.incrbyfloat(key, cost - hold.amount);
    } else {
      for (const id of new Set([entityId, "global"])) {
        const budget = this.budgets.get(id);
        if (!budget) continue;
        const key = this.budgetKey(id, budget.period);
        await this.store.incrbyfloat(key, cost);
        await this.store.expire(key, this.periodSeconds(budget.period) * 2);
      }
    }

    this.appendRecord(record);
    return record;
  }

  /**
   * Append a record with ring-buffer semantics to prevent unbounded memory growth.
   * When maxRecords is 0, records are not retained.
   */
  private appendRecord(record: CostRecord): void {
    if (this.maxRecords === 0) return;
    this.records.push(record);
    if (this.records.length > this.maxRecords) {
      // Drop oldest entries — O(1) amortized using splice(0, overflow)
      const overflow = this.records.length - this.maxRecords;
      this.records.splice(0, overflow);
    }
  }

  /** Clear all in-memory records (e.g., after export) */
  clearRecords(): void {
    this.records.length = 0;
  }

  /** Get current spend for an entity */
  async getCurrentSpend(entityId: string): Promise<number> {
    const budget = this.budgets.get(entityId);
    if (!budget) return 0;
    const key = this.budgetKey(entityId, budget.period);
    return parseFloat((await this.store.get(key)) ?? "0");
  }

  /** Get all recorded costs (for export/audit) */
  getRecords(): CostRecord[] {
    return [...this.records];
  }

  private budgetKey(entityId: string, period: BudgetPeriod): string {
    const now = new Date();
    let periodKey: string;

    switch (period) {
      case "hourly":
        periodKey = `${now.getUTCFullYear()}-${now.getUTCMonth()}-${now.getUTCDate()}-${now.getUTCHours()}`;
        break;
      case "daily":
        periodKey = `${now.getUTCFullYear()}-${now.getUTCMonth()}-${now.getUTCDate()}`;
        break;
      case "monthly":
        periodKey = `${now.getUTCFullYear()}-${now.getUTCMonth()}`;
        break;
    }

    return `ai-shield:cost:${entityId}:${periodKey}`;
  }

  private periodSeconds(period: BudgetPeriod): number {
    switch (period) {
      case "hourly":
        return 3600;
      case "daily":
        return 86400;
      case "monthly":
        return 86400 * 31;
    }
  }
}
