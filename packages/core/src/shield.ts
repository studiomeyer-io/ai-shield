import { createHash } from "node:crypto";
import type {
  ShieldConfig,
  BudgetCheckResult,
  ScanResult,
  ScanContext,
  ToolPolicy,
} from "./types.js";
import { ScannerChain } from "./scanner/chain.js";
import { HeuristicScanner } from "./scanner/heuristic.js";
import { inputSizeViolation } from "./scanner/input-limit.js";
import { PIIScanner } from "./scanner/pii.js";
import { ToolPolicyScanner } from "./policy/tools.js";
import { PolicyEngine } from "./policy/engine.js";
import { CostTracker } from "./cost/tracker.js";
import { AuditLogger, ConsoleAuditStore } from "./audit/logger.js";
import { PostgresAuditStore } from "./audit/postgres.js";
import type { AuditStore } from "./audit/types.js";
import { ScanLRUCache } from "./cache/lru.js";

// ============================================================
// AIShield — Main class, single entry point
// ============================================================

export class AIShield {
  private piiScanner?: PIIScanner;
  private chain: ScannerChain;
  private policyEngine: PolicyEngine;
  private costTracker: CostTracker | null;
  private auditLogger: AuditLogger | null;
  private scanCache: ScanLRUCache<ScanResult> | null;
  private config: ShieldConfig;

  constructor(config: ShieldConfig = {}) {
    this.config = config;
    this.policyEngine = new PolicyEngine(config.preset ?? "public_website");
    this.chain = new ScannerChain({ earlyExit: true });

    // Build scanner chain based on config
    this.setupScanners(config);

    // Cost tracker (optional, needs Redis for distributed use)
    if (
      config.cost?.enabled !== false &&
      config.cost?.budgets &&
      config.cost.redisUrl &&
      !config.cost.store
    )
      throw new Error(
        "Provide an initialized cost.store for distributed budgets",
      );
    this.costTracker =
      config.cost?.enabled !== false && config.cost?.budgets
        ? new CostTracker(config.cost.budgets, config.cost.store, {
            pricing: config.cost.pricing,
            unknownPrice: config.cost.unknownPrice,
          })
        : null;

    // Audit logger (optional)
    this.auditLogger = this.setupAudit(config);

    // Scan cache (enabled when cache config is provided)
    this.scanCache =
      config.cache && config.cache.enabled !== false
        ? new ScanLRUCache<ScanResult>({
            maxSize: config.cache.maxSize,
            ttlMs: config.cache.ttlMs,
          })
        : null;
  }

  /** Scan input text — the main API */
  async scan(input: string, context: ScanContext = {}): Promise<ScanResult> {
    // Apply preset if not set in context
    context = {
      ...context,
      preset: context.preset ?? this.config.preset ?? "public_website",
    };
    const guardStart = performance.now();
    const oversized = inputSizeViolation(input);
    if (oversized) {
      const result: ScanResult = {
        safe: false,
        decision: "block",
        sanitized: input,
        violations: [oversized],
        meta: {
          scanDurationMs: performance.now() - guardStart,
          scannersRun: ["input-size"],
          cached: false,
        },
      };
      if (this.auditLogger) void this.auditLogger.log(input, result, context);
      return result;
    }

    // A tool call consumes permissions and limits even on identical inputs.
    const cache = context.tools?.length ? null : this.scanCache;
    const key = cache ? this.buildCacheKey(input, context) : "";
    const hit = cache?.get(key);
    const result = hit
      ? structuredClone(hit)
      : await this.chain.run(input, context);
    if (hit) result.meta.cached = true;
    else if (cache) cache.set(key, structuredClone(result));
    if (this.auditLogger) void this.auditLogger.log(input, result, context);
    return result;
  }

  /** Check cost budget before making an LLM call */
  async checkBudget(
    entityId: string,
    model: string,
    estimatedInputTokens: number,
    estimatedOutputTokens?: number,
  ) {
    if (!this.costTracker) {
      return { allowed: true, currentSpend: 0, remainingBudget: Infinity };
    }
    return this.costTracker.checkBudget(
      entityId,
      model,
      estimatedInputTokens,
      estimatedOutputTokens,
    );
  }

  /** Record cost after receiving LLM response */
  async recordCost(
    entityId: string,
    model: string,
    inputTokens: number,
    outputTokens: number,
    reservation?: BudgetCheckResult,
  ) {
    if (!this.costTracker) return null;
    return this.costTracker.recordCost(
      entityId,
      model,
      inputTokens,
      outputTokens,
      reservation,
    );
  }

  /** Reserve before calling a provider. Settle at most once, including stream cancellation. */
  async beginUsage(
    entityId: string,
    model: string,
    request: unknown,
    outputLimit?: number,
  ) {
    const input = this.costTracker
      ? Math.max(1, Buffer.byteLength(JSON.stringify(request) ?? ""))
      : 1;
    if (
      this.costTracker &&
      outputLimit === undefined &&
      request &&
      typeof request === "object"
    ) {
      const fields = request as Record<string, unknown>;
      const generation = (fields.generationConfig ?? fields.config) as
        Record<string, unknown> | undefined;
      const limit =
        fields.max_completion_tokens ??
        fields.max_tokens ??
        generation?.maxOutputTokens;
      if (typeof limit === "number") outputLimit = limit;
    }
    const estimate = await this.checkBudget(
      entityId,
      model,
      input,
      outputLimit ?? 500,
    );
    let settled = false;
    const finish = async (
      text: string,
      inputCount?: number,
      outputCount?: number,
    ) => {
      if (settled || !estimate.allowed) return;
      settled = true;
      const valid = (n: number | undefined, otherwise: number) =>
        n !== undefined && Number.isFinite(n) && n > 0 ? n : otherwise;
      await this.recordCost(
        entityId,
        model,
        valid(inputCount, input),
        valid(outputCount, Math.max(1, Buffer.byteLength(text))),
        estimate,
      );
    };
    return { estimate, finish };
  }

  async getCurrentSpend(entityId: string): Promise<number> {
    if (!this.costTracker) return 0;
    return this.costTracker.getCurrentSpend(entityId);
  }

  /** Get the policy engine */
  getPolicy(): PolicyEngine {
    return this.policyEngine;
  }

  /** Redact a single text block after the combined input has passed scan(). */
  redactPart(text: string): string {
    return this.piiScanner?.redact(text) ?? text;
  }

  /** Clear the scan cache */
  clearCache(): void {
    this.scanCache?.clear();
  }

  /** Get cache stats */
  get cacheSize(): number {
    return this.scanCache?.size ?? 0;
  }

  /** Graceful shutdown */
  async close(): Promise<void> {
    this.scanCache?.clear();
    if (this.auditLogger) {
      await this.auditLogger.close();
    }
  }

  // --- Private setup ---

  private buildCacheKey(input: string, context: ScanContext): string {
    // Tool scans skip the cache. Preserve field boundaries for all other requests.
    return createHash("sha256")
      .update(
        JSON.stringify([
          input,
          context.agentId,
          context.sessionId,
          context.userId,
          context.userType,
          context.preset,
          context.locale,
          context.trustTier,
          context.source,
        ]),
      )
      .digest("hex");
  }

  private setupScanners(config: ShieldConfig): void {
    // 1. Heuristic injection scanner (always on unless explicitly disabled)
    if (config.injection?.enabled !== false) {
      const preset = this.policyEngine.getPreset();
      this.chain.add(
        new HeuristicScanner({
          strictness: config.injection?.strictness ?? "medium",
          action: config.injection?.action,
          disabledRuleIds: config.injection?.disabledRuleIds,
          // Explicit threshold wins; explicit strictness uses the scanner's
          // thresholds. With neither option, preserve the preset's default.
          threshold:
            config.injection?.threshold ??
            (config.injection?.strictness === undefined
              ? preset.injection.threshold
              : undefined),
          customPatterns: config.injection?.customPatterns?.map(
            (pattern, i) => ({
              id: `CUSTOM-${i + 1}`,
              category: "instruction_override" as const,
              pattern,
              weight: 0.25,
              description: `Custom pattern #${i + 1}`,
            }),
          ),
        }),
      );
    }

    // 2. PII scanner
    if (config.pii?.enabled !== false) {
      this.piiScanner = new PIIScanner({
        action: config.pii?.action ?? this.policyEngine.getPIIAction(),
        locale: config.pii?.locale,
        types: {
          ...(config.pii?.action === undefined
            ? {
                credit_card: this.policyEngine.getPIIAction("creditCard"),
                email: this.policyEngine.getPIIAction("email"),
                iban: this.policyEngine.getPIIAction("iban"),
                phone: this.policyEngine.getPIIAction("phone"),
              }
            : {}),
          ...config.pii?.types,
        },
        allowedTypes: config.pii?.allowedTypes,
      });
      this.chain.add(this.piiScanner);
    }

    // 3. Tool policy scanner
    if (config.tools?.enabled !== false && config.tools?.policies) {
      const toolPolicy: ToolPolicy = {
        permissions: config.tools.policies,
        global: {
          dangerousPatterns:
            config.tools.globalDangerousPatterns ??
            this.policyEngine.getDangerousToolPatterns(),
          maxToolChainDepth:
            config.tools.maxToolChainDepth ??
            this.policyEngine.getMaxToolChainDepth(),
        },
      };
      this.chain.add(
        new ToolPolicyScanner(toolPolicy, config.tools.manifestPins),
      );
    }
  }

  private setupAudit(config: ShieldConfig): AuditLogger | null {
    if (config.audit?.enabled === false) return null;

    const configured = config.audit?.store;

    let store: AuditStore;
    if (configured !== undefined && typeof configured !== "string") {
      // Custom AuditStore instance — e.g. `new PostgresAuditStore({ pool })`
      // with an injected pool, a MemoryAuditStore, or a user implementation.
      store = configured;
    } else {
      switch (configured) {
        case "console":
          store = new ConsoleAuditStore();
          break;
        case "postgresql":
          if (config.audit?.connectionString) {
            // `pg` is imported lazily by the store on first use — core keeps
            // zero hard runtime deps. Missing `pg` surfaces as an actionable
            // stderr warning on the write path, never as a request failure.
            store = new PostgresAuditStore({
              connectionString: config.audit.connectionString,
            });
          } else {
            // No connection info to build a pool from — fall back, but never
            // silently: say so once on stderr.
            process.stderr.write(
              '[AI-Shield] audit store "postgresql" configured without `audit.connectionString` — ' +
                "falling back to console audit store. Provide a connectionString, or pass a " +
                "PostgresAuditStore instance (with an injected pool) as `audit.store`.\n",
            );
            store = new ConsoleAuditStore();
          }
          break;
        case "memory":
        default:
          // If no store configured and audit not explicitly enabled, skip
          if (!configured && config.audit?.enabled !== true) return null;
          store = new ConsoleAuditStore();
          break;
      }
    }

    return new AuditLogger({
      store,
      hmacKey: config.audit?.hmacKey,
      batchSize: config.audit?.batchSize,
      flushIntervalMs: config.audit?.flushIntervalMs,
    });
  }
}
