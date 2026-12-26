import type {
  CircuitBreakerConfig,
  CircuitBreakerDecision,
  CircuitState,
  CounterStoreLike,
  ScanContext,
  ToolCall,
  ViolationType,
} from "../types.js";

// ============================================================
// Circuit Breaker — Tool-Policy Runtime Guard
//
// The existing `ToolPolicyScanner` (policy/tools.ts) is a *static*
// gate: allow / deny lists, manifest pin, dangerous patterns. It
// runs once per call.
//
// The circuit breaker layers *runtime* defense on top:
//   - Rate limit per (tool, scope) within a rolling window.
//   - "Blast radius" cap: max writes per window (for destructive ops).
//   - Trip + cooldown: after N anomalies the tool is blocked for a
//     period regardless of static policy.
//   - Optional Human-In-The-Loop hook for destructive operations
//     ("type the tool name to confirm").
//
// Counters can live in-process (default) or in any `ioredis`-shaped
// store so the breaker tracks state across replicas.
// ============================================================

const DESTRUCTIVE_DEFAULTS = [
  "delete_",
  "remove_",
  "drop_",
  "destroy_",
  "wipe_",
  "shutdown_",
  "purge_",
  "truncate_",
  "send_email",
  "transfer_",
  "payment_",
];

const DEFAULTS: Required<
  Pick<CircuitBreakerConfig, "failureThreshold" | "windowMs" | "cooldownMs">
> = {
  failureThreshold: 5,
  windowMs: 60_000,
  cooldownMs: 60_000,
};

interface InternalState {
  state: CircuitState;
  openedAt: number;
  failures: number[]; // timestamps within current window
  calls: number[]; // timestamps within current window
  writes: number[]; // timestamps within current window
}

class InMemoryCounter implements CounterStoreLike {
  private data = new Map<string, { value: string; expiresAt?: number }>();

  async get(key: string): Promise<string | null> {
    const e = this.data.get(key);
    if (!e) return null;
    if (e.expiresAt && Date.now() > e.expiresAt) {
      this.data.delete(key);
      return null;
    }
    return e.value;
  }
  async incrbyfloat(key: string, increment: number): Promise<string> {
    const cur = parseFloat((await this.get(key)) ?? "0");
    const next = (cur + increment).toString();
    const e = this.data.get(key);
    this.data.set(key, { value: next, expiresAt: e?.expiresAt });
    return next;
  }
  async expire(key: string, seconds: number): Promise<number> {
    const e = this.data.get(key);
    if (!e) return 0;
    e.expiresAt = Date.now() + seconds * 1000;
    return 1;
  }
}

export interface CircuitBreakerOptions {
  /** Optional distributed counter store (ioredis-compatible). */
  counterStore?: CounterStoreLike;
  /**
   * Cap on the number of (tool, scope) pairs tracked in-process.
   * Prevents unbounded growth in long-lived runtimes. Default: 5_000.
   * Override via env `AI_SHIELD_CIRCUIT_MAX_KEYS`.
   */
  maxKeys?: number;
}

/**
 * Registry of breakers keyed by `${tool}::${scope}`. The registry
 * owns config + state; per-(tool, scope) breakers are created lazily.
 */
export class CircuitBreakerRegistry {
  private configs = new Map<string, Required<CircuitBreakerConfig>>();
  private states = new Map<string, InternalState>();
  /** A shared store adds fixed-window limits across replicas. */
  private readonly distributed: boolean;
  protected readonly store: CounterStoreLike;
  private readonly maxKeys: number;

  constructor(
    configs: CircuitBreakerConfig[] = [],
    options: CircuitBreakerOptions = {},
  ) {
    this.distributed = !!options.counterStore;
    this.store = options.counterStore ?? new InMemoryCounter();
    const envCap = Number(process.env.AI_SHIELD_CIRCUIT_MAX_KEYS);
    this.maxKeys =
      options.maxKeys ??
      (Number.isFinite(envCap) && envCap > 0 ? envCap : 5_000);
    for (const cfg of configs) {
      this.configure(cfg);
    }
  }

  /** Configure (or re-configure) a breaker. Idempotent. */
  configure(config: CircuitBreakerConfig): void {
    const key = keyFor(config.tool, config.scope);
    this.configs.set(key, {
      tool: config.tool,
      scope: config.scope ?? "",
      failureThreshold: config.failureThreshold ?? DEFAULTS.failureThreshold,
      windowMs: config.windowMs ?? DEFAULTS.windowMs,
      cooldownMs: config.cooldownMs ?? DEFAULTS.cooldownMs,
      maxCallsPerWindow: config.maxCallsPerWindow ?? Infinity,
      maxWritesPerWindow: config.maxWritesPerWindow ?? Infinity,
      onDestructive: config.onDestructive ?? (() => true),
      isDestructive: config.isDestructive ?? isLikelyDestructive(config.tool),
    });
  }

  /**
   * Check whether a tool call is allowed. Records the attempt either
   * way; callers must invoke `recordSuccess()`/`recordFailure()` AFTER
   * the actual call so anomaly counts stay honest.
   */
  async check(
    tool: ToolCall,
    context: ScanContext = {},
  ): Promise<CircuitBreakerDecision> {
    const scope = scopeFor(context);
    const globalKey = keyFor(tool.name, "");
    const global = this.configs.get(globalKey);
    const localKey = keyFor(tool.name, scope);
    const local = this.configs.get(localKey) ?? global;
    const now = Date.now();
    const entries = [];
    for (const key of new Set([globalKey, localKey])) {
      const config = key === globalKey ? global : local;
      if (!config) {
        if (this.states.get(key)?.state === "open")
          return { allowed: false, state: "open", reason: "circuit_open" };
        continue;
      }
      const state = this.getOrInitState(key);
      prune(state, now, config.windowMs);
      if (state.state === "open") {
        const retryAfterMs = config.cooldownMs - (now - state.openedAt);
        if (retryAfterMs > 0)
          return {
            allowed: false,
            state: "open",
            reason: "circuit_open",
            retryAfterMs,
            message: `Circuit OPEN for ${tool.name}`,
          };
        state.state = "half-open";
      }
      const reason =
        state.calls.length >= config.maxCallsPerWindow
          ? "rate_limit"
          : config.isDestructive &&
              state.writes.length >= config.maxWritesPerWindow
            ? "blast_radius_exceeded"
            : undefined;
      if (reason)
        return {
          allowed: false,
          state: state.state,
          reason,
          retryAfterMs: config.windowMs,
          message:
            reason === "rate_limit"
              ? "Rate limit exceeded"
              : `Blast-radius cap exceeded for ${tool.name}`,
        };
      entries.push({ key, state, config });
    }
    const state = entries.some((e) => e.state.state === "half-open")
      ? "half-open"
      : "closed";
    // Reserve all applicable windows before the first await.
    for (const e of entries) {
      e.state.calls.push(now);
      if (e.config.isDestructive) e.state.writes.push(now);
    }
    let accepted = false;
    const shared: string[] = [];
    try {
      if (this.distributed) {
        for (const { key, config } of entries) {
          const limit = Math.min(
            config.maxCallsPerWindow,
            config.isDestructive ? config.maxWritesPerWindow : Infinity,
          );
          if (!Number.isFinite(limit)) continue;
          const counter =
            "ai-shield:circuit:" +
            JSON.stringify([
              key,
              config.windowMs,
              Math.floor(now / config.windowMs),
            ]);
          const total = Number(await this.store.incrbyfloat(counter, 1));
          shared.push(counter);
          await this.store.expire(
            counter,
            Math.ceil(config.windowMs / 1000) * 2,
          );
          if (!Number.isFinite(total) || total > limit)
            return {
              allowed: false,
              state,
              reason:
                limit === config.maxCallsPerWindow
                  ? "rate_limit"
                  : "blast_radius_exceeded",
            };
        }
      }
      for (const config of new Set(entries.map((e) => e.config))) {
        if (!config.isDestructive) continue;
        const approved: unknown = await config.onDestructive({
          tool: tool.name,
          scope: config.scope,
          context,
        });
        if (approved !== true)
          return {
            allowed: false,
            state,
            reason: "hitl_denied",
            message:
              typeof approved === "boolean"
                ? `Human-in-the-loop denied ${tool.name}`
                : "HITL hook returned non-boolean",
          };
      }
      if (entries.some((e) => e.state.state === "open"))
        return { allowed: false, state: "open", reason: "circuit_open" };
      accepted = true;
      return { allowed: true, state };
    } catch (error) {
      return {
        allowed: false,
        state,
        reason: "hitl_denied",
        message: `HITL hook threw: ${String(error)}`,
      };
    } finally {
      if (!accepted) {
        for (const entry of entries) {
          for (const window of [entry.state.calls, entry.state.writes]) {
            const at = window.lastIndexOf(now);
            if (at >= 0) window.splice(at, 1);
          }
        }
        await Promise.allSettled(
          shared.map((k) => this.store.incrbyfloat(k, -1)),
        );
      }
    }
  }

  /** Record a successful tool invocation. Closes a half-open breaker. */
  recordSuccess(toolName: string, context: ScanContext = {}): void {
    const scope = scopeFor(context);
    if (scope && this.configs.has(keyFor(toolName, "")))
      this.recordSuccess(toolName);
    const key = keyFor(toolName, scope);
    const state = this.states.get(key);
    if (!state) return;
    if (state.state === "half-open") {
      state.state = "closed";
      state.failures = [];
    }
  }

  /**
   * Record a failed tool invocation. Trips the breaker once
   * `failureThreshold` failures accumulate within the window.
   */
  recordFailure(toolName: string, context: ScanContext = {}): void {
    const scope = scopeFor(context);
    if (scope && this.configs.has(keyFor(toolName, "")))
      this.recordFailure(toolName);
    const key = keyFor(toolName, scope);
    const config =
      this.configs.get(key) ?? this.configs.get(keyFor(toolName, ""));
    if (!config) return;
    const state = this.getOrInitState(key);
    const now = Date.now();
    prune(state, now, config.windowMs);
    state.failures.push(now);

    if (state.failures.length >= config.failureThreshold) {
      state.state = "open";
      state.openedAt = now;
    }
  }

  /** Manually force a breaker into a state — useful for tests / ops. */
  trip(toolName: string, scope?: string): void {
    const key = keyFor(toolName, scope ?? "");
    const state = this.getOrInitState(key);
    if (!this.states.has(key))
      throw new Error("Circuit capacity reached: all states protected");
    state.state = "open";
    state.openedAt = Date.now();
  }

  reset(toolName: string, scope?: string): void {
    const key = keyFor(toolName, scope ?? "");
    this.states.delete(key);
  }

  /** Inspect current state — for dashboards / audit. */
  inspect(
    toolName: string,
    scope?: string,
  ): {
    state: CircuitState;
    callsInWindow: number;
    writesInWindow: number;
    failuresInWindow: number;
  } | null {
    const key = keyFor(toolName, scope ?? "");
    const state = this.states.get(key);
    const config =
      this.configs.get(key) ?? this.configs.get(keyFor(toolName, ""));
    if (!state || !config) return null;
    const now = Date.now();
    prune(state, now, config.windowMs);
    return {
      state: state.state,
      callsInWindow: state.calls.length,
      writesInWindow: state.writes.length,
      failuresInWindow: state.failures.length,
    };
  }

  /** Suggested ViolationType for a denied decision — useful in audit logs. */
  static violationType(decision: CircuitBreakerDecision): ViolationType {
    if (decision.reason === "circuit_open") return "circuit_breaker_open";
    if (decision.reason === "blast_radius_exceeded")
      return "blast_radius_exceeded";
    if (decision.reason === "rate_limit") return "tool_rate_limit";
    return "tool_denied";
  }

  // --- internal ---

  private getOrInitState(key: string): InternalState {
    let state = this.states.get(key);
    if (state) {
      // Touch — promote to MRU. JS Map preserves insertion order;
      // delete + set moves the entry to the tail (Analyst A5 round 1).
      this.states.delete(key);
      this.states.set(key, state);
      return state;
    }
    // Only closed, unprotected states may leave the working set.
    if (this.states.size >= this.maxKeys) {
      let evicted = false;
      for (const [candidate, value] of this.states) {
        if (value.state !== "closed") continue;
        const cfg = this.configs.get(candidate);
        if (cfg) {
          prune(value, Date.now(), cfg.windowMs);
          if (
            value.failures.length ||
            (Number.isFinite(cfg.maxCallsPerWindow) && value.calls.length) ||
            (Number.isFinite(cfg.maxWritesPerWindow) && value.writes.length)
          )
            continue;
        }
        this.states.delete(candidate);
        evicted = true;
        break;
      }
      if (!evicted)
        return {
          state: "open",
          openedAt: Infinity,
          failures: [],
          calls: [],
          writes: [],
        };
    }
    state = {
      state: "closed",
      openedAt: 0,
      failures: [],
      calls: [],
      writes: [],
    };
    this.states.set(key, state);
    return state;
  }
}

// --- helpers ---

// The external composite scope format is kept for compatibility.
const KEY_SEP = "\x00";

function keyFor(tool: string, scope?: string): string {
  return JSON.stringify([tool, scope ?? ""]);
}

function scopeFor(context: ScanContext): string {
  return makeBreakerScope(context.agentId, context.sessionId);
}

/**
 * Build the scope string the circuit breaker uses internally for a
 * given (agentId, sessionId) pair. Exposed so callers of `inspect()`,
 * `trip()`, and `reset()` don't have to know the separator convention.
 *
 * @example
 * ```ts
 * const scope = makeBreakerScope("agent-a", "session-1");
 * const snap = registry.inspect("delete_user", scope);
 * ```
 */
export function makeBreakerScope(agentId?: string, sessionId?: string): string {
  if (agentId && sessionId) {
    return `${agentId}${KEY_SEP}${sessionId}`;
  }
  return agentId ?? sessionId ?? "";
}

function prune(state: InternalState, now: number, windowMs: number): void {
  const cutoff = now - windowMs;
  state.failures = state.failures.filter((t) => t >= cutoff);
  state.calls = state.calls.filter((t) => t >= cutoff);
  state.writes = state.writes.filter((t) => t >= cutoff);
}

function isLikelyDestructive(toolName: string): boolean {
  const words = toolName
    .normalize("NFKC")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_");
  return DESTRUCTIVE_DEFAULTS.some((prefix) =>
    `_${words}_`.includes("_" + prefix),
  );
}
