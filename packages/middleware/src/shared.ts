import type {
  AIShield,
  ShieldConfig,
  ScanContext,
  ScanResult,
} from "ai-shield-core";

// ============================================================
// Shared middleware logic — used by Express and Hono adapters
// ============================================================

export interface ShieldMiddlewareConfig {
  /** AI Shield config */
  shield?: ShieldConfig;
  /** Pre-created AIShield instance (shared across routes) */
  shieldInstance?: AIShield;
  /** Extract agent ID from request */
  getAgentId?: (req: {
    headers: Record<string, string | string[] | undefined>;
    path?: string;
    url?: string;
  }) => string | undefined;
  /** Extract scan context from request */
  getContext?: (req: {
    headers: Record<string, string | string[] | undefined>;
    body?: unknown;
  }) => ScanContext;
  /** Extract text to scan from request body */
  getInput?: (body: unknown) => string | null;
  /** Custom blocked response */
  onBlocked?: (result: ScanResult) => { status: number; body: unknown };
  /** Called on warnings (non-blocking) */
  onWarning?: (result: ScanResult) => void;
  /** Skip scanning for certain paths */
  skipPaths?: string[];
  scanQuery?: boolean;
  onUnscannable?: "block" | "pass";
}

/** Default: extract text from common chat API body shapes */
export function defaultGetInput(body: unknown): string | null {
  if (!body || typeof body !== "object") return null;
  const carriers = new Set([
    "message",
    "input",
    "prompt",
    "text",
    "content",
    "query",
    "messages",
    "contents",
    "system",
    "instructions",
    "systeminstruction",
    "parts",
    "tool_result",
    "tools",
  ]);
  const parts: string[] = [];
  if (
    !Array.isArray(body) &&
    !Object.keys(body).some((key) => carriers.has(key.toLowerCase()))
  )
    return null;
  const stack: unknown[] = [body];
  const seen = new WeakSet<object>();
  while (stack.length) {
    const item = stack.pop();
    if (typeof item === "string" && item) parts.push(item);
    else if (item && typeof item === "object") {
      if (seen.has(item)) return null;
      seen.add(item);
      const entries = Object.entries(item);
      for (let i = entries.length - 1; i >= 0; i--) {
        const [key, value] = entries[i]!;
        if (key !== "role" && key !== "type") stack.push(value);
      }
    }
  }
  return parts.length ? parts.join("\n") : null;
}

/** Decode keys and values, including repeated parameters. */
export function queryInput(url: string): string | null {
  const values = Array.from(
    new URLSearchParams(
      url.includes("?") ? url.slice(url.indexOf("?") + 1) : "",
    ),
    ([key, value]) => key + "=" + value,
  );
  return values.length ? values.join("\n") : null;
}

export function defaultBlockedResponse(result: ScanResult): {
  status: number;
  body: unknown;
} {
  return {
    status: 403,
    body: {
      error: "Request blocked by AI Shield",
      decision: result.decision,
      violations: result.violations.map((v) => ({
        type: v.type,
      })),
    },
  };
}

// Reuse the pending load and the resolved instance for this configuration.
// A discarded middleware must not keep its policy and scan cache alive.
const shields = new WeakMap<ShieldMiddlewareConfig, Promise<AIShield>>();

export async function getOrCreateShield(
  config: ShieldMiddlewareConfig,
): Promise<AIShield> {
  if (config.shieldInstance) return config.shieldInstance;
  const cached = shields.get(config);
  if (cached) return cached;

  const ready = import("ai-shield-core")
    .then(({ AIShield }) => new AIShield(config.shield ?? {}))
    .catch((error: unknown) => {
      shields.delete(config);
      throw error;
    });
  shields.set(config, ready);
  return ready;
}

/** Core scan logic shared between Express and Hono */
export async function scanRequest(
  config: ShieldMiddlewareConfig,
  input: string,
  context: ScanContext,
): Promise<{
  blocked: boolean;
  result: ScanResult;
  response?: { status: number; body: unknown };
}> {
  const shield = await getOrCreateShield(config);
  const result = await shield.scan(input, context);

  if (result.decision === "block") {
    const onBlocked = config.onBlocked ?? defaultBlockedResponse;
    return { blocked: true, result, response: onBlocked(result) };
  }

  if (result.decision === "warn") {
    config.onWarning?.(result);
  }

  return { blocked: false, result };
}
