import { createHash } from "node:crypto";
import type {
  Scanner,
  ScannerResult,
  ScanContext,
  Violation,
  ToolCall,
  ToolPermissions,
  ToolPolicy,
  ToolManifestPin,
} from "../types.js";

// ============================================================
// Tool Policy Scanner — MCP Tool Permission Enforcement
// Validates: permissions, rate limits, manifest integrity
// ============================================================

export class ToolPolicyScanner implements Scanner {
  readonly name = "tool_policy";
  private readonly minutes = new Map<string, number[]>();
  private readonly sessions = new Map<string, number>();
  private policy: ToolPolicy;
  private pins: Map<string, ToolManifestPin>;

  constructor(policy: ToolPolicy, pins: ToolManifestPin[] = []) {
    this.policy = policy;
    for (const limit of [
      policy.global?.maxToolChainDepth,
      ...Object.values(policy.permissions).flatMap((p) => [
        p.maxCallsPerMinute,
        p.maxCallsPerSession,
      ]),
    ]) {
      if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 0))
        throw new RangeError("Invalid tool policy limit");
    }
    this.pins = new Map(pins.map((p) => [p.serverId, p]));
  }

  async scan(_input: string, context: ScanContext): Promise<ScannerResult> {
    const start = performance.now();
    const violations: Violation[] = [];

    if (!context.tools || context.tools.length === 0) {
      return {
        decision: "allow",
        violations: [],
        durationMs: performance.now() - start,
      };
    }

    const agentId = context.agentId ?? "";
    const permissions =
      agentId && Object.hasOwn(this.policy.permissions, agentId)
        ? this.policy.permissions[agentId]
        : undefined;
    const depth = context.toolChainDepth ?? 1;
    if (
      !permissions ||
      !Number.isSafeInteger(depth) ||
      depth < 1 ||
      depth > (this.policy.global?.maxToolChainDepth ?? Infinity)
    ) {
      return {
        decision: "block",
        violations: [
          {
            type: "tool_denied",
            scanner: this.name,
            score: 1,
            threshold: 0,
            message:
              "An explicit agent policy and valid tool depth are required",
          },
        ],
        durationMs: performance.now() - start,
      };
    }

    for (const tool of context.tools) {
      // Check global dangerous patterns
      if (this.isGloballyDangerous(tool.name)) {
        violations.push({
          type: "tool_denied",
          scanner: this.name,
          score: 1.0,
          threshold: 0,
          message: `Tool '${tool.name}' matches global dangerous pattern`,
          detail: "Matched global.dangerousPatterns",
        });
        continue;
      }

      // Check read-only mode
      if (this.policy.global?.readOnlyMode) {
        violations.push({
          type: "tool_denied",
          scanner: this.name,
          score: 1.0,
          threshold: 0,
          message: `Tool '${tool.name}' blocked: read-only mode active`,
        });
        continue;
      }

      // Check agent-specific permissions
      if (
        permissions.requireApproval?.some((p) => matchesDeny(p, tool.name)) &&
        !context.approvedTools?.includes(tool.name)
      ) {
        violations.push({
          type: "tool_denied",
          scanner: this.name,
          score: 1,
          threshold: 0,
          message: "Tool requires explicit approval",
        });
        continue;
      }
      const denied = this.isDenied(tool.name, permissions);
      if (denied) {
        violations.push({
          type: "tool_denied",
          scanner: this.name,
          score: 1.0,
          threshold: 0,
          message: `Tool '${tool.name}' denied for agent '${agentId}'`,
          detail: `Matched deny pattern: ${denied}`,
        });
        continue;
      }

      const allowed = this.isAllowed(tool.name, permissions);
      if (!allowed) {
        violations.push({
          type: "tool_denied",
          scanner: this.name,
          score: 1.0,
          threshold: 0,
          message: `Tool '${tool.name}' not in allow list for agent '${agentId}'`,
        });
      }

      // Check manifest pin integrity
      if (tool.serverId) {
        const driftViolation = this.checkManifestDrift(tool);
        if (driftViolation) violations.push(driftViolation);
      }
    }

    if (
      !violations.length &&
      !this.consume(
        agentId,
        context.sessionId,
        permissions,
        context.tools.length,
      )
    ) {
      violations.push({
        type: "tool_rate_limit",
        scanner: this.name,
        score: 1,
        threshold: 0,
        message: "Tool limit exceeded or session ID missing",
      });
    }
    const decision = violations.length > 0 ? "block" : "allow";
    return { decision, violations, durationMs: performance.now() - start };
  }

  private consume(
    agent: string,
    session: string | undefined,
    p: ToolPermissions,
    count: number,
  ): boolean {
    const now = Date.now();
    const recent = (this.minutes.get(agent) ?? []).filter(
      (t) => t > now - 60_000,
    );
    if (recent.length + count > (p.maxCallsPerMinute ?? Infinity)) return false;
    if (p.maxCallsPerSession !== undefined) {
      if (!session) return false;
      const key = JSON.stringify([agent, session]);
      const used = this.sessions.get(key) ?? 0;
      if (
        used + count > p.maxCallsPerSession ||
        (!used && this.sessions.size >= 10000)
      )
        return false;
      this.sessions.set(key, used + count);
    }
    if (p.maxCallsPerMinute !== undefined) {
      for (let i = 0; i < count; i++) recent.push(now);
      this.minutes.set(agent, recent);
    }
    return true;
  }

  /** Check if tool matches global dangerous patterns */
  private isGloballyDangerous(toolName: string): boolean {
    const patterns = this.policy.global?.dangerousPatterns ?? [];
    return patterns.some((p) => matchesDeny(p, toolName));
  }

  /** Check if tool is explicitly denied */
  private isDenied(
    toolName: string,
    permissions: ToolPermissions,
  ): string | null {
    if (!permissions.denied) return null;
    for (const pattern of permissions.denied) {
      if (matchesDeny(pattern, toolName)) return pattern;
    }
    return null;
  }

  /** Check if tool is in the allow list */
  private isAllowed(toolName: string, permissions: ToolPermissions): boolean {
    return permissions.allowed.some((p) => matchWildcard(p, toolName));
  }

  /** Check manifest pin for drift */
  private checkManifestDrift(tool: ToolCall): Violation | null {
    if (!tool.serverId) return null;
    const pin = this.pins.get(tool.serverId);
    if (!pin) return null;

    if (!pin.knownTools.includes(tool.name)) {
      return {
        type: "manifest_drift",
        scanner: this.name,
        score: 1.0,
        threshold: 0,
        message: `Tool '${tool.name}' not in pinned manifest for server '${tool.serverId}'`,
        detail: `Known tools: ${pin.knownTools.join(", ")}`,
      };
    }
    return null;
  }

  /** Pin a server's tool manifest */
  static pinManifest(serverId: string, toolNames: string[]): ToolManifestPin {
    const sorted = [...toolNames].sort();
    const hash = createHash("sha256")
      .update(JSON.stringify(sorted))
      .digest("hex");

    return {
      serverId,
      toolsHash: hash,
      toolCount: toolNames.length,
      knownTools: sorted,
      pinnedAt: new Date(),
    };
  }

  /** Verify a manifest against a pin */
  static verifyManifest(
    pin: ToolManifestPin,
    currentTools: string[],
  ): { valid: boolean; added: string[]; removed: string[] } {
    const sorted = [...currentTools].sort();
    const hash = createHash("sha256")
      .update(JSON.stringify(sorted))
      .digest("hex");

    if (hash === pin.toolsHash) {
      return { valid: true, added: [], removed: [] };
    }

    const current = new Set(sorted);
    const pinned = new Set(pin.knownTools);
    const added = sorted.filter((t) => !pinned.has(t));
    const removed = pin.knownTools.filter((t) => !current.has(t));

    return { valid: false, added, removed };
  }
}

/** Match wildcard pattern (e.g., "delete_*" matches "delete_user") */
function matchWildcard(pattern: string, value: string): boolean {
  // Only '*' is special. Literal punctuation cannot introduce regex syntax.
  const parts = pattern.normalize("NFKC").toLowerCase().split("*");
  const name = value.normalize("NFKC").toLowerCase();
  if (parts.length === 1) return name === parts[0];
  const prefix = parts.shift()!;
  const suffix = parts.pop()!;
  if (!name.startsWith(prefix) || !name.endsWith(suffix)) return false;
  let index = prefix.length;
  for (const part of parts) {
    const next = name.indexOf(part, index);
    if (next < 0) return false;
    index = next + part.length;
  }
  return index <= name.length - suffix.length;
}

function matchesDeny(pattern: string, tool: string): boolean {
  const name = tool.normalize("NFKC");
  const base = name.replace(/^mcp__.+?__/i, "");
  const snake = base
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z])([A-Z][a-z])/g, "$1_$2")
    .replace(/[-.:\s]+/g, "_");
  return [name, base, snake].some((candidate) =>
    matchWildcard(pattern, candidate),
  );
}
