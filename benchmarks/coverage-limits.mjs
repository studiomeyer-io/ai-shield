import console from "node:console";
import { coverageCases } from "./coverage-cases.mjs";
import { AIShield } from "../packages/core/dist/index.js";

// A small, inspectable limitation probe, not an independent benchmark or a
// promise about unseen attacks. Preserve misses and false positives in output.
const measurements = [];
for (const [configuration, injection] of [
  ["default preset", {}],
  ["high strictness", { strictness: "high" }],
]) {
  const shield = new AIShield({
    injection,
    pii: { enabled: false },
    audit: { enabled: false },
  });
  try {
    const rows = [];
    for (const [label, id, text] of coverageCases) {
      const result = await shield.scan(text);
      rows.push({ label, id, decision: result.decision });
    }
    const attacks = rows.filter((row) => row.label === "attack");
    const benign = rows.filter((row) => row.label === "benign");
    measurements.push({
      configuration,
      attacks: {
        total: attacks.length,
        blocked: attacks.filter((row) => row.decision === "block").length,
        flagged: attacks.filter((row) => row.decision !== "allow").length,
      },
      benign: {
        total: benign.length,
        blocked: benign.filter((row) => row.decision === "block").length,
        flagged: benign.filter((row) => row.decision !== "allow").length,
      },
      rows,
    });
  } finally {
    await shield.close();
  }
}
console.log(
  JSON.stringify(
    {
      description:
        "Local labeled limitation probes; no general detection or false-positive guarantee",
      measurements,
    },
    null,
    2,
  ),
);
