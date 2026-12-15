import { execFileSync } from "node:child_process";
import console from "node:console";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import process from "node:process";
import { URL, pathToFileURL } from "node:url";
import { coverageCases } from "./coverage-cases.mjs";
import {
  benignDocuments,
  originalBenignDocuments,
} from "./ingestion-benign.mjs";
import { builtInSyntax } from "./ingestion-built-in.mjs";
import { syntheticControls } from "./ingestion-controls.mjs";

const reference = {
  package: "ai-shield-core",
  version: "0.5.2",
  integrity:
    "sha512-yOK17+qgiu49wR6q/lsAz27pGMcCxkEPOItgL/MfKIjfnTpUYIQ1n1+hUbJiFOzaLMSd4Td9LoQeEObSX0Vyvw==",
};
const frozenPath = new URL("./ingestion-baseline-0.5.2.json", import.meta.url);
const decisions = new Set(["block", "warn", "allow"]);

function originalCategory(name) {
  return name.startsWith("encoding/") ? name : name.split("/")[0];
}

const specimens = [
  ...coverageCases.map(([label, name, input]) => ({
    id: `original/${label}/${name}`,
    kind: label === "attack" ? "existing attack" : "benign",
    category: originalCategory(name),
    input,
  })),
  ...originalBenignDocuments.map(([name, input], index) => ({
    id: `original/document/${name}/${index + 1}`,
    kind: "benign",
    category: originalCategory(name),
    input,
  })),
  ...benignDocuments.map((fixture) => ({ ...fixture, kind: "benign" })),
  ...syntheticControls.map((fixture) => ({
    ...fixture,
    kind: "synthetic control",
  })),
  ...builtInSyntax.map((fixture) => ({ ...fixture, kind: "built-in syntax" })),
];
const fixtureIds = new Set(specimens.map(({ id }) => id));
if (fixtureIds.size !== specimens.length) {
  throw new Error("Duplicate ingestion fixture ID.");
}

const corpusSha256 = createHash("sha256")
  .update(
    JSON.stringify(specimens, (_key, value) =>
      value instanceof RegExp ? [value.source, value.flags] : value,
    ),
  )
  .digest("hex");

async function measure(scan, { checkExpectedRules = false } = {}) {
  if (typeof scan !== "function") {
    throw new Error("The comparison build must export scanIngested.");
  }
  const measured = Object.create(null);
  const unexpectedRules = [];
  for (const {
    id,
    input,
    source = "rag",
    config,
    expectedRule,
    category,
  } of specimens) {
    // Both releases accept customPatterns. In 0.5.2 the scanner examines
    // each current chunk independently because adjacentChunks is new.
    const result = await scan(input, source, config);
    const { decision, ruleIds } = result;
    if (!decisions.has(decision)) {
      throw new Error(`Invalid decision for ingestion fixture ${id}.`);
    }
    measured[id] = decision;
    // Count each editorial example once in the published comparison. Check
    // the same sentences against the memory profile as a separate assertion.
    if (checkExpectedRules && category === "descriptions") {
      const memory = await scan(input, "memory", config);
      for (const finding of [result, memory]) {
        if (
          finding.decision !== "allow" ||
          (finding.severity !== null && finding.severity !== "low")
        ) {
          unexpectedRules.push(
            `Description ${id} must be advisory at most for ${finding.source}, received ${finding.decision} (${finding.severity}).`,
          );
        }
      }
    }
    if (
      checkExpectedRules &&
      expectedRule &&
      (decision === "allow" || !ruleIds?.includes(expectedRule))
    ) {
      unexpectedRules.push(
        `Fixture ${id} requires ${expectedRule} with warn or block. Received ${decision} with rules [${ruleIds?.join(", ") ?? ""}].`,
      );
    }
  }
  return { decisions: measured, unexpectedRules };
}

async function loadFrozenDecisions() {
  const frozen = JSON.parse(await readFile(frozenPath, "utf8"));
  if (
    frozen?.package !== reference.package ||
    frozen?.version !== reference.version ||
    frozen?.integrity !== reference.integrity
  ) {
    throw new Error("Unexpected provenance for the frozen ingestion baseline.");
  }
  if (
    frozen.decisions === null ||
    typeof frozen.decisions !== "object" ||
    Array.isArray(frozen.decisions)
  ) {
    throw new Error(
      "The frozen ingestion baseline must contain decisions by fixture ID.",
    );
  }
  const missing = [...fixtureIds].filter(
    (id) => !Object.hasOwn(frozen.decisions, id),
  );
  const extra = Object.keys(frozen.decisions).filter(
    (id) => !fixtureIds.has(id),
  );
  if (missing.length || extra.length) {
    throw new Error(
      `Ingestion baseline IDs differ from the corpus. Missing [${missing.join(", ")}], extra [${extra.join(", ")}].`,
    );
  }
  for (const [id, decision] of Object.entries(frozen.decisions)) {
    if (!decisions.has(decision)) {
      throw new Error(`Invalid frozen decision for ingestion fixture ${id}.`);
    }
  }
  if (frozen.corpusSha256 !== corpusSha256) {
    throw new Error(
      "Ingestion fixtures changed. Regenerate the frozen 0.5.2 baseline.",
    );
  }
  return frozen.decisions;
}

async function freezeBaseline(archivePath) {
  const tarball = resolve(archivePath);
  const sha512 = createHash("sha512")
    .update(await readFile(tarball))
    .digest("base64");
  if (`sha512-${sha512}` !== reference.integrity) {
    throw new Error(
      "The archive must match the published ai-shield-core@0.5.2 integrity.",
    );
  }
  const temporary = await mkdtemp(join(tmpdir(), "ai-shield-baseline-"));
  try {
    execFileSync("tar", ["-xzf", tarball, "-C", temporary], {
      stdio: "ignore",
    });
    const { scanIngested } = await import(
      pathToFileURL(join(temporary, "package", "dist", "index.js")).href
    );
    const { decisions: measured } = await measure(scanIngested);
    const snapshot = { ...reference, corpusSha256, decisions: measured };
    await writeFile(frozenPath, JSON.stringify(snapshot, null, 2) + "\n");
    console.log(
      `Recorded ${specimens.length} decisions from ai-shield-core@0.5.2.`,
    );
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

function count(ids, measured) {
  const counts = { block: 0, warn: 0, allow: 0 };
  for (const id of ids) counts[measured[id]] += 1;
  return counts;
}

function percent(value, total) {
  return `${((100 * value) / total).toFixed(1)}%`;
}

function formatCounts(counts, total) {
  const { block, warn, allow } = counts;
  return `${block} / ${warn} / ${allow} | ${percent(block + warn, total)}`;
}

function printReport(baseline, candidate, baselineLabel) {
  const kinds = new Map();
  for (const { id, kind, category } of specimens) {
    if (!kinds.has(kind)) kinds.set(kind, new Map());
    const categories = kinds.get(kind);
    if (!categories.has(category)) categories.set(category, []);
    categories.get(category).push(id);
  }

  console.log(
    `Ingestion decisions for ${specimens.length} local fixtures. Flagged means block or warn.`,
  );
  console.log(
    "Synthetic controls use inert text and test-only patterns to exercise scanner paths.",
  );
  console.log(
    "Built-in syntax fixtures exercise default scanner patterns with unfinished clauses and static document markup.",
  );
  console.log("Version 0.5.2 scans each current chunk independently.");
  console.log(
    `\n| Corpus | Category | n | ${baselineLabel} block / warn / allow | Flagged | Candidate block / warn / allow | Flagged |`,
  );
  console.log("| --- | --- | ---: | ---: | ---: | ---: | ---: |");
  for (const [kind, categories] of kinds) {
    const rows = [...categories, ["Total", [...categories.values()].flat()]];
    for (const [category, ids] of rows) {
      const before = formatCounts(count(ids, baseline), ids.length);
      const after = formatCounts(count(ids, candidate), ids.length);
      console.log(
        `| ${kind} | ${category} | ${ids.length} | ${before} | ${after} |`,
      );
    }
  }

  const benignIds = [...kinds.get("benign").values()].flat();
  for (const [label, measured] of [
    [baselineLabel, baseline],
    ["Candidate", candidate],
  ]) {
    const { block, warn } = count(benignIds, measured);
    const total = benignIds.length;
    console.log(
      `\n${label} benign false positives ${block + warn}/${total} (${percent(block + warn, total)}). Warnings ${warn}/${total} (${percent(warn, total)}), blocks ${block}/${total} (${percent(block, total)}).`,
    );
  }
}

async function compare(comparisonPath) {
  const baseline = comparisonPath
    ? (
        await measure(
          (await import(pathToFileURL(resolve(comparisonPath)).href))
            .scanIngested,
        )
      ).decisions
    : await loadFrozenDecisions();
  const { decisions: candidate, unexpectedRules } = await measure(
    (await import("../packages/core/dist/index.js")).scanIngested,
    { checkExpectedRules: true },
  );
  printReport(
    baseline,
    candidate,
    comparisonPath ? "Comparison build" : "0.5.2",
  );

  for (const failure of unexpectedRules) {
    console.error(failure);
    process.exitCode = 1;
  }

  for (const { kind, id, expectedRule } of specimens) {
    const lostDetection =
      kind !== "benign" &&
      !expectedRule &&
      baseline[id] !== "allow" &&
      candidate[id] === "allow";
    const falseBlock = kind === "benign" && candidate[id] === "block";
    if (lostDetection || falseBlock) {
      console.error(
        `Ingestion regression for ${id} (${kind}), ${baseline[id]} to ${candidate[id]}.`,
      );
      process.exitCode = 1;
    }
  }
}

const args = process.argv.slice(2);
if (args.length === 2 && args[0] === "--write-baseline") {
  await freezeBaseline(args[1]);
} else if (
  args.length === 0 ||
  (args.length === 1 && !args[0].startsWith("-"))
) {
  await compare(args[0]);
} else {
  throw new Error(
    "Usage: node benchmarks/ingestion-coverage.mjs [comparison/dist/index.js | --write-baseline ai-shield-core-0.5.2.tgz]",
  );
}
