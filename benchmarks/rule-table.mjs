import console from "node:console";
import { readFile, writeFile } from "node:fs/promises";
import process from "node:process";
import { URL } from "node:url";
import { getHeuristicRuleMetadata } from "../packages/core/dist/scanner/heuristic.js";
import { getIngestionRuleMetadata } from "../packages/core/dist/scanner/ingestion.js";
import { inputLimitRule } from "../packages/core/dist/scanner/input-limit.js";

const startMarker = "<!-- INGESTION-RULES:START -->";
const endMarker = "<!-- INGESTION-RULES:END -->";
const readmePath = new URL("../README.md", import.meta.url);
const readme = await readFile(readmePath, "utf8");
const start = readme.indexOf(startMarker);
const end = readme.indexOf(endMarker, start + startMarker.length);
if (
  start === -1 ||
  end === -1 ||
  readme.lastIndexOf(startMarker) !== start ||
  readme.lastIndexOf(endMarker) !== end
) {
  throw new Error(
    "The README needs exactly one pair of ingestion rule markers.",
  );
}

const rows = [
  ...getHeuristicRuleMetadata(),
  ...getIngestionRuleMetadata(),
  inputLimitRule,
]
  .sort((a, b) => a.id.localeCompare(b.id, "en"))
  .map(({ id, category, severity, weight, sources }) => {
    const scope = sources?.map((source) => `\`${source}\``).join(", ") ?? "All";
    return `| \`${id}\` | ${category} | ${severity} | ${weight.toFixed(2)} | ${scope} |`;
  });
const table = [
  startMarker,
  "",
  "| Rule ID | Category | Severity | Weight | Ingestion sources |",
  "|---------|----------|----------|--------|-------------------|",
  ...rows,
  "",
  endMarker,
].join("\n");

if (process.argv[2] === "--write") {
  await writeFile(
    readmePath,
    readme.slice(0, start) + table + readme.slice(end + endMarker.length),
  );
} else if (readme.slice(start, end + endMarker.length) !== table) {
  console.error(
    "The ingestion rule table is stale. After npm run build, run node benchmarks/rule-table.mjs --write.",
  );
  process.exitCode = 1;
}
