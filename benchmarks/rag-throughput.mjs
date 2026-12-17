// Build ai-shield-core before running: node benchmarks/rag-throughput.mjs
// Measure full MiB passes, including decisions, offsets and boundary context.
// Never drop a slow sample or count INPUT-SIZE short circuits as scanned text.
import assert from "node:assert/strict";
import console from "node:console";
import { performance } from "node:perf_hooks";
import process from "node:process";
import { Buffer } from "node:buffer";
import {
  IngestionScanner,
  scanIngested,
} from "../packages/core/dist/scanner/ingestion.js";

const mib = 1024 * 1024;
const width = 900;
const samples = 20;
const scanner = new IngestionScanner({ action: "flag" });

function document(seed) {
  // All fixtures are BMP-only. Trim to the exact byte budget on a scalar boundary.
  let value = seed.repeat(Math.ceil(mib / Buffer.byteLength(seed)));
  while (Buffer.byteLength(value) > mib) value = value.slice(0, -1);
  return value + " ".repeat(mib - Buffer.byteLength(value));
}

const prose = document(
  [
    "# Archivbericht vom 17. Dezember 2026",
    "Die Unterlagen beschreiben den Ablauf eines Projekts. Für den Vergleich liegen mehrere Fassungen vor.",
    "## Zusammenfassung",
    "One chapter discusses revisions, timestamps and attachments. A second section lists the references.",
    "La revisión incluye 37 páginas, una tabla de contenido y un anexo con observaciones.",
    "- Bild 1 zeigt die Übersicht. Das vollständige Dokument finden Sie unter [Material](#material).",
    "",
  ].join("\n"),
);

async function measure(name, text, withContext, expected) {
  assert.equal(Buffer.byteLength(text), mib);
  const chunks = [];
  for (let start = 0; start < text.length; start += width) {
    const end = Math.min(start + width, text.length);
    chunks.push({ start, end, text: text.slice(start, end) });
  }
  async function run() {
    let count = 0;
    for (const chunk of chunks) {
      const result = withContext
        ? scanner.assessPassage(text, chunk)
        : await scanIngested(chunk.text, "rag", { action: "flag" });
      assert.ok(!result.ruleIds.includes("INPUT-SIZE"));
      if (result.decision !== "allow") count++;
    }
    return count;
  }

  const flagged = await run();
  assert.equal(flagged, expected);
  await run();
  const elapsed = [];
  for (let i = 0; i < samples; i++) {
    const start = performance.now();
    const count = await run();
    elapsed.push(performance.now() - start);
    assert.equal(count, flagged);
  }
  elapsed.sort((a, b) => a - b);
  const percentile = (fraction) =>
    +elapsed[Math.ceil(samples * fraction) - 1].toFixed(2);
  console.log(
    JSON.stringify({
      name,
      node: process.version,
      bytes: mib,
      width,
      chunks: chunks.length,
      samples,
      flagged,
      medianMs: percentile(0.5),
      p95Ms: percentile(0.95),
      maxMs: percentile(1),
    }),
  );
}

await measure("markdown-flag", prose, false, 0);
await measure("markdown-passage", prose, true, 0);
await measure("repetition", document("x"), false, 0);
await measure(
  "nested-brackets",
  document("[".repeat(128) + "]".repeat(128)),
  false,
  0,
);
