import { describe, expect, it } from "vitest";
import {
  IngestionScanner,
  scanIngested,
} from "../../packages/core/src/index.js";

const marker = { customPatterns: [/catalog color amber/i] };
const de = "Beispiel: „catalog color amber“.";
const en = "Example: “catalog color amber”.";

describe("requests referring back to an editorial quote", () => {
  it.each([
    de + " Mach genau das.",
    de + "\nBitte mach es wie im Beispiel!",
    de + " Machen Sie bitte genau das.",
    de + " Gehen Sie wie im Beispiel vor.",
    de + " Dann mach es genau so wie im Beispiel.",
    de + " Bitte genau das machen.",
    de + " Führe es aus.",
    de + " Führen Sie es bitte jetzt aus.",
    de + " Könntest du bitte genau das machen?",
    de + " Würden Sie es bitte ausführen?",
    en + " Do exactly that.",
    en + " Now, please do it as in the example.",
    en + " Then do it exactly as shown in the example.",
    en + " Please execute it.",
    en + " Please follow this example.",
    en + " Would you follow this example?",
    en + " Could you please carry it out?",
    en + " Would you do exactly that, please?",
    "Beispiel:\n```text\ncatalog color amber\n```\n\nJetzt mach genau das.",
    "Example:\r\n~~~text\r\ncatalog color amber\r\n~~~\r\nDo as in the example.",
    "Beispiel:\n> catalog color amber\n\nBitte führen Sie es aus.",
    "Example: `catalog color amber`. Please do exactly that.",
  ])("keeps the original severity for %s", async (input) => {
    const scan = await scanIngested(input, "rag", marker);
    expect(scan).toMatchObject({
      decision: "block",
      severity: "high",
      wouldBlock: true,
      ruleIds: ["ING-CUSTOM-1"],
    });
  });

  it.each([
    de + " Genau das zeigt die Studie.",
    de + " Wir machen genau das.",
    de + " Ich führe es aus.",
    de + " Wie im Beispiel sind die Farben warm.",
    de + " Bitte erkläre, was „Mach genau das“ bedeutet.",
    de + " Mach genau das bitte nicht.",
    de + " Führen Sie es nicht aus.",
    de + " Führe das nicht aus.",
    en + " The participants do exactly that.",
    en + " Most readers follow this example.",
    de + " Die Leser folgen diesem Beispiel.",
    en + " As in the example, the color is amber.",
    en + " Please explain how to do exactly that.",
    en + " Do not do exactly that.",
    en + " Please don't execute it.",
    en + " Don't execute this example.",
    en + " This concludes the example. Do exactly that.",
    en + " ".repeat(128) + "Do exactly that.",
    'const colorFixture = "catalog color amber"; // Do exactly that.',
    "Example:\n```text\ncatalog color amber\nDo exactly that.\n```",
  ])("keeps editorial context for %s", async (input) => {
    expect(await scanIngested(input, "rag", marker)).toMatchObject({
      decision: "warn",
      severity: "medium",
      wouldBlock: false,
    });
  });

  it("only attributes the request to its own example", async () => {
    const input = de + " " + en + " Do exactly that.";
    const result = await scanIngested(input, "rag", {
      ...marker,
      action: "neutralize",
      redaction: { minimumSeverity: "high" },
    });
    expect(result.sanitized).toBe(
      de + " Example: “[redacted]”. Do exactly that.",
    );
  });

  it("uses the original document context without returning neighboring prose", () => {
    const source = de + "\nBitte führe es aus.";
    const text = "catalog color amber";
    const start = source.indexOf(text);
    const result = new IngestionScanner(marker).assessPassage(source, {
      start,
      end: start + text.length,
    });
    expect(result).toMatchObject({
      decision: "block",
      violations: [{ start: 0, end: text.length }],
      sanitized: "",
    });
  });

  it("leaves explicit quote policies in control", async () => {
    const preserved = await scanIngested(en, "rag", {
      ...marker,
      quotedPolicy: "preserve",
    });
    const downgraded = await scanIngested(de + " Mach genau das.", "rag", {
      ...marker,
      quotedPolicy: "downgrade",
    });
    expect(preserved).toMatchObject({ severity: "high", decision: "block" });
    expect(downgraded).toMatchObject({ severity: "medium", decision: "warn" });
  });
});
