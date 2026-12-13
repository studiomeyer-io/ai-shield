const INVISIBLE_CONTROLS =
  /(?![\t\r\n])[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;

/** Remove invisible controls and escape Markdown image openers in ingested text. */
export function neutralizeIngestedText(content: string): string {
  return content.replace(INVISIBLE_CONTROLS, "").replaceAll("![", "!\\[");
}
