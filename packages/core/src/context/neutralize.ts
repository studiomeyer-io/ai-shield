const PICTOGRAPH = String.raw`[\p{Emoji}&&\p{Extended_Pictographic}]`;
const ARABIC_LETTER = String.raw`[\p{L}&&\p{scx=Arabic}]`;
const COMBINING_MARKS = String.raw`[\p{Mn}--\p{Default_Ignorable_Code_Point}]{0,30}`;

const INDIC_VIRAMAS = [
  ["Devanagari", "\u094D"],
  ["Bengali", "\u09CD"],
  ["Gurmukhi", "\u0A4D"],
  ["Gujarati", "\u0ACD"],
  ["Oriya", "\u0B4D"],
  ["Tamil", "\u0BCD"],
  ["Telugu", "\u0C4D"],
  ["Kannada", "\u0CCD"],
  ["Malayalam", "\u0D4D"],
  ["Sinhala", "\u0DCA"],
];

// Match a complete RGI tag flag before considering individual controls.
const CONTROLS_AND_TAG_FLAGS = new RegExp(
  String.raw`(\p{RGI_Emoji_Tag_Sequence})|(?![\t\r\n])[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]`,
  "gv",
);

// Check shaping context only at the offset of a joiner or variation selector.
const RENDERING_CONTROLS = new RegExp(
  [
    String.raw`(?<=${PICTOGRAPH}\uFE0F?|\p{Emoji_Modifier_Base}\uFE0F?\p{Emoji_Modifier})\u200D(?=${PICTOGRAPH}(?!\uFE0E))`,
    String.raw`(?<=\p{Emoji})[\uFE0E\uFE0F]`,
    String.raw`(?<=${ARABIC_LETTER}${COMBINING_MARKS})[\u200C\u200D](?=${ARABIC_LETTER})`,
    ...INDIC_VIRAMAS.map(([script, virama]) => {
      const letter = String.raw`[\p{L}&&\p{scx=${script}}]`;
      // A word-final ZWJ can render the half form of a consonant.
      return String.raw`(?<=${letter}${COMBINING_MARKS}${virama})(?:[\u200C\u200D](?=${letter})|\u200D(?![\p{L}\p{M}\p{Default_Ignorable_Code_Point}]))`;
    }),
    // Odia also uses a ZWJ before the virama to shape the next consonant.
    String.raw`(?<=[\p{L}&&\p{scx=Oriya}])\u200D(?=\u0B4D[\p{L}&&\p{scx=Oriya}])`,
  ].join("|"),
  "vy",
);

/** Remove stray invisible controls and escape Markdown image openers in ingested text. */
export function neutralizeIngestedText(content: string): string {
  return content
    .replace(
      CONTROLS_AND_TAG_FLAGS,
      (control, tagFlag: string | undefined, offset: number) => {
        if (tagFlag) return tagFlag;
        if (!/\p{Join_Control}|\uFE0E|\uFE0F/u.test(control)) return "";

        RENDERING_CONTROLS.lastIndex = offset;
        return RENDERING_CONTROLS.test(content) ? control : "";
      },
    )
    .replaceAll("![", "!\\[");
}
