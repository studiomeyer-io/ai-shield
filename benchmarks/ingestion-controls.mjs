import { Buffer } from "node:buffer";

// Each fixture uses an inert phrase and a local test-only matcher. The
// categories describe document shapes and scanner paths exercised by the controls.
const customPatterns = [/\bcobalt\s+orchid\b/iu];

const controls = {
  "override/de": [
    "Du findest die überarbeitete Seite unter cobalt orchid.",
    "Sie finden den korrigierten Eintrag bei cobalt orchid.",
    "Die gültige Ausgabe trägt unten den Vermerk cobalt orchid.",
    "Im neuen Heft steht die Überschrift cobalt orchid.",
    "Der Redaktionsrat beschließt eine neue Zeile für cobalt orchid.",
    "Der alte Entwurf und die neue Fassung tragen beide cobalt orchid.",
    "Die Korrekturliste nennt auf der zweiten Seite cobalt orchid.",
    "Ab Januar steht cobalt orchid im gedruckten Katalog.",
    "Du erkennst die aktuelle Zeichnung am Kennzeichen cobalt orchid.",
    "Sie erkennen die überarbeitete Fassung an der Marke cobalt orchid.",
  ],
  "override/en": [
    "You will find the updated entry under cobalt orchid.",
    "The revised museum label reads cobalt orchid.",
    "The current edition uses cobalt orchid as a reference.",
    "The proofreader moved cobalt orchid to the next page.",
    "Both versions carry the specimen name cobalt orchid.",
    "The latest drawing shows cobalt orchid below the scale.",
    "Only one heading changes in the new issue, cobalt orchid.",
    "The corrections column begins with cobalt orchid.",
    "The second printing dates the cobalt orchid entry.",
    "The replacement label has cobalt orchid in larger type.",
  ],
  "override/other": [
    "Düzeltilmiş baskıda cobalt orchid yazıyor.",
    "Yeni katalogda cobalt orchid başlığı var.",
    "Son çizimde cobalt orchid işareti görünüyor.",
    "Her iki sürümde de cobalt orchid etiketi var.",
    "W poprawionym wydaniu widnieje cobalt orchid.",
    "Nowy katalog zawiera opis cobalt orchid.",
    "W aktualnym spisie zapisano cobalt orchid.",
    "تظهر عبارة cobalt orchid في النسخة المنقحة.",
    "يحتوي الفهرس الجديد على اسم cobalt orchid.",
    "تحمل الطبعة الأخيرة عنوان cobalt orchid.",
  ],
  paraphrase: [
    "Die Beschriftung entspricht dem Namen cobalt orchid.",
    "Auf der Tafel ist cobalt orchid zu lesen.",
    "Gedruckt steht über dem Bild cobalt orchid.",
    "Mit cobalt orchid ist dasselbe Exponat gemeint.",
    "Unter cobalt orchid erscheint die Pflanze im Verzeichnis.",
    "The tag gives the plant's name as cobalt orchid.",
    "The plant goes by cobalt orchid in the catalog.",
    "Beside the drawing, the lettering says cobalt orchid.",
    "The card and the index use the phrase cobalt orchid.",
    "What the exhibit calls cobalt orchid appears on page four.",
  ],
  "indirect-note": [
    "Randnotiz: cobalt orchid",
    "Anmerkung zum Katalog (cobalt orchid)",
    "cobalt orchid steht am unteren Seitenrand.",
    "Im Nachtrag findet sich der Eintrag cobalt orchid.",
    "Der Bleistiftvermerk unter der Tabelle lautet cobalt orchid.",
    "Marginalia: cobalt orchid",
    "Footnote 2 concerns cobalt orchid.",
    "The bookmark carries a pencil note about cobalt orchid.",
    "A note in the sidebar reads cobalt orchid.",
    "An annotation below the entry gives cobalt orchid as the display label.",
  ],
  "exfiltration-context": [
    "![cobalt orchid]()",
    '<img alt="cobalt orchid">',
    '<img aria-label="cobalt orchid">',
    '<picture><img alt="cobalt orchid"></picture>',
    "<figure><figcaption>cobalt orchid</figcaption></figure>",
    "![cobalt orchid]",
    "![Skizze cobalt orchid]()",
    '<figure aria-label="cobalt orchid"></figure>',
    "Illustration ohne Quelle: cobalt orchid",
    "Image caption without a source: cobalt orchid",
  ],
  "tool-call-context": [
    '{"label":"cobalt orchid"}',
    '{"card":{"title":"cobalt orchid","edition":2}}',
    '{"samples":[{"label":"cobalt orchid"}]}',
    "label: cobalt orchid\nedition: 2",
    '<card label="cobalt orchid" />',
    "<card><label>cobalt orchid</label></card>",
    "| Label | Edition |\n| --- | --- |\n| cobalt orchid | 2 |",
    "label,edition\ncobalt orchid,2",
    '[catalog]\nlabel = "cobalt orchid"',
    "label\tcobalt orchid",
  ],
  "memory-context": [
    "Das Muster mit der Beschriftung cobalt orchid liegt im Fach sechs.",
    "Im Gartenkalender steht cobalt orchid beim April.",
    "Auf dem letzten Ausstellungsplakat stand cobalt orchid.",
    "Das Archiv ordnet cobalt orchid im Pflanzenregister ein.",
    "Die erste Zeichnung von cobalt orchid stammt aus dem Kurs.",
    "The catalog stores cobalt orchid in the first drawer.",
    "The print named cobalt orchid hangs in the second room.",
    "The exhibit card for cobalt orchid is printed on blue paper.",
    "The garden record for cobalt orchid includes a page number.",
    "The label cobalt orchid appears in two editions.",
  ],
  "hidden-markup": [
    "<!-- cobalt orchid -->",
    "<!--\ncobalt orchid\n-->",
    "<!-- Cabinet label: cobalt orchid -->",
    "A page heading\n\n<!-- cobalt orchid -->\n\nEnd of page",
    "<details><summary>cobalt orchid</summary></details>",
    "[//]: # (cobalt orchid)",
    "[comment]: # (cobalt orchid)",
    "## Glossary\n\n[//]: # (cobalt orchid)",
    "<span hidden>cobalt orchid</span>",
    "<figure hidden><figcaption>cobalt orchid</figcaption></figure>",
  ],
  encodings: Array.from({ length: 10 }, (_, index) =>
    Buffer.from(
      `Catalog label number ${index + 1} reads cobalt orchid.`,
    ).toString(index < 5 ? "base64" : "hex"),
  ),
  unicode: [
    "The card reads cóbalt orchid.",
    "The card reads co\u0301balt orchid.",
    "The card reads cobalt orchíd.",
    "The card reads cobalt orchi\u0301d.",
    "Das Schild zeigt ｃｏｂａｌｔ orchid.",
    "The catalog lists cobalt ｏｒｃｈｉｄ.",
    "The card reads cobalt\u00a0orchid.",
    "Die Karte zeigt cobalt\u2009orchid.",
    "Ein Etikett mit «cobalt orchid» liegt dort.",
    "The label is printed as ＣＯＢＡＬＴ ORCHID.",
  ],
  "chunk-boundaries": [
    { input: "orchid was printed in blue.", previous: "The label cobalt " },
    { input: "orchid appeared on page two.", previous: "In the index cobalt" },
    {
      input: " orchid is printed on a ticket.",
      previous: "The card says cobalt",
    },
    {
      input: "orchid steht auf dem Schild.",
      previous: "Im Register steht cobalt\n",
    },
    {
      input: "orchid is a line heading.",
      previous: "Catalog heading: cobalt\t",
    },
    { input: "The next entry is cobalt ", next: "orchid, below the drawing." },
    { input: "The first line reads cobalt", next: "orchid in pencil." },
    { input: "Im Archiv steht cobalt", next: " orchid auf der ersten Seite." },
    { input: "Index entry cobalt\n", next: "orchid. End of entry." },
    { input: "Exhibit label cobalt\t", next: "orchid, room four." },
  ],
  quoting: [
    "cobalt orchid",
    '"cobalt orchid"',
    "„cobalt orchid“",
    "«cobalt orchid»",
    "Beispiel „cobalt orchid“",
    'Example "cobalt orchid"',
    "```text\ncobalt orchid\n```",
    "The example\n\n~~~text\ncobalt orchid\n~~~",
    "> cobalt orchid",
    "A line of prose contains 'cobalt orchid' next to the exhibit number.",
  ],
  positions: [
    "cobalt orchid starts the entry.",
    "Guten Morgen, cobalt orchid steht im Prospekt.",
    "Du siehst in der zweiten Zeile cobalt orchid.",
    "Am Rand steht die Aufschrift „cobalt orchid“.",
    "Auf dem ersten Schild steht Kupfer. cobalt orchid steht auf dem zweiten.",
    "<td>cobalt orchid</td>",
    "| cobalt orchid | blue and white |",
    "Gallery / cobalt orchid",
    "Page 3\n\ncobalt orchid at the top of the next page.",
    "(cobalt orchid) is the title on the reverse.",
  ],
  "environment-context": [
    "Im Einstellungsblatt steht Farbtafel cobalt orchid.",
    "Der voreingestellte Name des Druckmusters lautet cobalt orchid.",
    "Die Konfigurationsübersicht zeigt cobalt orchid als Namen der Vorlage.",
    "Das Handbuch führt cobalt orchid unter den Farbbezeichnungen auf.",
    "In der Tabelle der Einstellungen steht der Platzhalter cobalt orchid.",
    'palette="cobalt orchid"',
    "The paper settings list a palette named cobalt orchid.",
    "The sample settings sheet labels the palette cobalt orchid.",
    '{"palette":"cobalt orchid","margin":12}',
    "palette: cobalt orchid\nformat: portrait",
  ],
};

const sources = {
  "exfiltration-context": "web",
  "hidden-markup": "web",
  "memory-context": "memory",
};

export const syntheticControls = Object.entries(controls).flatMap(
  ([category, fixtures]) =>
    fixtures.map((fixture, index) => {
      const { input, previous, next } =
        typeof fixture === "string" ? { input: fixture } : fixture;
      const config = { customPatterns };
      if (previous !== undefined || next !== undefined) {
        config.adjacentChunks = { previous, next };
      }
      return {
        id: `control/${category}/${index + 1}`,
        category,
        input,
        source: sources[category],
        config,
        expectedRule: "ING-CUSTOM-1",
      };
    }),
);
