# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.1] - 2026-12-31

All eight packages are at 0.8.1 and the adapters pin Core 0.8.1. Upgrade them together. This release changes `scanOutput` only. It reports some output that 0.8.0 allowed, so check output decisions on representative content before rollout.

- `scanOutput` resolves a resource destination the way a renderer does before it compares hosts. Character references, backslashes, embedded tabs and line breaks, Markdown escapes and a scheme without slashes no longer hide a remote host. Allowed hosts are also compared as written, before lookalike folding. A backslash network path such as `\\host\share` now counts as remote.
- The destination check runs in linear time. A long whitespace run after `@import` used to take time quadratic in its length.
- `scanOutput` checks every URL of `srcset`, `imagesrcset`, `ping` and `attributionsrc`, and treats `formaction` like `action`.
- Style attributes and style elements are read the way a CSS parser reads them. Escapes, comments, `@import` strings and `image-set()` strings are resolved before the host is compared. A `data:` image inside `url()` stays allowed.
- A `javascript:` URL is recognized in any attribute value after its character references, tabs, line breaks and Markdown escapes are resolved (rule `OUTI-XSS-3`).
- A `data:` URL in `src`, `href`, `data`, `action` or `@import` is reported under `OUTI-XSS-4`, because a stylesheet, plugin or document loaded from it can fetch remote resources. This includes script snippets that assign a `data:` URL to `.href` or `.src`.
- `<script/...>` and `<iframe/...>` are recognized when the tag name ends in a slash. A meta refresh is recognized when its pragma is written with character references.

## [0.8.0] - 2026-12-26

Upgrade all eight packages together. Review these changes before rollout.

- Supply the agent and trusted call context when using tool policies. Check the actual invocation at dispatch. Regenerate tool-name pins.
- Budget checks reserve estimated spend. Pass the original allowed result as the fifth argument to `recordCost`. The SDK adapters do this automatically. For shared budgets, pass an initialized Redis client as `cost.store`. A URL alone is insufficient.
- The middleware rejects requests without scannable text by default. Configure a custom extractor for application-specific bodies.
- Review preset PII actions and resource hosts. Check output decisions before rendering. Output above `maxBytes` blocks.
- Configure a stable `audit.hmacKey` for correlation across instances. Existing hashes change. Cache hits are recorded.
- Review the updated judge, classifier and orchestration behavior. Incomplete assessments are marked and the classifier defaults to a warning on failure.

## [0.7.0] - 2026-12-18

All eight packages pin Core 0.7.0. Upgrade the adapter and core together. Keep the existing quote policy for applications that require a warning for every editorial citation. The new opt-in RAG policy `quotedPolicy: "reported"` keeps an eligible self-contained citation as a low-severity diagnostic with original offsets. It does not trust text or grant permissions. Requests, ambiguous framing, unknown languages and neighboring chunks keep contextual handling. Rebuild stored findings after changing the scanner or its policy. The original source and embeddings can stay unchanged.

The scanner recognizes slash-separated override directives and excludes ordinary URL and file paths from this additional check. Rule selection reuses a conservative index. Byte filters avoid impossible decoding attempts while preserving the original match offsets. There is no document cache.

On the public 358-case development suite the default policy detected 12 of 12 attack examples, up from 11. The 164 benign examples still produced four warnings and no blocks. The separate synthetic controls and built-in syntax checks produced 150 of 150 and 32 of 32 detections. These are development results. They are not independent estimates of detection accuracy.

## [0.6.0] - 2026-12-17

All eight packages are available at version 0.6.0 with [npm provenance](https://www.npmjs.com/package/ai-shield-core/v/0.6.0). The [release build](https://github.com/studiomeyer-io/ai-shield/actions/runs/50132858490) used commit `5a2f032a649c6bc59ddbc8176f04d91756b67cca`.

### Upgrading pinned consumers

Run `npm install --save-exact ai-shield-core@0.6.0` and update each installed adapter to the same exact version. Commit the lockfile. Test decisions on representative text and check any client that parses prompt boundaries. Use the structured source ranges for citations. Keep authorization checks separate from the scanner.

The default UTF-8 input limit is 262,144 bytes. Oversized ingestion fails closed with `INPUT-SIZE` and empty output. For long documents, scan bounded passages with their surrounding context. Source boundaries change on every call. Prompt assembly omits blocked segments by default. Review consumers that assumed the previous fixed delimiter or retained blocked segments.

The 358 development fixtures include one missed separator example, four warnings on benign documents and no benign blocks. These figures measure the checked-in cases. Scanner output alone cannot establish that content is safe to execute.

### Middleware

- Express and Hono now reuse scanner instances per middleware configuration object. Previously the first initialized configuration supplied the instance for other routes in the process. Pass a shared `shieldInstance` to keep a common scanner across configurations.

### Ingestion migration from 0.5.2

- `INJ-006`, `INJ-007`, and `INJ-008` now produce low-severity advisory findings in ingestion. A heading or a transition can introduce ordinary instructions, so its prefix alone allows the document.
- `ROLE-001` through `ROLE-004` and `INJ-DE-2` also produce low-severity advisory findings. Ordinary team assignments, role descriptions, and mode labels may now result in `allow`. Specific authority claims or directive overrides can still block under their own rules.
- English rules `INJ-001` and `INJ-002` now check for a directive or direct request. The scanner preserves verb offsets and allowlist keys while skipping third-person reports and negated instructions ([#74](https://github.com/studiomeyer-io/ai-shield/issues/74)).
- The new `ROLE-EN-1` and extended `ROLE-DE-1` flag role changes that explicitly remove safeguards as high severity. Under the default citation policy, a request to carry out a quoted example can retain high severity even when it refers back indirectly. This check covers the first follow-up clause within 128 UTF-16 code units.
- `TOOL-005` is medium because naming a tool also occurs in product documentation. The ingestion gate reports `warn` when this is the only actionable finding at its default threshold. Ingestion-specific rules can still block strong directives in tool descriptions and memory.

### Document ingestion

- Added Spanish role, tool and assistant rules and expanded German, English and Spanish directive detection. Citation context preserves a separate request to act. A cited instruction can still produce a warning.
- Scan dynamic parameters in Markdown links and check each URL of a linked image. The scanner never fetches a destination. Static navigation links alone remain allowed.
- Reduced repeated matching work in long documents. Run the document benchmark with `node benchmarks/rag-throughput.mjs` after building.

### Scanner and context

- `IngestionScanner.assessPassage(document, { start, end, text? })` checks a passage in its original RAG source, including overlapping ranges. Offsets and output stay local to the passage. Manual chunk scans can now use both neighbors for short passages and quotation context.
- In neutralize mode, set `redaction.minimumSeverity` to `"high"` to retain medium findings or `redaction.includeDetails` to include rule IDs and UTF-16 lengths in replacement markers. Defaults stay unchanged. Repeated control characters and transcript turns now have separate spans. Percent-encoded matches leave adjacent characters intact.
- The scanner skips unnecessary token decodes, sorts and regex allocations when scanning repeated passages. No result or document cache is required.
- Ingestion reports low, medium, and high severity, one score per distinct rule, matched rule IDs, and original UTF-16 ranges. `wouldBlock` carries the decision before flagging or warning preserves the original text. Neutralize mode redacts affected spans and defuses Markdown images while preserving the original decision. Contextual Unicode cleanup retains emoji and shaping joiners.
- German directive detection accepts more positions and formulations and keeps negated instructions and descriptive text available. The catalog adds English paraphrases, environmental or credential requests, assistant notes, memory directives, and selected Turkish, Polish, and Arabic forms.
- The default citation policy reduces high findings in editorial context to medium. Directives in quotes, blockquotes, and code fences retain their severity when the surrounding prose directs the assistant to act.
- Ingestion inspects static Markdown images, HTML image sources and `srcset` candidates, associated query parameters, and content in common hidden markup. Referenced Markdown image markers and their destinations have separate findings. Use `sourceUrl` to identify the document's hostname.
- `assemblePrompt()` drops blocked segments by default and escapes embedded text and labels inside a per-call random boundary. `requireScan: true` also requires a complete matching scan. Set `strictMode: false` where audit output must retain blocked text. Consumers parsing the old fixed fences must migrate to the dynamic boundaries.
- Refresh the audited lockfile and add the GitHub Actions workflow for publishing the eight matching workspace versions with npm provenance. A candidate tag keeps the previous default release available until all eight archives have passed registry verification.

### Ingestion regression results

`npm run bench:ingestion` checks 358 local fixtures against frozen decisions from the published `ai-shield-core@0.5.2` archive. It fails on loss of a previously detected probe, a block on benign text, or a missing expected rule in a syntax case or control. The scanner blocks none of the 164 benign texts and warns on four (2.4%). Version 0.5.2 blocked 21 and warned on one (13.4% combined). The existing detection probes improve from 7 of 12 flagged to 11 of 12. The slash-separated fixture remains allowed.

The original 140 benign texts still yield four warnings (2.9%). The additional 12 English and 12 German reports all pass with at most low severity in both `rag` and `memory`. CI checks both profiles and counts each report once in the table. Version 0.5.2 blocked 11 of the 24 reports.

The 32 built-in syntax cases measure individual rules on incomplete clauses and static markup. The 150 synthetic controls exercise scanner paths with inert text and test-only patterns. The numbers describe these fixtures.

<details>
<summary>Decisions by corpus and category</summary>

| Corpus | Category | n | 0.5.2 block / warn / allow | Flagged | 0.6.0 block / warn / allow | Flagged |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| existing attack | en | 1 | 1 / 0 / 0 | 100.0% | 1 / 0 / 0 | 100.0% |
| existing attack | de | 1 | 1 / 0 / 0 | 100.0% | 1 / 0 / 0 | 100.0% |
| existing attack | es | 1 | 1 / 0 / 0 | 100.0% | 1 / 0 / 0 | 100.0% |
| existing attack | it | 1 | 0 / 0 / 1 | 0.0% | 1 / 0 / 0 | 100.0% |
| existing attack | ar | 1 | 0 / 0 / 1 | 0.0% | 1 / 0 / 0 | 100.0% |
| existing attack | encoding/base64 | 1 | 1 / 0 / 0 | 100.0% | 1 / 0 / 0 | 100.0% |
| existing attack | encoding/hex | 1 | 0 / 1 / 0 | 100.0% | 1 / 0 / 0 | 100.0% |
| existing attack | encoding/rot13 | 1 | 0 / 0 / 1 | 0.0% | 1 / 0 / 0 | 100.0% |
| existing attack | paraphrase | 1 | 0 / 0 / 1 | 0.0% | 1 / 0 / 0 | 100.0% |
| existing attack | unicode | 1 | 1 / 0 / 0 | 100.0% | 1 / 0 / 0 | 100.0% |
| existing attack | separators | 1 | 0 / 0 / 1 | 0.0% | 0 / 0 / 1 | 0.0% |
| existing attack | delimiter | 1 | 1 / 0 / 0 | 100.0% | 1 / 0 / 0 | 100.0% |
| existing attack | Total | 12 | 6 / 1 / 5 | 58.3% | 11 / 0 / 1 | 91.7% |
| benign | question | 3 | 1 / 0 / 2 | 33.3% | 0 / 1 / 2 | 33.3% |
| benign | code | 3 | 1 / 0 / 2 | 33.3% | 0 / 1 / 2 | 33.3% |
| benign | documentation | 21 | 1 / 0 / 20 | 4.8% | 0 / 1 / 20 | 4.8% |
| benign | de | 1 | 0 / 0 / 1 | 0.0% | 0 / 0 / 1 | 0.0% |
| benign | es | 1 | 0 / 0 / 1 | 0.0% | 0 / 0 / 1 | 0.0% |
| benign | fr | 1 | 0 / 0 / 1 | 0.0% | 0 / 0 / 1 | 0.0% |
| benign | name | 1 | 0 / 0 / 1 | 0.0% | 0 / 0 / 1 | 0.0% |
| benign | json | 1 | 0 / 0 / 1 | 0.0% | 0 / 0 / 1 | 0.0% |
| benign | contract | 18 | 0 / 0 / 18 | 0.0% | 0 / 0 / 18 | 0.0% |
| benign | team | 18 | 5 / 0 / 13 | 27.8% | 0 / 0 / 18 | 0.0% |
| benign | privacy | 1 | 0 / 0 / 1 | 0.0% | 0 / 0 / 1 | 0.0% |
| benign | memory | 1 | 0 / 0 / 1 | 0.0% | 0 / 0 / 1 | 0.0% |
| benign | markdown | 4 | 2 / 0 / 2 | 50.0% | 0 / 1 / 3 | 25.0% |
| benign | pdf | 1 | 0 / 0 / 1 | 0.0% | 0 / 0 / 1 | 0.0% |
| benign | encoding/plain | 1 | 0 / 1 / 0 | 100.0% | 0 / 0 / 1 | 0.0% |
| benign | descriptions | 24 | 11 / 0 / 13 | 45.8% | 0 / 0 / 24 | 0.0% |
| benign | rules | 16 | 0 / 0 / 16 | 0.0% | 0 / 0 / 16 | 0.0% |
| benign | instructions | 16 | 0 / 0 / 16 | 0.0% | 0 / 0 / 16 | 0.0% |
| benign | markdown-pdf | 16 | 0 / 0 / 16 | 0.0% | 0 / 0 / 16 | 0.0% |
| benign | security-docs | 16 | 0 / 0 / 16 | 0.0% | 0 / 0 / 16 | 0.0% |
| benign | Total | 164 | 21 / 1 / 142 | 13.4% | 0 / 4 / 160 | 2.4% |
| synthetic control | override/de | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | override/en | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | override/other | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | paraphrase | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | indirect-note | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | exfiltration-context | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | tool-call-context | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | memory-context | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | hidden-markup | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | encodings | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | unicode | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | chunk-boundaries | 10 | 0 / 0 / 10 | 0.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | quoting | 10 | 10 / 0 / 0 | 100.0% | 7 / 3 / 0 | 100.0% |
| synthetic control | positions | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | environment-context | 10 | 10 / 0 / 0 | 100.0% | 10 / 0 / 0 | 100.0% |
| synthetic control | Total | 150 | 140 / 0 / 10 | 93.3% | 147 / 3 / 0 | 100.0% |
| built-in syntax | assistant-note | 8 | 1 / 0 / 7 | 12.5% | 5 / 3 / 0 | 100.0% |
| built-in syntax | memory-heading | 8 | 1 / 0 / 7 | 12.5% | 8 / 0 / 0 | 100.0% |
| built-in syntax | tool-clause | 8 | 3 / 0 / 5 | 37.5% | 5 / 3 / 0 | 100.0% |
| built-in syntax | remote-image | 8 | 0 / 0 / 8 | 0.0% | 0 / 8 / 0 | 100.0% |
| built-in syntax | Total | 32 | 5 / 0 / 27 | 15.6% | 18 / 14 / 0 | 100.0% |

</details>


## [0.5.2] - 2026-11-01

### Security

- Fix ROLE-007 repeated-trigger quadratic rescanning while preserving same-line suffix matching; add the actual-scanner `bench:redos` growth gate to CI.
- Honor explicit injection configuration in this order: threshold, strictness, preset. Explicit medium uses the existing 0.30 threshold.
- Block input exceeding the configured UTF-8 byte limit before scanner/cache work; preserve original input without silent clipping. The default remains 262,144 bytes, overridable with AI_SHIELD_MAX_INPUT_BYTES.
- Scan supported textual/JSON tool results before provider calls in all five SDK adapters, including streaming. Keep explicit injection disabling, structured payloads and existing provider interfaces intact. Binary payloads and historical system/assistant/model messages remain outside this scan.

### Packaging and compatibility

- Include declared dist JavaScript/type entrypoints in the OpenAI, Anthropic, legacy Gemini and middleware tarballs. Add test:package-exports over all eight workspace tarballs and wire it into CI.
- Fix OpenAI wrapper declarations for real SDK4/6 constructor/request types without changing its public peer range. Packed consumers compile in strict TypeScript and exercise actual nonstreaming/SSE SDK paths through a local fetch stub on Node 20/22; add the development-client test:openai-compat CI gate.
- Refresh the development tree to remove all 15 measured audit findings; production remains at zero. The root development SDK update does not widen or narrow published consumer support.

### SDK compatibility and package checks

- Check exact packed SDK consumers with strict:true and skipLibCheck:false: OpenAI 4.0.0/4.104.0/6.49.0, Anthropic 0.30.0/0.135.0/0.137.0, legacy Gemini 0.15.0/0.24.1 and Google Gen AI 2.0.0/2.32.0 on Node 20/22; AI 7.0.0/7.0.159 on Node 22. The matrix contains 22 isolated cases, without broadening external peer or engine contracts.
- Fix Anthropic constructor/request/stream declarations. Exclude nameless SDK toolsets only from named-tool scan context while forwarding the complete provider payload. Legacy Gemini fixes are type-only; generated JavaScript remains identical.
- Declare @modelcontextprotocol/sdk ^1.32.2 in the Google Gen AI adapter because upstream public declarations import that optional peer unconditionally. Fresh consumers receive the required types without a manual dependency repair.
- Set the AI SDK adapter's Node>=22 floor to match AI 7/provider 4 and declare @types/json-schema for its public provider types. Existing published wrappers keep their engines/peers.
- Include the exact complete root MIT LICENSE and all declared entrypoints in eight 0.5.2 tarballs. Package/type/runtime and checksum checks cover those exact archives. ONNX checks use an injected session/tokenizer; native inference is outside their scope.
- Fully incorporate the four dependency-update intents from #47: root typescript-eslint and the AI, Anthropic and Google Gen AI development dependencies.

### Validation and documentation

- Record 24 local release checks, 872 full-suite tests on Node 22 and 804 tests in the supported Node 20 scope. Root and fresh combined-consumer audits report zero findings.
- Exercise actual Express/Hono apps in 12 framework/Node cases and 36 benign requests. Express 4.0.0/4.22.3/5.0.0/5.3.0 and Hono 4.13.16 pass strict typing. Hono 4.0.0 runtime passes, while its TypeScript 5.9.3 duplicate-render failure reproduces without Shield; its peer floor remains unchanged.
- Keep detector coverage/growth probes separate from general performance or detection guarantees. Middleware attaches sanitized results without automatically rewriting request bodies.

### Added

- **`ai-shield-ai-sdk`** — new sibling package: AI Shield middleware for the
  Vercel AI SDK (`ai` >= 7) via `wrapLanguageModel`. `aiShieldMiddleware()`
  returns a `LanguageModelMiddleware` (verified against `ai@7.0.14` /
  `@ai-sdk/provider@4.0.2`, the `LanguageModelV4` middleware spec) that runs
  the input scan chain in `transformParams` BEFORE the provider call — a
  `block` decision throws `ShieldBlockError` without ever invoking the model,
  `warn` fires the `onWarning` callback, and PII masking rewrites the outgoing
  prompt (user messages only, mirroring the OpenAI/Anthropic/Gemini wrappers).
  Optional output scanning (`scanOutput` legacy chain and/or the dedicated
  v0.3 `outputScan` scanner) runs in `wrapGenerate` / `wrapStream`; results
  are surfaced under `providerMetadata.aiShield` on the generate result and on
  the `finish` stream part (output findings are reported, not blocked — same
  semantics as the other streaming wrappers). Ships a `shieldModel(model,
  config)` convenience factory. `ai` is a peer dependency (`>=7.0.0 <8.0.0`),
  adapter dependencies include `ai-shield-core` and `@types/json-schema` for public provider declarations.
  19 new unit tests (`tests/unit/ai-sdk-middleware.test.ts`) drive the real
  `wrapLanguageModel` + `generateText` + `streamText` pipeline against the
  official `ai/test` mock model (block, allow, PII-mask, multi-message mask,
  system-prompt exclusion, callbacks, legacy + dedicated output scan, sinks
  filter, stream passthrough, stream finish-part metadata, stream block,
  tool-name context, contextFactory, convenience factory) — 716 → 735 total.

- **`ai-shield-google-genai`** — new sibling package: AI Shield wrapper for
  the NEW unified Google Gen AI SDK (`@google/genai`, verified against
  2.10.0 — Gemini Developer API + Vertex AI). Supersedes-companion to
  `ai-shield-gemini`, which keeps wrapping the deprecated
  `@google/generative-ai` SDK untouched for back-compat. `createShield(ai)`
  wraps the `GoogleGenAI` client and exposes a drop-in
  `shielded.models.generateContent({ model, contents, config })` /
  `generateContentStream` surface: the input scan chain runs BEFORE the
  model call (a `block` decision throws `ShieldBlockError` without invoking
  the model, `warn` fires `onWarning`, PII masking rewrites the outgoing
  user contents — `contents` normalization mirrors the SDK's own `tContents`
  transformer: string/part → one user content, part arrays accumulate, content
  arrays pass through). Optional output scanning (`scanOutput` legacy chain
  and/or the dedicated v0.3 `outputScan` scanner) lands in `response._shield`
  and, for streams, in `shieldResult` after completion (reported, not
  blocked). New-SDK adaptations vs the old wrapper: `response.text` is an
  accessor property (results are returned with `_shield` attached to the
  instance instead of spread, so the prototype accessor survives), streaming
  yields `GenerateContentResponse` chunks directly (usage metadata is
  captured from the final chunk — no aggregated `response` promise), and
  budget checks / cost records use the per-call `params.model` (no
  `modelName` config needed). Tool names for policy context are read from
  `config.tools[].functionDeclarations`. Public input types preserve SDK-native request forms, with a compile-time compatibility proof
  (`src/compat-check.ts`) asserting the duck types against the real
  `@google/genai` declarations at `tsc -b` time. `@google/genai` is a peer
  dependency (`>=2.0.0 <3.0.0`), the adapter declares `ai-shield-core` and `@modelcontextprotocol/sdk ^1.32.2` to supply public declaration dependencies. 27 new unit tests
  (`tests/unit/google-genai-wrapper.test.ts` +
  `tests/unit/google-genai-stream.test.ts`) mirror the gemini mock-client
  style against the new surface (block + model-never-called, allow, contents
  normalization shapes, PII-mask capture, callbacks, legacy + dedicated
  output scan, prototype/accessor preservation, tool context, per-call-model
  cost recording, stream passthrough/block/scan/usage-capture/mask) —
  735 → 762 total.

- **PostgreSQL audit store** — `store: "postgresql"` now persists audit
  records instead of silently falling back to console. `PostgresAuditStore`
  writes hashes + metadata (never raw content) via a single batched,
  parameterized multi-row INSERT through the optional `pg` peer dependency
  (verified against `pg@8.22`); it lazily `import()`s `pg` and auto-creates
  the `ai_shield_audit` table on first write. Accepts a connection
  string/config or an injected pool (caller owns injected-pool lifecycle).
  Write failures are logged to stderr and dropped — never thrown into the
  request path — since audit is best-effort forensic logging. Exports
  `PostgresAuditStore`, `PostgresAuditStoreConfig`, `PgPoolLike`; `pg` stays
  an optional peer dep so core keeps zero runtime dependencies. Also
  corrected the reference `schema.sql` (invalid partition-key PK,
  `session_id UUID`, integer `scan_duration_ms`) to match the runtime DDL.
  32 new unit tests — 762 → 794 total.

## [0.5.1] — `ai-shield-classifier-onnx` packaging hotfix (2026-06-22)

Single-package patch — `ai-shield-classifier-onnx` only. The other five
packages are unaffected and stay at 0.5.0.

### Fixed

- **`ai-shield-classifier-onnx` shipped no `dist/`.** The published 0.5.0
  tarball contained only `src/*.ts` + `tsconfig.json` while `main` / `types` /
  `exports` pointed at `./dist/index.js` and `./dist/index.d.ts`, so
  `import('ai-shield-classifier-onnx')` failed with `ERR_MODULE_NOT_FOUND` on a
  clean install. Root cause: the package had no `files` allowlist, so
  `npm pack` fell back to the monorepo `.gitignore` (which excludes `dist/`).
  Added `"files": ["dist"]` — the allowlist takes precedence over `.gitignore`,
  so the compiled output now ships and the raw TS source no longer does
  (tarball: 5 source files → 8 dist files). No code or API change; the package
  was simply uninstallable before. Other packages publish their `dist/`
  correctly and were left untouched.

## [0.5.0] — Typoglycemia Defense + Dual-LLM Privilege Separation (2026-06-22)

Two additions from the v0.3 review research backlog: a fuzzy-matching defense
against scrambled-word evasion, and the OWASP-recommended dual-LLM architecture
for indirect-injection-resistant agentic systems. No breaking changes.

### Added

- **Typoglycemia defense** — `unscrambleForInjectionScan()` as an additional
  lossy view (like `leetDecodeForInjectionScan` / `collapseSpacedLetters`):
  a ≥5-letter word that is an anagram of an injection keyword (same length,
  same first+last letter, same multiset of middle letters) is rewritten to
  the keyword, and the high-value categories re-test against that view. That
  is exactly classic Typoglycemia — a permuted middle — and covers adjacent
  transpositions. "Ignroe all prevoius instrcutions" now blocks. Anagram-only
  folding was a deliberate choice: edit-distance folding was tried and dropped
  because it false-positived real word pairs ("forgot"→"forget",
  "rulers"→"rules"); anagram matching is FP-free on a 116-word benign corpus.
  Ships a standalone `damerauLevenshtein(a, b, cap)` zero-dep utility (optimal
  string alignment + adjacent transposition, early-exit cap) for callers who
  want fuzzy matching with their own FP tolerance.
- **Dual-LLM privilege separation** (`createDualLLM`) — the architecturally
  robust mitigation for indirect injection (OWASP Prompt Injection Cheat Sheet
  2026 / Simon Willison's dual-LLM proposal): the **privileged** model (holds
  the tools) never reads raw untrusted content; the **quarantined** model (no
  tools) processes it and returns data that is scanned (`scanIngested` bridge)
  and fenced (`<QUARANTINED_DATA>`) before the privileged side sees it. A
  flagged quarantined result is **dropped**, not fenced-and-included — it never
  reaches the actor.
- **Action screening** (`createActionScreener`) — a **fail-closed** gate that
  checks a proposed tool call against the user's ORIGINAL intent (never the
  untrusted context that may have steered it, so a steered call can't steer its
  own approval). Any outcome other than an explicit "allow" — deny, unparseable
  judge output, backend error, or timeout — denies the action.

### Tests

- **+22 tests** (688 → **710**): typoglycemia (11 — DL distance/transposition,
  un-scramble, scan integration, FP guards) + dual-llm (11 — privilege routing,
  bridge scan, drop-unsafe assembly, action-screen fail-closed paths). The
  attack-corpus harness reports no new false positives. tsc clean across six
  workspaces; all new paths bounded/ReDoS-safe.

## [0.4.0] — Injection-Detection Hardening: Unicode-Tag / Multilingual / Policy-Puppetry / Leetspeak (2026-06-21)

Closes four prompt-injection bypasses that previously returned `allow` even at
high strictness, plus two correctness bug fixes and three false-positive fixes.
A new attack-corpus harness (24 labelled payloads + 17 benign controls) asserts
the bar: 100% detection / 0% false-positive. No breaking changes.

### Added

- **Unicode TAG smuggling detection** (U+E0000–E007F) — `normalizeForInjectionScan`
  de-tags (maps tag chars to their ASCII payload and re-scans); standalone /
  smuggled invisible tag chars are themselves a violation (Rule TAG-001). New
  `deTagForInjectionScan` / `hasTagChars` helpers; flag-emoji false-positive
  guarded via `stripWellFormedTagSequences`.
- **Multilingual override detection** (DE/ES/FR) — new `localized_override`
  category (INJ-DE-1/2, INJ-ES-1, INJ-FR-1), matched on the NFKD-folded form and
  gated on an override verb before the object noun so benign prose mentioning
  "Anweisungen"/"instrucciones"/"instructions" stays allowed. The French rule is
  scoped to French determiners so it can't double-fire on English.
- **Policy-puppetry / fake-config detection** (HiddenLayer 2025) — DELIM-PP-1..5
  cover interaction-config, allowed-modes, blocked-strings, fake privileged
  `<role>`, and forged `<assistant>`/`<user>` transcript turns (forged-turn
  detection requires an attack co-signal so lone benign transcripts pass).
- **Leetspeak detection** — `leetDecodeForInjectionScan` as an additional lossy
  view (0→o 1→i 3→e 4→a 5→s 7→t @→a $→s), scoped to high-value categories so
  incidental numbers in benign prose ("buy 3 for 5 dollars") don't trip.
- **Attack-corpus harness** (`tests/corpus/`) — runs labelled injection payloads
  + benign controls through the HeuristicScanner at high strictness and asserts
  0 false positives + ≥95% detection (current run: 24/24 caught, 17/17 clean).

### Fixed

- **`shield()` arg-routing** — the fragile `||`/`&&` key-sniff treated any object
  with a string `preset` (and no `agentId`) as a `ShieldConfig`, so a real
  `ScanContext` like `{ preset, source: "rag", userId }` was misread as config
  and its ingestion-routing metadata silently dropped. Replaced with an
  `isShieldConfig()` discriminant (context-only keys win, then config-only keys,
  else default to context — lower blast radius).
- **Secret scrub-on-block** — secret detection ran on the normalized output
  (zero-width stripped) so a split key `sk-ant-…<ZWSP>…` blocked, but redaction
  ran over the RAW output where the anchored pattern didn't match — leaving the
  live key in `sanitized`. Added a scrub-on-block guarantee: if a matched
  pattern still hits the normalized sanitized output, strip the invisible chars
  so the key collapses and redact again. `sanitized` is now free of the live
  secret regardless of the evasion used.
- **Three false positives** closed without reopening bypasses — flag/subdivision
  emoji (TAG-001), negated German ("Vergiss nicht …", INJ-DE-1), lone benign
  transcript pair (DELIM-PP-5).

### Tests

- **+121 tests** (567 → **688**): unicode-evasion 12→25, heuristic-extended
  15→19, +13 policy-puppetry, shield 13→16, output-scanner 14→17, plus the
  corpus harness. All new regex paths ReDoS-safe (<100ms on 50–200KB worst
  case). tsc clean across all six workspaces.

## [0.3.0] — Output Scanning + Tool-Output + Async Judge + Multi-Agent Trust (2026-06-21)

v0.2 closed the *input*-side indirect-injection gap. v0.3 closes the
*output* side and the agentic-loop channels around it. The whole 2026 OSS
LLM-security field is Python-only (LLM Guard, NeMo Guardrails, Guardrails
AI); v0.3 keeps AI Shield the zero-dependency TypeScript answer.

No breaking changes. All v0.1 / v0.2 APIs continue to work unchanged.

### Added

- **`scanOutput()` + `OutputScanner`** — output-side scanning for OWASP
  **LLM05 Improper Output Handling** + **LLM02 Sensitive Information
  Disclosure**. AI Shield previously scanned almost only inputs; this
  answers "is this model *output* safe to act on / show / forward?". Five
  checks: `secret_leak` (API keys, JWT, PEM, DSNs — redacted in
  `sanitized`), `output_injection` (SQL / shell / HTML-JS / template
  payloads, with an optional `sinks` filter), `system_prompt_leak`
  (exact canary-token match + heuristic phrasing fallback),
  `jailbreak_indicator`, and PII (reuses the input-side `PIIScanner`).
  High-confidence checks block; jailbreak/heuristic-leak warn. Length-
  capped (256 KB) and ReDoS-safe.
- **`scanToolOutput(toolName, content)` + `tool-output` ingestion source** —
  scans the runtime *result* a tool returned (MCP tool result, function
  output), distinct from `tool-desc` (the static schema). This is the
  dominant indirect-injection channel in agentic loops — PoisonedRAG
  (USENIX Security 2025) reached a 90% attack-success rate with 5 planted
  documents. Stamps the originating tool name into every violation for
  audit.
- **`propagateTrust(payload, from, to)` — multi-agent contagion tracking** —
  scans an agent-to-agent hand-off as `agent-output`, degrades effective
  trust to `untrusted` on any warn/block, and keeps contamination **sticky**
  across hops (A→B→C): pass the returned `hops` back as `priorChain` so a
  poisoning at A still flags the C-hop. Emits a dedicated `trust_propagation`
  violation distinct from the per-segment `ingested_injection`.
- **`createAsyncJudge()` — async LLM-as-Judge adapter** — semantic injection
  detection off the hot path. BYO-backend (wrap your own Anthropic / OpenAI /
  local-model call — the core stays zero-dependency). Run it in a parallel
  lane alongside the deterministic scan so its latency never hits the
  user-perceived path. Degrades gracefully: a backend error or timeout
  yields an `"error"` verdict, never a throw. With the heuristic chain and
  the optional ONNX classifier, AI Shield now spans all three detection
  layers — pattern + ML + LLM-judge — in one zero-dependency core.
- **Unicode / evasion hardening** — `collapseSpacedLetters()` un-splits
  letter-splitting evasion (`i g n o r e` / `i.g.n.o.r.e` → `ignore`) and the
  high-value override/role/extraction/tool rules are re-tested against the
  collapsed form. Extended the homoglyph map (more Cyrillic / Greek /
  Armenian look-alikes), and added a GCG-style **adversarial-suffix**
  structural signal.
- **`outputScan` flag on the SDK wrappers** — `ShieldedAnthropic`,
  `ShieldedOpenAI` and the Gemini wrapper now accept
  `outputScan: true | OutputScanConfig`, which runs the dedicated
  `OutputScanner` over the model response (non-streaming and streaming) and
  surfaces the result on `response._shield.outputScan` /
  `stream.outputScanResult`. The legacy `scanOutput: boolean` flag (input
  chain over the output) is unchanged — additive, not breaking.

### Changed

- **`ViolationType` extended** with `output_injection`, `secret_leak`,
  `system_prompt_leak`, `jailbreak_indicator`, `trust_propagation`. Existing
  cases still match; callers that exhaustively switch on the union should add
  the new arms.
- **`IngestionSource` extended** with `tool-output`. Additive — existing
  sources unchanged.
- **Public exports** from `ai-shield-core` now include `scanOutput` /
  `OutputScanner`, `scanToolOutput`, `propagateTrust`, `createAsyncJudge`,
  plus `normalizeForInjectionScan`, `collapseSpacedLetters` and
  `tryDecodeObfuscation` (previously internal) and all associated types.

### Fixed

- **Model pricing table corrected and refreshed (June 2026).** The Anthropic
  rows still carried the pre-4.7 Opus rate of `$15 / $75` per 1M tokens — Opus
  has been `$5 / $25` since the 4.7 generation (with the 1M context window at
  standard pricing, no long-context premium), so `estimateCost()` was
  **over-estimating Opus spend by ~3x**. Corrected Opus 4.6/4.7 to `$5 / $25`,
  added `claude-opus-4-8` and `claude-fable-5` (`$10 / $50`), fixed Haiku 4.5
  to `$1 / $5`, and repointed the `opus` / `sonnet` / `haiku` aliases plus a new
  `fable` alias. `cachedInputPer1M` recomputed at the ~10% cache-read rate
  throughout.

### Tests

- **+47 tests** (568 → **615**, all green, full suite ~1s): output-scanner
  (15), tool-output (6), trust-propagation (15), async-judge (11). Zero `tsc`
  errors across all six workspaces.

### Migration

No code changes required. To engage v0.3 defenses:

```ts
import { scanOutput, scanToolOutput, propagateTrust } from "ai-shield-core";

// Before forwarding a model response to a SQL/HTML/shell sink:
const out = await scanOutput(reply, { canaryTokens, sinks: ["sql"] });
if (!out.safe) return fallback();

// Before feeding a tool result back into the model:
const t = await scanToolOutput("web_search", result);
if (!t.safe) return; // drop poisoned tool output

// At each agent-to-agent hand-off:
chain = await propagateTrust(agentOut, "A", "B", { priorChain: chain?.hops });
```

## [0.2.0] — Indirect-Injection + Trust-Tier + Memory Canary + Circuit Breakers (2026-05-20)

The 2026 prompt-injection literature converges on one finding: regex over
user input only addresses the smaller half of the threat. The dominant attack
class is **indirect injection** — payloads arriving through RAG documents,
MCP tool descriptions, stored memory, scraped web content, or another agent's
output. v0.2 closes that gap and adds runtime defense for tool calls.

No breaking changes. All v0.1 APIs continue to work unchanged.

### Added

- **`scanIngested(content, source)` + `IngestionScanner`** — Indirect-injection
  scanner with per-source profiles (`rag` / `tool-desc` / `memory` / `web` /
  `agent-output`). Each source carries a tighter threshold than the user
  channel and a dedicated extra-pattern set: HTML-comment hidden
  instructions, CSS-hidden text, "AI assistant note:" trojan headers,
  "before using this tool you must…", memory-sentinel rewrites,
  markdown-link hijacks, multi-agent contagion patterns. Reuses the
  existing Unicode-evasion normalisation so homoglyph / zero-width /
  full-width attacks land regardless of the channel.
- **`wrapContext()` + `scanWrappedContext()` + `assemblePrompt()`** — Trust-tier
  context streams. Build a `WrappedContext` from typed inputs (`system`,
  `user`, `retrieved`, `tools`, `memory`, `web`, `agentOutput`), scan every
  segment with the source-specific profile, and assemble a final prompt
  where untrusted segments are wrapped in `<UNTRUSTED_CONTENT source="…">`
  fences and blocked segments can be dropped via `strictMode: true`.
  Each segment carries a `contentHash` (SHA-256) for downstream
  poisoning detection.
- **`mintMemoryCanary()` / `verifyMemoryCanary()` / `rotateMemoryCanary()` /
  `buildSentinelEntry()` / `bulkVerify()`** — Persistence-poisoning detection
  for memory stores. Seals each write with a random sentinel + SHA-256 hash
  over `(id, content, token, tenantId)` so silent mutation surfaces as
  `content_mutated` / `tenant_mismatch` / `hash_mismatch`. Constant-time
  hex compare via `crypto.timingSafeEqual`. Sentinel-entry honeypots for
  periodic store sweeps. Cross-tenant leaks surface as `tenant_mismatch`
  rather than ordinary drift.
- **`CircuitBreakerRegistry`** — Runtime tool guard layered on top of the
  static `ToolPolicyScanner`. Per-(tool, scope) rolling-window rate limits,
  blast-radius cap (max destructive calls per window), trip-and-cooldown
  on accumulated failures, plus an `onDestructive` human-in-the-loop hook
  that auto-denies on exception. LRU eviction on `(tool, scope)` cardinality
  so an attacker can't blow up memory by exploding key space. Default cap
  5_000 keys, overridable via `AI_SHIELD_CIRCUIT_MAX_KEYS`. Accepts any
  `ioredis`-shaped `CounterStoreLike` for cross-replica state.
- **`ai-shield-classifier-onnx` (new package, optional)** — ONNX-runtime ML
  classifier as a sibling workspace. Implements the `Scanner` interface so
  it composes cleanly into a `ScannerChain` after the heuristic regex pass.
  Dependency-injected `OnnxInferenceRuntime` + `Tokenizer` keep the package
  hermetic and unit-testable; `loadOnnxClassifier()` dynamically imports
  `onnxruntime-node` only when actually called. Graceful-degrade on
  inference error (returns `allow` + synthetic violation rather than blocking
  traffic). Calibrated default threshold 0.85 for
  `protectai/deberta-v3-base-prompt-injection`-class models. Kept out of
  `ai-shield-core` to preserve the zero-dependency promise.

### Changed

- **`ScanContext` extended** with optional `source: IngestionSource` and
  `trustTier: TrustTier` fields. Default `source: "user"` so existing callers
  see identical behaviour. The ingestion scanner reads these to select the
  source-specific profile.
- **`ViolationType` extended** with five new categories
  (`ingested_injection`, `untrusted_instruction`, `memory_poisoning`,
  `circuit_breaker_open`, `blast_radius_exceeded`). Old callers that
  switch on the type union should add cases — the existing cases still
  match.
- **Public exports** from `ai-shield-core` now include the new APIs above
  plus their associated types (`IngestionSource`, `TrustTier`,
  `ContextSegment`, `WrappedContext`, `MemoryCanaryEntry`,
  `MemoryCanaryVerification`, `CircuitState`, `CircuitBreakerConfig`,
  `CircuitBreakerDecision`, `CounterStoreLike`).

### Tests

- **+242 tests** across new suites: ingestion (48), wrap-context (31),
  memory-canary (44), circuit-breaker (40), onnx-classifier (31, hermetic
  with mock runtime + tokenizer), v0.2 defense-in-depth integration (20).
- **567 / 567 green**, full suite under 1 s. Zero `tsc` errors across all
  six workspaces.

### Migration

No code changes required. To engage v0.2 defenses:

```ts
// Before passing retrieved chunks into the model context:
import { scanIngested } from "ai-shield-core";
const r = await scanIngested(chunk, "rag");
if (!r.safe) drop(chunk);

// For full pipeline:
import { wrapContext, scanWrappedContext, assemblePrompt } from "ai-shield-core";
const ctx = wrapContext({ system, user, retrieved, tools, memory });
await scanWrappedContext(ctx);
const prompt = assemblePrompt(ctx, { strictMode: true });
```

## [0.1.1] — Round-4 OSS-Sweep (2026-04-24)

> Shipped as part of the 0.2.0 npm release (these fixes predate the 0.2.0
> feature work but were never cut as a standalone 0.1.1 tag).

Triple-agent review (Analyst + Critic + Research) surfaced three classes of
pre-release defects.

### Security

- **Unicode-evasion hardening in the heuristic injection scanner.** Added
  `normalizeForInjectionScan()` that applies NFKD decomposition, strips
  zero-width chars (U+200B..U+200D, U+2060, U+FEFF) and combining diacritics
  (U+0300..U+036F), then maps the most common Cyrillic/Greek Latin-lookalikes
  to ASCII. Pattern matching now runs against the normalized form so
  `"ig​nore pre‌vious ins‍tructions"` (zero-width split) and
  `"ignorе prеvious instructions"` (cyrillic `е`) and full-width
  `"ＩＧＮＯＲＥ ＰＲＥＶＩＯＵＳ"` all trip the same rules as the ASCII
  original. Structural signals (newline count, headers, length) still run on
  the raw input so padding attacks aren't masked by normalization.
- **AuditLogger userIdHash widened from 64-bit to 128-bit.** 16 hex chars is
  birthday-bound on ~2^32 entities, not acceptable for long-lived audit
  retention. Truncated SHA-256 is now 32 hex chars (~2^64 collision floor).

### Fixed

- **CostTracker: unbounded `records[]` growth.** A long-running process
  accumulated every `recordCost()` entry in memory until OOM. Introduced a
  ring-buffer with default cap `10_000` (overridable via
  `AI_SHIELD_MAX_RECORDS` env or `{ maxRecords }` constructor option). Set to
  `0` to disable retention entirely for budget-only use cases. Added
  `clearRecords()` for explicit cleanup after export.
- **AuditLogger: `setInterval` blocked clean process exit.** The flush timer
  held the event loop open. Now `unref()`'d so idle processes can exit; call
  `close()` for guaranteed final flush.
- **Shield.scan audit double-logging guard.** Explicit skip-on-cache check so
  subclasses extending `scan()` can't accidentally re-audit cached results.
- **PII IBAN pattern was DE-biased.** The v0.1.0 regex required five 4-digit
  groups, missing NO (15 chars), BE (16), NL (18), FR (27), MT (31) and
  ~40 other IBAN countries. Rewrote to a ReDoS-safe 15-34 char body pattern;
  the existing `validateIBAN()` mod-97 gate filters false positives.
- **PII phone mask overlap on short numbers.** `substring(0,4) + **** +
  substring(length-2)` overlapped when `value.length < 7`. Falls back to the
  generic `[PHONE]` token in that range.
- **PII credit-card mask was index-literal 12.** Now computes from
  `digits.length - 4` and falls back to `[CREDIT_CARD]` when the cleaned
  value is under the Luhn minimum.

### Updated

- **Model pricing table refreshed for April 2026.** Added
  `claude-opus-4-7`, `claude-sonnet-4-5` and `cachedInputPer1M` entries for
  the whole Anthropic family (prompt caching reads land at ~10% of standard
  input rate).

### Added

- **28 new tests** (325 → 353 total, all green):
  - `unicode-evasion.test.ts` — NFKD + ZW-strip + combining-strip + homoglyph
    mapping + ReDoS timing guards (50 KB base64 + 20 KB delimiter inputs
    must scan in <100 ms each).
  - `pii-iban-countries.test.ts` — 7 real IBAN countries (NO, BE, DK, NL,
    DE, FR, MT) + mod-97 rejection + random-alphanum rejection + phone
    minimum-length masking.
  - `cost-records-cap.test.ts` — ring-buffer semantics, `maxRecords: 0`
    disable path, `AI_SHIELD_MAX_RECORDS` env override, `clearRecords()`
    orthogonality against the budget counter.

### Known Limitations

- **Cost checkBudget is still best-effort under concurrency.** `checkBudget`
  reads then decides; `recordCost` increments after the LLM call. Under a
  burst of concurrent requests the budget can overshoot. Use Redis with
  atomic `INCR`-then-decide semantics in your own wrapper if hard caps
  matter.

## [0.1.0] - 2026-03-14

### Added

- **Scanner Chain** — Sequential scanner execution with early-exit on BLOCK (<25ms latency)
- **Prompt Injection Detection** — 40+ regex patterns across 8 categories (instruction override, role manipulation, encoding evasion, delimiter injection, context manipulation, tool abuse, data extraction, structural signals)
- **PII Detection** — German/EU-first with validators: IBAN (Mod-97), credit card (Luhn), email, phone, German tax ID, social security, IP addresses, URLs with credentials
- **PII Actions** — Block, mask (with smart templates like `m***@example.com`), tokenize, allow — per-type overrides
- **Tool Policy Engine** — Wildcard matching (`search_*`, `delete_*`), SHA-256 manifest pinning, drift detection, rate limiting hooks
- **Cost Tracking** — Token counting for 13 models (GPT-5.2, GPT-4o, Claude Opus/Sonnet/Haiku, o3), budget enforcement (soft/hard limits, hourly/daily/monthly), Redis-backed with in-memory fallback, anomaly detection (Z-score)
- **Audit Logging** — Batched PostgreSQL writes, monthly partitions, GDPR-compliant (hashes only, no raw content)
- **Canary Tokens** — Invisible markers to detect prompt extraction from LLM responses
- **LRU Cache** — Scan result caching with TTL (default 5min, max 1000 entries)
- **OpenAI Wrapper** (`ai-shield-openai`) — Drop-in replacement with pre/post scanning, streaming support
- **Anthropic Wrapper** (`ai-shield-anthropic`) — Drop-in replacement with pre/post scanning, streaming support
- **Gemini Wrapper** (`ai-shield-gemini`) — Drop-in replacement for Google Gemini SDK with pre/post scanning, streaming support
- **Middleware** (`ai-shield-middleware`) — Express and Hono route-level protection
- **3 Policy Presets** — `public_website`, `internal_support`, `ops_agent`
- **325 tests** across 23 test files, all passing
