# Quality contract and design decisions

User authorization: finish the approved v1 project in this session, including testing. The earlier lesson-by-lesson pauses no longer apply; explanations remain available in lessons.

## Selected workflows

The user-supplied skill guide was read before selecting workflows. Apply incremental-implementation and test-driven-development for independent verified slices; security-and-hardening for hostile inputs, exported evidence and filesystem operations; frontend-ui-engineering for the offline report; code-review-and-quality and requesting-code-review for final review; ci-cd-and-automation for the reproducible test workflow. Browser testing uses Playwright and installed Chrome because Chrome DevTools MCP is unavailable.

## Contract

- Only the documented two-selector profiles; reject unsupported logic rather than silently skip it. The user-authorized v2 extension is specified in RULE_V2.md; legacy semantics and labels remain intact.
- Preserve FALSE versus UNKNOWN, source applicability, raw input and independent ground-truth provenance.
- Score only evaluated, labeled events; unknown ground truth never means negative.
- Every metric has a formula, numerator and denominator; division by zero is undefined (`null` / N/A).
- HTML and JSON share one report object. No recomputation of scores in HTML or JavaScript.
- Single HTML file, works offline; keyboard-accessible controls, filters and expandable evidence; no external requests.
- Escape all log content and metadata as text. No log data in executable JavaScript.
- Input hashes identify the same byte snapshots used for parsing, not files reread later.
- Existing exports require explicit --overwrite. Never replace an input file, and prepare both exports before publishing either. Ordinary write failures trigger rollback; two files are not a crash-atomic filesystem transaction.
- Preserve the learner's practice files and edited CLI description. Do not publish a repository or send raw rule/log/label contents to another service. Advisory audits send package names/versions only.
- Lab resource limits: 10 MiB per input file, 5,000 events, 64 nesting levels. Reject excess input with a clear error.

## Report design

This is an analyst's inspection report, not a marketing page. No existing visual design system or reference screen was supplied. Use a light paper background, dark ink, restrained teal for navigation and positive states, amber/red for warnings plus explicit status text. The top shows scope and sample limitations, followed by coverage and confusion matrix, then a compact searchable evidence table. Details disclose source checks, condition traces, raw event, ground truth and suggested next steps. Mobile stacks summary sections and keeps evidence readable without horizontal page overflow. Empty/unlabeled/undefined states must explain why numbers are unavailable. Verify at 320, 768, 1024 and 1440 CSS pixels.

## Local threat model

Trust boundaries are rule YAML, event JSONL, label JSON and output paths. Assets are original input files, existing reports and the integrity of reported results. Main abuse cases: duplicate/ambiguous keys change meaning; non-finite values create invalid JSON; HTML/JS-looking log content executes in a browser; output path collisions destroy evidence; labels or unsupported syntax create misleading scores. The tool reads local files and emits local artifacts; it has no hosted login, database, sessions or upload service.
