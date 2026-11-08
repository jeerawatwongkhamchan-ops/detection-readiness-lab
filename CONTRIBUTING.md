# Contributing

The directory containing README.md and pyproject.toml must be the GitHub repository root so `.github/workflows/tests.yml` is discovered. Do not publish a parent workspace containing unrelated projects. This preparation does not create a remote, push commits or claim hosted CI has run.

Start with `python -m tools.run_demo`. The included authorized-activity stress set is `python -m tools.benign_benchmark`; do not tune rules merely to hide these intentional false alerts. Public benchmarking is optional: `python -m tools.run_benchmark --fetch`. Historical recovery audits require their original frozen baseline and are not first-user commands. See docs/DEMO_AND_BENCHMARK.md.

Start from a checkout, install the project in a Python virtual environment, then run the synthetic multi-rule demo in README.md. No external dataset is needed for the demo or the Python test suite.

For a new rule using an existing profile, create a distinct ID, document the target behavior and required fields, and add independently defined positive, benign/authorized, near-miss and incomplete-evidence fixtures. Keep expected labels tied to scenario evidence, not to the implementation's output. Do not silently reinterpret the original lesson labels. Add the rule path explicitly to evaluate-pack.

For a new profile or input mapping, update the supported contract and docs, write a failing regression before implementation and preserve unknown/out-of-scope distinctions. Unknown syntax must be rejected or reported as UNKNOWN; no permissive "catch all" fallback. Local operators must not be described as full Sigma support. New rule-specific truth belongs under its rule ID in pack labels.

Run checks from the repository root:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m tests.make_browser_fixtures
.\.venv\Scripts\python.exe -m tests.make_pack_fixtures
node tests/browser.cjs
node tests/pack_browser.cjs
```

Browser checks require npm dependencies from tools/browser and installed Chrome; see README.md for setup. CI selects Playwright Chromium explicitly. In the Codex restricted filesystem sandbox, os.link export checks require the approved test run outside the sandbox; do not weaken publication tests to work around this environment limitation.

Optional external validation uses the pinned source catalog and scripts described in docs/PUBLIC_LOG_EVALUATION.md and lesson 9. Retain upstream licenses; never execute commands found in telemetry. Do not commit raw private logs, local practice files, virtual environments, output reports or node_modules. External-data test counts must state their source, scope, labels and exclusions. No-label matches are not TP/FP evidence.
