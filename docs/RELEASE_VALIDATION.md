# Release verification

CI jobs: Python tests plus offline demo/benign scenarios on Windows/Ubuntu ×3.10/3.14; browser synthetic comparisons in PlaywrightChromium; dependency audit; wheel/sdist build. Public downloads and historical baselines are deliberately outside required CI.

Local rehearsal copies only nonignored project files to a new folder. It excludesoutput,data/external,.venv,node_modules and.local-tmp. Install into an isolated interpreter, run unittest/demo/benign from that folder. Browser rehearsal executes workflowrunsteps with Windows equivalents and an explicitly recorded local browser. This validates command behavior locally, not GitHub hosted Ubuntu scheduling, credentials or remote runner behavior. Remote CI can be confirmed only once a GitHub remote exists and a workflow run occurs; no remote is configured here.

Browser setup: `npm ci --prefix tools/browser --ignore-scripts`, `node tools/browser/node_modules/playwright/cli.js install chromium`, then setDETLAB_BROWSER=chromium before browser scripts. InstallNode24+ for development. Runtime users do not needNode.

Use `python -m tools.run_demo --overwrite`, `python -m tools.benign_benchmark`, then `node tests/release_browser.cjs` for the new public entry points. Full workflow retains existing profile/HTML/security checks. Test outcomes and any fixes are recorded below after execution; no checks are skipped to force green.

## Local evidence — 2026-11-08

- Workflow passes actionlint1.7.12 (downloaded maintainer release with checksum verification). Four jobs: Python matrix, browser, runtime audit and package build.
- Clean rehearsal starts with only458 nonignored source files, nooutput/data/external/venv/node_modules. Installation uses isolated CPython3.10.21. First full369 tests, offline demo and initial benign set pass. The final45-scenario corpus and added coverage test are checked again below.
- A fresh `tools.run_benchmark --fetch` reconstructs its own inputs from pinned downloads with no previous output baseline;3362events,3334evaluated,28UNKNOWN. This reproduces the existing result without claiming TP/FP on public data.
- All browser workflow command groups pass locally using installed Chrome156.0.8078.81, including existing profile checks,40-rule demo,64-rule capacity and new demo/benign FP filters. On this Windows host downloaded Chromium158 fails at process launch with a side-by-side configuration error; this is not a test assertion failure. Linux GitHub job retains PlaywrightChromium. No system runtime installation or security-policy change was made to hide the problem.
- Local rehearsal initially encountered an existing demo output from its earlier onboarding test. CI now explicitly passes`--overwrite` for its disposable demo output so retries are reproducible; default user demo still protects existing files.
- Python dependency audit: no known vulnerabilities. Browser npm audit:0 vulnerabilities. These are dated checks, not future guarantees.
- No GitHub remote is configured. GitHub-hosted Ubuntu/Windows jobs have NOT run. Local Windows/Python3.10+3.14/Chrome checks and workflow lint do not substitute for those remote results.
- Independent read-only review found no release-readiness blockers in demo/benchmark separation, pinned verification, scenario label independence or packaging entries.
`nFinal local results: 370 tests pass on CPython3.14.7 and isolated CPython3.10.21; the 45-record benign set has45evaluated/0UNKNOWN and scored negatives for40/40profiles.40unique events match at least one rule; this selected stress set does not estimate production FPR. Final demo/benign browser checks pass. New benign encoded examples decode to harmless Write-Output OK text and are never executed. Source archive and isolated installed runtime are verified separately.
