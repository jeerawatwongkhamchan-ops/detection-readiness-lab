# Demo and benchmark

Offline demonstrations use included samples, not downloaded logs or historical output. `python -m tools.run_demo` produces the first2-rule report; `--overwrite` allows reruns. `python -m tools.compare_final_pack` demonstrates all40 fixed profiles using included scenarios.

Public benchmark: `python -m tools.run_benchmark --fetch` downloads only entries in tools/public_log_sources.json at pinned commits, verifies byte counts/SHA256 and retains upstream license files under ignored data/external. It then reconstructs normalized inputs and evaluates current40 rules without requiring previous output. Omit--fetch to reuse verified cached inputs. Downloads are telemetry data and are never executed. Invalid cached hashes are rejected, not silently replaced.

Public lab/emulation data is not production ground truth; no TP/FP claims without independent labels. The tool deliberately regenerates output/public-logs and output/public-benchmark. Original downloaded files are retained. Default demo never fetches these files.

Historical before/after research commands such as tools.unknown_readiness_audit and tools.source_recovery_audit require their documented frozen historical baseline. They are advanced audits, not fresh-checkout entry points. Generating a current report cannot recreate evidence of how an earlier code version behaved. See SOURCE_RECOVERY_SEARCH.md and UNKNOWN_RECOVERY.md. A new clean checkout should start with run_demo, benign_benchmark or run_benchmark.
