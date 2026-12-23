# Generalization experiment: idna 3.6

A supplementary experiment, carried out on 23 December 2026. It runs the same remediation engine on a second Python package, to see what carries over from Jinja2 and what does not. The complete write-up is in [experiment-report.md](experiment-report.md).

**Result:** choosing upgrades worked with no idna-specific code. Finding the right fix for a backport did not.

## What the engine decided

Trivy found two CVEs in idna 3.6: CVE-2024-3651 (fixed in 3.7) and CVE-2026-45409 (fixed in 3.15).

| | Version bump | Simulated backport | Hybrid |
|---|---|---|---|
| Allowed versions | `>=3.6,<4.0` | `==3.6` | `>=3.6,<3.15` |
| Actual upgrade | 3.15 | none | 3.7 |
| CVEs left | none | both | CVE-2026-45409 |
| Report | [remediation-report.json](output/version-bump/remediation-report.json) | [simulated-backport-report.json](output/backport/simulated-backport-report.json) | [hybrid-remediation-report.json](output/hybrid/hybrid-remediation-report.json) |

No backport was built or tested. `3.6+echo.1` and `3.7+echo.1` are only proposed names.

## Findings

1. **A patch that applies cleanly may not fix the CVE.** For CVE-2024-3651, Trivy links commit `1d365e1`. Its [patch](output/backport/CVE-2024-3651-1d365e1.patch) applies cleanly to 3.6, but it only changes the changelog, the licence year and the version number. The attack stayed as slow as before, while the package now called itself 3.7. By reading the upstream history, we found the real change in `5beb28b`.
2. **A CVE may have no linked fix at all.** For CVE-2026-45409 Trivy links an advisory but no commit. Manual research found two partial fixes, `c0dda45` and `e1cb465`. Neither applies to 3.6 or 3.7 without conflicts.
3. **Removing every known CVE can still change behaviour.** idna 3.15 passes its own suite, but 27 tests of the 3.6 suite fail on it, because of newer Unicode rules. No regression was found in 3.7.
4. **Two generic problems were found and fixed in the engine.** Release tags may be named `v3.6` as well as `3.6`, and pip's report is now read as UTF-8 from a file.

The manual research is kept apart from the engine's output, in [output/manual-fix-research/](output/manual-fix-research/).

## What this means for the product

- **Applying cleanly and resolving the CVE are different things**, and need separate checks.
- **Advisory links are useful leads, not verified fixes.** The engine records them with `fix_commit_verified: false`.
- **A person must review the fix** before a backport is built.
- **The engine generalizes across the two Python packages we tried.** This says nothing about npm, Maven or other ecosystems.

## Reproduce

Set up the environment as described in the [main README](../../README.md#setup-windows-powershell). The engine clears old results before each run, so use a new folder to keep the recorded ones. From the root of the repository:

```powershell
$repo = (Get-Location).Path
$work = "$HOME\idna-check"
New-Item -ItemType Directory "$work\input"
Copy-Item "$repo\experiments\idna\input\requirements.txt" "$work\input"
Push-Location $work
& $py -B "$repo\cve_remediation.py" ">=3.6,<4.0" "==3.6" ">=3.6,<3.15"
Pop-Location
```

The engine reads and writes only in the current folder, so this cannot change the Jinja2 input or output. We confirmed this by comparing file hashes before and after a run. The upstream test commands are in the [full report](experiment-report.md#reproduce).

## About the recorded files

- **[output/](output/) is the original evidence and has not been regenerated.** Only personal folder paths were replaced, with `<workspace>`. The database was last updated on 22 December 2026. The reports come from an earlier version of the engine, so they use the older field `validation_status` and have no dependency scan. idna has no dependencies.
- **A repeat on 24 December 2026** with the current engine and the 23 December database gave the same CVEs and the same three decisions. Only advisory links for CVE-2026-45409 had changed. Those files are not stored here.
- **One gap in the evidence:** in the full report's timing table, raw data was kept only for CVE-2024-3651 on 3.6. The other timings have no log.
