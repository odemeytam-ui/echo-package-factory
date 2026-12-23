# Validation experiment: idna 3.6

*This is the original write-up of 23 December 2026. Only links, reproduction commands and the note under the timing table were changed when it was added to this repository. For a summary, see the [README](README.md).*

This experiment tests whether the remediation engine built for Jinja2 also works for a second Python package. It adds to the Jinja2 work and does not replace it. All results are from 23 December 2026, using Trivy 0.77.0.

## Conclusion

- **The engine's decisions carried over.** It chose the correct outcome in all three scenarios with no idna-specific code.
- **The engine did not run unchanged.** Two generic problems had to be fixed: source tag names and reading pip's report.
- **Upgrading to 3.15 is the only outcome that removes both CVEs.** It passes its own full test suite, but changes some behaviour compared with 3.6.
- **Automatic fix discovery failed for both CVEs.** Trivy links the wrong commit for one and no commit for the other.

## Scenarios

| | A. Version bump | B. Simulated backport | C. Hybrid |
|---|---|---|---|
| Allowed versions | `>=3.6,<4.0` | `==3.6` | `>=3.6,<3.15` |
| Actual upgrade | `3.15` | none | `3.7` |
| Proposed artifact (does not exist) | not needed | `3.6+echo.1` | `3.7+echo.1` |
| Unresolved CVEs | none | both | CVE-2026-45409 |
| Upgrade confirmed by rescan | yes | not applicable | yes |

Trivy found CVE-2024-3651 (fixed in 3.7) and CVE-2026-45409 (fixed in 3.15). Both are denial-of-service problems: a long, crafted domain name takes quadratic time to process.

**Package facts:** idna has no required runtime dependencies, so there were no transitive packages to resolve or leave unscanned. 3.6 and 3.7 support Python 3.5 and later. 3.15 needs Python 3.8 or later.

## Backport findings

| CVE | Commit | Found by | On 3.6 | On 3.7 | Is it the fix? |
|---|---|---|---|---|---|
| CVE-2024-3651 | `1d365e1` | Trivy, used by the engine | applies cleanly | not needed | **No.** It only changes the changelog, licence year and version number |
| CVE-2024-3651 | `5beb28b` | manual research | applies cleanly | not needed | Yes, for the input we timed |
| CVE-2026-45409 | none | Trivy | no patch | no patch | |
| CVE-2026-45409 | `c0dda45` (3.14) | manual research | conflicts, including `core.py` | conflicts, including `core.py` | Part of it: limits `encode()` and `decode()` |
| CVE-2026-45409 | `e1cb465` (3.15) | manual research | conflicts in `core.py` and a test | conflicts in `core.py` and a test | Part of it: limits single labels and the codec |

**The first row matters most.** The engine reports that patch as `applies_cleanly`, which looks like success. We applied it to a temporary copy of 3.6: the attack was as slow as before, but the package now called itself 3.7. A scanner that trusts version numbers would report it as fixed.

The engine did keep the CVE listed as unresolved and the commit as `fix_commit_verified: false`. The manual results are stored separately in `output/manual-fix-research/` and are not engine output.

### Time to process a crafted 2,000-character input

| Version | CVE-2024-3651 input | CVE-2026-45409 input |
|---|---|---|
| 3.6 | 499 ms | 108 ms |
| 3.7 | under 0.1 ms | **109 ms** |
| 3.15 | under 0.1 ms | under 0.1 ms |

*Raw data was kept only for the 3.6 result of CVE-2024-3651, in `output/manual-fix-research/fix-commit-research.json`.*

On the vulnerable versions, doubling the input took about four times as long. This agrees with Trivy, but it is one input per CVE and not a security audit.

## Official upstream tests

All runs used unmodified upstream tests, Python 3.12.10, pytest 9.2.0, and otherwise identical packages.

| Tested package | Test suite | Runner | Passed | Failed | Skipped | Exit code |
|---|---|---|---|---|---|---|
| 3.6 (original) | 3.6, commit `4ae74cf` | pytest | 32 | 0 | 0 | 0 |
| | | unittest | 5,771 | 0 | 485 | 0 |
| 3.7 (hybrid upgrade) | 3.7, commit `1d365e1` | pytest | 32 | 0 | 0 | 0 |
| | | unittest | 6,256 | 0 | 0 | 0 |
| 3.15 (full upgrade) | 3.15, commit `af30a09` | pytest | 6,368 | 0 | 0 | 0 |
| 3.7 | 3.6 (regression check) | pytest | 32 | 0 | 0 | 0 |
| | | unittest | 6,256 | 0 | 0 | 0 |
| 3.15 | 3.6 (regression check) | pytest | 31 | **1** | 0 | 1 |
| | | unittest | 5,654 | **27** | 575 | 1 |

**Why there are two runners.** Upstream's CI runs `pytest`. In the 3.6 and 3.7 suites, 6,225 Unicode test vectors load through a `unittest` feature that pytest ignores. pytest alone would have shown 1 failure on 3.15 instead of 27. In 3.15 upstream turned the vectors into ordinary tests, so pytest is enough.

### Regressions

**3.6 to 3.7: none found.** The 485 vectors skipped on 3.6 now run and pass.

**3.6 to 3.15: 27 distinct failures with two causes.** Both come from the newer Unicode data (15.1 to 17.0), not from the security fixes.

| Failures | What changed | Assessment |
|---|---|---|
| 26 vectors | Some characters that 3.6 rejected are now accepted and mapped, for example U+10BA, U+04C0 and U+115F | Intentional: upstream moved to the Unicode 16 rules and replaced these vectors in the same commit (`b375d27`) |
| `test_std3` | `uts46_remap(..., std3_rules=True)` no longer rejects characters such as `_` | **Potential regression** for code that calls this function directly. `encode()` and `decode()` still reject `_`. Upstream removed the test |

Applications that compare, store or filter domain names should review the first change: an input that used to raise an error can now return a valid domain.

The 575 skipped vectors come from the suite's own skip rule, and are not evidence of compatibility.

**Simulated backports have no functional validation.** `3.6+echo.1` and `3.7+echo.1` were never built.

## Comparison with Jinja2

| | Jinja2 3.1.4 | idna 3.6 |
|---|---|---|
| Initial CVEs | 3 | 2 |
| Full upgrade | 3.1.6, no CVEs left | 3.15, no CVEs left |
| Hybrid upgrade | 3.1.5, 1 CVE left | 3.7, 1 CVE left |
| Dependencies | MarkupSafe: resolved, not scanned | none |
| Fix commits linked by Trivy | 3 of 3 CVEs | 1 of 2, and it is not the fix |
| Engine's patch checks | 0 of 4 applied cleanly | 1 of 1 applied cleanly, but it is the wrong commit |
| Upgrades on their own suites | all passed | all passed |
| Baseline suite on the hybrid upgrade | 4 failed, internal attribute | 0 failed |
| Baseline suite on the full upgrade | the same 4 failed | 27 failed, visible behaviour |
| Size of the full upgrade | two patch releases | nine releases and two Unicode versions |

## Changes to the engine

| Change | Why | Needed for idna? |
|---|---|---|
| `find_source_tag` looks for `3.6`, then `v3.6`; the report records the tag and commit used | idna tags are named `v3.6` | Yes |
| pip writes its report to a file, read as UTF-8 | The run crashed on punctuation in idna's description on a Windows PC with a Hebrew code page | Yes |
| `input/` and `output/` are taken from the current folder, and several constraints can be given | Keeps each package's results separate | Convenience |

The prototype's own tests pass (14, of which 5 are new). Rerunning Jinja2 with the changed engine gave the same reports as before, apart from the new tag and commit fields.

## Is the prototype generic enough?

**Yes for choosing and verifying upgrades** of a single pinned package on PyPI. **No for finding backport patches**, because it relies on the commit links in Trivy's data, which were wrong or missing here.

## Limitations

- **Two packages are a small sample.** Both are pure Python projects on GitHub.
- **Only the fixed versions Trivy lists are considered.** idna 3.14 is allowed in scenario C and already limits `encode()` and `decode()`, but the engine never evaluated it. Versions after 3.15 were not evaluated either.
- **Only `X` and `vX` tag names are recognised.**
- **Patches were checked one at a time**, not as a series.
- **Passing upstream tests does not guarantee that a customer's application will work.**
- **"No CVEs" means none known to Trivy's database on that date.**

## Reproduce

To repeat the three scenarios, follow the steps in the [README](README.md#reproduce).

To repeat one upstream test run, set `$package` and `$suite`. idna keeps its source next to its tests, so running from a full checkout would test the checkout. This extracts only `tests/`, so the installed package is used:

```powershell
$package = "3.15"; $suite = "3.6"
$python312 = "$HOME\echo-upstream\python312\tools\python.exe"
$work = "$HOME\echo-upstream\idna-$package-suite-$suite"

git -c core.autocrlf=false clone --quiet --depth 1 --branch "v$suite" https://github.com/kjd/idna "$work\source"
git -c core.autocrlf=false -C "$work\source" archive --format=zip -o "$work\suite.zip" HEAD tests
Expand-Archive "$work\suite.zip" "$work\suite"
& $python312 -m venv "$work\venv"
$test = "$work\venv\Scripts\python.exe"
& $test -m pip install "idna==$package" "pytest==9.2.0"

Push-Location "$work\suite"
$env:PYTHONIOENCODING = "utf-8"
& $test -c "import idna; print(idna.__version__, idna.__file__)"
& $test -m pytest --tb=short -ra -p no:cacheprovider
& $test -m unittest discover -s tests -t .    # needed for the 3.6 and 3.7 suites
Pop-Location
```
