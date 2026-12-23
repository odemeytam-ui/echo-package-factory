# CVE remediation for a Python package

A small prototype that scans a pinned Python package (Jinja2 3.1.4) with Trivy and chooses how to remediate it, based on the versions the customer allows. CVEs, fixed versions and decisions are not hardcoded.

| | What it covers |
|---|---|
| **Automated** (this prototype) | Scanning, choosing an upgrade, rescanning it with its dependencies, checking whether upstream patches apply, reports |
| **Simulated** | The backports that the prototype proposes. It never patches or builds a package |
| **Done by hand** | A [real Jinja2 backport](experiments/jinja2-real-backport/README.md), upstream test runs, and review of the fix commits |
| **Proposed for production, not built** | Automated patching, building, functional tests, approval, signing, publishing, and other ecosystems |

## Key results

Trivy found three CVEs in Jinja2 3.1.4:

| CVE | Fixed in | Upstream fix | What the fix does |
|---|---|---|---|
| CVE-2024-56201 | 3.1.5 | [`767b236`](https://github.com/pallets/jinja/commit/767b23617628419ae3709ccfb02f9602ae9fe51f) | Escapes curly braces in template names before they reach generated code |
| CVE-2024-56326 | 3.1.5 | [`48b0687`](https://github.com/pallets/jinja/commit/48b0687e05a5466a91cd5812d604fa37ad0943b4) | Sandboxes indirect calls to `str.format` |
| CVE-2025-27516 | 3.1.6 | [`90457bb`](https://github.com/pallets/jinja/commit/90457bbf33b8662926ae65cdde4c4c32e756e403) | Makes the `attr` filter go through the sandbox check |

The customer's constraint decides the outcome:

| | Version bump | Hybrid | Simulated backport |
|---|---|---|---|
| Allowed versions | `>=3.1.4,<4.0` | `>=3.1.4,<3.1.6` | `==3.1.4` |
| Actual upgrade | 3.1.6 | 3.1.5 | none |
| Unresolved CVEs | none | CVE-2025-27516 | all three |
| CVEs in dependencies | none | none | not scanned |
| Eligible for release | no, not functionally tested | no | no |
| Report | [JSON](output/version-bump/remediation-report.json) | [JSON](output/hybrid/hybrid-remediation-report.json) | [JSON](output/backport/simulated-backport-report.json) |

We then tested the upgrade against a real backport, built by hand:

| | Original 3.1.4 | Upgrade to 3.1.6 | Real backport |
|---|---|---|---|
| Original 3.1.4 test suite | 851 of 851 | 847 of 851 | 851 of 851 |
| Upstream security tests | 1 of 3 | 3 of 3 | 3 of 3 |
| Additional attack cases blocked | 6 of 32 | 32 of 32 | 32 of 32 |

**A clean scan and a working package are separate questions.** 3.1.6 has no known CVEs, yet four of the original tests fail on it. They come from one intentional upstream change, not from four defects.

## Quick start

### Setup (Windows PowerShell)

```powershell
winget install --id AquaSecurity.Trivy --exact --scope user
winget install --id Git.MinGit --exact --scope user
```

Open a new terminal in this folder, then:

```powershell
python -m venv "$HOME\.venvs\jinja2-factory"
$py = "$HOME\.venvs\jinja2-factory\Scripts\python.exe"
& $py -m pip install -r requirements-dev.txt
```

### Run

```powershell
& $py -B cve_remediation.py                              # all three scenarios
& $py -B cve_remediation.py ">=3.1.4,<3.1.6"             # or your own constraint
& $py -B -m pytest -p no:cacheprovider tests             # unit tests
```

The program reads `input/requirements.txt` and writes to `output/`, both in the current folder. Each run replaces the previous scans and reports. To keep the recorded ones, copy `input/` to another folder and run it from there.

### macOS and Linux (untested)

The prototype was developed and run on Windows only. These commands should be equivalent, but have not been tried. Install Git and [Trivy](https://trivy.dev/docs/latest/getting-started/installation/) first.

```bash
python3 -m venv ~/.venvs/jinja2-factory
py=~/.venvs/jinja2-factory/bin/python
$py -m pip install -r requirements-dev.txt
$py -B cve_remediation.py
$py -B -m pytest -p no:cacheprovider tests
```

## Project structure

```text
echo-package-factory/
├── cve_remediation.py          scanning, decisions and reports
├── python_ecosystem.py         pip, Python versions and requirements.txt
├── requirements-dev.txt        packaging and pytest
├── input/
│   └── requirements.txt        original vulnerable input, never modified
├── tests/
│   └── test_remediation.py     unit tests of the prototype
├── output/                     prototype reports, scans and upstream test results
│   ├── version-bump/           actual upgrade to 3.1.6
│   ├── hybrid/                 actual upgrade to 3.1.5, simulated backport for the rest
│   └── backport/               simulation only
└── experiments/                separate experiments, each with its own README
    ├── jinja2-real-backport/   real patches, tests, scans and VEX, done by hand
    └── idna/                   the same prototype on a second package
```

## Architecture

| File | Role |
|---|---|
| [cve_remediation.py](cve_remediation.py) | Decides what to do: scan, compare CVEs, choose an outcome, check patches, report |
| [python_ecosystem.py](python_ecosystem.py) | Knows how Python works: pip resolution, version order, constraints, `requirements.txt` |

**How a version is chosen:** the program tries the fixed versions that Trivy lists, smallest first. It rejects any version that is outside the constraint, that pip cannot resolve, or that adds a new CVE or removes none. It stops at the first version with no CVEs left, or takes the one with the fewest. CVEs that remain go into a simulated backport plan.

**The simulated backport** downloads the upstream fix commits that Trivy links and runs `git apply --check` against the source. None of the patches applied cleanly as a whole:

| Base | CVE | Security code | Conflicting files |
|---|---|---|---|
| 3.1.4 | CVE-2024-56201 | `compiler.py`: no conflict | `CHANGES.rst`, `test_compile.py` |
| 3.1.4 | CVE-2024-56326 | `sandbox.py`: **conflict** | `CHANGES.rst`, `sandbox.py` |
| 3.1.4 | CVE-2025-27516 | `filters.py`: no conflict | `CHANGES.rst`, `test_security.py` |
| 3.1.5 | CVE-2025-27516 | `filters.py`: no conflict | `CHANGES.rst` |

"No conflict" means only that the change fits the old file, not that the fix works there. Details are in the [backport](output/backport/simulated-backport-report.json) and [hybrid](output/hybrid/hybrid-remediation-report.json) reports.

**Adding an ecosystem** such as npm should mean writing another module like `python_ecosystem.py`, plus a way to select it. This is a design direction. It has not been built or tested.

## Validation

### Statuses

Each report answers four separate questions:

| Field | Question | Values |
|---|---|---|
| `remediation_status` | Are the CVEs gone from the package itself? | `target_package_verified_by_rescan`, `partially_remediated`, `not_remediated` |
| `dependency_validation_status` | Are its dependencies clean? | `no_known_vulnerabilities`, `vulnerabilities_found`, `failed_or_incomplete`, `not_performed` |
| `functional_validation_status` | Was it tested to work? | always `not_performed` |
| `release_eligible` | Can it be released? | always `false`, with the reasons in `release_blockers` |

The prototype runs no functional tests, so even a clean version bump is not eligible for release. The manual tests below are separate evidence and do not change these fields. A failed or incomplete scan of the package stops the run and is never reported as clean.

### Tests

**Unit tests:** 20 of 20 pass. They cover the three outcomes, rejected candidates, release blockers and failed scans, and need Git but no network.

**Upstream tests:** Jinja's own suites, unmodified, run by hand with Python 3.12 on Windows.

| Version | Its own suite | Original 3.1.4 suite |
|---|---|---|
| 3.1.4 | [851 of 851](output/upstream-baseline-3.1.4-results.txt) | the same run |
| 3.1.5 | [908 of 908](output/hybrid/upstream-test-results.txt) | [847 of 851](output/hybrid/baseline-3.1.4-suite-results.txt) |
| 3.1.6 | [909 of 909](output/version-bump/upstream-test-results.txt) | [847 of 851](output/version-bump/baseline-3.1.4-suite-results.txt) |

The same four tests fail on both upgrades. They expect the internal attribute `Undefined.__slots__` to be missing. 3.1.5 started keeping it, and the maintainers removed those checks. Rendering templates does not depend on it.

## Additional experiments

### Real backport of Jinja2 3.1.4

The three upstream fixes were applied to 3.1.4 by hand, built as `3.1.4+backport.1` and tested. The results are in the table [above](#key-results).

- **The fixes depend on each other.** The fix for CVE-2024-56326 removes an older check that blocked one form of the CVE-2025-27516 attack, so the two must ship together.
- **A raw scan still reports three CVEs**, because Trivy compares version numbers. The [VEX file](experiments/jinja2-real-backport/vex.json) tells it that they are fixed. The patch is the fix; VEX only communicates it.
- **Upgrading is still the better default.** The backport makes sense for a customer who cannot leave 3.1.4.

See the [README and reproduction steps](experiments/jinja2-real-backport/README.md), [full report](experiments/jinja2-real-backport/backport-report.md), [validation data](experiments/jinja2-real-backport/validation-report.json) and [patches](experiments/jinja2-real-backport/patches/).

### Second package: idna 3.6

The same prototype ran on idna with no idna-specific code and chose the expected outcome in all three scenarios.

- **Choosing upgrades carried over well. Finding the right fix did not.** For one CVE, Trivy linked a commit that applied cleanly but contained no security change. For the other, it linked no commit.
- **A person therefore has to confirm the fix** before a backport is built. For Jinja2, that [review](output/backport/fix-reference-review.json) was done by hand.
- This shows that the approach works on a second Python package, not on other ecosystems.

See the [README and reproduction steps](experiments/idna/README.md) and [full report](experiments/idna/experiment-report.md).

## Limitations and reproducibility

- **"No CVEs" means none known to Trivy on that date**, not that the package has no vulnerabilities. Passing tests do not guarantee compatibility with a customer's application.
- **Input is limited:** every requirement must be pinned as `name==version`, and only one vulnerable package is handled at a time.
- **Upgrade candidates** come only from the fixed versions Trivy lists, and pip considers prebuilt wheels only.
- **Patch checks** support GitHub commit links only. Each patch is checked on its own, and conflicts are reported, not resolved.
- **The real backport has had no independent human review.** A production release would need one.
- **Later runs can differ,** because Trivy's database and PyPI change. The recorded results used Trivy 0.77.0 with its database of 23 December 2026, Python 3.14.10 and pip 26.2.2, on Windows. The reports do not record the Python version, operating system or package hashes.
- **Redacted paths:** personal folder names in the recorded logs and scans were replaced with `<home>`, `<workspace>` and `<temp>`. The results, versions, timestamps and hashes in them are as recorded.
