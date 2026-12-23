# Real backport experiment: Jinja2 3.1.4

A manual experiment, carried out on 23 December 2026. It is **not** part of the automated prototype, which only simulates backports. Here the three security fixes were really applied to Jinja2 3.1.4, built into a wheel and tested.

**Result:** the patched 3.1.4 passes all of its original tests and blocks every attack we tried. Upgrading to 3.1.6 is still the better default. The backport is worth its cost only for a customer who cannot leave 3.1.4.

| | Original 3.1.4 | Upgrade to 3.1.6 | Backport `3.1.4+backport.1` |
|---|---|---|---|
| Original 3.1.4 test suite | 851 of 851 | 847 of 851 | **851 of 851** |
| Upstream security tests | 1 of 3 | 3 of 3 | **3 of 3** |
| Additional attack cases blocked | 6 of 32 | 32 of 32 | **32 of 32** |
| CVEs in a raw Trivy scan | 3 | 0 | 3, matched by version number |
| CVEs in a Trivy scan with `vex.json` | 3 | not run | 0 (3 filtered as fixed) |

The complete write-up is in [backport-report.md](backport-report.md). The same results as structured data are in [validation-report.json](validation-report.json).

## Artifact

| | |
|---|---|
| Source | https://github.com/pallets/jinja, tag `3.1.4`, commit `dd4a8b5466d8790540c181590b14db4d4d889d57` |
| File | `jinja2-3.1.4+backport.1-py3-none-any.whl` |
| SHA-256 | `14769430df380f2309c66660ca17e2d320043c9ff64a3c0eda093328046d98ee` |

The wheel is not stored here and was never published. [reproduce.py](reproduce.py) rebuilds it and checks the hash.

It is named `+backport.1`, not `+echo.1`, because Trivy treats `+echo.N` as Echo's own patched packages and would have reported no CVEs even for unpatched code. The [report](backport-report.md#why-it-is-not-called-314echo1) shows the control that proves this.

## Patches, in the order applied

| | CVE | Upstream commit | Adaptation |
|---|---|---|---|
| [1](patches/1-CVE-2024-56326-48b0687-adapted.patch) | CVE-2024-56326 | [`48b0687`](https://github.com/pallets/jinja/commit/48b0687e05a5466a91cd5812d604fa37ad0943b4) | One import line in `sandbox.py` placed by hand |
| [2](patches/2-CVE-2024-56201-767b236-adapted.patch) | CVE-2024-56201 | [`767b236`](https://github.com/pallets/jinja/commit/767b23617628419ae3709ccfb02f9602ae9fe51f) | Security code unchanged; its test was copied in by hand |
| [3](patches/3-CVE-2025-27516-90457bb-adapted.patch) | CVE-2025-27516 | [`90457bb`](https://github.com/pallets/jinja/commit/90457bbf33b8662926ae65cdde4c4c32e756e403) | Security code unchanged |
| [4](patches/4-version-and-changelog.patch) | | | Version number and changelog |

Upstream's changelog edits were left out of patches 1 to 3. [jinja2-3.1.4+backport.1.patch](jinja2-3.1.4+backport.1.patch) is the sum of all four.

**Why this order:** it is the order in which upstream made the fixes. It also matters for safety. The CVE-2024-56326 fix removes an older check that blocked the direct form of the CVE-2025-27516 attack. With patch 1 alone, upstream's test for CVE-2025-27516 starts to fail, so patches 1 and 3 must ship together.

**`90457bb` or `065334d`?** Both names refer to the same fix. `065334d` is the commit that contains the change, and `90457bb` is the merge commit that brought it into Jinja. We compared them in the upstream repository: the diffs and the resulting source trees are identical. Trivy links `90457bb`, so this experiment and the prototype both used that one.

## What the tests show, and what they do not

- **3.1.6 is not broken.** It passes its own suite, 909 of 909. The four failures appear only when 3.1.6 runs the older 3.1.4 suite. All four come from one intentional upstream change: 3.1.5 stopped deleting the internal attribute `Undefined.__slots__`, and upstream removed those checks.
- **851 of 851 means the tested behaviour was preserved.** It does not guarantee that every customer application will work.
- **Passing security tests does not prove that no vulnerability remains.** It covers these three CVEs and the attack forms we tried.
- **[vex.json](vex.json) communicates a result; it does not fix or validate anything.** It tells a scanner that these three CVEs are fixed in this exact version. The patch provides the fix, and the tests provide the evidence. As a control, the same file did not hide the CVEs of the original package or of a differently named build.
- **No second person has reviewed the patch.** The code review was AI-assisted. A production release would need an independent review.

The 32 attack cases and 18 normal-use cases are in [security_tests.py](security_tests.py). They were written for this experiment. The three upstream tests come unmodified from Jinja's 3.1.6 tag.

## Reproduce

Needs Python 3.12, Git and network access. Trivy is optional.

```powershell
python -B reproduce.py
```

The script clones the official source, applies the four patches, rebuilds the wheel, compares its hash, and repeats the tests and scans for all three versions. It takes one to two minutes and writes only to a temporary folder. On 24 December 2026 it rebuilt an identical wheel and gave the same results. It has been run on Windows only.

Scan results may change later, because Trivy's database changes.

## Evidence

| File | Content |
|---|---|
| [upstream-test-results.txt](upstream-test-results.txt) | The 3.1.4 suite on the backport, the original and 3.1.6 |
| [security-test-results.txt](security-test-results.txt) | Upstream security tests and the additional cases |
| [scan-before-fix.json](scan-before-fix.json), [scan-after-fix-raw.json](scan-after-fix-raw.json), [scan-after-fix-with-vex.json](scan-after-fix-with-vex.json) | Raw Trivy scans |
| [evidence/](evidence/) | Scan of 3.1.6 and the control scans |

Personal folder paths in these files were replaced with `<home>` and `<workspace>`. Nothing else was changed.

3.1.6's own suite is recorded with the prototype, in [output/version-bump/upstream-test-results.txt](../../output/version-bump/upstream-test-results.txt).
