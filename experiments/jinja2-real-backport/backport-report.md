# Real backport experiment: Jinja2 3.1.4

Research experiment, 23 December 2026. It is separate from the `jinja2-package-factory` prototype, which was not changed.

**Status: complete.** A patched wheel was built, all three known CVEs were verified as remediated within the tests below, and all 851 original tests pass.

**Conclusion: backporting worked, but upgrading to 3.1.6 is still the better default for Jinja2.** The backport is worth its extra cost only for a customer who cannot leave 3.1.4.

## Comparison

| | A. Original 3.1.4 | B. Upgrade to 3.1.6 | C. Backport 3.1.4+backport.1 |
|---|---|---|---|
| CVEs in raw Trivy scan | 3 | 0 | 3 (matched by version number) |
| CVEs after VEX | 3 | not needed | 0 |
| Original 3.1.4 suite | 851 passed | 847 passed, **4 failed** | **851 passed** |
| Upstream security tests | 1 passed, 2 failed | 3 passed | 3 passed |
| Additional attack cases blocked | 6 of 32 | 32 of 32 | 32 of 32 |
| Normal-use cases | 18 of 18 | 18 of 18 | 18 of 18 |
| CVEs in MarkupSafe 3.0.4, the only dependency | 0 | 0 | 0 |
| Satisfies a `==3.1.4` pin | yes | no | yes |
| Who maintains it | nobody, it is superseded | the Jinja project | whoever built it |

The four tests that fail on 3.1.6 check an internal attribute, `Undefined.__slots__`, that upstream changed in 3.1.5. They pass on the backport because that change was not included.

## Artifact

| | |
|---|---|
| File | `jinja2-3.1.4+backport.1-py3-none-any.whl` |
| SHA-256 | `14769430df380f2309c66660ca17e2d320043c9ff64a3c0eda093328046d98ee` |
| PURL | `pkg:pypi/jinja2@3.1.4%2Bbackport.1` |
| Source | https://github.com/pallets/jinja, tag `3.1.4`, commit `dd4a8b5466d8790540c181590b14db4d4d889d57` |
| Applied patch | `jinja2-3.1.4+backport.1.patch` |

Applying the patch to the official tag recreates the exact build source, and building twice gave identical files. Every test of the patched version confirmed that it imported this wheel, by version and hash.

### Why it is not called 3.1.4+echo.1

**Trivy treats `+echo.N` as the mark of Echo's own patched packages** and checks them against Echo's advisories instead of the public ones ([Trivy documentation](http://trivy.dev/docs/latest/guide/coverage/os/echo/)). The code was first built as `3.1.4+echo.1`, and Trivy reported no CVEs, without any VEX file. That result was meaningless, as a control with nothing patched shows:

| Scanned version, not patched | CVEs reported |
|---|---|
| Jinja2 2.0 | 9 |
| Jinja2 2.0+echo.1 | **0** |

Using that name would have presented this build as an official Echo package and hidden its findings. The neutral name keeps the raw scan honest. Only the version text differs between the two builds.

## Evidence per CVE

| CVE | Upstream fix | Adaptation | Upstream test: 3.1.4 / backport | Additional attack cases blocked: 3.1.4 / backport |
|---|---|---|---|---|
| CVE-2024-56201 | `767b236`, `compiler.py` | none | fails / passes | 0 of 10 / 10 of 10 |
| CVE-2024-56326 | `48b0687`, `sandbox.py` | one import line placed by hand | fails / passes | 0 of 12 / 12 of 12 |
| CVE-2025-27516 | `90457bb`, `filters.py` | none | **passes** / passes | 6 of 10 / 10 of 10 |

**Code review:** the patched functions in `compiler.py` and `filters.py` are identical to 3.1.6. `sandbox.py` differs from 3.1.6 only in import order and in unrelated hardening that was left out (see Limitations).

**The fixes depend on each other.** On the original 3.1.4, an older check blocks the direct form of the CVE-2025-27516 attack, although four indirect forms still work. The CVE-2024-56326 fix removes that check. With only that fix applied, upstream's test for CVE-2025-27516 starts to fail. Backporting the CVEs one at a time would have opened a new path.

## Engineering effort

- **Security code:** 9 changed sections. 8 applied automatically. One import line had to be placed by hand, because the lines around it had moved.
- **Tests:** two regression tests applied automatically. The third was copied unchanged into `test_compile.py`, because its surroundings contained unrelated 3.1.5 tests.
- **Changelog:** a new entry was written instead of using upstream's, which described 3.1.5.

Most of the work was not patching. It was selecting the right commits, finding the dependency between them, proving the result and handling the scanner. It would have to be repeated for every new CVE.

## Scans and VEX

All scans used Trivy 0.77.0 with its database of 23 December 2026, 13:12 UTC, on installed packages rather than a list of names. No `.trivyignore` was used.

| Scan | Reported | Filtered by VEX |
|---|---|---|
| `scan-before-fix.json`: original 3.1.4 | 3 | none |
| `scan-after-fix-raw.json`: backport | 3 | none |
| `scan-after-fix-with-vex.json`: backport with `vex.json` | 0 | CVE-2024-56201, CVE-2024-56326, CVE-2025-27516 |
| Control: original 3.1.4 with `vex.json` | 3 | none |
| Control: `3.1.4+backport.2` with `vex.json` | 3 | none |

**Why the raw scan still reports three CVEs:** Trivy compares version numbers, and 3.1.4+backport.1 is lower than 3.1.5. It does not inspect the code. The VEX file states that these three CVEs are fixed in this exact version, and the filtered findings remain visible in the last scan file.

`vex.json` passes the official OpenVEX 0.2.0 schema. The controls show that it does not apply to the original package or to a differently named build.

## Behaviour changes in the backport

- `SandboxedEnvironment.format_string` and the helper `inspect_format_method` no longer exist, because the upstream fix removed them. Code that overrides or calls them would break. The same is true after upgrading to 3.1.5 or later.
- `|attr` now uses the environment's own attribute lookup, as in 3.1.6. A custom environment that overrides `getattr` will see calls it did not see before.

## Which is better for Jinja2?

| | Upgrade to 3.1.6 | Backport |
|---|---|---|
| Security | Fixed, maintained and reviewed upstream | The same three fixes, tested here only |
| Compatibility | Also brings other 3.1.5 changes | Smallest change |
| Effort | One version number | Patching, building, testing, VEX and long-term ownership |

**Upgrade by default.** It is a small patch-level change, needs no VEX, and the only regression found is internal. **Backport when 3.1.4 is a hard requirement**, and only with someone committed to maintaining it.

This result is specific to Jinja2. The fixes were small and the code had barely moved; a package with larger changes between versions could be much harder.

## Limitations

- **Passing tests do not prove full compatibility** with a customer's application, or that no attack variant remains.
- **The code review was AI-assisted.** No second person has reviewed the patch or the "fixed" statements. A production backport would need that.
- **The additional tests were written for this experiment.** They are not from the Jinja project.
- **3.1.5's extra sandbox hardening is not included.** It blocks `clear` and `pop` on lists, and has no CVE in the scan.
- **VEX matching uses the name and version.** Trivy does not check the wheel's hash, so another file with the same name and version would also match. The hash is in `vex.json` for manual checking.
- **Scanners must be given the VEX file.** Without it they will keep reporting the three CVEs.
- **Tested on Windows with Python 3.12.10 only.**
- **No CVEs means none known to Trivy on that date**, not that the package is free of vulnerabilities.

## Files

| File | Content |
|---|---|
| `jinja2-3.1.4+backport.1-py3-none-any.whl` | Patched wheel |
| `jinja2-3.1.4+backport.1.patch` | Everything changed from the official 3.1.4 source |
| `vex.json` | OpenVEX statements for this wheel |
| `scan-before-fix.json`, `scan-after-fix-raw.json`, `scan-after-fix-with-vex.json` | Trivy reports |
| `upstream-test-results.txt` | Official 3.1.4 suite on the backport, the original and 3.1.6 |
| `security-test-results.txt`, `security_tests.py` | Security results, and the additional tests |
| `evidence/` | Control scans and the 3.1.6 scan |