"""Rebuild the patched Jinja2 wheel from the official source and repeat the tests and scans.

Usage (Python 3.12, Git and network access; Trivy is optional):
    python reproduce.py [new or empty work folder]

Everything is written to the work folder. The recorded evidence next to this script is not changed.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
VEX = HERE / "vex.json"
WHEEL = "jinja2-3.1.4+backport.1-py3-none-any.whl"
WHEEL_SHA256 = "14769430df380f2309c66660ca17e2d320043c9ff64a3c0eda093328046d98ee"
BUILD_TIME = "1798042183"  # SOURCE_DATE_EPOCH of the original build
UPSTREAM_SECURITY_TESTS = [
    "tests/test_compile.py::test_undefined_import_curly_name",
    "tests/test_security.py::TestStringFormatMap::test_indirect_call",
    "tests/test_security.py::TestStringFormatMap::test_attr_filter",
]
# (passed, failed) recorded on 23 December 2026: 3.1.4 suite, upstream security tests, additional tests
RECORDED = {
    "3.1.4": [(851, 0), (1, 2), (24, 26)],
    "3.1.4+backport.1": [(851, 0), (3, 0), (50, 0)],
    "3.1.6": [(847, 4), (3, 0), (50, 0)],
}


def run(*command, **options):
    return subprocess.run([str(part) for part in command], check=True, **options)


def create_environment(folder, *packages):
    run(sys.executable, "-m", "venv", folder)
    python = folder / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    run(python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--only-binary=:all:", *packages)
    return python


def build_wheel(work):
    source = work / "patched-source"
    shutil.copytree(work / "jinja-3.1.4", source)
    for patch in sorted((HERE / "patches").glob("*.patch")):  # numbered in the order they were applied
        run("git", "apply", patch, cwd=source)
        print("applied", patch.name)
    python = create_environment(work / "build-env", "flit_core==3.9.0")
    run(python, "-m", "pip", "wheel", "--quiet", "--disable-pip-version-check", "--no-deps", "--no-build-isolation",
        "--wheel-dir", work, source, env={**os.environ, "SOURCE_DATE_EPOCH": BUILD_TIME})
    digest = hashlib.sha256((work / WHEEL).read_bytes()).hexdigest()
    print(f"{WHEEL}\n  SHA-256 {digest}\n  same file as the recorded artifact: {digest == WHEEL_SHA256}")
    return work / WHEEL


def run_tests(work, name, package):
    """Return (passed, failed) for the three groups of tests, for one version of Jinja2."""
    results = []
    for suite, groups in {"3.1.4": [[]], "3.1.6": [UPSTREAM_SECURITY_TESTS, [HERE / "security_tests.py"]]}.items():
        source = work / f"jinja-{suite}"
        python = create_environment(work / f"env-{name}-suite-{suite}",
                                    "-r", source / "requirements" / "tests.txt", package)
        for tests in groups:
            label = f"{name}-{suite}-{len(results)}"
            log = subprocess.run([str(python), "-B", "-m", "pytest", "-v", "--tb=line", "-p", "no:cacheprovider",
                                  f"--basetemp={work / f'tmp-{label}'}", *map(str, tests)],
                                 cwd=source, capture_output=True, text=True, encoding="utf-8", errors="replace")
            (work / f"results-{label}.txt").write_text(log.stdout + log.stderr, encoding="utf-8")
            summary = log.stdout.strip().splitlines()[-1]
            counts = {word: int(number) for number, word in re.findall(r"(\d+) (passed|failed)", summary)}
            results.append((counts.get("passed", 0), counts.get("failed", 0)))
    return results


def scan(work, name, package, *options):
    """Scan an installed package with Trivy. Return (reported CVEs, CVEs filtered by the VEX file)."""
    folder, output = work / f"installed-{name}", work / f"scan-{name}{'-with-vex' if options else ''}.json"
    if not folder.exists():
        run(sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
            "--only-binary=:all:", "--target", folder, package)
    run("trivy", "rootfs", "--quiet", "--scanners", "vuln", "--list-all-pkgs", "--format", "json",
        "--output", output, *options, folder)
    results = json.loads(output.read_text(encoding="utf-8"))["Results"]
    return (len([v for r in results for v in r.get("Vulnerabilities") or []]),
            len([v for r in results for v in r.get("ExperimentalModifiedFindings") or []]))


def main():
    if sys.version_info[:2] != (3, 12):
        print("WARNING: the recorded results used Python 3.12.10. Other versions can give different results.")
    work = Path(sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="jinja2-backport-")).resolve()
    work.mkdir(parents=True, exist_ok=True)
    if any(work.iterdir()):
        sys.exit(f"{work} is not empty")
    print("Work folder:", work)
    for tag in ("3.1.4", "3.1.6"):
        run("git", "-c", "advice.detachedHead=false", "clone", "--config", "core.autocrlf=false", "--quiet", "--depth", "1",
            "--branch", tag, "https://github.com/pallets/jinja", work / f"jinja-{tag}")
    packages = {"3.1.4": "Jinja2==3.1.4", "3.1.4+backport.1": build_wheel(work), "3.1.6": "Jinja2==3.1.6"}

    with ThreadPoolExecutor() as pool:
        results = dict(zip(packages, pool.map(lambda item: run_tests(work, *item), packages.items())))
    print("\n(passed, failed): 3.1.4 suite, upstream security tests, additional security tests")
    for name, result in results.items():
        print(f"  {name:18}{result}  same as recorded: {result == RECORDED[name]}")

    if shutil.which("trivy"):
        print("\nTrivy (reported, filtered by VEX). The database changes, so later results can differ.")
        for name, package in packages.items():
            print(f"  {name:18}raw {scan(work, name, package)}")
        for name in ("3.1.4", "3.1.4+backport.1"):
            print(f"  {name:18}with vex.json {scan(work, name, packages[name], '--show-suppressed', '--vex', VEX)}")
    sys.exit(0 if results == RECORDED else 1)


if __name__ == "__main__":
    main()
