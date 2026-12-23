"""Python-specific rules used by cve_remediation.py: requirements.txt, version semantics and pip."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.version import Version

MANIFEST_NAME = "requirements.txt"


def check_scan_coverage(manifest, scanned_packages):
    """Raise unless the scanner saw every requirement. Scanners can silently skip unpinned lines."""
    lines = [line.split("#")[0].replace(" ", "").strip() for line in manifest.splitlines()]
    expected = sorted(line.lower() for line in lines if line)
    scanned = sorted(f"{name}=={version}".lower() for name, version in scanned_packages)
    if not expected or scanned != expected:
        raise RuntimeError(f"Incomplete scan: expected {expected}, but only {scanned} was scanned")


def replace_version(manifest, package, old_version, new_version):
    """Return the manifest text with one pinned version changed."""
    pinned_line = rf"(?im)^{re.escape(package)}\s*==\s*{re.escape(old_version)}(?=\s|$)"
    updated, replacements = re.subn(pinned_line, f"{package}=={new_version}", manifest)
    if replacements != 1:
        raise RuntimeError(f"Expected one pin for {package}=={old_version}, found {replacements}")
    return updated


def newer_versions(versions, installed_version):
    """Return the unique versions above the installed one, smallest first."""
    return [str(v) for v in sorted({Version(v) for v in versions}) if v > Version(installed_version)]


def is_allowed(version, constraint):
    return Version(version) in SpecifierSet(constraint)


def backport_version(base_version):
    """Name a patched build with a local version suffix, which still satisfies a pin on the base version."""
    return f"{base_version}+echo.1"


def resolve_dependencies(manifest):
    """Dry-run pip's resolver. Return (resolved packages, None) or (None, error). Installs nothing."""
    with tempfile.TemporaryDirectory() as folder:
        manifest_file = Path(folder) / MANIFEST_NAME
        manifest_file.write_text(manifest)
        report_file = Path(folder) / "report.json"  # pip writes it as UTF-8; console output may use another encoding
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--quiet",
             "--disable-pip-version-check", "--only-binary=:all:", "--report", str(report_file),
             "-r", str(manifest_file)], capture_output=True, text=True, errors="replace")
        if "from versions: none" in result.stderr:  # index unreachable: says nothing about compatibility
            raise RuntimeError(f"pip could not query the package index: {result.stderr.strip()}")
        if result.returncode != 0:
            return None, result.stderr.strip()
        report = json.loads(report_file.read_text(encoding="utf-8"))
    packages = [item["metadata"] for item in report["install"]]
    return [f"{p['name']}=={p['version']}" for p in packages], None
