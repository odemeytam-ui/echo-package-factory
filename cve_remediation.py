"""Find known CVEs in a pinned Python package and resolve them.

If the allowed versions permit a fixed upstream release, the package is upgraded (version bump).
If not, a simulated backport is recorded: a proposal only, nothing is patched or built.

Usage:
    python cve_remediation.py                      run both demonstration scenarios
    python cve_remediation.py "<allowed versions>"  run one scenario, e.g. ">=3.1.4,<4.0"
"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from packaging.specifiers import SpecifierSet
from packaging.version import Version

DEMONSTRATION_CONSTRAINTS = [">=3.1.4,<4.0", "==3.1.4"]

PROJECT = Path(__file__).resolve().parent
ORIGINAL_REQUIREMENTS = PROJECT / "input" / "requirements.txt"  # read only, never written
INITIAL_SCAN = PROJECT / "output" / "initial-scan.json"
UPDATED_REQUIREMENTS = PROJECT / "output" / "version-bump" / "requirements.txt"
POST_UPGRADE_SCAN = PROJECT / "output" / "version-bump" / "post-upgrade-scan.json"
VERSION_BUMP_REPORT = PROJECT / "output" / "version-bump" / "remediation-report.json"
BACKPORT_REPORT = PROJECT / "output" / "backport" / "simulated-backport-report.json"


def scan_requirements(requirements_file, scan_file):
    """Save Trivy's raw JSON and return it. Raise if the scan failed or skipped a requirement."""
    result = subprocess.run(
        ["trivy", "fs", "--quiet", "--scanners", "vuln", "--list-all-pkgs", "--format", "json",
         "--output", str(scan_file), str(requirements_file)], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"Trivy scan failed: {result.stderr.strip()}")
    scan = json.loads(scan_file.read_text(encoding="utf-8"))

    # Trivy silently skips lines it cannot parse, which could make an unscanned package look clean.
    lines = [line.split("#")[0].replace(" ", "").strip() for line in requirements_file.read_text().splitlines()]
    expected = sorted(line.lower() for line in lines if line)
    packages = [p for result in scan.get("Results") or [] for p in result.get("Packages") or []]
    scanned = sorted(f"{p['Name']}=={p['Version']}".lower() for p in packages)
    if not expected or scanned != expected:
        raise RuntimeError(f"Incomplete scan: expected {expected}, but Trivy scanned {scanned}")
    return scan


def extract_vulnerabilities(scan):
    """Keep only the Trivy fields needed to choose a remediation."""
    return [{
        "id": v["VulnerabilityID"],
        "package": v["PkgName"],
        "installed_version": v["InstalledVersion"],
        "fixed_versions": [f.strip() for f in v.get("FixedVersion", "").split(",") if f.strip()],
        "severity": v.get("Severity"),
        "references": v.get("References") or [],
    } for result in scan["Results"] for v in result.get("Vulnerabilities") or []]


def resolve_dependencies(requirements_file):
    """Dry-run pip's resolver. Return (resolved packages, None) or (None, error). Installs nothing."""
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--quiet",
         "--disable-pip-version-check", "--only-binary=:all:", "--report", "-", "-r", str(requirements_file)],
        capture_output=True, text=True)
    if "from versions: none" in result.stderr:  # index unreachable: says nothing about compatibility
        raise RuntimeError(f"pip could not query the package index: {result.stderr.strip()}")
    if result.returncode != 0:
        return None, result.stderr.strip()
    packages = [item["metadata"] for item in json.loads(result.stdout)["install"]]
    return [f"{p['name']}=={p['version']}" for p in packages], None


def evaluate_candidate(candidate_requirements):
    """Check one possible upgrade with pip and Trivy. Return (dependencies, remaining CVEs, error)."""
    with tempfile.TemporaryDirectory() as folder:
        requirements_file = Path(folder) / "requirements.txt"
        requirements_file.write_text(candidate_requirements)
        dependencies, error = resolve_dependencies(requirements_file)
        if error:
            return None, None, error
        scan = scan_requirements(requirements_file, Path(folder) / "scan.json")
        return dependencies, [v["id"] for v in extract_vulnerabilities(scan)], None


def select_fixed_version(vulnerabilities, allowed_versions, original_requirements):
    """Try fixed versions, smallest first. Return (best upgrade or None, record of every candidate)."""
    package, installed = vulnerabilities[0]["package"], vulnerabilities[0]["installed_version"]
    fixed_versions = {Version(f) for v in vulnerabilities for f in v["fixed_versions"]}
    pinned_line = rf"(?im)^{re.escape(package)}\s*==\s*{re.escape(installed)}(?=\s|$)"
    best, candidates = None, []
    for version in sorted(v for v in fixed_versions if v > Version(installed)):
        candidate = {"version": str(version), "accepted": False}
        candidates.append(candidate)
        if version not in SpecifierSet(allowed_versions):
            candidate["rejection_reason"] = f"outside allowed versions {allowed_versions}"
            continue
        requirements = re.sub(pinned_line, f"{package}=={version}", original_requirements)
        dependencies, remaining, error = evaluate_candidate(requirements)
        if error:
            candidate["rejection_reason"] = f"pip could not resolve it: {error}"
            continue
        candidate.update(accepted=True, resolved_dependencies=dependencies, remaining_vulnerabilities=remaining)
        if best is None or len(remaining) < len(best["remaining"]):
            best = {"version": str(version), "requirements": requirements, "remaining": remaining}
        if not remaining:
            break  # smallest candidate that resolves every known CVE
    return best, candidates


def describe_simulated_backport(vulnerabilities):
    """List the upstream fixes that a real backport would need to apply."""
    return [{
        "id": v["id"],
        "fixed_upstream_in": v["fixed_versions"],
        "fix_commits": [r for r in v["references"] if "/commit/" in r],
        "advisories": [r for r in v["references"] if "/security/advisories/" in r],
    } for v in vulnerabilities]


def decide_remediation(vulnerabilities, allowed_versions, original_requirements):
    """Choose version bump or simulated backport. Return (report, updated requirements or None)."""
    if len({v["package"] for v in vulnerabilities}) != 1:
        raise RuntimeError("This prototype resolves exactly one vulnerable package at a time.")
    if not any(v["fixed_versions"] for v in vulnerabilities):
        raise RuntimeError(f"Unresolved, no upstream fix exists for: {[v['id'] for v in vulnerabilities]}")
    installed = vulnerabilities[0]["installed_version"]
    best, candidates = select_fixed_version(vulnerabilities, allowed_versions, original_requirements)
    report = {
        "package": vulnerabilities[0]["package"],
        "original_version": installed,
        "version_constraint": allowed_versions,
        "vulnerabilities": vulnerabilities,
        "candidates_evaluated": candidates,
    }
    if best:
        report.update(
            resolution_type="version_bump", simulated=False, resulting_version=best["version"],
            remaining_vulnerabilities=best["remaining"],
            validation_status="unresolved_vulnerabilities" if best["remaining"] else "verified_by_rescan")
        return report, best["requirements"]
    report.update(
        resolution_type="simulated_backport", simulated=True, proposed_artifact=f"{installed}+echo.1",
        notice="SIMULATION ONLY: no package was patched, built or tested. All listed CVEs still apply.",
        remaining_vulnerabilities=[v["id"] for v in vulnerabilities],
        validation_status="not_verified", patches_needed=describe_simulated_backport(vulnerabilities))
    return report, None


def get_scanner_details():
    result = subprocess.run(["trivy", "version", "--format", "json"], capture_output=True, text=True, check=True)
    details = json.loads(result.stdout)
    return {"name": "trivy", "version": details["Version"],
            "database_updated_at": details["VulnerabilityDB"]["UpdatedAt"]}


def write_report(report_file, report):
    report_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"\nAllowed versions:  {report['version_constraint']}")
    print(f"Resolution:        {report['resolution_type']}")
    print(f"Result:            {report.get('resulting_version') or report['proposed_artifact'] + ' (proposed only)'}")
    print(f"Remaining CVEs:    {', '.join(report['remaining_vulnerabilities']) or 'none'}")
    print(f"Validation status: {report['validation_status']}")
    print(f"Report:            {report_file.relative_to(PROJECT)}")


def main():
    if len(sys.argv) > 2:
        sys.exit(__doc__)
    for generated_file in (INITIAL_SCAN, UPDATED_REQUIREMENTS, POST_UPGRADE_SCAN, VERSION_BUMP_REPORT, BACKPORT_REPORT):
        generated_file.parent.mkdir(parents=True, exist_ok=True)
        generated_file.unlink(missing_ok=True)  # a failed run must not leave old results behind

    vulnerabilities = extract_vulnerabilities(scan_requirements(ORIGINAL_REQUIREMENTS, INITIAL_SCAN))
    if not vulnerabilities:
        print("Scan completed: no known vulnerabilities, nothing to resolve.")
        return
    print(f"Found in {vulnerabilities[0]['package']} {vulnerabilities[0]['installed_version']}: "
          + ", ".join(v["id"] for v in vulnerabilities))

    scanner = get_scanner_details()
    for allowed_versions in sys.argv[1:] or DEMONSTRATION_CONSTRAINTS:
        report, updated_requirements = decide_remediation(
            vulnerabilities, allowed_versions, ORIGINAL_REQUIREMENTS.read_text())
        report["scanner"] = scanner
        if report["simulated"]:
            write_report(BACKPORT_REPORT, report)
            continue
        UPDATED_REQUIREMENTS.write_text(updated_requirements)
        final_scan = scan_requirements(UPDATED_REQUIREMENTS, POST_UPGRADE_SCAN)
        if [v["id"] for v in extract_vulnerabilities(final_scan)] != report["remaining_vulnerabilities"]:
            raise RuntimeError("The post-upgrade scan does not match the candidate evaluation.")
        write_report(VERSION_BUMP_REPORT, report)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"ERROR, remediation not completed: {error}")