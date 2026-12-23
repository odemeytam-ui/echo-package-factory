"""Find known CVEs in a pinned package and decide how to resolve them.

Version bump:        a permitted upstream release removes every detected CVE.
Hybrid remediation:  a permitted release removes some CVEs; a simulated backport plan covers the rest.
Simulated backport:  no permitted release helps; a simulated backport plan covers every CVE.

Backports are simulated: real upstream patches are downloaded and checked, but never applied or built.

Usage:
    python cve_remediation.py                       run the three demonstration scenarios
    python cve_remediation.py "<allowed versions>"  run one scenario, e.g. ">=3.1.4,<4.0"
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

import python_ecosystem as ecosystem

DEMONSTRATION_CONSTRAINTS = [">=3.1.4,<4.0", "==3.1.4", ">=3.1.4,<3.1.6"]

PROJECT = Path(__file__).resolve().parent
OUTPUT = PROJECT / "output"
ORIGINAL_MANIFEST = PROJECT / "input" / ecosystem.MANIFEST_NAME  # read only, never written
INITIAL_SCAN = OUTPUT / "initial-scan.json"
REPORTS = {
    "version_bump": OUTPUT / "version-bump" / "remediation-report.json",
    "simulated_backport": OUTPUT / "backport" / "simulated-backport-report.json",
    "hybrid_remediation": OUTPUT / "hybrid" / "hybrid-remediation-report.json",
}
GITHUB_COMMIT = re.compile(r"(https://github\.com/[\w.-]+/[\w.-]+)/commit/([0-9a-f]{40})")


def scan_manifest(manifest_file, scan_file):
    """Save Trivy's raw JSON and return it. Raise if the scan failed or was incomplete."""
    result = subprocess.run(
        ["trivy", "fs", "--quiet", "--scanners", "vuln", "--list-all-pkgs", "--format", "json",
         "--output", str(scan_file), str(manifest_file)], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"Trivy scan failed: {result.stderr.strip()}")
    scan = json.loads(scan_file.read_text(encoding="utf-8"))
    packages = [p for target in scan.get("Results") or [] for p in target.get("Packages") or []]
    ecosystem.check_scan_coverage(manifest_file.read_text(), [(p["Name"], p["Version"]) for p in packages])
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
    } for target in scan["Results"] for v in target.get("Vulnerabilities") or []]


def list_ids(vulnerabilities):
    return [v["id"] for v in vulnerabilities]


def evaluate_candidate(manifest):
    """Resolve and rescan one possible upgrade. Return (dependencies, vulnerabilities, error)."""
    dependencies, error = ecosystem.resolve_dependencies(manifest)
    if error:
        return None, None, error
    with tempfile.TemporaryDirectory() as folder:
        manifest_file = Path(folder) / ecosystem.MANIFEST_NAME
        manifest_file.write_text(manifest)
        scan = scan_manifest(manifest_file, Path(folder) / "scan.json")
    return dependencies, extract_vulnerabilities(scan), None


def select_upgrade(vulnerabilities, constraint, original_manifest):
    """Try fixed versions, smallest first. Return (best safe upgrade or None, record of every candidate)."""
    package, installed = vulnerabilities[0]["package"], vulnerabilities[0]["installed_version"]
    original_ids = set(list_ids(vulnerabilities))
    fixed_versions = [f for v in vulnerabilities for f in v["fixed_versions"]]
    best, candidates = None, []
    for version in ecosystem.newer_versions(fixed_versions, installed):
        candidate = {"version": version, "accepted": False}
        candidates.append(candidate)
        if not ecosystem.is_allowed(version, constraint):
            candidate["rejection_reason"] = f"outside allowed versions {constraint}"
            continue
        manifest = ecosystem.replace_version(original_manifest, package, installed, version)
        dependencies, remaining, error = evaluate_candidate(manifest)
        if error:
            candidate["rejection_reason"] = f"dependencies could not be resolved: {error}"
            continue
        remaining_ids = set(list_ids(remaining))
        candidate.update(resolved_dependencies=dependencies, remaining_vulnerabilities=list_ids(remaining))
        if remaining_ids - original_ids:
            candidate["rejection_reason"] = f"introduces new CVEs: {sorted(remaining_ids - original_ids)}"
            continue
        if remaining_ids == original_ids:
            candidate["rejection_reason"] = "does not remove any detected CVE"
            continue
        candidate["accepted"] = True
        if best is None or len(remaining) < len(best["remaining"]):
            best = {"version": version, "manifest": manifest, "dependencies": dependencies, "remaining": remaining}
        if not remaining:
            break  # smallest evaluated version that removes every detected CVE
    return best, candidates


def plan_simulated_backport(base_version, vulnerabilities):
    """Describe the patched build still needed, with the fix evidence Trivy links to."""
    fixes = []
    for v in vulnerabilities:
        commits = [r for r in v["references"] if "/commit/" in r]
        fixes.append({
            "id": v["id"],
            "affected_base_version": base_version,
            "fixed_upstream_in": v["fixed_versions"],
            "linked_commits": commits,
            "advisories": [r for r in v["references"] if "/security/advisories/" in r],
            "fix_commit_reference_identified": bool(commits),
            "fix_commit_verified": False,
            "proposed_artifact": ecosystem.backport_version(base_version),
            "validation_status": "simulated_and_unverified",
            "patches": [],
            "limitation": None if commits else "No upstream fix commit was identified, so there is no patch.",
        })
    return {
        "simulated": True,
        "verified": False,
        "notice": "SIMULATION ONLY: the proposed artifact does not exist. Patches were checked, not applied or tested.",
        "base_version": base_version,
        "proposed_artifact": ecosystem.backport_version(base_version),
        "fixes_needed": fixes,
    }


def download_patch(commit_url, patch_file):
    """Save the unmodified upstream diff of one GitHub commit."""
    with urllib.request.urlopen(f"{commit_url}.diff", timeout=30) as response:
        diff = response.read()
    if not diff.startswith(b"diff --git "):
        raise ValueError("the response is not a diff")
    patch_file.write_bytes(diff)


def download_source(repository, version, folder):
    """Clone the upstream release tag. Return an error message, or None if it worked."""
    result = subprocess.run(
        ["git", "-c", "core.autocrlf=false", "clone", "--quiet", "--depth", "1", "--branch", version,
         repository, str(folder)], capture_output=True, text=True,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"})
    return f"source {version} could not be retrieved: {result.stderr.strip()}" if result.returncode else None


def check_patch(patch_file, source_folder):
    """Ask git whether the patch would apply. The source is not changed."""
    result = subprocess.run(["git", "apply", "--check", str(patch_file.resolve())],
                            cwd=source_folder, capture_output=True, text=True)
    diff = patch_file.read_text(encoding="utf-8", errors="replace")
    return {
        "applicability": "does_not_apply" if result.returncode else "applies_cleanly",
        "files_in_patch": re.findall(r"(?m)^diff --git a/.+ b/(.+)$", diff),
        "conflicting_files": re.findall(r"(?m)^error: (.+): (?:patch does not apply|No such file.*)$", result.stderr),
        "git_output": result.stderr.strip(),
    }


def add_upstream_patches(plan, folder):
    """Download each linked fix commit and check it against the base version. Failures are recorded."""
    with tempfile.TemporaryDirectory() as temporary_folder:
        sources = {}  # repository -> (folder, error), so each repository is cloned once
        for fix in plan["fixes_needed"]:
            for commit_url in fix["linked_commits"]:
                patch = {"upstream_commit": commit_url, "patch_file": None, "applicability": "not_checked"}
                fix["patches"].append(patch)
                match = GITHUB_COMMIT.fullmatch(commit_url)
                if not match:
                    patch["reason"] = "only full GitHub commit links are supported"
                    continue
                repository, commit = match.groups()
                patch_file = folder / f"{fix['id']}-{commit[:7]}.patch"
                try:
                    download_patch(commit_url, patch_file)
                    patch["patch_file"] = patch_file.name
                    if repository not in sources:
                        source = Path(temporary_folder) / str(len(sources))
                        sources[repository] = source, download_source(repository, plan["base_version"], source)
                    source, error = sources[repository]
                    patch.update({"reason": error} if error else check_patch(patch_file, source))
                except (OSError, ValueError) as error:
                    patch["reason"] = f"patch could not be retrieved or checked: {error}"
            if fix["patches"] and all(p["applicability"] != "applies_cleanly" for p in fix["patches"]):
                fix["limitation"] = "No linked patch was shown to apply cleanly. A real backport needs manual work."


def decide_remediation(vulnerabilities, constraint, original_manifest):
    """Choose the remediation. Return (report, updated manifest or None if nothing was upgraded)."""
    if len({v["package"] for v in vulnerabilities}) != 1:
        raise RuntimeError("This prototype resolves exactly one vulnerable package at a time.")
    original_version = vulnerabilities[0]["installed_version"]
    best, candidates = select_upgrade(vulnerabilities, constraint, original_manifest)
    unresolved = best["remaining"] if best else vulnerabilities
    if not best:
        resolution, status = "simulated_backport", "not_verified"
    elif unresolved:
        resolution, status = "hybrid_remediation", "upgrade_verified_by_rescan_backport_not_verified"
    else:
        resolution, status = "version_bump", "verified_by_rescan"
    base_version = best["version"] if best else original_version
    report = {
        "package": vulnerabilities[0]["package"],
        "original_version": original_version,
        "version_constraint": constraint,
        "resolution_type": resolution,
        "validation_status": status,
        "actual_upgrade": {"resulting_version": best["version"], "resolved_dependencies": best["dependencies"],
                           "removed_vulnerabilities": [i for i in list_ids(vulnerabilities)
                                                       if i not in list_ids(unresolved)]} if best else None,
        "simulated_backport_plan": plan_simulated_backport(base_version, unresolved) if unresolved else None,
        "unresolved_vulnerabilities": list_ids(unresolved),
        "candidates_evaluated": candidates,
        "detected_vulnerabilities": vulnerabilities,
    }
    return report, best["manifest"] if best else None


def get_scanner_details():
    result = subprocess.run(["trivy", "version", "--format", "json"], capture_output=True, text=True, check=True)
    details = json.loads(result.stdout)
    return {"name": "trivy", "version": details["Version"],
            "database_updated_at": details["VulnerabilityDB"]["UpdatedAt"]}


def write_report(report):
    report_file = REPORTS[report["resolution_type"]]
    report_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    upgrade, plan = report["actual_upgrade"], report["simulated_backport_plan"]
    print(f"\nAllowed versions:   {report['version_constraint']}")
    print(f"Resolution:         {report['resolution_type']}")
    print(f"Actual upgrade:     {upgrade['resulting_version'] if upgrade else 'none'}")
    print(f"Simulated backport: {plan['proposed_artifact'] + ' (proposed, does not exist)' if plan else 'not needed'}")
    for fix in plan["fixes_needed"] if plan else []:
        for patch in fix["patches"]:
            conflicts = ", ".join(patch.get("conflicting_files", []))
            print(f"  {fix['id']} patch: {patch['applicability']}" + (f" (conflicts: {conflicts})" if conflicts else ""))
        if not fix["patches"]:
            print(f"  {fix['id']} patch: none, no fix commit identified")
    print(f"Unresolved CVEs:    {', '.join(report['unresolved_vulnerabilities']) or 'none'}")
    print(f"Validation status:  {report['validation_status']}")
    print(f"Report:             {report_file.relative_to(PROJECT)}")


def main():
    if len(sys.argv) > 2:
        sys.exit(__doc__)
    INITIAL_SCAN.unlink(missing_ok=True)  # a failed run must not leave old results behind
    for report_file in REPORTS.values():
        report_file.parent.mkdir(parents=True, exist_ok=True)
        for name in (report_file.name, ecosystem.MANIFEST_NAME, "post-upgrade-scan.json"):
            (report_file.parent / name).unlink(missing_ok=True)
        for old_patch in report_file.parent.glob("CVE-*.patch"):
            old_patch.unlink()

    vulnerabilities = extract_vulnerabilities(scan_manifest(ORIGINAL_MANIFEST, INITIAL_SCAN))
    if not vulnerabilities:
        print("Scan completed: no known vulnerabilities, nothing to resolve.")
        return
    print(f"Found in {vulnerabilities[0]['package']} {vulnerabilities[0]['installed_version']}: "
          + ", ".join(list_ids(vulnerabilities)))

    scanner = get_scanner_details()
    for constraint in sys.argv[1:] or DEMONSTRATION_CONSTRAINTS:
        report, updated_manifest = decide_remediation(vulnerabilities, constraint, ORIGINAL_MANIFEST.read_text())
        report["scanner"] = scanner
        folder = REPORTS[report["resolution_type"]].parent
        if updated_manifest:
            updated_file = folder / ecosystem.MANIFEST_NAME
            updated_file.write_text(updated_manifest)
            final_scan = scan_manifest(updated_file, folder / "post-upgrade-scan.json")
            if list_ids(extract_vulnerabilities(final_scan)) != report["unresolved_vulnerabilities"]:
                raise RuntimeError("The post-upgrade scan does not match the candidate evaluation.")
        if report["simulated_backport_plan"]:
            add_upstream_patches(report["simulated_backport_plan"], folder)
        write_report(report)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"ERROR, remediation not completed: {error}")
