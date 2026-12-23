"""Tests for our remediation decisions. A made-up package is used, so Trivy, pip and the network are not needed."""
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

import cve_remediation
import python_ecosystem

MANIFEST = "demo==1.0.0\n"


def vulnerability(cve_id, fixed_version, installed_version="1.0.0"):
    return {"id": cve_id, "package": "demo", "installed_version": installed_version,
            "fixed_versions": [fixed_version], "severity": "HIGH",
            "references": [f"https://example.com/commit/{cve_id}"]}


CVE_A, CVE_B = vulnerability("CVE-A", "1.0.1"), vulnerability("CVE-B", "1.0.2")


def replace_candidate_check(monkeypatch, result_by_version):
    """Stand in for pip and Trivy: give the remaining CVEs, or a pip error, for each version."""
    def fake_evaluation(manifest):
        version = manifest.strip().split("==")[1]
        result = result_by_version[version]
        return (None, None, result) if isinstance(result, str) else ([f"demo=={version}"], result, None)
    monkeypatch.setattr(cve_remediation, "evaluate_candidate", fake_evaluation)


def test_version_bump(monkeypatch):
    # 1.0.1 fixes only one of the two CVEs, so it must not be the final choice.
    replace_candidate_check(monkeypatch, {"1.0.1": [CVE_B], "1.0.2": []})
    report, updated_manifest = cve_remediation.decide_remediation([CVE_A, CVE_B], ">=1.0.0,<2.0", MANIFEST)

    assert report["resolution_type"] == "version_bump"
    assert report["actual_upgrade"]["resulting_version"] == "1.0.2"
    assert report["simulated_backport_plan"] is None
    assert report["unresolved_vulnerabilities"] == []
    assert report["remediation_status"] == "target_package_verified_by_rescan"
    assert report["dependency_validation_status"] == "not_performed"  # nothing is claimed before that scan
    assert report["release_eligible"] is False
    assert updated_manifest == "demo==1.0.2\n"


def test_simulated_backport():
    no_reference = {**CVE_B, "references": []}
    report, updated_manifest = cve_remediation.decide_remediation([CVE_A, no_reference], "==1.0.0", MANIFEST)
    plan = report["simulated_backport_plan"]

    assert report["resolution_type"] == "simulated_backport"
    assert report["actual_upgrade"] is None
    assert updated_manifest is None
    assert plan["proposed_artifact"] == "1.0.0+echo.1"
    assert plan["simulated"] is True and plan["verified"] is False
    assert [fix["fix_commit_reference_identified"] for fix in plan["fixes_needed"]] == [True, False]
    assert "No upstream fix commit" in plan["fixes_needed"][1]["limitation"]
    assert report["unresolved_vulnerabilities"] == ["CVE-A", "CVE-B"]
    assert report["remediation_status"] == "not_remediated"


def test_hybrid_remediation(monkeypatch):
    replace_candidate_check(monkeypatch, {"1.0.1": [vulnerability("CVE-B", "1.0.2", "1.0.1")]})
    report, updated_manifest = cve_remediation.decide_remediation([CVE_A, CVE_B], ">=1.0.0,<1.0.2", MANIFEST)
    plan = report["simulated_backport_plan"]

    assert report["resolution_type"] == "hybrid_remediation"
    assert report["actual_upgrade"]["resulting_version"] == "1.0.1"
    assert report["actual_upgrade"]["removed_vulnerabilities"] == ["CVE-A"]
    assert updated_manifest == "demo==1.0.1\n"
    assert plan["proposed_artifact"] == "1.0.1+echo.1"
    assert [(fix["id"], fix["affected_base_version"]) for fix in plan["fixes_needed"]] == [("CVE-B", "1.0.1")]
    assert report["unresolved_vulnerabilities"] == ["CVE-B"]
    assert report["remediation_status"] == "partially_remediated"


@pytest.mark.parametrize("source_line, expected_status, expected_conflicts", [
    ("unsafe", "applies_cleanly", []), ("different", "does_not_apply", ["demo.py"])])
def test_patch_applicability(tmp_path, source_line, expected_status, expected_conflicts):
    (tmp_path / "demo.py").write_bytes(f"{source_line}\n".encode())
    patch_file = tmp_path / "fix.patch"
    patch_file.write_bytes(b"diff --git a/demo.py b/demo.py\n--- a/demo.py\n+++ b/demo.py\n"
                           b"@@ -1 +1 @@\n-unsafe\n+safe\n")
    result = cve_remediation.check_patch(patch_file, tmp_path)

    assert result["applicability"] == expected_status
    assert result["conflicting_files"] == expected_conflicts
    assert (tmp_path / "demo.py").read_bytes() == f"{source_line}\n".encode()  # checked, never applied


@pytest.mark.parametrize("tags, expected_tag", [
    (["1.0.0"], "1.0.0"), (["v1.0.0"], "v1.0.0"), (["v1.0.0", "1.0.0"], "1.0.0"), (["v1.0.01", "x/1.0.0"], None),
], ids=["plain", "v_prefix", "exact_preferred", "no_match"])
def test_source_tag(tmp_path, tags, expected_tag):
    def git(*arguments):
        subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.com",
                        *arguments], check=True, capture_output=True)
    git("init", "--quiet")
    git("commit", "--quiet", "--allow-empty", "-m", "release")
    for tag in tags:
        git("tag", tag)
    tag, error = cve_remediation.find_source_tag(str(tmp_path), "1.0.0")

    assert tag == expected_tag
    assert (error is None) == (expected_tag is not None)


@pytest.mark.parametrize("candidate_result, expected_reason", [
    ([vulnerability("CVE-NEW", "1.0.3", "1.0.1")], "introduces new CVEs"),
    ("version conflict", "dependencies could not be resolved"),
], ids=["new_cve", "dependency_failure"])
def test_unsafe_candidate_is_rejected(monkeypatch, candidate_result, expected_reason):
    replace_candidate_check(monkeypatch, {"1.0.1": candidate_result})
    report, updated_manifest = cve_remediation.decide_remediation([CVE_A], ">=1.0.0", MANIFEST)

    assert expected_reason in report["candidates_evaluated"][0]["rejection_reason"]
    assert report["resolution_type"] == "simulated_backport"
    assert report["simulated_backport_plan"]["base_version"] == "1.0.0"
    assert updated_manifest is None


def test_dependency_tree_scan(monkeypatch):
    in_dependency = {**CVE_B, "package": "helper"}
    monkeypatch.setattr(cve_remediation, "scan_manifest", lambda *files: None)
    monkeypatch.setattr(cve_remediation, "extract_vulnerabilities", lambda scan: [CVE_A, in_dependency])
    result = cve_remediation.scan_resolved_dependencies("Demo", ["demo==1.0.0", "helper==2.0"], None)
    assert result["package_vulnerabilities"] == [CVE_A]
    assert result["dependency_vulnerabilities"] == [in_dependency]

    def incomplete_scan(*files):
        raise RuntimeError("Incomplete scan")
    monkeypatch.setattr(cve_remediation, "scan_manifest", incomplete_scan)
    result = cve_remediation.scan_resolved_dependencies("Demo", ["demo==1.0.0", "helper==2.0"], None)
    assert result["status"] == "failed_or_incomplete"
    assert result["not_scanned"] == ["demo==1.0.0", "helper==2.0"]


IN_DEPENDENCY = {**CVE_B, "id": "CVE-DEP", "package": "helper"}


@pytest.mark.parametrize("tree_status, in_dependencies, expected_status, expected_blocker", [
    ("complete", [], "no_known_vulnerabilities", None),
    ("complete", [IN_DEPENDENCY], "vulnerabilities_found", "CVE-DEP"),
    ("failed_or_incomplete", [], "failed_or_incomplete", "dependency scan failed"),
], ids=["clean", "dependency_cve", "incomplete"])
def test_version_bump_is_not_release_ready(monkeypatch, tree_status, in_dependencies, expected_status, expected_blocker):
    replace_candidate_check(monkeypatch, {"1.0.1": []})
    report, _ = cve_remediation.decide_remediation([CVE_A], ">=1.0.0", MANIFEST)
    report["actual_upgrade"]["dependency_tree_scan"] = {
        "status": tree_status, "dependency_vulnerabilities": in_dependencies}
    cve_remediation.assess_release(report)

    assert report["remediation_status"] == "target_package_verified_by_rescan"
    assert report["dependency_validation_status"] == expected_status
    assert report["functional_validation_status"] == "not_performed"
    assert report["release_eligible"] is False
    blockers = report["release_blockers"]
    assert "functional validation was not performed" in blockers[-1]  # blocks even a clean bump
    assert len(blockers) == (2 if expected_blocker else 1)
    assert expected_blocker is None or expected_blocker in blockers[0]


@pytest.mark.parametrize("constraint, expected_status, expected_unresolved", [
    ("==1.0.0", "not_remediated", "CVE-A, CVE-B"), (">=1.0.0,<1.0.2", "partially_remediated", "CVE-B"),
], ids=["simulated_backport", "hybrid"])
def test_unresolved_cves_block_release(monkeypatch, constraint, expected_status, expected_unresolved):
    replace_candidate_check(monkeypatch, {"1.0.1": [CVE_B]})
    report, _ = cve_remediation.decide_remediation([CVE_A, CVE_B], constraint, MANIFEST)
    if report["actual_upgrade"]:
        report["actual_upgrade"]["dependency_tree_scan"] = {"status": "complete", "dependency_vulnerabilities": []}
    cve_remediation.assess_release(report)

    assert report["remediation_status"] == expected_status
    assert report["release_eligible"] is False
    assert report["release_blockers"][0] == f"unresolved CVEs: {expected_unresolved}"
    assert "no patched artifact exists" in report["release_blockers"][1]


def test_pip_report_is_read_as_utf8(monkeypatch):
    def fake_pip(command, **kwargs):
        report = '{"install": [{"metadata": {"name": "demo", "version": "1.0.0", "description": "\u201cquoted\u201d"}}]}'
        Path(command[command.index("--report") + 1]).write_text(report, encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(python_ecosystem.subprocess, "run", fake_pip)

    assert python_ecosystem.resolve_dependencies(MANIFEST) == (["demo==1.0.0"], None)


@pytest.mark.parametrize("exit_code, expected_error", [(1, "Trivy scan failed"), (0, "Incomplete scan")])
def test_failed_scan(monkeypatch, tmp_path, exit_code, expected_error):
    manifest_file, scan_file = tmp_path / "requirements.txt", tmp_path / "scan.json"
    manifest_file.write_text(MANIFEST)
    scan_file.write_text('{"Results": []}')  # no CVEs listed, but the package was not scanned either
    monkeypatch.setattr(cve_remediation.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(returncode=exit_code, stderr="scanner error"))

    with pytest.raises(RuntimeError, match=expected_error):
        cve_remediation.scan_manifest(manifest_file, scan_file)
