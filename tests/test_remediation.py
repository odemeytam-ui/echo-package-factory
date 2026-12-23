"""Tests for our remediation decisions. A made-up package is used, so Trivy, pip and the network are not needed."""
from types import SimpleNamespace

import pytest

import cve_remediation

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
    assert report["validation_status"] == "verified_by_rescan"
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
    assert report["validation_status"] == "not_verified"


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


@pytest.mark.parametrize("exit_code, expected_error", [(1, "Trivy scan failed"), (0, "Incomplete scan")])
def test_failed_scan(monkeypatch, tmp_path, exit_code, expected_error):
    manifest_file, scan_file = tmp_path / "requirements.txt", tmp_path / "scan.json"
    manifest_file.write_text(MANIFEST)
    scan_file.write_text('{"Results": []}')  # no CVEs listed, but the package was not scanned either
    monkeypatch.setattr(cve_remediation.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(returncode=exit_code, stderr="scanner error"))

    with pytest.raises(RuntimeError, match=expected_error):
        cve_remediation.scan_manifest(manifest_file, scan_file)
