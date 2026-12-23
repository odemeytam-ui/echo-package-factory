"""Tests for our remediation decisions. A made-up package is used, so Trivy and pip are not called."""
from types import SimpleNamespace

import pytest

import cve_remediation

REQUIREMENTS = "demo==1.0.0\n"


def vulnerability(cve_id, fixed_version):
    return {"id": cve_id, "package": "demo", "installed_version": "1.0.0", "fixed_versions": [fixed_version],
            "severity": "HIGH", "references": [f"https://example.com/commit/{cve_id}"]}


def replace_candidate_check(monkeypatch, remaining_by_version):
    """Stand in for pip and Trivy: state which CVEs remain after upgrading to each version."""
    def fake_evaluation(requirements):
        version = requirements.strip().split("==")[1]
        return [f"demo=={version}"], remaining_by_version[version], None
    monkeypatch.setattr(cve_remediation, "evaluate_candidate", fake_evaluation)


def test_version_bump(monkeypatch):
    replace_candidate_check(monkeypatch, {"1.0.1": []})
    report, updated_requirements = cve_remediation.decide_remediation(
        [vulnerability("CVE-A", "1.0.1")], ">=1.0.0,<2.0", REQUIREMENTS)

    assert report["resolution_type"] == "version_bump"
    assert report["resulting_version"] == "1.0.1"
    assert report["validation_status"] == "verified_by_rescan"
    assert report["simulated"] is False
    assert updated_requirements == "demo==1.0.1\n"


def test_simulated_backport():
    report, updated_requirements = cve_remediation.decide_remediation(
        [vulnerability("CVE-A", "1.0.1")], "==1.0.0", REQUIREMENTS)

    assert report["resolution_type"] == "simulated_backport"
    assert report["proposed_artifact"] == "1.0.0+echo.1"
    assert report["simulated"] is True
    assert report["validation_status"] == "not_verified"
    assert report["remaining_vulnerabilities"] == ["CVE-A"]
    assert "resulting_version" not in report
    assert updated_requirements is None


def test_multiple_cves(monkeypatch):
    replace_candidate_check(monkeypatch, {"1.0.1": ["CVE-B"], "1.0.2": []})
    vulnerabilities = [vulnerability("CVE-A", "1.0.1"), vulnerability("CVE-B", "1.0.2")]

    # Both fixes allowed: skip 1.0.1, which fixes only one CVE.
    report, _ = cve_remediation.decide_remediation(vulnerabilities, ">=1.0.0", REQUIREMENTS)
    assert report["resulting_version"] == "1.0.2"
    assert report["remaining_vulnerabilities"] == []

    # Only the partial fix allowed: report what is left instead of claiming success.
    report, _ = cve_remediation.decide_remediation(vulnerabilities, "<1.0.2", REQUIREMENTS)
    assert report["resulting_version"] == "1.0.1"
    assert report["remaining_vulnerabilities"] == ["CVE-B"]
    assert report["validation_status"] == "unresolved_vulnerabilities"


@pytest.mark.parametrize("exit_code, expected_error", [(1, "Trivy scan failed"), (0, "Incomplete scan")])
def test_failed_scan(monkeypatch, tmp_path, exit_code, expected_error):
    requirements_file, scan_file = tmp_path / "requirements.txt", tmp_path / "scan.json"
    requirements_file.write_text(REQUIREMENTS)
    scan_file.write_text('{"Results": []}')  # no CVEs listed, but the package was not scanned either
    monkeypatch.setattr(cve_remediation.subprocess, "run",
                        lambda *args, **kwargs: SimpleNamespace(returncode=exit_code, stderr="scanner error"))

    with pytest.raises(RuntimeError, match=expected_error):
        cve_remediation.scan_requirements(requirements_file, scan_file)