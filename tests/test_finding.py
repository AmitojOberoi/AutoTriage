
import pytest
from pydantic import ValidationError

from core.finding import (
    Finding,
    Severity,
    VerificationStatus,
)


def test_valid_finding_creation():
    finding = Finding(
        finding_id="AUTO-001",
        title="Potential SQL Injection",
        source="Semgrep",
        severity=Severity.HIGH,
        cwe="CWE-89",
    )

    assert finding.finding_id == "AUTO-001"
    assert finding.severity == "High"


def test_default_verification_status():
    finding = Finding(
        finding_id="AUTO-002",
        title="Missing security header",
        source="ZAP",
    )

    assert finding.verification_status == "Unreviewed"


def test_verified_finding():
    finding = Finding(
        finding_id="AUTO-003",
        title="Potential XSS",
        source="Burp",
        verification_status=VerificationStatus.VERIFIED,
    )

    assert finding.verification_status == "Verified"


def test_invalid_confidence_rejected():
    with pytest.raises(ValidationError):
        Finding(
            finding_id="AUTO-004",
            title="Invalid confidence",
            source="ZAP",
            scanner_confidence=1.5,
        )


def test_unknown_context_remains_none():
    finding = Finding(
        finding_id="AUTO-005",
        title="Unknown exposure",
        source="ZAP",
    )

    assert finding.exposure is None
    assert finding.asset_criticality is None
