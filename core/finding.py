
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"
    UNKNOWN = "Unknown"


class VerificationStatus(str, Enum):
    UNREVIEWED = "Unreviewed"
    VERIFIED = "Verified"
    REJECTED = "Rejected"
    NEEDS_REVIEW = "Needs Review"


class Finding(BaseModel):
    """Standard vulnerability finding used across AutoTriage."""

    model_config = ConfigDict(use_enum_values=True)

    finding_id: str
    title: str
    description: str = ""

    source: str
    severity: Severity = Severity.UNKNOWN

    cwe: Optional[str] = None
    cve: Optional[str] = None

    affected_component: Optional[str] = None
    affected_url: Optional[str] = None

    evidence: Optional[str] = None
    scanner_confidence: Optional[float] = Field(
        default=None, ge=0, le=1
    )

    verification_status: VerificationStatus = (
        VerificationStatus.UNREVIEWED
    )
    verification_notes: Optional[str] = None

    exploitability_evidence: Optional[str] = None

    exposure: Optional[float] = Field(
        default=None, ge=0, le=10
    )
    asset_criticality: Optional[float] = Field(
        default=None, ge=0, le=10
    )
    evidence_confidence: Optional[float] = Field(
        default=None, ge=0, le=10
    )
