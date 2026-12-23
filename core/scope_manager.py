"""
B1 - Scope and Context Manager

Responsible for:
1. Loading assessment scope configuration.
2. Validating target URLs.
3. Checking scan permissions.
4. Enforcing request-rate configuration.

This module does not perform network requests.
"""

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml


class ScopeError(Exception):
    """Raised when an assessment violates the approved scope."""


@dataclass(frozen=True)
class ScopeConfig:
    assessment_id: str
    authorized_hosts: frozenset[str]
    permitted_scan_types: frozenset[str]
    active_scanning_approved: bool
    max_requests_per_minute: int
    authentication_required: bool


def load_scope(config_path: str = "config/scope.yaml") -> ScopeConfig:
    """Load and validate the scope configuration."""

    path = Path(config_path)

    if not path.exists():
        raise ScopeError(f"Scope file not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        data = yaml.safe_load(file) or {}

    project = data.get("project", {})
    scope = data.get("scope", {})

    hosts = scope.get("authorized_hosts", [])
    scan_types = scope.get("permitted_scan_types", [])

    if not isinstance(hosts, list):
        raise ScopeError("authorized_hosts must be a list.")

    if not isinstance(scan_types, list):
        raise ScopeError("permitted_scan_types must be a list.")

    allowed_types = {"passive", "active", "sast", "dependency"}

    normalized_types = frozenset(
        str(scan_type).strip().lower()
        for scan_type in scan_types
    )

    if not normalized_types.issubset(allowed_types):
        raise ScopeError("Unsupported scan type in configuration.")

    normalized_hosts = frozenset(
        str(host).strip().lower().rstrip(".")
        for host in hosts
        if str(host).strip()
    )

    if any(
        "/" in host or ":" in host or "://" in host
        for host in normalized_hosts
    ):
        raise ScopeError(
            "Authorized hosts must contain hostnames only, not URLs or ports."
        )

    rate_limit = scope.get("max_requests_per_minute", 30)

    if not isinstance(rate_limit, int) or isinstance(rate_limit, bool):
        raise ScopeError("Request rate limit must be an integer.")

    if not 1 <= rate_limit <= 600:
        raise ScopeError("Request rate must be between 1 and 600.")

    return ScopeConfig(
        assessment_id=str(project.get("assessment_id", "local-lab")),
        authorized_hosts=normalized_hosts,
        permitted_scan_types=normalized_types,
        active_scanning_approved=bool(
            scope.get("active_scanning_approved", False)
        ),
        max_requests_per_minute=rate_limit,
        authentication_required=bool(
            scope.get("authentication_required", False)
        ),
    )


def validate_target_url(url: str, config: ScopeConfig) -> str:
    """Allow only HTTP(S) URLs with an explicitly authorized hostname."""

    if not isinstance(url, str) or not url.strip():
        raise ScopeError("A target URL is required.")

    parsed = urlsplit(url.strip())

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ScopeError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ScopeError("The target URL must contain a hostname.")

    if parsed.username or parsed.password:
        raise ScopeError("Credentials must not be embedded in target URLs.")

    try:
        host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        _ = parsed.port
    except ValueError as error:
        raise ScopeError("Invalid hostname or port.") from error

    if host not in config.authorized_hosts:
        raise ScopeError(
            f"Target '{host}' is not present in the authorized host list."
        )

    return url.strip()


def validate_scan_type(scan_type: str, config: ScopeConfig) -> str:
    """Check whether a requested scan type is permitted."""

    scan_type = scan_type.strip().lower()

    if scan_type not in config.permitted_scan_types:
        raise ScopeError(
            f"Scan type '{scan_type}' is not permitted by the scope."
        )

    if scan_type == "active" and not config.active_scanning_approved:
        raise ScopeError(
            "Active scanning requires explicit authorization."
        )

    return scan_type