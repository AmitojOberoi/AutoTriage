import pytest

from core.scope_manager import (
    ScopeConfig,
    ScopeError,
    load_scope,
    validate_target_url,
    validate_scan_type,
)


@pytest.fixture
def sample_scope():
    return ScopeConfig(
        assessment_id="test-assessment",
        authorized_hosts=frozenset({"localhost"}),
        permitted_scan_types=frozenset({
            "passive",
            "sast",
            "dependency"
        }),
        active_scanning_approved=False,
        max_requests_per_minute=30,
        authentication_required=False,
    )


def test_load_scope():
    config = load_scope()

    assert config.assessment_id == "local-lab"
    assert config.max_requests_per_minute == 30


def test_authorized_target_accepted(sample_scope):
    result = validate_target_url(
        "http://localhost:3000",
        sample_scope
    )

    assert result == "http://localhost:3000"


def test_unauthorized_target_rejected(sample_scope):
    with pytest.raises(ScopeError):
        validate_target_url(
            "https://example.com",
            sample_scope
        )


def test_subdomain_not_automatically_allowed(sample_scope):
    with pytest.raises(ScopeError):
        validate_target_url(
            "https://app.localhost",
            sample_scope
        )


def test_credentials_in_url_rejected(sample_scope):
    with pytest.raises(ScopeError):
        validate_target_url(
            "http://user:password@localhost",
            sample_scope
        )


def test_passive_scan_allowed(sample_scope):
    assert validate_scan_type(
        "passive",
        sample_scope
    ) == "passive"


def test_active_scan_rejected_without_approval(sample_scope):
    with pytest.raises(ScopeError):
        validate_scan_type("active", sample_scope)


def test_unpermitted_scan_type_rejected(sample_scope):
    with pytest.raises(ScopeError):
        validate_scan_type("unknown", sample_scope)