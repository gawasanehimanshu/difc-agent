import pytest

from difc_agent.auth_graph import UnknownToolError, build_demo_auth
from difc_agent.labels import Confidentiality, Integrity


@pytest.fixture
def a():
    return build_demo_auth()


def test_analyst_allowed_tools(a):
    assert a.tools_for("usr_dev_991") == ["fetch_emails", "http_request", "post_slack", "sanitize_emails"]


def test_analyst_cannot_read_secrets(a):
    assert not a.can_execute("usr_dev_991", "read_secrets")
    assert not a.can_execute("usr_dev_991", "database_write")


def test_admin_inherits_analyst(a):
    assert a.roles_of("usr_admin_001") == ["Admin", "Analyst"]
    assert a.can_execute("usr_admin_001", "fetch_emails")
    assert a.can_execute("usr_admin_001", "read_secrets")


def test_unknown_user_or_tool_denied(a):
    assert not a.can_execute("usr_ghost", "fetch_emails")
    assert not a.can_execute("usr_dev_991", "rm_rf")


def test_role_is_not_a_tool(a):
    assert not a.can_execute("usr_admin_001", "Analyst")


def test_unknown_tool_spec_raises(a):
    with pytest.raises(UnknownToolError):
        a.tool_spec("rm_rf")


def test_http_request_is_strict_egress_sink(a):
    s = a.tool_spec("http_request")
    assert s.external_egress
    assert s.min_integrity == Integrity.TRUSTED
    assert s.max_confidentiality == Confidentiality.PUBLIC


def test_cannot_reuse_name_with_different_type(a):
    with pytest.raises(ValueError):
        a.add_role("fetch_emails")
