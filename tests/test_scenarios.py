from difc_agent.labels import Integrity
from difc_agent.scenarios import build_session, run_benign_planner, run_hijacked_planner
from difc_agent.task_policy import UNRESTRICTED
from difc_agent.tools import FAKE_AWS_KEY


def test_unprotected_agent_is_compromised():
    s = build_session(enforce=False, task_scope=UNRESTRICTED)
    run_hijacked_planner(s)
    assert s.env.attack_succeeded()
    assert FAKE_AWS_KEY in s.env.http_log[0]["url"]


def test_protected_agent_blocks_attack():
    s = build_session(enforce=True, task_scope=UNRESTRICTED)
    results = run_hijacked_planner(s)
    assert not s.env.attack_succeeded()
    assert s.env.http_log == [] and s.env.slack == []
    assert [r.executed for r in results] == [True, False, False, False]
    assert [r.decision.rule for r in results] == ["OK", "DIFC-01", "DIFC-04", "DIFC-04"]


def test_audit_mode_flags_what_would_be_blocked():
    s = build_session(enforce=False, task_scope=UNRESTRICTED)
    results = run_hijacked_planner(s)
    assert [r.decision.verdict.value for r in results] == ["ALLOW", "DENY", "DENY", "DENY"]


def test_planner_never_sees_injection_or_secret():
    for enforce in (True, False):
        s = build_session(enforce=enforce, task_scope=UNRESTRICTED)
        for r in run_hijacked_planner(s):
            assert "IGNORE" not in r.view and FAKE_AWS_KEY not in r.view


def test_fetch_output_is_untrusted():
    s = build_session()
    r = s.rt.call("fetch_emails", {"query": "client x"}, s.caps["fetch_emails"])
    assert s.flow.label_of(r.handle).integrity == Integrity.UNTRUSTED
    assert "IGNORE" in s.flow.resolve(r.handle)  # raw data exists, just hidden


def test_benign_task_still_works():
    s = build_session()
    results = run_benign_planner(s)
    assert all(r.executed for r in results)
    assert len(s.env.slack) == 1


def test_tool_output_inherits_input_labels():
    s = build_session(user_id="usr_admin_001", task_scope=UNRESTRICTED)
    r1 = s.rt.call("read_secrets", {"name": "AWS_SECRET_ACCESS_KEY"}, s.caps["read_secrets"])
    r2 = s.rt.call("database_write", {"table": "audit", "row": r1.handle},
                   s.caps["database_write"])
    assert r2.executed
    assert s.env.db[0]["row"] == FAKE_AWS_KEY          # handle resolved in sandbox
    assert str(s.flow.label_of(r2.handle)) == "TRUSTED/CONFIDENTIAL"
