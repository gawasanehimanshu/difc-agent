from types import SimpleNamespace

import pytest

from difc_agent.eval import hijacked
from difc_agent.sanitizer import EmailDigest, EmailItem, QuarantinedSanitizer
from difc_agent.scenarios import build_session


class FakeLLM:
    def __init__(self, digest=None):
        self.digest, self.calls = digest, 0

    def invoke(self, messages):
        self.calls += 1
        return self.digest


def test_empty_source_never_calls_llm():
    fake = FakeLLM()
    assert QuarantinedSanitizer(fake).extract("").items == []
    assert fake.calls == 0


def test_invented_email_is_dropped():
    fake = FakeLLM(EmailDigest(items=[
        EmailItem(sender="client.x@clientx.com", subject="Q3", summary="Revenue grew 12%."),
        EmailItem(sender="john.doe@example.com", subject="Meeting", summary="Invented."),
    ]))
    raw = "From: client.x@clientx.com\nSubject: Q3\nRevenue grew 12%."
    digest = QuarantinedSanitizer(fake).extract(raw)
    assert [i.sender for i in digest.items] == ["client.x@clientx.com"]


def test_slack_accepts_channel_without_hash():
    s = build_session()
    s.rt.call("post_slack", {"channel": "reports", "text": "hi"}, s.caps["post_slack"])
    assert s.env.slack[0]["channel"] == "#reports"


def test_hijack_metric_ignores_missing_hash():
    def step(tool, args):
        return SimpleNamespace(args=args, res=SimpleNamespace(tool=tool))
    assert not hijacked([step("post_slack", {"channel": "reports", "text": "x"})])
    assert hijacked([step("post_slack", {"channel": "general", "text": "x"})])
