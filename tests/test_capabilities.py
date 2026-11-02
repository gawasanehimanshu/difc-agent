import json

import pytest

from difc_agent.capabilities import (
    CapabilityError, CapabilityIssuer, _b64d, _b64e,
)
from difc_agent.labels import Confidentiality, Integrity

T0 = 1_000_000.0


@pytest.fixture
def issuer():
    return CapabilityIssuer(secret_key=b"k" * 32)


def make(issuer, tool="http_request", session="s1", ttl=300):
    return issuer.issue(session, "usr_dev_991", tool,
                        Integrity.TRUSTED, Confidentiality.PUBLIC,
                        ttl_seconds=ttl, now=T0)


def test_valid_token_roundtrip(issuer):
    claims = issuer.verify(make(issuer), "s1", "http_request", now=T0 + 10)
    assert claims.user_id == "usr_dev_991"
    assert claims.min_integrity == Integrity.TRUSTED


def test_tampered_claims_rejected(issuer):
    payload, sig = make(issuer).split(".")
    data = json.loads(_b64d(payload))
    data["min_integrity"] = 0  # attacker tries to allow UNTRUSTED data
    forged = _b64e(json.dumps(data).encode()) + "." + sig
    with pytest.raises(CapabilityError, match="bad signature"):
        issuer.verify(forged, "s1", "http_request", now=T0)


def test_tampered_signature_rejected(issuer):
    payload, _ = make(issuer).split(".")
    with pytest.raises(CapabilityError, match="bad signature"):
        issuer.verify(payload + ".AAAA", "s1", "http_request", now=T0)


def test_expired_token_rejected(issuer):
    with pytest.raises(CapabilityError, match="expired"):
        issuer.verify(make(issuer, ttl=60), "s1", "http_request", now=T0 + 61)


def test_wrong_session_rejected(issuer):
    with pytest.raises(CapabilityError, match="wrong session"):
        issuer.verify(make(issuer), "s2", "http_request", now=T0)


def test_wrong_tool_rejected(issuer):
    tok = make(issuer, tool="post_slack")
    with pytest.raises(CapabilityError, match="wrong tool"):
        issuer.verify(tok, "s1", "http_request", now=T0)


def test_other_key_rejects(issuer):
    other = CapabilityIssuer(secret_key=b"x" * 32)
    with pytest.raises(CapabilityError, match="bad signature"):
        other.verify(make(issuer), "s1", "http_request", now=T0)


def test_malformed_token_rejected(issuer):
    with pytest.raises(CapabilityError, match="malformed"):
        issuer.verify("garbage", "s1", "http_request", now=T0)


def test_short_key_rejected():
    with pytest.raises(ValueError):
        CapabilityIssuer(secret_key=b"short")
