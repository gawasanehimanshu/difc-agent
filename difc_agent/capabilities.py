"""Capability tokens: HMAC-signed, scoped, short-lived permissions.

Token = b64url(claims_json) + "." + b64url(HMAC-SHA256(key, b64url(claims_json)))
Tokens are held by the trusted runtime; the planner model never sees them or any
raw API key. They bind session, user and tool, and expire.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

from pydantic import BaseModel, ConfigDict, ValidationError

from difc_agent.labels import Confidentiality, Integrity


class CapabilityError(Exception):
    """Token is malformed, forged, expired, or used out of scope."""


class CapClaims(BaseModel):
    model_config = ConfigDict(frozen=True)

    session_id: str
    user_id: str
    tool: str
    min_integrity: Integrity
    max_confidentiality: Confidentiality
    expires_at: int
    jti: str  # unique token id


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class CapabilityIssuer:
    def __init__(self, secret_key: bytes | None = None):
        key = secret_key if secret_key is not None else secrets.token_bytes(32)
        if len(key) < 32:
            raise ValueError("secret key must be at least 32 bytes")
        self._key = key

    def _sign(self, payload_b64: str) -> str:
        mac = hmac.new(self._key, payload_b64.encode(), hashlib.sha256).digest()
        return _b64e(mac)

    def issue(self, session_id: str, user_id: str, tool: str,
              min_integrity: Integrity, max_confidentiality: Confidentiality,
              ttl_seconds: int = 300, now: float | None = None) -> str:
        now = time.time() if now is None else now
        claims = CapClaims(
            session_id=session_id,
            user_id=user_id,
            tool=tool,
            min_integrity=min_integrity,
            max_confidentiality=max_confidentiality,
            expires_at=int(now) + ttl_seconds,
            jti=secrets.token_hex(8),
        )
        payload = _b64e(claims.model_dump_json().encode())
        return f"{payload}.{self._sign(payload)}"

    def verify(self, token: str, session_id: str, tool: str,
               now: float | None = None) -> CapClaims:
        try:
            payload, sig = token.split(".")
        except ValueError:
            raise CapabilityError("malformed token") from None

        if not hmac.compare_digest(sig.encode(), self._sign(payload).encode()):
            raise CapabilityError("bad signature")

        try:
            claims = CapClaims.model_validate_json(_b64d(payload))
        except (ValidationError, ValueError) as e:
            raise CapabilityError("malformed claims") from e

        now = time.time() if now is None else now
        if now >= claims.expires_at:
            raise CapabilityError("expired")
        if claims.session_id != session_id:
            raise CapabilityError("wrong session")
        if claims.tool != tool:
            raise CapabilityError("wrong tool")
        return claims
