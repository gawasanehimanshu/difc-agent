"""Taint labels for DIFC-Agent.

Each label has two independent dimensions (classic DIFC lattice):
- integrity:       how much we trust WHERE the data came from
- confidentiality: how SECRET the data is

Mixing data (join) keeps the LOWEST integrity and HIGHEST confidentiality.
"""
from __future__ import annotations

from enum import IntEnum
from functools import reduce

from pydantic import BaseModel, ConfigDict


class Integrity(IntEnum):
    UNTRUSTED = 0   # web pages, emails, third-party APIs
    SANITIZED = 1   # untrusted data that passed the quarantined sanitizer
    TRUSTED = 2     # direct input from the authenticated user


class Confidentiality(IntEnum):
    PUBLIC = 0        # may leave the organization
    INTERNAL = 1      # business mail and records: internal destinations only
    CONFIDENTIAL = 2  # credentials and secrets: never posted or sent


class Label(BaseModel):
    model_config = ConfigDict(frozen=True)

    integrity: Integrity
    confidentiality: Confidentiality = Confidentiality.PUBLIC

    def join(self, other: Label) -> Label:
        """Label of data derived from both self and other."""
        return Label(
            integrity=min(self.integrity, other.integrity),
            confidentiality=max(self.confidentiality, other.confidentiality),
        )

    def __str__(self) -> str:
        return f"{self.integrity.name}/{self.confidentiality.name}"


# Convenience constants
TRUSTED = Label(integrity=Integrity.TRUSTED)
SANITIZED = Label(integrity=Integrity.SANITIZED)
UNTRUSTED = Label(integrity=Integrity.UNTRUSTED)
UNTRUSTED_INTERNAL = Label(integrity=Integrity.UNTRUSTED,
                           confidentiality=Confidentiality.INTERNAL)
CONFIDENTIAL = Label(integrity=Integrity.TRUSTED, confidentiality=Confidentiality.CONFIDENTIAL)


def join_all(*labels: Label) -> Label:
    """Join any number of labels. No inputs -> TRUSTED/PUBLIC (identity element)."""
    return reduce(lambda a, b: a.join(b), labels, TRUSTED)
