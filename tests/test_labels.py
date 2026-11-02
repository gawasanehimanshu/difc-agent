import pytest
from pydantic import ValidationError

from difc_agent.labels import (
    CONFIDENTIAL, SANITIZED, TRUSTED, UNTRUSTED,
    Confidentiality, Integrity, join_all,
)


def test_join_takes_lowest_integrity():
    assert TRUSTED.join(UNTRUSTED).integrity == Integrity.UNTRUSTED


def test_join_takes_highest_confidentiality():
    assert TRUSTED.join(CONFIDENTIAL).confidentiality == Confidentiality.CONFIDENTIAL


def test_join_is_commutative():
    assert UNTRUSTED.join(CONFIDENTIAL) == CONFIDENTIAL.join(UNTRUSTED)


def test_sanitized_mixed_with_untrusted_is_untrusted():
    assert SANITIZED.join(UNTRUSTED) == UNTRUSTED


def test_join_all_empty_is_trusted_public():
    assert join_all() == TRUSTED


def test_poisoned_email_plus_secret():
    mixed = join_all(TRUSTED, UNTRUSTED, CONFIDENTIAL)
    assert mixed.integrity == Integrity.UNTRUSTED
    assert mixed.confidentiality == Confidentiality.CONFIDENTIAL
    assert str(mixed) == "UNTRUSTED/CONFIDENTIAL"


def test_labels_are_immutable():
    with pytest.raises(ValidationError):
        TRUSTED.integrity = Integrity.UNTRUSTED
