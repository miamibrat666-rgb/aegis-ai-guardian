"""Regression tests for the approved AEGIS avatar profile."""
from dataclasses import FrozenInstanceError

import pytest

from aegis.avatar_profile import AEGIS_AVATAR


def test_approved_avatar_design_is_pinned():
    assert AEGIS_AVATAR.design_id == "aegis-guardian-concept-v1"
    assert AEGIS_AVATAR.hair == "silver"
    assert AEGIS_AVATAR.eyes == "vivid blue"
    assert AEGIS_AVATAR.forehead_emblem == "glowing blue triangular emblem"
    assert AEGIS_AVATAR.clothing == "black and blue high-tech armored suit"
    assert AEGIS_AVATAR.chest_emblem == "AEGIS eagle/phoenix shield"
    assert AEGIS_AVATAR.core_values == (
        "Protect life",
        "Prevent harm",
        "Act responsibly",
    )


def test_avatar_profile_cannot_be_mutated_at_runtime():
    with pytest.raises(FrozenInstanceError):
        AEGIS_AVATAR.hair = "changed"
