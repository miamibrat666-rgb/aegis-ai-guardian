"""Canonical AEGIS avatar design profile.

This pins the approved concept-art description for future UI integrations.
It does not itself render or install the avatar image.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class AvatarProfile:
    """Immutable-in-process description of the approved AEGIS avatar."""

    design_id: str
    presentation: str
    hair: str
    eyes: str
    forehead_emblem: str
    clothing: str
    palette: tuple[str, ...]
    chest_emblem: str
    setting: str
    core_values: tuple[str, ...]
    change_policy: str


AEGIS_AVATAR = AvatarProfile(
    design_id="aegis-guardian-concept-v1",
    presentation="futuristic female-presenting humanlike guardian",
    hair="silver",
    eyes="vivid blue",
    forehead_emblem="glowing blue triangular emblem",
    clothing="black and blue high-tech armored suit",
    palette=("black", "blue", "silver"),
    chest_emblem="AEGIS eagle/phoenix shield",
    setting="futuristic command center with holographic screens",
    core_values=(
        "Protect life",
        "Prevent harm",
        "Act responsibly",
    ),
    change_policy=(
        "Do not alter this approved design profile or substitute another "
        "avatar without the owner's explicit authorization."
    ),
)
