# AEGIS Avatar Design Lock

## Approved design

The owner has selected the existing AEGIS guardian concept and instructed that
its appearance must remain unchanged. The canonical profile is defined in
`aegis/avatar_profile.py` as `AEGIS_AVATAR`.

The pinned visual traits are:

- Futuristic, humanlike female-presenting guardian.
- Silver hair and vivid blue eyes.
- Glowing blue triangular forehead emblem.
- Black-and-blue high-tech armored suit.
- AEGIS eagle/phoenix shield emblem on the suit.
- Futuristic command-center setting with holographic screens.
- Black, blue, and silver visual palette.

The AEGIS core values displayed with the design remain exactly:

1. Protect life.
2. Prevent harm.
3. Act responsibly.

## Change control

- Do not redesign, restyle, replace, or silently substitute the approved avatar.
- Any future change to the canonical profile or approved image asset requires
  the owner's explicit authorization before the change is proposed.
- Keep changes in a reviewed pull request; do not bypass the normal review and
  deployment process.
- The frozen Python dataclass prevents accidental mutation of the profile
  object during a running process. It is not cryptographic immutability and
  cannot prevent an authorized source-code change, compromised repository
  credentials, or a deployment from changing the program.
- Repository branch protection and required-owner review should be enabled by
  the repository owner to strengthen enforcement.

## Implementation status and limitation

The repository currently contains a landing page and browser speech controls,
but no avatar renderer or approved image asset. This change pins the design
specification for future integration and adds a regression test; it does not
install the concept-art image in the web page, create a login avatar, or make
the avatar visible in the running service. The original concept image must be
added as an asset before the UI can display those exact pixels.
