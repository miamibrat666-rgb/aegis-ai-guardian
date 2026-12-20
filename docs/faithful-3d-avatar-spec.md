# Faithful 3D AEGIS Guardian Avatar

## Goal
Create a real-time, rigged 3D avatar for the existing AEGIS voice page. The approved avatar artwork in `index.html` is the canonical visual reference and must not be modified or replaced.

## Non-negotiable visual requirements
- Faithfully reproduce the existing illustration's face, hair, silhouette, outfit/armor, colors, and emblem.
- Do not redesign the character as a photorealistic human.
- Keep the current approved 2D artwork intact as the fallback and reference.
- Any material visual deviation requires explicit owner approval before merge.

## Required 3D asset
Deliver a rigged `.glb` (preferred) or `.gltf` model with:
- Head/neck and upper-body controls for restrained idle motion.
- Facial rig or blend shapes for blinking and speech visemes (at minimum jaw open/close; preferably standard visemes).
- Separate material groups for hair, face, armor, and emblem to preserve the reference palette and details.
- Optimized geometry and textures suitable for mobile browsers.
- Documented license and provenance for every source asset.

A single flat raster image cannot be converted into a faithful, articulated 3D character by CSS or a Three.js viewer alone. The model must be authored and rigged from the reference artwork; do not ship a fake 3D plane as the finished result.

## Web integration requirements
- Use a self-hosted, pinned Three.js dependency and load the model locally; no third-party model CDN.
- Add a responsive WebGL viewer on `/voice-preview` with graceful fallback to the existing approved image if WebGL or model loading fails.
- Animate subtle idle breathing/head motion and natural blinking; keep motion restrained.
- Drive mouth movement from speech playback. Browser `speechSynthesis` does not expose reliable phoneme/viseme timing, so either:
  1. implement clearly labelled approximate speech-activity jaw animation using locally available audio analysis, if speech output can be captured without microphone access; or
  2. add a speech provider that returns audio plus viseme timing, only after provider choice, privacy review, and explicit approval.
- Never request microphone access or record the user. Do not send entered speech text to a server.
- Add a user control to pause avatar animation and respect `prefers-reduced-motion`.
- Keep voice stop/cancel behavior synchronized so the mouth stops when speech stops.

## Acceptance tests
1. The existing approved image remains unchanged in the page source/fallback.
2. The GLB loads on current desktop and mobile browsers; failures return to the 2D fallback without breaking voice controls.
3. The avatar visibly has depth and articulated head/upper-body movement, not a textured flat plane.
4. Blink and jaw animation run; jaw animation stops on speech end, cancel, or error.
5. No microphone permission prompt, audio recording, or transmission of typed speech text occurs.
6. Keyboard controls, screen-reader status, reduced-motion preference, and pause control work.
7. Automated checks cover missing/corrupt model assets, WebGL unavailable, and speech cancellation.

## Current blocker / handoff
The repository currently contains only the approved raster avatar image and browser-native speech synthesis. It does not contain a rigged 3D model. A qualified 3D modeling/rigging step is required to create the GLB from the approved artwork. Do not merge a placeholder model or claim the avatar is 3D until that asset and the acceptance tests are present.

## Deployment policy
This is a proposal only. Keep the production page unchanged until the model is complete, reviewed, tested, and separately approved for merge and deployment.
