# Faithful 3D AEGIS Guardian Avatar

## Goal
Build a real-time rigged 3D avatar faithfully recreating the approved artwork embedded in `index.html`. The illustration remains the canonical reference and fallback. Do not redesign it as a photorealistic human or alter the approved artwork.

## Required asset
A properly authored and rigged `.glb`/`.gltf` model is required. It must include head/neck and upper-body controls, natural blink controls, and jaw/speech visemes; separate face, hair, armor, and emblem materials; mobile-appropriate geometry/textures; and documented asset provenance/licensing.

A flat raster image cannot become a faithful articulated 3D character through CSS or a Three.js viewer alone. Do not ship a textured plane or placeholder and call it finished.

## Integration requirements
- Self-host and pin Three.js; load the model locally, not from a third-party model CDN.
- Add a responsive WebGL viewer to `/voice-preview`; preserve the existing image as fallback if WebGL/model loading fails.
- Add restrained idle breathing/head movement and blinking; provide pause and respect `prefers-reduced-motion`.
- Synchronize jaw animation with speech and stop it on speech end, cancel, or error.
- Browser `speechSynthesis` does not expose reliable viseme timing. Use approximate local speech activity only if output can be analyzed without microphone access, or propose a TTS provider with viseme timing after privacy review and explicit approval.
- Never request microphone access, record the user, or send typed speech text to a server.

## Acceptance tests
1. Approved artwork remains unchanged and is available as fallback.
2. Real 3D depth and articulated head/upper-body motion; not a flat plane.
3. Blink and jaw animation work and stop correctly.
4. Model-load/WebGL failures gracefully preserve existing voice controls.
5. No microphone prompt, recording, or speech-text transmission.
6. Mobile, keyboard, screen-reader, reduced-motion, and pause behavior are tested.

## Current blocker
The repository currently contains only the approved raster image and browser-native speech synthesis; no rigged 3D model exists. A 3D modeling/rigging step must produce the GLB from the approved artwork before complete 3D animation can be delivered. Do not claim completion until the asset and acceptance tests exist.

## Deployment
Proposal only. Production must remain unchanged until the model is complete, reviewed, tested, and separately approved for merge and deployment.
