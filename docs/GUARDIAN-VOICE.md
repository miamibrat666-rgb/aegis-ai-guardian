# AEGIS Guardian Voice

## First implementation

The public AEGIS landing page includes an optional browser-based voice panel using the Web Speech API (`speechSynthesis`).

- Uses speech voices already installed or exposed by the user's browser/device.
- Requests a slightly lower pitch and slower speaking rate for a calm, measured delivery.
- Lets the user choose an available voice, edit the spoken message, speak, and stop playback.
- Does not request microphone permission, record audio, transmit message text to the AEGIS API, or execute spoken commands.
- Voice playback is local to the browser and depends on browser/OS support and installed voices.

## Limitations

Web Speech API does not provide a portable guarantee of voice gender, exact timbre, or deepness. The interface therefore describes the intended sound but does not promise that every device will have a matching voice. A dedicated licensed text-to-speech provider could be integrated later, with explicit configuration, cost approval, privacy review, and a provider-neutral adapter.

## Safety and privacy requirements for future work

- No always-on microphone or background listening by default.
- Any future speech recognition must be opt-in, visibly active, and permission-gated.
- Never execute sensitive actions solely from a spoken phrase; require normal authenticated authorization and confirmation.
- Avoid reading sensitive incident details aloud unless the operator explicitly chooses to do so.
- Do not imply that the voice is a human, law-enforcement authority, or connected to unrelated AI systems.
- Critical-infrastructure controls remain outside the voice feature. Voice may announce advisories but must not actuate OT/SCADA equipment.

## Verification

Manually test in supported desktop and mobile browsers:
1. Confirm voice list populates (some browsers populate asynchronously).
2. Play the default greeting and a user-edited message.
3. Change voice and confirm selection is respected.
4. Stop playback while speaking.
5. Test a browser with speech synthesis unavailable and confirm graceful fallback.
6. Confirm no microphone permission prompt and no network request is made when speaking.

This is a user-interface feature, not an AI voice model and not a server-side alert-delivery system.
