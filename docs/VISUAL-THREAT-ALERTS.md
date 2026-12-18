# AEGIS visual threat alert

## Behavior

The public landing page provides a visual alert surface for a trusted host application integration.

- Normal: neutral status, no flashing.
- Warning: amber status panel, no flashing.
- Critical: red status panel and a full-viewport translucent red flash.
- Reduced-motion preference: disables both flashing animations.
- Acknowledge: stops the local flashing display and marks the display acknowledged; it does not close the server incident.
- Mark resolved: clears the local display only; the operator must verify resolution in the authorized incident system.

## Browser integration event

A trusted, authenticated host application may dispatch a validated same-page event:

```javascript
window.dispatchEvent(new CustomEvent("aegis:alert", {
  detail: {
    severity: "critical", // "warning" or "critical"
    message: "A critical monitoring alert requires operator review.",
    incident_id: "opaque-incident-reference"
  }
}));
```

The landing page is not itself an authenticated event receiver and does not poll the monitoring API. Do not let arbitrary third-party scripts dispatch trusted alerts. The production operator console must validate source identity, authorization, severity, and incident metadata before dispatching this event.

## Safety and operational limits

- The alert is advisory UI, not a certified alarm or life-safety notification system.
- It does not issue commands, isolate equipment, or control PLC/RTU/SCADA, medical, transport, or other critical systems.
- Browser acknowledgement and clear actions are local presentation state only.
- Do not include sensitive personal or operational details in the visible message.
- Do not rely on color alone: text labels identify warning and critical states.
- Reduced-motion settings are respected to avoid flashing-related accessibility risks.
- A production deployment needs authenticated event delivery, durable incident state, audit history, delivery retry, and independent accessibility/security testing.
