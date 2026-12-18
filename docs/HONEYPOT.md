# AEGIS Defensive Honeypot

The low-interaction honeypot is a decoy listener for a server, network, or
application that you own or are explicitly authorized to protect.

## Run locally

```bash
python -m aegis.honeypot
```

By default it listens only on `127.0.0.1:8081`. To expose it on a network,
an administrator must deliberately choose a suitable bind address and configure
firewall rules:

```bash
python -m aegis.honeypot --host 0.0.0.0 --port 8081
```

Visit a decoy route such as `http://127.0.0.1:8081/admin` to create a test event.
Events are appended to `.aegis/honeypot.jsonl`.

## What it records

- UTC timestamp
- Source IP address
- HTTP method
- Decoy route (query strings are removed)
- User-Agent header

It does not record request bodies, passwords, tokens, uploaded files, private
messages, or browser/device contents. It never activates cameras or microphones,
runs code on visitors' devices, attacks source addresses, or traps devices in
loops. It returns a normal 404 response. It is a detection and evidence-preservation
component, not an attribution system: an IP address does not prove who operated
the connection.

## Operational safeguards

- Use only on infrastructure you own or administer with permission.
- Restrict access to the event log; it contains network identifiers.
- Set an appropriate retention period and delete records when no longer needed.
- Keep the listener isolated from production systems and do not place real secrets
  or real user data in decoy locations.
- Review events before any external escalation. Preserve original logs and use
  lawful incident-response channels.
- This is a minimal prototype, not a complete intrusion-detection or blocking
  product. Pair it with firewall controls, patching, MFA, backups, and professional
  monitoring before production use.
