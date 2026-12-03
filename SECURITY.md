# Security policy

Pilotflame is a **prototype**. It has not been audited, and the released firmware is a *development* build: it prints diagnostics on USB, leaves debug access open and does not use the ESP32's Secure Boot or flash encryption. Someone with physical access to a powered-off development hub can read its flash. Please judge it with that in mind.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability. Use GitHub's private reporting instead: **Security → Report a vulnerability** on this repository.

Helpful in a report:

- what an attacker needs (network position, physical access, an invite, a member's phone …)
- what they gain (read messages, impersonate someone, keep chatting after the hub is off …)
- steps to reproduce, or a test against the simulator in `dev/`

You'll get an answer within a week. Fixes are released as soon as they are ready, and reporters are credited unless they prefer not to be.

## In scope

- the protocol and cryptography (Noise sessions, relay envelope, leases, offline mailbox, vault)
- the firmware core, the app and the self-hosted server setup in `server/`

## Known limitations (not vulnerabilities)

See [Current limits](docs/security.md#current-limits) and [Storage and visibility](docs/security.md#storage-and-visibility): metadata visible to relays, missing hardware protections in development builds, recipients who copy plaintext, and so on.
