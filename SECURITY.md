# Security Policy

## Reporting a vulnerability

Please report privately through GitHub's **Report a vulnerability** (Security advisories) instead of opening a public issue. Do not attach real keys, firmware images, or decrypted output.

## In scope

- Key material leaking through output, logs, exceptions, or `repr`.
- Container parsing issues: out-of-bounds reads, unsafe component names, path traversal in `extract`.
- Any code that writes outside a requested output path.

## Out of scope

- Whether a camera accepts a repacked package.
- Firmware flashing or device damage.
- Issues that require the attacker to already control the input package and the local key files.
