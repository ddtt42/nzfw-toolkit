# Contributing

Thanks for helping. Keep changes small and focused.

## Ground rules

- **Never commit** firmware, decrypted modules, keys, or captured memory. The `.gitignore` blocks common extensions; do not bypass it.
- Run the tests before opening a pull request:

  ```bash
  uv run --extra dev pytest -q
  ```

- Keep the cryptography modular: reusable functions in `crypto/`, container logic in `container.py`, model differences in `profiles/`.
- New behavior needs a test. Prefer behavior-level assertions over re-implementing the code in the test.
- Do not add code that prints or logs key material.

## Reporting issues

- Bugs and feature requests: normal GitHub issues (no sensitive data).
- Security problems: see [SECURITY.md](SECURITY.md).
