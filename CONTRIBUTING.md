# Contributing to PTESG

Thanks for helping. PTESG is a small, stdlib-only, defensive tool, so contributions that keep it that way are the easiest to accept.

## Ground rules

- **Defensive only.** No exploit code, drainer code or anything that takes funds.
- **Never execute or fetch.** Changes must not make PTESG open scanned links, sign, approve or send transactions, or hold keys.
- **Stdlib only.** No third-party runtime dependencies.
- **No secrets or personal data** in code, tests or examples. Use obviously fake values.

## Workflow

1. Fork and branch.
2. Add or change tests in `tests/`. New rules need at least one positive and one negative test.
3. Run the checks:
   ```bash
   python3 -m unittest discover -s tests
   python3 guard.py scan-repo .
   ```
4. Open a pull request describing what changed and why. If a change affects a verdict, say what it does to false positives.

## Reporting security issues

Do not open a public issue for vulnerabilities. See [SECURITY.md](SECURITY.md).
