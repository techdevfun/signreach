# Contributing

Thanks for looking. signreach is a small zero-dependency TypeScript
project: `npm ci`, `npm test`, `npm run lint`.

Rules that keep the tool trustworthy:

- Secret values are never read or printed - names only.
- A workflow that cannot be parsed is UNKNOWN, never SAFE.
- New rules need a fixture that fails before the rule and passes after.
- Public content is ASCII English only (scripts/preflight.js enforces it).
