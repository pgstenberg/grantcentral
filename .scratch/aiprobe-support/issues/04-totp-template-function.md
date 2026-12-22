# 04: `totp()` template function for second-factor logins

**What to build:** a template function `{{ totp(secret) }}` that computes the current RFC 6238 code from a base32 secret, usable wherever templates are rendered (login script `value`s first of all, also `request` fields). Flows that log in with a second factor (a TOTP authenticator after the password page) can then finish without a person.

```toml
login_script = [
  { fill = "#userName", value = "{{ username }}" },
  { fill = "#password", value = "{{ secrets.password }}" },
  { click = "form button[type=submit]" },
  { fill = "#totp", value = "{{ totp(secrets.totp_seed) }}" },
  { click = "form button[type=submit]" },
]
```

- Signature: `totp(secret, algorithm="SHA1", digits=6, period=30, offset=0)`. `algorithm` is `SHA1`, `SHA256` or `SHA512`; `digits` 6 to 8; `period` 1 to 300 s; `offset` a whole number of periods (`-1` gives the previous code, for tests of the server's window and of code reuse).
- The secret is base32 (RFC 4648, case-insensitive, padding and spaces optional). An invalid secret is a template error that names the problem, never the secret.
- HMAC from aws-lc-rs (`hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY`, `HMAC_SHA256`, `HMAC_SHA512`): no new crypto crate. Base32 decoding is small enough to write in place (no new dependency).
- Time comes from the same clock as `now()`, so tests can fix it.
- The code is a secret: a value rendered by `totp()` is registered with the report's redactor like `secrets.*` values, so `RunReport::redacted()` hides it.

**Blocked by:** None

**Status:** wontfix

- [ ] `template.rs`: `totp` with the arguments above, base32 decoder, dynamic truncation per RFC 4226 §5.3.
- [ ] Unit tests against the RFC 6238 Appendix B vectors (SHA1, SHA256, SHA512 at the listed times, 8 digits) and a base32 edge-case test (lowercase, spaces, padding, invalid characters).
- [ ] Redaction: a code rendered in a login script does not appear in a redacted report (test).
- [ ] `docs/reference.md`: the function, its arguments, that the seed belongs in `secrets`, and an example login script.
- [ ] e2e: optional; the e2e OP has no TOTP. A unit test that renders a login script value is enough.

Raised by AIProbe (ticket 38, then 108): login profiles refuse TOTP until this exists; AIProbe then seeds each lab user with a known test seed.

2026-12-22: AIProbe computes codes with a TOTP stub in its lab instead: a flow fetches the current code from the stub with a `request` step and types it with `{{ steps.<id>.body.code }}` (AIProbe ticket 108). Built on feat/totp-template and merged, then reverted on feat/aiprobe-support at the maintainer's request: GrantCentral stays unchanged for this.
