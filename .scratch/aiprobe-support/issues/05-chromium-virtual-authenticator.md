# 05: Virtual WebAuthn authenticator for Chromium logins (passkeys)

**What to build:** an option on `login = "chromium"` steps that attaches a Chrome DevTools Protocol virtual authenticator (`WebAuthn.enable`, `WebAuthn.addVirtualAuthenticator`) to the page before the login starts, so a flow can register and use passkeys without hardware. Generic: any suite that tests a passkey login or passkey enrolment needs it.

```toml
[[steps]]
id = "login"
type = "authorize"
login = "chromium"

[steps.authenticator]                 # absent: no virtual authenticator (today's behaviour)
protocol = "ctap2"                    # ctap2 | u2f
transport = "internal"                # internal | usb | nfc | ble | hybrid
has_resident_key = true
has_user_verification = true
is_user_verified = true               # false: the authenticator answers without user verification
automatic_presence_simulation = true
credentials = [                       # optional: preloaded credentials (WebAuthn.addCredential)
  { id = "{{ secrets.passkey_credential_id }}", rp_id = "{{ vars.rp_id }}", private_key = "{{ secrets.passkey_private_key }}", user_handle = "{{ vars.passkey_user_handle }}", sign_count = 0, resident = true },
]
```

- The authenticator lives for the step's browser session and is removed with it. Several `authorize` steps in one flow that share a browser session share the authenticator, so a flow can register a passkey in one step and log in with it in the next.
- `private_key` is a base64url PKCS#8 key (what `WebAuthn.addCredential` takes); it is a secret and is redacted like `secrets.*`.
- After the step, the step result exposes the authenticator's credentials without private keys (`WebAuthn.getCredentials`: id, rp_id, user_handle, sign_count), so a later step or assertion can check, for example, that the sign count moved.
- Settings that only a test authenticator has (user verification off while claiming it is on, a fixed sign count) are what make negative tests possible: `is_user_verified = false`, and `sign_count` pinned by re-adding the credential.
- Only the `chromium` driver supports it; the `http` driver refuses a step with `authenticator` (a software authenticator that builds signed responses over plain HTTP is out of scope).

**Blocked by:** None

**Status:** done (merged into feat/aiprobe-support 2026-12-22)

- [x] Spike: chromiumoxide 0.9's generated CDP types include the `WebAuthn` domain (`chromiumoxide_cdp::cdp::browser_protocol::web_authn`); check that headless Chromium in the image honours it (not verified).
- [x] Model: `authenticator` table on `authorize` with `deny_unknown_fields`, defaults as above, size caps on `credentials`.
- [x] `login.rs` / `chromium::drive_page`: enable the domain and add the authenticator (and credentials) before navigation; remove it at the end of the session.
- [x] Step result: the credentials list without private keys.
- [x] Redaction of `private_key`.
- [x] Tests: model parsing; an e2e or integration test against a small local WebAuthn page (registration then assertion) if the e2e setup allows; otherwise a unit test of the CDP command sequence.
- [x] `docs/reference.md`: the table, the credential output, that only `chromium` supports it.

Raised by AIProbe (ticket 109): passkey playbooks (user verification not enforced, cloned-authenticator counter, relying-party id and origin checks, credential bound to another user).

2026-12-22: as built, each `authorize` step still starts its own browser, so steps do not share a live authenticator. Instead the run keeps the credentials (with their private keys, never reported) and adds them again to the next `authorize` step that has an `authenticator`; a step's own `credentials` replace carried ones with the same `id` (how a sign count is pinned). Chromium counts registration as the first use, so a new passkey reads `sign_count == 1`. Tested against headless Chromium 136; `u2f` and the non-internal transports are untested.
