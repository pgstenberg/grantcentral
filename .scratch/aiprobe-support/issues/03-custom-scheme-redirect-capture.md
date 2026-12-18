# 03: Capture an authorization response at a custom-scheme redirect URI (Chromium login)

**What to build:** `login = "chromium"` catches the authorization response through a CDP `Fetch.requestPaused` pattern on the redirect URI (`grantcentral-core` 0.0.5, `login.rs`, `chromium::drive_page`). That works for `http(s)` redirects, which Chromium requests over the network. A native-app redirect URI with a private-use scheme (RFC 8252 §7.1, `com.example.app:/callback`) is never requested: Chromium hands it to the operating system's protocol handler (or fails with `ERR_UNKNOWN_URL_SCHEME`), so no `requestPaused` event fires, nothing is captured, and the step waits out its timeout (default 300 s) and fails with "timed out ... waiting for the authorization response".

Make the Chromium driver able to finish a flow whose redirect URI uses a custom scheme, for example by also listening for the navigation to that URL (`Page.frameRequestedNavigation`, `Page.navigatedWithinDocument` or the `Network.requestWillBeSent` event for the redirect response's `Location`, whichever Chromium reports for a non-http scheme; this needs a spike) and by reading the `Location` header of the authorization server's final 302. The driver then returns the same `Callback` (URL and parameters) as for an http(s) redirect, and `matches_redirect` keeps comparing scheme, host and path (for `com.example.app:/callback` there is no host or port).

**Blocked by:** None

**Status:** ready-for-agent

- [ ] Spike which CDP event or response header reports the navigation to a custom-scheme URL in headless Chromium (not verified: the `Fetch` interception is the only mechanism the current code uses).
- [ ] `chromium::drive_page` returns the callback for a custom-scheme redirect (query and fragment parameters, as for http(s)); the browser is not left on an error page.
- [ ] `matches_redirect` handles schemes without an authority (`com.example.app:/callback`), with a unit test.
- [ ] Unit/e2e test against the OP the e2e suite already uses, registering a redirect URI `com.example.test:/cb`.
- [ ] `docs/reference.md`: say that custom-scheme redirects are supported with `login = "chromium"` (and that `http` login follows `Location` headers only).
- [ ] The default timeout stays 300 s; a flow can already shorten it with `timeout` on the `authorize` step.

Raised by AIProbe (ticket 52): until this lands, AIProbe does not run browser-based playbooks against clients that have only custom-scheme redirect URIs (reason in its report: "custom-scheme redirect only; authorization response not capturable").
