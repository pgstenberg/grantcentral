# Reference

Everything a GrantCentral project can contain and every command that runs it.
New here? Start with [Getting started](getting-started.md).

## Projects

```
grantcentral.toml               name, default_environment
environments/dev.toml           committed: variables, secret references, [client] defaults
environments/dev.local.toml     git-ignored overrides (literal secrets are fine here)
flows/**/*.toml                 one flow per file
.grantcentral/schema/*.json     JSON schemas for editor validation (`grantcentral schema --write`)
```

Files written by `init` start with a `#:schema` comment, so TOML editors
such as Taplo/Even Better TOML validate and complete them.

## Environments

```toml
[vars]                                     # {{ issuer }}, {{ client_id }}
issuer = "https://idp.example.com"
client_id = "grantcentral-dev"

[secrets]                                  # {{ secrets.client_secret }}, redacted from reports
client_secret = { env = "GC_DEV_CLIENT_SECRET" }   # CI
# client_secret = { keyring = "dev/client_secret" } # OS keychain
# client_secret = { file = "/run/secrets/cs" }      # mounted secret
# client_secret = "literal"                         # only in *.local.toml

[client]
issuer = "{{ issuer }}"
client_id = "{{ client_id }}"
client_secret = "{{ secrets.client_secret }}"
redirect_uri = "http://127.0.0.1/callback"  # no port: a free one per run (RFC 8252 §7.3)
scope = "openid profile"
```

Precedence is, from lowest to highest: flow `[vars]`, environment, `*.local.toml`, `--var key=value`.
A flow's `[client]` table overrides the environment's field by field.

| `[client]` key | Meaning |
|---|---|
| `issuer`, `client_id`, `client_secret`, `redirect_uri`, `scope` | the basics |
| `auth_method` | `none`, `client_secret_basic`, `client_secret_post`, `client_secret_jwt`, `private_key_jwt`, `tls_client_auth`, `self_signed_tls_client_auth`. Inferred when unset. |
| `signing_key`, `signing_alg` | JWK or PEM key for private_key_jwt, request objects and JWT bearer assertions |
| `assertion_audience` | `issuer` (default, per RFC 7523bis), `endpoint`, or a URL |
| `decryption_key` | key for encrypted ID tokens, UserInfo and introspection responses |
| `dpop`, `dpop_key`, `dpop_alg` | DPoP (RFC 9449); a key is generated per run unless `dpop_key` is set |
| `tls_cert`, `tls_key`, `ca_cert`, `insecure` | mutual TLS (RFC 8705) and trust settings |
| `endpoints` | per-endpoint overrides, e.g. `{ token_endpoint = "..." }`, for servers without discovery |
| `timeout` | HTTP timeout in seconds (default 30) |

## Flows

```toml
name = "Authorization code with PKCE"
tags = ["smoke"]

[[steps]]
type = "discover"

[[steps]]
id = "login"
type = "authorize"            # PKCE S256 by default
par = true                    # RFC 9126
request_object = "signed"     # RFC 9101 (also "encrypted", "unsigned" for negative tests)
login = "chromium"            # how the user agent is driven (see below)
login_script = [
  { fill = "#username", value = "{{ username }}" },
  { fill = "#password", value = "{{ secrets.password }}" },
  { click = "button[type=submit]" },
  { click = "#consent", optional = true },
]

[[steps]]
id = "tok"
type = "token"
assert = ["status == 200", "body.expires_in > 0", "claims.id_token.sub"]
capture = { refresh = "body.refresh_token" }

[[steps]]
name = "a reused code is rejected"
type = "token"
code = "{{ steps.login.callback.code }}"
expect = "error"
assert = ["body.error == 'invalid_grant'"]
```

Every step accepts:

- `id`: makes the result available as `steps.<id>` in later steps.
- `name`
- `when`: an expression; the step is skipped when it is false.
- `expect`: `success` (the default), `error` for negative tests, or `any`.
- `assert`: a list of expressions.
- `capture`: variables to set from expressions over the result.

| `type` | Does | Notable options |
|---|---|---|
| `discover` | RFC 8414 / OIDC discovery and the JWKS | `issuer`, `url`, `well_known = auto\|oauth\|openid` |
| `discover_resource` | RFC 9728 protected resource metadata | `resource`, `url` |
| `audit` | metadata against RFC 9700, 9207, 10017, 8252, ... | `profile = confidential\|browser\|native` |
| `register` / `manage_client` | RFC 7591 / RFC 7592 | `metadata`, `initial_access_token`, `action = read\|update\|delete` |
| `authorize` | front-channel request and response | `response_type`, `response_mode`, `pkce`, `par`, `request_object`, `duplicate_params`, `request_uri`, `authorization_details`, `resource`, `acr_values`, `max_age`, `prompt`, `claims`, `dpop_jkt`, `params`, `remove`, `login`, `login_script` |
| `token` | any grant | `grant_type` (`authorization_code`, `refresh_token`, `client_credentials`, `password`, `token_exchange`, `jwt_bearer`, `saml2_bearer`, `device_code`, or any URI), grant parameters, `assertion_claims`, `validate_access_token`, `headers`, `params`, `remove` |
| `device` | RFC 8628 with polling | `scope`, `poll`, `login`, `login_script` (`{{ session.user_code }}` is available) |
| `introspect` | RFC 7662, JWT responses per RFC 9701 | `token`, `token_type_hint`, `jwt_response` |
| `revoke` | RFC 7009 | `token`, `token_type_hint` |
| `userinfo` | OIDC UserInfo, JSON or JWT | `method`, `access_token` |
| `request` | call a protected resource, or any URL | `url`, `method`, `headers`, `json`/`form`/`body`, `auth = auto\|bearer\|bearer_body\|bearer_query\|dpop\|none`, `cookies` |
| `validate_jwt` | ID token, RFC 9068 access token, or generic JWT | `token`, `profile`, `audience` |
| `wait` | sleep | `seconds` |
| `browse` | open a page in the user agent, run a script, describe where it stopped | `url`, `login = chromium\|http`, `login_script`, `timeout`; result: `url`, `title`, `status`, `text`, `forms` |

`params` adds or replaces request parameters and `remove` drops default ones.
Together they make it easy to send malformed requests on purpose.

**Templates and expressions** use minijinja. Strings are templates
(`"{{ issuer }}/x"`). `assert`, `capture` and `when` take expressions such as
`'openid' in body.scope`. Both can use:

- your variables at the top level;
- `vars`, `secrets` and `client`;
- `session`: the protocol state, e.g. `session.access_token`, `session.dpop_jkt`, `session.nonce`, `session.metadata.*`;
- `steps.<id>`: results of earlier steps;
- in `assert` and `capture` only, the step's own result: `status`, `headers`, `body`, `claims`, `callback`, `challenge`, `error`, `checks`, ...

Filters: `jwt` (decode), `b64url`, `b64url_decode`, `sha256`. Functions: `now()` and `random(n)`.
A string that is exactly one `{{ expr }}` and evaluates to an object or array keeps that structure.

**Checks** are protocol validations GrantCentral runs on every response, each
citing the spec section. Examples: `state` matches, `iss` matches (RFC 9207),
ID token signature, `nonce` and `at_hash`, `token_type` is `DPoP`,
`Cache-Control: no-store`, `cnf.jkt` matches the DPoP key. A failed
error-level check fails the step unless `expect = "error"`. Warnings and info
checks are reported without failing it.

## Logging in

| `login` | How the authorization response comes back |
|---|---|
| `system` (default) | Opens the system browser. A loopback listener catches the redirect, including `form_post` and fragment responses. |
| `chromium` | Headless Chromium runs `login_script` and intercepts the navigation to the redirect URI, so non-loopback redirect URIs work too. Failures save a screenshot to `.grantcentral/screenshots/`. |
| `http` | Follows redirects with a cookie jar; for test IdPs or SSO sessions that need no form. |
| `manual` | Prints the URL and waits for you to paste the redirected URL. |

### Continuing a browser session over HTTP

Each flow has one cookie jar for its user agent. Logins (`chromium` and `http`) and `browse` steps add the cookies they end up with; a `request` step with `cookies = true` sends the jar's cookies for its URL and keeps the ones the response sets. Nothing else uses the jar, so flows without `cookies = true` behave as before. Together with `browse`, this tests multi-step logins: stop at a page, then resubmit its form with a field changed or missing.

```toml
[[steps]]
id = "otp_page"
type = "browse"
url = "{{ session.metadata.authorization_endpoint }}?client_id={{ client.client_id }}&response_type=code&scope=openid&redirect_uri={{ client.redirect_uri }}"
login = "chromium"
login_script = [
  { fill = "#username", value = "{{ username }}" },
  { fill = "#password", value = "{{ secrets.password }}" },
  { click = "[type=submit]" },
  { wait = "form" },
]
assert = ["forms | length > 0"]

[[steps]]
name = "an empty second factor is refused"
type = "request"
url = "{{ steps.otp_page.forms[0].action }}"
auth = "none"
cookies = true
form = { otp = "" }
expect = "error"
```

`steps.<id>.forms` lists each form's absolute `action`, `method`, `id` and `fields` (inputs, textareas and selects with their values, hidden ones included). Sent cookies appear in the report's request headers.

`grantcentral run --login chromium` overrides every step, which is the usual
setting for CI. Point `--chrome` or `CHROME` at the browser, and add
`--no-sandbox` inside containers.

## CI

```yaml
- run: grantcentral -C idp-tests run --env staging --login chromium --no-sandbox --junit report.xml --json report.json
  env:
    GC_STAGING_CLIENT_SECRET: ${{ secrets.GC_STAGING_CLIENT_SECRET }}
    CHROME: /usr/bin/chromium
```

Exit codes: `0` all flows passed, `1` a flow failed, `2` usage or
configuration error. Reports and logs mask secret values, including their
URL-encoded and JSON-escaped forms, and `Authorization: Basic` headers.

### Container image

Each release publishes `ghcr.io/grantcentral/grantcentral` for `linux/amd64`
and `linux/arm64`, in two variants:

| Tag | Contents | Pick it for |
|---|---|---|
| `X.Y.Z`, `latest` | `grantcentral`, git, CA certificates and Chromium, with `CHROME` and `GRANTCENTRAL_NO_SANDBOX=true` set | `--login chromium` |
| `X.Y.Z-slim`, `slim` | the same without Chromium, tens of MB | `http` logins and token-only flows |

Pin a version in pipelines. Pre-releases get only their version tag and never
move `latest` or `slim`.

```sh
docker run --rm -v "$PWD:/work" --user "$(id -u):$(id -g)" -e GC_STAGING_CLIENT_SECRET \
  ghcr.io/grantcentral/grantcentral:X.Y.Z run --env staging --login chromium --junit report.xml
```

The entrypoint is `grantcentral` and the working directory is `/work`. The
image runs as a non-root user (UID 10001); `--user` runs it as you instead, so
the reports and screenshots it writes to `/work` belong to you. Pass `env`
secrets with `-e` (`-e NAME` copies the value from your shell). Some things
don't work in a container:

- `login = "system"` has no browser to open. Use `chromium` or `http`.
- `keyring` secrets have no Secret Service. Use `env`, or `file` with a mounted file.
- `login = "manual"` reads the pasted URL from stdin, so add `-it`.

The web UI needs a non-loopback bind and a fixed port to publish:

```sh
docker run --rm -v "$PWD:/work" -p 8080:8080 -e GRANTCENTRAL_BIND=0.0.0.0 -e GRANTCENTRAL_PORT=8080 \
  ghcr.io/grantcentral/grantcentral serve --no-open
```

Open the URL it prints. Its token travels over plain HTTP, so anyone who can
see the traffic can use the UI.

## The web UI

`grantcentral serve` binds to `127.0.0.1` and prints a URL carrying a random
token. Every API call must present that token. Requests whose `Host` header is
not `localhost` or an IP literal (any port) are refused, which blocks DNS
rebinding. The local process owns the filesystem, git, the loopback redirect
listener and the keychain.

`--bind` (or `GRANTCENTRAL_BIND`) takes another IP address to listen on, such
as `0.0.0.0` in a container, and `--port` (or `GRANTCENTRAL_PORT`) fixes the
port, which is otherwise a free one. Off loopback the UI is reachable from the
network and the token travels over plain HTTP, so `serve` warns about it.

The server checks the project files once a second, so files you add, remove or
edit in another editor show up in the UI right away. An open file reloads only
if it has no unsaved changes.

## Git

The web UI shows status and diffs, commit, pull
(fast-forward only) and push. It does this by running your installed `git`, so
SSH keys and credential helpers work as they do in your terminal. Branching
and conflict resolution are left to your usual git tools.

## Importing flows from a report

A JSON report (`grantcentral run --json report.json`) carries each flow's source next to its result. `grantcentral import report.json` copies those flows into the current project under `flows/imported/<name>/` (default name: the report's file name), so flows a teammate, a CI job or a tool that generates flows ran can be opened, rerun and edited here.

- Every flow is parsed with the normal schema first; one that does not parse is skipped and listed.
- Literal credentials (`client_secret`, `password`, keys, tokens, and values a report masked as `***`) become `{{ secrets.<name> }}` references; the command lists them so you can add them to an environment.
- Each imported flow gets the tag `imported` and a comment naming the report it came from.
- Existing files are not overwritten without `--force`.

## Flow libraries

A library is a directory of ready-made flows that a team shares, for example negative tests every IdP should pass. GrantCentral ships no library content; it reads libraries from local directories (a git checkout works). Layout:

```
my-library/
  library.toml        name = "negative-tests", version = "1.2.0", description, source (a URL, for people)
  flows/**/*.toml     ordinary flows, each with a [meta] table
```

```toml
name = "PKCE is required"
tags = ["pkce"]

[meta]
id = "pkce-required"                    # unique in the library: lowercase letters, digits, - and _
title = "Authorization code needs PKCE"
spec = ["RFC 9700 §2.1.1"]
refuses = "an authorization request without code_challenge"   # what a secure server must refuse

[[steps]]
type = "authorize"
pkce = "none"
expect = "error"
```

List libraries in `grantcentral.toml`:

```toml
[[libraries]]
path = "../idp-negative-tests"         # relative to the project root
```

- `grantcentral library list` shows each library's flows with their spec references and what they refuse.
- `grantcentral library add <id>` (or `<library>/<id>` when two libraries share an id) copies the flow to `flows/library/<library>/<id>.toml`, verbatim apart from a first comment naming the library and version. It does not overwrite without `--force`.
- `grantcentral library check <dir>` validates a library for its authors and CI: `library.toml`, every flow, and a unique `[meta].id` per flow.

`--path <dir>` on `list` and `add` uses a library the project does not list.

## Suggested variations (optional build)

Builds with the `suggest` feature (`cargo install grantcentral --features suggest`; not in the default binary or the image) add `grantcentral suggest <flow>`. It asks a model behind an OpenAI-compatible API, such as a local Ollama, for negative variations of a flow and saves each one as a draft. It never runs anything.

```toml
# grantcentral.toml
[suggest]
enabled = true                              # off unless set
endpoint = "http://127.0.0.1:11434/v1"      # loopback only, unless allow_remote = true
model = "qwen2.5:7b"
# allow_remote = true                       # send flows to a non-local endpoint (prints a notice)
# api_key_env = "OPENAI_API_KEY"            # bearer key from this env variable
```

```sh
grantcentral suggest flows/login.toml --count 3 [--report report.json]
```

- **Sent:** the flow with literal credentials replaced by `{{ secrets.* }}` references, its `[meta].spec` references, and with `--report` a summary of that flow's redacted result (step statuses, failures, failed check ids; no HTTP exchanges). Environment files and secret values are never sent.
- **Written:** each valid proposal as `flows/drafts/<flow>-<n>.toml` with `draft = true` and a name starting `Draft:`. Proposals that are not valid flows are skipped.
- **Drafts:** `grantcentral run` leaves out flows with `draft = true` unless `--include-drafts` is given or the file is named on the command line. Review a draft, then delete its `draft = true` line.

## Using grantcentral-core as a library

`grantcentral_core::run_flow(&project, "flows/x.toml", &opts, &io)` runs a flow from a project directory. To run a flow you built or generated in code, without writing files, use `run_flow_with`:

```rust
let input = FlowInput {
    file: "generated/pkce.toml",          // label in the report
    flow: &flow,                          // grantcentral_core::model::Flow
    environment: Some("lab"),             // label in the report
    env: &env,                            // grantcentral_core::model::EnvironmentFile
    secrets: BTreeMap::from([("client_secret".into(), value)]), // override env [secrets] of the same name
    root: &dir,                           // base for relative paths (ca_cert, keys, screenshots)
};
let report = run_flow_with(input, &opts, &io).await;
```

For the same flow and environment, both produce the same report. Secret values passed in are redacted like any other secret, and avoid setting process-wide env variables from a multi-threaded caller.

## Check ids

Every check in a report has a stable `id` next to its `name`. Names are written for people and may be reworded in any release; ids change only in a breaking release, so use ids to track a check across runs and upgrades (JSON reports, JUnit failure text, library callers). `{k}`, `{ep}` and `{claim}` stand for the field, endpoint or claim the check is about; `<what>.signature` is the signature check of a server-signed JWT (`id_token`, `access_token`, `introspection_response`, ...).

| Id | Name |
|---|---|
| `access_token.client_id` | client_id matches |
| `access_token.exp` | not expired |
| `access_token.iss` | iss matches the issuer |
| `access_token.jwt` | access token is a JWT |
| `access_token.typ` | typ is at+jwt |
| `access_token.{claim}.present` | {claim} present |
| `audit.client_auth.asymmetric` | asymmetric client authentication offered |
| `audit.device` | cross-device flow present |
| `audit.implicit` | implicit grant not offered |
| `audit.introspection` | introspection endpoint offered |
| `audit.iss_parameter` | iss in authorization responses |
| `audit.par` | pushed authorization requests offered |
| `audit.password` | password grant not offered |
| `audit.pkce.plain` | PKCE plain not offered |
| `audit.pkce.s256` | PKCE S256 supported |
| `audit.refresh_rotation` | refresh token rotation |
| `audit.revocation` | revocation endpoint offered |
| `audit.sender_constrained` | sender-constrained tokens offered |
| `audit.{k}.none` | {k} excludes none |
| `authorize.code.present` | code present |
| `authorize.iss.id_token` | iss parameter matches the ID token iss |
| `authorize.iss.matches` | iss matches the issuer |
| `authorize.iss.present` | iss present |
| `authorize.redirect.loopback_ip` | loopback redirect uses an IP literal |
| `authorize.state` | state matches |
| `device.user_code.entropy` | user code has enough entropy |
| `device.user_code.lifetime` | user code is short-lived |
| `device.{k}.present` | {k} present |
| `discovery.issuer.form` | issuer has no query or fragment |
| `discovery.issuer.matches` | issuer matches |
| `discovery.jwks.keys` | JWKS has a keys array |
| `discovery.jwks_uri.present` | jwks_uri present |
| `discovery.response_types_supported.present` | response_types_supported present |
| `discovery.signed_metadata.iss` | signed_metadata iss matches (signature not verified) |
| `discovery.tls` | endpoints use TLS |
| `discovery.{ep}.present` | {ep} present |
| `id_token.at_hash` | at_hash matches |
| `id_token.at_hash.present` | at_hash present |
| `id_token.aud` | ID token aud contains the client_id |
| `id_token.auth_time.present` | auth_time present (max_age was requested) |
| `id_token.azp` | ID token azp is the client_id |
| `id_token.c_hash` | c_hash matches |
| `id_token.exp` | ID token not expired |
| `id_token.iat.present` | ID token iat present |
| `id_token.iss` | ID token iss matches the issuer |
| `id_token.nonce` | ID token nonce matches |
| `id_token.sub.present` | ID token sub present |
| `implicit.avoided` | implicit grant avoided |
| `introspect.active` | active is a boolean |
| `introspect.cnf.jkt` | cnf.jkt matches the DPoP key |
| `introspect.cnf.x5t` | cnf.x5t#S256 matches the client certificate |
| `introspect.jwt.aud` | aud is the client_id |
| `introspect.jwt.content_type` | content type is application/token-introspection+jwt |
| `introspect.jwt.iss` | iss matches the issuer |
| `introspect.jwt.typ` | typ is token-introspection+jwt |
| `jwt.aud` | aud matches |
| `jwt.exp` | not expired |
| `jwt.nbf` | not before nbf |
| `manage.client_id.matches` | client_id matches |
| `manage.delete.status` | responds 204 No Content |
| `par.expires_in.present` | PAR expires_in present |
| `par.request_uri.present` | PAR request_uri present |
| `par.status` | PAR responds 201 Created |
| `password.avoided` | password grant avoided |
| `refresh.rotated` | refresh token rotated |
| `register.client_id.present` | client_id present |
| `register.client_secret_expires_at.present` | client_secret_expires_at present |
| `register.management` | client management supported |
| `register.status` | responds 201 Created |
| `resource.query_token.avoided` | bearer token in query avoided |
| `resource_metadata.authorization_servers` | authorization_servers lists the issuer |
| `resource_metadata.resource.matches` | resource matches |
| `revoke.status` | responds 200 OK |
| `token.access_token.present` | access_token present |
| `token.cnf.jkt` | cnf.jkt matches the DPoP key |
| `token.cnf.x5t` | cnf.x5t#S256 matches the client certificate |
| `token.cnf.x5t.present` | access token is certificate-bound |
| `token.expires_in.present` | expires_in present |
| `token.no_store` | Cache-Control: no-store |
| `token.token_type.bearer` | token_type is Bearer |
| `token.token_type.dpop` | token_type is DPoP |
| `token.token_type.present` | token_type present |
| `token_exchange.issued_token_type.present` | issued_token_type present |
| `userinfo.iss` | UserInfo iss matches |
| `userinfo.sub` | sub matches the ID token |
| `<what>.signature` | &lt;what&gt; signature verifies |

## Specification coverage

"e2e NN" refers to `e2e/project/flows/NN-*.toml`, which runs against a real
OpenID provider. "it" refers to `crates/core/tests/grants.rs`.

| Spec | Support | Tested by |
|---|---|---|
| RFC 6749 OAuth 2.0 | Authorization code, implicit/hybrid response types, password, client credentials and refresh grants; `client_secret_basic` (form-encoded before base64, per §2.3.1) and `_post`; error responses | e2e 02, 03, 09, 10, 12 |
| RFC 6750 Bearer tokens | header, form body and query; `WWW-Authenticate` parsing | e2e 02, it |
| RFC 6755 URN namespace | grant, token and assertion type URNs | n/a |
| RFC 6819 Threat model | basis for the audit and the negative-test flows | e2e 09 |
| RFC 7009 Revocation | `revoke` | e2e 02 |
| RFC 7521 / 7522 / 7523 Assertions | JWT bearer grant (generated or supplied), SAML 2.0 bearer grant (supplied assertion, base64url-encoded), `client_secret_jwt`, `private_key_jwt` | e2e 04, it |
| RFC 7591 / 7592 Dynamic registration | register, read, update, delete; the registered client is used for the rest of the flow | e2e 07 |
| RFC 7636 PKCE | S256, plain, none (negative tests) | e2e 03, 09, unit (RFC vector) |
| RFC 7638 JWK thumbprint | DPoP `jkt`, key IDs | unit (RFC vector) |
| RFC 7662 Introspection | `active`, `cnf` binding checks | e2e 02, 14 |
| RFC 8252 Native apps | loopback redirect listener, ephemeral ports, IP-literal check, system browser | e2e 03 |
| RFC 8414 AS metadata | well-known path insertion, issuer equality, TLS checks, `signed_metadata` decoding | e2e 01 |
| RFC 8628 Device grant | polling with `authorization_pending` and `slow_down`, user code checks | e2e 06 |
| RFC 8693 Token exchange | subject and actor tokens, `audience`, `resource`, `issued_token_type` check | e2e 08 |
| RFC 8705 Mutual TLS | `tls_client_auth` and `self_signed_tls_client_auth`, `mtls_endpoint_aliases`, certificate-bound token checks | e2e 14 |
| RFC 8707 Resource indicators | `resource` on authorize, token and device requests | e2e 04, 13 |
| RFC 9068 JWT access tokens | `validate_access_token`, `validate_jwt` | e2e 04 |
| RFC 9101 JAR | signed and encrypted (nested) request objects, `alg: none` for negative tests, by reference | e2e 04, 11 |
| RFC 9126 PAR | pushed requests, automatic when the server requires them | e2e 04, 05 |
| RFC 9207 Issuer identification | `iss` checks, including the ID-token exemption | e2e 03, 12 |
| RFC 9278 JWK thumbprint URI | `grantcentral jwk generate` and `jwk inspect` | unit |
| RFC 9396 RAR | `authorization_details` on authorize, PAR, token and device requests | e2e 05 |
| RFC 9449 DPoP | proofs with `ath`; server nonces at the AS and RS (with a fresh client assertion on retry); `dpop_jkt`; `cnf.jkt` checks | e2e 04, it |
| RFC 9470 Step-up | `insufficient_user_authentication` exposed as `step_up.acr_values` and `step_up.max_age` | e2e 13 |
| RFC 9700 Security BCP | `audit` checks plus negative tests: PKCE enforcement, code reuse, refresh rotation, redirect URI matching | e2e 01, 03, 09 |
| RFC 9701 JWT introspection | signed responses with `typ`, `iss` and `aud` checks | e2e 02 |
| RFC 9728 Resource metadata | `discover_resource`, `resource_metadata` in challenges | e2e 01, 13 |
| RFC 10017 Browser-based apps BCP | `audit --profile browser` (PKCE required, sender-constrained tokens or rotation), refresh rotation checks | e2e 01, 03 |
| RFC 10027 Cross-device BCP | user code lifetime and entropy checks, device code reuse test | e2e 06 |
| OpenID Connect Core / Discovery | ID token validation (signature, `iss`, `aud`, `azp`, `exp`, `nonce`, `at_hash`, `c_hash`, `auth_time`), UserInfo (JSON or JWT), `claims`, hybrid flow, `form_post` | e2e 03, 12 |
| JOSE (RFC 7515–7519, RFC 8725) | JWS: RS, PS, ES (P-256/384/521), EdDSA (Ed25519), HS. JWE: RSA-OAEP(-256/384/512), ECDH-ES(+A128KW/+A256KW) on P-256/384/521 and X25519, A*GCM and A*CBC-HS*. `alg: none` is never accepted from servers | unit (RFC 7516 A.1, RFC 7518 B.1 and C vectors) |

Not supported yet: JARM, CIBA, FAPI 2.0 profile checks, hosting request
objects by reference, and generating signed SAML assertions (supply your own).
