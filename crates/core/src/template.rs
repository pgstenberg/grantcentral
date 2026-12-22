//! `{{ ... }}` interpolation and assertion/capture expressions, both minijinja.

use anyhow::{Result, anyhow};
use minijinja::value::{Kwargs, Rest, Serde};
use minijinja::{Environment, Error, ErrorKind, UndefinedBehavior};
use serde_json::Value;
use std::sync::{Arc, Mutex};

pub struct Templates {
    env: Environment<'static>,
    /// Codes `totp()` has rendered; the engine moves them into the report's redactions.
    rendered_secrets: Arc<Mutex<Vec<String>>>,
}

impl Default for Templates {
    fn default() -> Self {
        Self::with_clock(crate::now)
    }
}

impl Templates {
    /// Like `default`, with `totp()` reading the time (unix seconds) from `clock`, so tests can fix it.
    pub fn with_clock(clock: fn() -> u64) -> Self {
        let rendered_secrets = Arc::new(Mutex::new(Vec::new()));
        let sink = rendered_secrets.clone();
        let mut env = Environment::new();
        // Undefined values fail when printed but are falsy in conditions (`when`).
        env.set_undefined_behavior(UndefinedBehavior::SemiStrict);
        env.add_function("now", || crate::now() as i64);
        env.add_function("random", |n: Option<usize>| crate::random_b64(n.unwrap_or(32)));
        env.add_filter("b64url", |s: String| crate::b64(s.as_bytes()));
        env.add_filter("b64url_decode", |s: String| -> Result<String, Error> {
            crate::unb64(&s)
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .map_err(|e| Error::new(ErrorKind::InvalidOperation, e.to_string()))
        });
        env.add_filter("sha256", |s: String| crate::b64(&crate::sha256(s.as_bytes())));
        // `{{ token | jwt }}` -> {header, payload} without verifying.
        env.add_filter("jwt", |s: String| -> Result<minijinja::Value, Error> {
            let (header, payload) = crate::jose::decode(&s).map_err(|e| Error::new(ErrorKind::InvalidOperation, e.to_string()))?;
            Ok(minijinja::Value::from(Serde(serde_json::json!({ "header": header, "payload": payload }))))
        });
        env.add_function("totp", move |secret: String, rest: Rest<minijinja::Value>, kw: Kwargs| -> Result<String, Error> {
            // Positional order: algorithm, digits, period, offset; each may also be a keyword.
            if rest.len() > 4 {
                return Err(Error::new(ErrorKind::TooManyArguments, "totp() takes at most 5 arguments"));
            }
            let pos = |i: usize| rest.get(i).filter(|v| !v.is_none());
            let algorithm: Option<String> = match pos(0) {
                Some(v) => Some(
                    v.as_str().ok_or_else(|| Error::new(ErrorKind::InvalidOperation, "totp(): algorithm must be a string"))?.to_string(),
                ),
                None => kw.get("algorithm")?,
            };
            let int = |i: usize, name: &str| -> Result<Option<i64>, Error> {
                match pos(i) {
                    Some(v) => Ok(Some(i64::try_from(v.clone())?)),
                    None => kw.get(name),
                }
            };
            let (digits, period, offset) = (int(1, "digits")?, int(2, "period")?, int(3, "offset")?);
            kw.assert_all_used()?;
            let code = totp_code(
                &secret,
                algorithm.as_deref().unwrap_or("SHA1"),
                digits.unwrap_or(6),
                period.unwrap_or(30),
                offset.unwrap_or(0),
                clock(),
            )
            .map_err(|m| Error::new(ErrorKind::InvalidOperation, format!("totp(): {m}")))?;
            sink.lock().unwrap_or_else(|e| e.into_inner()).push(code.clone());
            Ok(code)
        });
        Templates { env, rendered_secrets }
    }

    /// Takes the codes rendered since the last call, for redaction.
    pub fn take_rendered_secrets(&self) -> Vec<String> {
        std::mem::take(&mut *self.rendered_secrets.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Renders a string. Strings without template syntax are returned unchanged.
    pub fn render(&self, s: &str, ctx: &Value) -> Result<String> {
        if !s.contains("{{") && !s.contains("{%") {
            return Ok(s.to_string());
        }
        self.env.render_str(s, Serde(ctx)).map_err(|e| anyhow!("template `{s}`: {}", describe(&e)))
    }

    /// Evaluates an expression such as `status == 200`.
    pub fn eval(&self, expr: &str, ctx: &Value) -> Result<Value> {
        let compiled = self.env.compile_expression(expr).map_err(|e| anyhow!("expression `{expr}`: {}", describe(&e)))?;
        let v = compiled.eval(Serde(ctx)).map_err(|e| anyhow!("expression `{expr}`: {}", describe(&e)))?;
        Ok(serde_json::to_value(&v)?)
    }

    pub fn truthy(&self, expr: &str, ctx: &Value) -> Result<bool> {
        let compiled = self.env.compile_expression(expr).map_err(|e| anyhow!("expression `{expr}`: {}", describe(&e)))?;
        let v = compiled.eval(Serde(ctx)).map_err(|e| anyhow!("{}", describe(&e)))?;
        Ok(v.is_true())
    }

    /// Renders every string inside a JSON value. A string that is exactly one
    /// `{{ expr }}` whose result is an object or array keeps that structure, so
    /// `authorization_details = "{{ steps.x.body.authorization_details }}"` works.
    /// Keys listed in `skip` (at any depth) are left untouched.
    pub fn render_value(&self, v: &Value, ctx: &Value, skip: &[&str]) -> Result<Value> {
        Ok(match v {
            Value::String(s) => {
                if let Some(expr) = whole_expression(s) {
                    let out = self.eval(expr, ctx)?;
                    if out.is_object() || out.is_array() {
                        return Ok(out);
                    }
                }
                Value::String(self.render(s, ctx)?)
            }
            Value::Array(a) => Value::Array(a.iter().map(|x| self.render_value(x, ctx, skip)).collect::<Result<_>>()?),
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, x)| Ok((k.clone(), if skip.contains(&k.as_str()) { x.clone() } else { self.render_value(x, ctx, skip)? })))
                    .collect::<Result<_>>()?,
            ),
            other => other.clone(),
        })
    }
}

/// RFC 4648 base32, case-insensitive; spaces, dashes and trailing `=` are ignored. Never echoes the input.
fn base32_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    let trimmed = s.trim_end().trim_end_matches('=');
    for c in trimmed.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return Err("the secret is not valid base32 (allowed: A-Z, 2-7)"),
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    if out.is_empty() {
        return Err("the secret is empty");
    }
    Ok(out)
}

/// RFC 6238 over RFC 4226 dynamic truncation. `now` is unix seconds.
fn totp_code(secret: &str, algorithm: &str, digits: i64, period: i64, offset: i64, now: u64) -> Result<String, String> {
    use aws_lc_rs::hmac;
    let alg = match algorithm.to_ascii_uppercase().as_str() {
        "SHA1" => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        "SHA256" => hmac::HMAC_SHA256,
        "SHA512" => hmac::HMAC_SHA512,
        _ => return Err("algorithm must be SHA1, SHA256 or SHA512".into()),
    };
    if !(6..=8).contains(&digits) {
        return Err("digits must be 6 to 8".into());
    }
    if !(1..=300).contains(&period) {
        return Err("period must be 1 to 300 seconds".into());
    }
    let key = hmac::Key::new(alg, &base32_decode(secret)?);
    let counter = (now / period as u64) as i64 + offset;
    if counter < 0 {
        return Err("offset reaches before the epoch".into());
    }
    let mac = hmac::sign(&key, &(counter as u64).to_be_bytes());
    let h = mac.as_ref();
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    Ok(format!("{:0width$}", bin % 10u32.pow(digits as u32), width = digits as usize))
}

fn whole_expression(s: &str) -> Option<&str> {
    let inner = s.trim().strip_prefix("{{")?.strip_suffix("}}")?;
    (!inner.contains("{{") && !inner.contains("}}")).then_some(inner.trim())
}

fn describe(e: &Error) -> String {
    let mut msg = e.to_string();
    if e.kind() == ErrorKind::UndefinedError {
        msg.push_str(" (an undefined variable, or a missing secret)");
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn render_and_eval() {
        let t = Templates::default();
        let ctx = json!({ "client_id": "abc", "status": 200, "body": { "scope": "openid email", "details": [{"type": "x"}] } });
        assert_eq!(t.render("id={{ client_id }}", &ctx).unwrap(), "id=abc");
        assert!(t.truthy("status == 200", &ctx).unwrap());
        assert!(t.truthy("'email' in body.scope", &ctx).unwrap());
        assert!(!t.truthy("status == 201", &ctx).unwrap());
        assert!(t.render("{{ nope }}", &ctx).is_err(), "strict undefined");
        let v = t.render_value(&json!({ "a": "{{ body.details }}", "b": "{{ status }}", "s": "{{ nope }}" }), &ctx, &["s"]).unwrap();
        assert_eq!(v, json!({ "a": [{"type": "x"}], "b": "200", "s": "{{ nope }}" }));
        assert_eq!(t.render("{{ 'ab' | b64url }}", &ctx).unwrap(), "YWI");
    }

    // RFC 6238 Appendix B: seeds are the ASCII strings "1234567890" repeated to the hash's key length.
    fn b32(bytes: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0u32);
        for b in bytes {
            buf = (buf << 8) | *b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(A[(buf >> bits) as usize & 31] as char);
            }
            buf &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn rfc6238_vectors() {
        let seed = |n: usize| b32(&b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"[..n]);
        let cases: [(&str, usize, [(u64, &str); 6]); 3] = [
            (
                "SHA1",
                20,
                [
                    (59, "94287082"),
                    (1111111109, "07081804"),
                    (1111111111, "14050471"),
                    (1234567890, "89005924"),
                    (2000000000, "69279037"),
                    (20000000000, "65353130"),
                ],
            ),
            (
                "SHA256",
                32,
                [
                    (59, "46119246"),
                    (1111111109, "68084774"),
                    (1111111111, "67062674"),
                    (1234567890, "91819424"),
                    (2000000000, "90698825"),
                    (20000000000, "77737706"),
                ],
            ),
            (
                "SHA512",
                64,
                [
                    (59, "90693936"),
                    (1111111109, "25091201"),
                    (1111111111, "99943326"),
                    (1234567890, "93441116"),
                    (2000000000, "38618901"),
                    (20000000000, "47863826"),
                ],
            ),
        ];
        for (alg, n, rows) in cases {
            for (t, want) in rows {
                assert_eq!(totp_code(&seed(n), alg, 8, 30, 0, t).unwrap(), want, "{alg} at {t}");
            }
        }
        // 6 digits are the last 6 of the 8; offset -1 is the previous window.
        assert_eq!(totp_code(&seed(20), "sha1", 6, 30, 0, 59).unwrap(), "287082");
        assert_eq!(totp_code(&seed(20), "SHA1", 8, 30, -1, 1111111111).unwrap(), "07081804");
    }

    #[test]
    fn base32_edge_cases() {
        assert_eq!(base32_decode("MZXW6YTBOI======").unwrap(), b"foobar");
        assert_eq!(base32_decode("mzxw 6ytb oi").unwrap(), b"foobar");
        assert_eq!(base32_decode("MZXW6===").unwrap(), b"foo");
        assert!(base32_decode("MZXW1").is_err());
        assert!(base32_decode("").is_err());
        let e = totp_code("hunter2-secret!", "SHA1", 6, 30, 0, 0).unwrap_err();
        assert!(!e.contains("hunter2"), "{e}");
        assert!(totp_code("GEZDGNBV", "MD5", 6, 30, 0, 0).is_err());
        assert!(totp_code("GEZDGNBV", "SHA1", 9, 30, 0, 0).is_err());
        assert!(totp_code("GEZDGNBV", "SHA1", 6, 0, 0, 0).is_err());
    }

    #[test]
    fn template_function_and_rendered_codes() {
        let t = Templates::with_clock(|| 59);
        let ctx = json!({ "secrets": { "seed": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" } });
        assert_eq!(t.render("{{ totp(secrets.seed, digits=8) }}", &ctx).unwrap(), "94287082");
        assert_eq!(t.render("{{ totp(secrets.seed, 'SHA1', 8, 30) }}", &ctx).unwrap(), "94287082");
        assert_eq!(t.take_rendered_secrets(), vec!["94287082", "94287082"]);
        assert!(t.take_rendered_secrets().is_empty());
        assert!(t.render("{{ totp(secrets.seed, 'MD5') }}", &ctx).is_err());
    }
}
