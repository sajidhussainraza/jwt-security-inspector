# JWT Security Inspector

A small, dependency-free Python tool that decodes a JSON Web Token (JWT)
and flags common JWT security problems in its header and claims. It is
built as a teaching and lab aid for security students, AI security
engineers, and red teamers: it shows *why* a token is risky, not just
that it is risky.

## What it does

- Decodes the header and payload (base64url JSON) of a JWT.
- Flags, among others:
  - `alg: none` and empty signatures (critical)
  - Expired tokens and tokens with no expiry (high)
  - Sensitive data in the payload, such as passwords, secrets, or API keys (critical)
  - Path-like `kid` header values that could steer key lookup (high)
  - Long-lived tokens (over 7 days), not-yet-valid tokens, and symmetric (HMAC) algorithms (medium)
  - Missing `typ`, `sub`, or `aud` (low)
- Scores each token as `clean`, `suspicious`, or `risky` and lists every
  finding with a short explanation.

## Quick start

```bash
python3 jwt_inspector.py --test
python3 test_inspector.py
python3 generate_examples.py
python3 jwt_inspector.py --file examples.txt
python3 jwt_inspector.py "<your-token-here>"
```

Example output:

```
Verdict: risky
Header: {"alg": "none", "typ": "JWT"}
Payload: {"sub": "user123", "exp": 1793262643, "iat": 1793259043}
Findings:
  - [critical] alg_none: Algorithm is 'none' - the token claims it needs no signature. Never accept an alg=none token.
  - [info] signature_not_verified: Signature was NOT verified by this tool. This report covers only the decoded header and claims.
```

## How the verdict works

- Any `critical` or `high` finding: `risky`
- Any `medium` finding (and no critical/high): `suspicious`
- Only `low` or `info` findings: `clean`

## Lab exercises

1. Run `--test` and explain why each built-in example scores as it does.
2. Take a token from a demo app you control (never a real production
   token) and inspect it. What would you change about how it is issued?
3. Write a token with a `kid` of `../../keys/1`. Why is that dangerous
   if a server uses `kid` to pick a key file?
4. Why does a `clean` result from this tool NOT mean a token is safe to
   accept? (Hint: see Limitations.)

## Limitations - read this before trusting any result

This tool **never verifies a signature**. It only inspects the decoded
header and claims. A forged token with a copied header and payload will
look the same to this tool as a genuine one. A `clean` verdict means
"no known problem found in the decoded header and claims", never "this
token is authentic". In production, always verify the signature with
the issuer's key, check issuer and audience, enforce expiry, and reject
`alg: none`.

JWT expiry is time-based, so the static `examples.txt` valid token
expires 1 hour after it is generated. Regenerate it with
`python3 generate_examples.py` before trying the examples, or use
`--test` for checks that do not depend on the wall clock.

Never paste a real production token, password, or secret into any
example, issue, or shared log. The examples here use fake values only
(`user123`, `SIGNATURE`, `hunter2` as a deliberately bad example).

## Files

- `jwt_inspector.py` - the inspector (CLI + importable `inspect_token()`).
- `test_inspector.py` - self-checks (run with `python3 test_inspector.py`).
- `generate_examples.py` - regenerates `examples.txt` with fresh timestamps.
- `examples.txt` - sample tokens to try, covering clean, suspicious, and risky cases.

## License

MIT. Free to use in teaching, labs, and projects with attribution.
