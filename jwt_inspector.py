#!/usr/bin/env python3
"""JWT Security Inspector - a small, dependency-free teaching tool.

It decodes a JSON Web Token (JWT) WITHOUT verifying its signature and
flags common JWT security problems in the header and claims, so students
can learn what to look for before trusting a token.

IMPORTANT: this tool never verifies a signature and never proves a token
is authentic. A "clean" result only means "no known problem found in the
decoded header and claims". Never accept a token in production without
proper signature verification, issuer/audience checks, and expiry checks
in your own application code.

Usage:
    python3 jwt_inspector.py "<token>"
    python3 jwt_inspector.py --file examples.txt
    python3 jwt_inspector.py --test
"""

import base64
import binascii
import json
import sys
import time

SENSITIVE_KEYS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "ssn", "social_security", "credit_card", "card_number", "private_key",
}

# A token that lives longer than this is flagged as long-lived.
LONG_LIVED_SECONDS = 7 * 24 * 60 * 60


def _b64decode(segment):
    """Decode one base64url segment, adding back the stripped padding."""
    padding = "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(segment + padding)
    return json.loads(raw.decode("utf-8"))


def _finding(severity, code, message):
    return {"severity": severity, "code": code, "message": message}


def inspect_token(token, now=None):
    """Inspect a JWT string. Returns a dict with verdict and findings.

    Verdicts: "clean", "suspicious", or "risky".
    """
    if now is None:
        now = int(time.time())
    token = token.strip()
    findings = []

    parts = token.split(".")
    if len(parts) != 3:
        return {
            "header": None,
            "payload": None,
            "findings": [_finding(
                "critical", "malformed",
                "Token does not have exactly 3 dot-separated parts.")],
            "verdict": "risky",
        }

    header_b64, payload_b64, signature = parts
    try:
        header = _b64decode(header_b64)
        payload = _b64decode(payload_b64)
    except (ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "header": None,
            "payload": None,
            "findings": [_finding(
                "critical", "malformed",
                "Header or payload is not valid base64url JSON: %s" % exc)],
            "verdict": "risky",
        }

    if not isinstance(header, dict) or not isinstance(payload, dict):
        findings.append(_finding(
            "critical", "malformed",
            "Header and payload must both be JSON objects."))
        return {"header": header, "payload": payload,
                "findings": findings, "verdict": "risky"}

    # --- Header checks -------------------------------------------------
    alg = header.get("alg")
    if alg is None:
        findings.append(_finding(
            "critical", "missing_alg",
            "Header has no 'alg' - the signing algorithm is unknown."))
    elif str(alg).lower() == "none":
        findings.append(_finding(
            "critical", "alg_none",
            "Algorithm is 'none' - the token claims it needs no signature. "
            "Never accept an alg=none token."))
    elif str(alg).upper().startswith("HS"):
        findings.append(_finding(
            "medium", "symmetric_alg",
            "Algorithm %s is symmetric (HMAC): anyone holding the shared "
            "secret can forge tokens. Prefer RS256/ES256 where possible, "
            "and never share the secret with token consumers." % alg))

    if header.get("typ") not in ("JWT", "jwt"):
        findings.append(_finding(
            "low", "typ_missing",
            "Header 'typ' is missing or not 'JWT'. Harmless on its own, "
            "but a well-formed token should declare it."))

    kid = header.get("kid")
    if isinstance(kid, str) and (".." in kid or "/" in kid or "\\" in kid):
        findings.append(_finding(
            "high", "kid_traversal",
            "Header 'kid' looks like a path (%r). A 'kid' value must never "
            "be used as a file path or database key without validation, "
            "or an attacker can steer key lookup." % kid))

    if not signature:
        findings.append(_finding(
            "critical", "missing_signature",
            "Signature part is empty - this token is unsigned."))

    # --- Claims checks -------------------------------------------------
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        findings.append(_finding(
            "high", "missing_exp",
            "No 'exp' claim - this token never expires. Always set a "
            "short expiry."))
    else:
        try:
            exp = int(exp)
        except (TypeError, ValueError):
            findings.append(_finding(
                "high", "invalid_exp",
                "'exp' is not a number, so expiry cannot be checked."))
            exp = None
        if exp is not None:
            if exp < now:
                findings.append(_finding(
                    "high", "expired",
                    "Token expired at %d (now is %d). Reject it." % (exp, now)))
            if isinstance(iat, (int, float)) and exp - int(iat) > LONG_LIVED_SECONDS:
                findings.append(_finding(
                    "medium", "long_lived",
                    "Token lifetime is over 7 days. Prefer short-lived "
                    "access tokens plus refresh tokens."))

    if isinstance(iat, (int, float)) and int(iat) > now + 300:
        findings.append(_finding(
            "low", "iat_future",
            "'iat' is more than 5 minutes in the future - possible clock "
            "skew or a forged claim."))

    nbf = payload.get("nbf")
    if isinstance(nbf, (int, float)) and int(nbf) > now:
        findings.append(_finding(
            "medium", "not_yet_valid",
            "Token is not valid yet ('nbf' is in the future)."))

    if "sub" not in payload:
        findings.append(_finding(
            "low", "sub_missing",
            "No 'sub' (subject) claim - the token does not say who it "
            "is for."))

    if "aud" not in payload:
        findings.append(_finding(
            "low", "aud_missing",
            "No 'aud' (audience) claim - the token does not say which "
            "service should accept it."))

    sensitive = sorted(k.lower() for k in payload if k.lower() in SENSITIVE_KEYS)
    if sensitive:
        findings.append(_finding(
            "critical", "sensitive_claim",
            "Payload carries sensitive data (%s). Tokens are only "
            "base64-encoded, not encrypted - anyone holding one can read "
            "it. Never put passwords, secrets, or card data in a JWT."
            % ", ".join(sensitive)))

    # This tool inspects, it does not verify. Say so in every report.
    findings.append(_finding(
        "info", "signature_not_verified",
        "Signature was NOT verified by this tool. This report covers "
        "only the decoded header and claims."))

    severities = [f["severity"] for f in findings]
    if "critical" in severities or "high" in severities:
        verdict = "risky"
    elif "medium" in severities:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return {"header": header, "payload": payload,
            "findings": findings, "verdict": verdict}


def _print_report(result):
    print("Verdict: %s" % result["verdict"])
    if result["header"] is not None:
        print("Header: %s" % json.dumps(result["header"], sort_keys=True))
    if result["payload"] is not None:
        print("Payload: %s" % json.dumps(result["payload"], sort_keys=True))
    if result["findings"]:
        print("Findings:")
        for finding in result["findings"]:
            print("  - [%s] %s: %s" % (
                finding["severity"], finding["code"], finding["message"]))


def _builtin_examples():
    """Hand-built example tokens used by --test (no secrets involved)."""
    def token(header, payload, signature="SIGNATURE"):
        def encode(obj):
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        return "%s.%s.%s" % (encode(header), encode(payload), signature)

    now = int(time.time())
    return [
        ("valid RS256 token",
         token({"alg": "RS256", "typ": "JWT"},
               {"sub": "user123", "aud": "my-api",
                "iat": now, "exp": now + 3600}), "clean"),
        ("alg none token",
         token({"alg": "none", "typ": "JWT"},
               {"sub": "user123", "iat": now, "exp": now + 3600}), "risky"),
        ("expired token",
         token({"alg": "RS256", "typ": "JWT"},
               {"sub": "user123", "iat": now - 7200, "exp": now - 3600}), "risky"),
        ("no expiry token",
         token({"alg": "RS256", "typ": "JWT"},
               {"sub": "user123", "iat": now}), "risky"),
        ("token with a password claim",
         token({"alg": "RS256", "typ": "JWT"},
               {"sub": "user123", "password": "hunter2",
                "iat": now, "exp": now + 3600}), "risky"),
        ("long-lived token",
         token({"alg": "RS256", "typ": "JWT"},
               {"sub": "user123", "iat": now, "exp": now + 30 * 24 * 3600}),
         "suspicious"),
    ]


def run_tests():
    """Run the built-in examples and check each verdict. Returns True."""
    passed = 0
    examples = _builtin_examples()
    for name, tok, expected in examples:
        result = inspect_token(tok)
        ok = result["verdict"] == expected
        passed += ok
        print("%s: %s (expected %s, got %s)" % (
            "PASS" if ok else "FAIL", name, expected, result["verdict"]))
    print("%d/%d built-in examples passed." % (passed, len(examples)))
    return passed == len(examples)


def main(argv):
    if len(argv) == 2 and argv[1] == "--test":
        return 0 if run_tests() else 1
    if len(argv) == 3 and argv[1] == "--file":
        try:
            with open(argv[2], encoding="utf-8") as handle:
                lines = [line.strip() for line in handle]
        except OSError as exc:
            print("Cannot read %s: %s" % (argv[2], exc), file=sys.stderr)
            return 1
        for line in lines:
            if not line or line.startswith("#"):
                continue
            print("Token: %s..." % line[:40])
            _print_report(inspect_token(line))
            print()
        return 0
    if len(argv) == 2:
        _print_report(inspect_token(argv[1]))
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
