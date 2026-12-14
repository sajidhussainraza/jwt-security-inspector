#!/usr/bin/env python3
"""Self-checks for jwt_inspector.py. Run with: python3 test_inspector.py"""

import base64
import json
import time

from jwt_inspector import inspect_token


def make_token(header, payload, signature="SIGNATURE"):
    def encode(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return "%s.%s.%s" % (encode(header), encode(payload), signature)


def check(name, token, expected_verdict, expected_code=None):
    result = inspect_token(token)
    codes = [f["code"] for f in result["findings"]]
    ok = result["verdict"] == expected_verdict
    if expected_code is not None:
        ok = ok and expected_code in codes
    print("%s: %s" % ("PASS" if ok else "FAIL", name))
    if not ok:
        print("  expected %s / %s, got %s / %s" % (
            expected_verdict, expected_code, result["verdict"], codes))
    return ok


def main():
    now = int(time.time())
    valid = make_token({"alg": "RS256", "typ": "JWT"},
                       {"sub": "user123", "aud": "my-api",
                        "iat": now, "exp": now + 3600})
    checks = [
        check("valid token is clean", valid, "clean"),
        check("alg none is risky",
              make_token({"alg": "none", "typ": "JWT"},
                         {"sub": "user123", "exp": now + 3600}),
              "risky", "alg_none"),
        check("empty signature is risky",
              make_token({"alg": "RS256", "typ": "JWT"},
                         {"sub": "user123", "exp": now + 3600}, signature=""),
              "risky", "missing_signature"),
        check("expired token is risky",
              make_token({"alg": "RS256", "typ": "JWT"},
                         {"sub": "user123", "exp": now - 60}),
              "risky", "expired"),
        check("missing exp is risky",
              make_token({"alg": "RS256", "typ": "JWT"}, {"sub": "user123"}),
              "risky", "missing_exp"),
        check("sensitive claim is risky",
              make_token({"alg": "RS256", "typ": "JWT"},
                         {"sub": "user123", "api_key": "abc",
                          "exp": now + 3600}),
              "risky", "sensitive_claim"),
        check("path-like kid is risky",
              make_token({"alg": "RS256", "typ": "JWT", "kid": "../../keys/1"},
                         {"sub": "user123", "exp": now + 3600}),
              "risky", "kid_traversal"),
        check("malformed token is risky",
              "not-a-token", "risky", "malformed"),
        check("long-lived token is suspicious",
              make_token({"alg": "RS256", "typ": "JWT"},
                         {"sub": "user123", "iat": now,
                          "exp": now + 30 * 24 * 3600}),
              "suspicious", "long_lived"),
    ]
    print("%d/%d self-checks passed." % (sum(checks), len(checks)))
    return 0 if all(checks) else 1


def test_inspector_self_checks():
    assert main() == 0


if __name__ == "__main__":
    raise SystemExit(main())
