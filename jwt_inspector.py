"""Offline JWT inspector for analysts (defensive).

Decodes the header and payload of a JSON Web Token you already hold (for
example from your own app logs) and flags risky configuration: `alg: none`,
missing expiry, very long token lifetimes, and tokens already expired.
It does NOT verify signatures and must never be used to trust a token -
signature verification belongs in the application with its real key.
"""
import base64
import json
import sys
import time

MAX_LIFETIME_SECONDS = 24 * 3600  # flag tokens valid longer than a day


def _decode_segment(segment):
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


def inspect_token(token, now=None):
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("A JWT has three dot-separated segments")
    header = _decode_segment(parts[0])
    payload = _decode_segment(parts[1])
    now = int(time.time()) if now is None else now
    issues = []
    if str(header.get("alg", "")).lower() == "none":
        issues.append("CRITICAL: alg is 'none' - token is unsigned")
    if "exp" not in payload:
        issues.append("HIGH: no exp claim - token never expires")
    else:
        if payload["exp"] < now:
            issues.append("MEDIUM: token is already expired")
        issued = payload.get("iat")
        if issued is not None and payload["exp"] - issued > MAX_LIFETIME_SECONDS:
            issues.append("MEDIUM: lifetime over 24 hours - long-lived tokens "
                          "stay useful to an attacker if leaked")
    return {"header": header, "payload": payload, "issues": issues}


def main(argv):
    if len(argv) < 2:
        print("Usage: python jwt_inspector.py <token>")
        return 2
    result = inspect_token(argv[1])
    print("Header:", json.dumps(result["header"], indent=2))
    print("Payload:", json.dumps(result["payload"], indent=2))
    for issue in result["issues"] or ["No configuration issues found "
                                      "(signature not verified)."]:
        print("-", issue)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
