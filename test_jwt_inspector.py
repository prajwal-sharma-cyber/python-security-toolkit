import base64
import json

from jwt_inspector import inspect_token

def make_token(header, payload):
    def enc(obj):
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return f"{enc(header)}.{enc(payload)}.fakesignature"

def test_alg_none_is_critical():
    r = inspect_token(make_token({"alg": "none"}, {"sub": "u1", "exp": 9999999999}), now=1000)
    assert any("CRITICAL" in i for i in r["issues"])

def test_missing_expiry_flagged():
    r = inspect_token(make_token({"alg": "HS256"}, {"sub": "u1"}), now=1000)
    assert any("no exp" in i for i in r["issues"])

def test_expired_token_flagged():
    r = inspect_token(make_token({"alg": "HS256"}, {"sub": "u1", "iat": 100, "exp": 200}), now=1000)
    assert any("expired" in i for i in r["issues"])

def test_long_lifetime_flagged():
    r = inspect_token(make_token({"alg": "HS256"}, {"sub": "u1", "iat": 0, "exp": 7 * 24 * 3600}), now=1000)
    assert any("24 hours" in i for i in r["issues"])

def test_healthy_token_has_no_issues():
    r = inspect_token(make_token({"alg": "HS256"}, {"sub": "u1", "iat": 1000, "exp": 4600}), now=2000)
    assert r["issues"] == []
