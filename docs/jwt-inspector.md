# JWT inspector — notes

`jwt_inspector.py` decodes a JWT you already hold (your own app logs, a
support ticket, a test environment) and flags risky configuration:
`alg: none`, missing `exp`, expired tokens, and lifetimes over 24 hours.

It deliberately does **not** verify signatures — only the issuing
application, with its real key, can do that. Treat the output as a
configuration review aid, never as proof a token is trustworthy.

If you find a production token with `alg: none` or no expiry, raise it with
the owning team: both turn a leaked token into a permanent credential.
