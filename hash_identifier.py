"""Identify a hash string you already hold, by format only.

Useful in triage when a log, config or breach corpus contains an unknown
hash: length/charset/prefix narrow it down before you look it up in your
password policy or a hashcat mode table. It never cracks anything, and
same-length formats stay ambiguous (e.g. a 32-hex string could be MD5 or
NTLM) - the tool says so instead of guessing.

Usage: python hash_identifier.py <hash>
"""
import re, sys

HEX = {32: ["MD5", "NTLM (ambiguous - same length/charset as MD5)"],
       40: ["SHA-1"], 56: ["SHA-224"], 64: ["SHA-256", "SHA3-256 (ambiguous)"],
       96: ["SHA-384"], 128: ["SHA-512", "SHA3-512 (ambiguous)"]}
PREFIXES = [("$2a$", "bcrypt"), ("$2b$", "bcrypt"), ("$2y$", "bcrypt"),
            ("$argon2i$", "Argon2i"), ("$argon2id$", "Argon2id"),
            ("$6$", "SHA-512 crypt (Unix shadow)"), ("$5$", "SHA-256 crypt (Unix shadow)"),
            ("$1$", "MD5 crypt (Unix shadow - weak)"), ("{SSHA}", "Salted SHA-1 (LDAP)")]

def identify(value):
    v = value.strip()
    for prefix, name in PREFIXES:
        if v.startswith(prefix):
            return [name]
    if re.fullmatch(r"[0-9a-fA-F]+", v) and len(v) in HEX:
        return list(HEX[len(v)])
    if re.fullmatch(r"[0-9a-fA-F]{7,8}", v):
        return ["CRC32 / short checksum (not a cryptographic hash)"]
    return ["Unknown format - check for salt, encoding (base64?) or truncation"]

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python hash_identifier.py <hash>"); raise SystemExit(2)
    for name in identify(sys.argv[1]):
        print(f"Possible: {name}")
