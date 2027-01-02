"""Offline secret scanner: find credential-shaped strings in text, redacted.

Scans files or pasted notes for common credential shapes (AWS access key
IDs, GitHub tokens, JWTs, private-key headers, `api_key = ...` assignments)
before they are committed or shared. Findings are always redacted to the
first 4 / last 2 characters — the scanner never prints a full secret.
Defensive only: it reads text you give it and makes no network calls.
"""
import re, sys

PATTERNS = [
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("private-key-header", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("generic-assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|password)\b\s*[:=]\s*['\"]([^'\"]{8,})['\"]")),
]

def redact(value):
    return value[:4] + "..." + value[-2:] if len(value) > 8 else "***"

def scan_text(text):
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for kind, pattern in PATTERNS:
            for m in pattern.finditer(line):
                value = m.group(1) if m.groups() else m.group(0)
                findings.append({"line": lineno, "kind": kind,
                                 "redacted": redact(value)})
    return findings

SAMPLE = "aws_key = 'AKIAIOSFODNN7EXAMPLE'  # AWS docs example, not real\nnormal config line\n"

if __name__ == "__main__":
    text = open(sys.argv[1]).read() if len(sys.argv) > 1 else SAMPLE
    for f in scan_text(text):
        print(f"line {f['line']}: {f['kind']} {f['redacted']} (redacted)")
    if not scan_text(text):
        print("No credential-shaped strings found.")
