# Python Security Toolkit

A small collection of beginner-friendly Python utilities for learning practical cybersecurity automation.

> These tools are designed for defensive learning and local analysis. They do not perform exploitation or unauthorised scanning.

## Tools

### 1. Password Strength Checker

Provides a basic educational assessment using password length and character categories.

### 2. File Hash Checker

Calculates a SHA-256 hash for a local file. Hashes can help verify file integrity.

### 3. Log Analyser

Counts selected security events from a CSV log file.

### 4. IOC Extractor

Pulls indicators of compromise (URLs, IPs, domains, emails, file hashes) out of analyst notes or log excerpts, validates IPs, de-duplicates, and can defang them (`hxxps://bad[.]example`) for safe sharing in tickets. See [`docs/ioc-extractor.md`](docs/ioc-extractor.md).

## Technologies

- Python 3
- hashlib
- re
- pathlib
- csv

## Project Structure

```text
03-python-security-toolkit/
├── README.md
├── tools/
│   ├── password_strength_checker.py
│   ├── file_hash_checker.py
│   └── log_analyser.py
└── examples/
    └── sample_security_events.csv
```

## Learning Outcomes

This project demonstrates:

- Python scripting
- Functions
- File handling
- Regular expressions
- Hashing
- CSV processing
- Basic defensive-security automation

## Security Note

Do not place passwords, API keys, credentials or private files in this repository.

## Usage

```bash
python password_strength_checker.py   # educational password rating (never enter a real password)
python file_hash_checker.py           # SHA-256 of a local file for integrity checks
python log_analyser.py                # event counts + failed-login threshold alert
python ioc_extractor.py sample_ioc_notes.txt --defang   # extract + defang IOCs
```

## Sample output

```text
Security Event Summary
----------------------
LOGIN_SUCCESS: 12
LOGIN_FAILED: 5

ALERT: Multiple failed login events detected.
```

## Tests

```bash
python -m pytest test_toolkit.py -q
python -m pytest test_ioc_extractor.py -q
```

## Skills demonstrated

Python scripting, hashing and file integrity, CSV log analysis, threshold alerting, IOC extraction and defanging, unit testing, defensive-security automation.

## JWT inspector

`jwt_inspector.py` decodes a JWT you already hold and flags risky
configuration — `alg: none`, missing expiry, expired tokens, lifetimes over
24 hours. It does not verify signatures. Notes:
[`docs/jwt-inspector.md`](docs/jwt-inspector.md).

```bash
python jwt_inspector.py <token>
python -m pytest test_jwt_inspector.py
```
