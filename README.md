# Python Security Toolkit

A small collection of beginner-friendly Python utilities for learning practical cybersecurity automation.

> These tools are designed for defensive learning and local analysis. They do not perform exploitation or unauthorised scanning.

## How to access this project

**Who it's for:** Beginners learning defensive Python automation, and IT support staff who want small local security utilities.

**You need:** Python 3; standard library only (pytest only for tests).

1. Open the repository on GitHub and read this README top to bottom — the sample output below shows what you should see.
2. Clone it and run the included synthetic sample (no real data needed):

```bash
git clone https://github.com/prajwal-sharma-cyber/python-security-toolkit.git
cd python-security-toolkit
python log_analyser.py
python ioc_extractor.py sample_ioc_notes.txt --defang
```

3. Compare your terminal output with **Sample output** below, then explore the linked `docs/` guides and run the tests (`python -m pytest -q` where tests are included).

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
python-security-toolkit/
├── README.md
├── password_strength_checker.py
├── file_hash_checker.py
├── log_analyser.py
├── ioc_extractor.py
├── jwt_inspector.py
├── sample_ioc_notes.txt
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

## Hash identifier

`hash_identifier.py` identifies a hash string's likely format (MD5/NTLM,
SHA family, bcrypt, Argon2, Unix crypt) for triage and policy checks —
format only, no cracking, ambiguity stated honestly. Notes:
[`docs/hash-identifier.md`](docs/hash-identifier.md).

```bash
python hash_identifier.py 5d41402abc4b2a76b9719d911017c592
python -m pytest test_hash_identifier.py
```

## IOC refang + validator

`ioc_refang.py` turns defanged indicators from reports (`hxxp://`,
`185[.]10[.]2[.]3`, `user[@]example[.]com`) back into usable values and
validates/classifies them (URL/IPv4/domain/email/hash) for SIEM searches
and blocklists — offline, nothing is visited. Notes:
[`docs/ioc-refang.md`](docs/ioc-refang.md).

```bash
python ioc_refang.py "hxxp://bad[.]example/login" "185[.]10[.]2[.]3"
python -m pytest test_ioc_refang.py
```
Sample output: `url     valid=True  http://bad.example/login`
