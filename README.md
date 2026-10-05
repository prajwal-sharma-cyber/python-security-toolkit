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
