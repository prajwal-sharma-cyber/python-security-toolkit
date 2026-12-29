# Hash identifier

`hash_identifier.py` names the likely format of a hash string you already
hold (from a log, config, or authorised breach-corpus review) so you can
check it against password policy or pick the right hashcat mode for an
authorised audit. Format-only: it does not crack, and same-length formats
are reported as ambiguous (32-hex = MD5 *or* NTLM; 64-hex = SHA-256 *or*
SHA3-256) rather than guessed.

## How to access / run

```bash
git clone https://github.com/prajwal-sharma-cyber/python-security-toolkit
cd python-security-toolkit
python hash_identifier.py 5d41402abc4b2a76b9719d911017c592
python -m pytest test_hash_identifier.py
```

Sample output:

```text
Possible: MD5
Possible: NTLM (ambiguous - same length/charset as MD5)
```

Recognises hex MD5/NTLM, SHA-1/224/256/384/512 (+SHA3 ambiguity), bcrypt,
Argon2i/id, Unix crypt ($1$/$5$/$6$), LDAP {SSHA}, and CRC32-length
checksums. Defensive/educational use only.
