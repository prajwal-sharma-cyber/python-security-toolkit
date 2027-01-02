# Secret scanner

`secret_scanner.py` checks text you are about to commit or share for
credential-shaped strings: AWS access key IDs, GitHub tokens, JWTs,
private-key headers and `api_key = "..."` assignments. Findings are
redacted (first 4 / last 2 characters) so the report itself is safe to
paste into a ticket. If it flags a real credential: rotate it first,
then purge it from history — deleting the line is not enough.

How to access / run:

```bash
git clone https://github.com/prajwal-sharma-cyber/python-security-toolkit.git
cd python-security-toolkit
python secret_scanner.py sample_secrets.txt
python -m pytest test_secret_scanner.py
```

Sample output: `line 2: aws-access-key-id AKIA...LE (redacted)`
