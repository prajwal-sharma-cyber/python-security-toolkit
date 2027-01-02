

## Secret scanner

`secret_scanner.py` scans text for credential-shaped strings (AWS keys,
GitHub tokens, JWTs, private-key headers, `api_key = "..."`) before you
commit or share it, and always redacts findings. Notes:
[`docs/secret-scanner.md`](docs/secret-scanner.md).

```bash
python secret_scanner.py sample_secrets.txt
python -m pytest test_secret_scanner.py
```

Sample output: `line 2: aws-access-key-id AKIA...LE (redacted)`
