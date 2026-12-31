# IOC refang + validator

`ioc_refang.py` reverses common defanging from threat reports and tickets
(`hxxp://`, `[.]`, `[dot]`, `[@]`) and validates/classifies each indicator
as URL, IPv4, domain, email or hash, so it can go straight into a SIEM
search or blocklist. Invalid values (e.g. `999.10.2.3`) are rejected rather
than silently passed on. Fully offline: nothing is resolved or visited.
Pairs with `ioc_extractor.py --defang` (the reverse direction) and supports
phishing triage (MITRE T1566).

## How to access / run
```bash
git clone https://github.com/prajwal-sharma-cyber/python-security-toolkit.git
cd python-security-toolkit
python3 ioc_refang.py "hxxp://bad[.]example/login" "185[.]10[.]2[.]3"
python3 -m pytest test_ioc_refang.py -q
```
Sample output:
```text
url     valid=True  http://bad.example/login
ipv4    valid=True  185.10.2.3
```
