# IOC extractor

`ioc_extractor.py` pulls indicators of compromise out of free-text
analyst notes, tickets or log excerpts: URLs, email addresses, IPv4
addresses (validated, so `999.1.1.1` is dropped), domains and
MD5/SHA-1/SHA-256 hashes. Duplicates are removed.

```bash
python ioc_extractor.py sample_ioc_notes.txt
python ioc_extractor.py notes.txt --defang   # hxxps://bad[.]example
```

Defanging matters when sharing: a live malicious URL pasted into a
ticket or chat can be clicked by the next reader. Defanged indicators
stay readable for analysts and safe for everyone else.

All indicators in the sample file are synthetic (`.example` domains and
RFC 5737 TEST-NET addresses).
