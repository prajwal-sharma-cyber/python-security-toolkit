"""Extract indicators of compromise (IOCs) from analyst notes or logs.

Pulls IPv4 addresses, domains, URLs, email addresses and file hashes
(MD5/SHA-1/SHA-256) out of free text, validates IPs properly, removes
duplicates, and can defang output (hxxp, [.]) so indicators can be
shared in tickets and reports without becoming clickable.
Defensive use only: triage, ticketing and threat-intel sharing.
"""
import argparse
import ipaddress
import re
import sys

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|info|biz|xyz|top|"
                       r"online|site|au|uk|de|ru|cn|example|test)\b", re.I)
HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")


def _valid_ips(text):
    ips = set()
    for candidate in IP_RE.findall(text):
        try:
            ips.add(str(ipaddress.IPv4Address(candidate)))
        except ValueError:
            continue  # e.g. 999.1.1.1 or a version string
    return ips


def extract_iocs(text):
    urls = {u.rstrip(".,;") for u in URL_RE.findall(text)}
    emails = set(EMAIL_RE.findall(text))
    # Domains inside URLs/emails are reported once, under their own type.
    domains = {d.lower() for d in DOMAIN_RE.findall(text)}
    hashes = {h.lower() for h in HASH_RE.findall(text)}
    return {
        "urls": sorted(urls),
        "emails": sorted(emails),
        "ips": sorted(_valid_ips(text)),
        "domains": sorted(domains),
        "hashes": sorted(hashes),
    }


def defang(value):
    return (value.replace("http://", "hxxp://").replace("https://", "hxxps://")
            .replace(".", "[.]").replace("@", "[@]"))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", help="text file to scan (use - for stdin)")
    parser.add_argument("--defang", action="store_true",
                        help="defang indicators for safe sharing")
    args = parser.parse_args(argv)
    text = sys.stdin.read() if args.file == "-" else open(
        args.file, encoding="utf-8", errors="replace").read()
    iocs = extract_iocs(text)
    for kind, values in iocs.items():
        print(f"{kind} ({len(values)}):")
        for value in values:
            print("  " + (defang(value) if args.defang else value))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
