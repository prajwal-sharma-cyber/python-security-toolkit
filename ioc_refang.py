"""Refang and validate defanged IOCs from threat reports (defensive, offline).

Analysts share indicators defanged (hxxp://, 1.2.3[.]4, user[@]example[.]com)
so nobody clicks them by accident. This reverses common defanging and then
validates/classifies the result (URL, IPv4, domain, email, hash) so it can go
into a SIEM search or blocklist. It never resolves or visits anything.
"""
import ipaddress, re, sys

def refang(text):
    out = text.strip()
    out = re.sub(r"hxxps", "https", out, flags=re.I)
    out = re.sub(r"hxxp", "http", out, flags=re.I)
    out = out.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    out = re.sub(r"\[dot\]|\(dot\)", ".", out, flags=re.I)
    out = out.replace("[@]", "@").replace("(@)", "@")
    out = re.sub(r"\[at\]|\(at\)", "@", out, flags=re.I)
    out = out.replace("[:]", ":").replace("[://]", "://")
    return out

def classify(value):
    v = refang(value)
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", v):
        return {"value": v, "type": "hash", "valid": True}
    try:
        ipaddress.IPv4Address(v)
        return {"value": v, "type": "ipv4", "valid": True}
    except ValueError:
        pass
    if re.fullmatch(r"https?://[^\s/]+\.[^\s/]+(/\S*)?", v):
        return {"value": v, "type": "url", "valid": True}
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", v):
        return {"value": v, "type": "email", "valid": True}
    if re.fullmatch(r"([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", v):
        return {"value": v, "type": "domain", "valid": True}
    return {"value": v, "type": "unknown", "valid": False}

if __name__ == "__main__":
    items = sys.argv[1:] or ["hxxp://bad[.]example/login", "185[.]10[.]2[.]3",
                             "user[@]example[.]com", "not an ioc"]
    for item in items:
        r = classify(item)
        print(f"{r['type']:7} valid={r['valid']}  {r['value']}")
