from ioc_refang import refang, classify

def test_refang_url():
    assert refang("hxxps://bad[.]example/login") == "https://bad.example/login"

def test_refang_ip_and_email():
    assert classify("185[.]10[.]2[.]3") == {"value": "185.10.2.3", "type": "ipv4", "valid": True}
    assert classify("user[@]example[.]com")["type"] == "email"

def test_invalid_ip_rejected():
    assert classify("999[.]10[.]2[.]3")["valid"] is False

def test_hash_and_domain_classified():
    assert classify("5d41402abc4b2a76b9719d911017c592")["type"] == "hash"
    assert classify("evil[dot]example")["type"] == "domain"
    assert classify("not an ioc")["valid"] is False
