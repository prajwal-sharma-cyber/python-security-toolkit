from hash_identifier import identify
MD5 = "5d41402abc4b2a76b9719d911017c592"          # md5("hello")
SHA256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
def test_md5_ambiguous_with_ntlm():
    r = identify(MD5); assert any("MD5" in x for x in r) and any("NTLM" in x for x in r)
def test_sha256():
    assert any("SHA-256" in x for x in identify(SHA256))
def test_bcrypt_and_argon2():
    assert identify("$2b$12$abcdefghijklmnopqrstuu") == ["bcrypt"]
    assert identify("$argon2id$v=19$m=65536") == ["Argon2id"]
def test_unknown():
    assert identify("not-a-hash!!")[0].startswith("Unknown")
