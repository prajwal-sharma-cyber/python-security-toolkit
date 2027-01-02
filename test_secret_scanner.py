from secret_scanner import scan_text, redact, SAMPLE

def test_aws_example_key_found_and_redacted():
    out = scan_text(SAMPLE)
    assert out[0]["kind"] == "aws-access-key-id" and out[0]["line"] == 1
    assert "IOSFODNN7" not in out[0]["redacted"]

def test_generic_assignment_found():
    out = scan_text('api_key = "example-key-value-1234"')
    assert [f["kind"] for f in out] == ["generic-assignment"]

def test_private_key_header_found():
    out = scan_text("-----BEGIN EXAMPLE PRIVATE KEY-----")
    assert out[0]["kind"] == "private-key-header"

def test_clean_text_has_no_findings():
    assert scan_text("we rotated the password policy today") == []
    assert redact("short") == "***"
