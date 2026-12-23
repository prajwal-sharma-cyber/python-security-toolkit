from ioc_extractor import defang, extract_iocs


def test_extracts_each_type():
    text = ("see https://bad.example/x from 198.51.100.66, mail a@bad.example, "
            "hash " + "a" * 64)
    iocs = extract_iocs(text)
    assert iocs["urls"] == ["https://bad.example/x"]
    assert iocs["ips"] == ["198.51.100.66"]
    assert iocs["emails"] == ["a@bad.example"]
    assert iocs["hashes"] == ["a" * 64]
    assert "bad.example" in iocs["domains"]


def test_invalid_ip_ignored_and_duplicates_removed():
    iocs = extract_iocs("999.1.1.1 10.0.0.1 10.0.0.1")
    assert iocs["ips"] == ["10.0.0.1"]


def test_defang():
    assert defang("https://bad.example/x") == "hxxps://bad[.]example/x"
    assert defang("a@bad.example") == "a[@]bad[.]example"


def test_sample_notes():
    iocs = extract_iocs(open("sample_ioc_notes.txt", encoding="utf-8").read())
    assert "198.51.100.66" in iocs["ips"]
    assert "999.10.1.1" not in iocs["ips"]
    assert len(iocs["hashes"]) == 1
