from file_hash_checker import sha256_file
from password_strength_checker import assess_password


def test_weak_password():
    rating, score = assess_password("abc")
    assert rating == "Weak" and score <= 2


def test_strong_password():
    rating, score = assess_password("Correct-Horse-Battery-9!")
    assert rating == "Strong" and score == 6


def test_sha256_known_value(tmp_path):
    f = tmp_path / "hello.txt"
    f.write_bytes(b"hello")
    assert sha256_file(str(f)) == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )


def test_sha256_missing_file(tmp_path):
    try:
        sha256_file(str(tmp_path / "nope.txt"))
        assert False, "expected FileNotFoundError"
    except FileNotFoundError:
        pass
