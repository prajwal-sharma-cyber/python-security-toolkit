import hashlib
from pathlib import Path

def sha256_file(filename):
    path = Path(filename)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {filename}")

    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            digest.update(chunk)

    return digest.hexdigest()

if __name__ == "__main__":
    filename = input("Enter the local file path: ")

    try:
        print("SHA-256:", sha256_file(filename))
    except FileNotFoundError as error:
        print(error)
