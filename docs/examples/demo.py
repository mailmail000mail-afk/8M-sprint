"""Executable API examples; all files temporary, keys random."""

import hashlib
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from cryptocore.authentication import AuthenticationError
from cryptocore.csprng import generate_random_bytes
from cryptocore.hash import SHA256, SHA3_256, hash_file
from cryptocore.kdf import derive_key, derive_password_key
from cryptocore.mac import AESCMAC, HMACSHA256
from cryptocore.mac.file_mac import constant_time_equal
from cryptocore.modes import GCM, encrypt_mode, decrypt_mode
from cryptocore.aead import EncryptThenMAC
from cryptocore.password_source import password_from_file


def main() -> int:
    """Check every mode, hash, MAC, KDF and an authentication failure."""
    data = "Учебный пример Sprint 8".encode("utf-8") + bytes(range(256))
    key = generate_random_bytes(16)
    for mode in ("ecb", "cbc", "cfb", "ofb", "ctr"):
        iv = None if mode == "ecb" else generate_random_bytes(16)
        encrypted = encrypt_mode(data, key, mode, iv)
        assert decrypt_mode(encrypted, key, mode, iv) == data
    payload = GCM(key).encrypt(data, b"example-header")
    assert GCM(key).decrypt(payload, b"example-header") == data
    try:
        GCM(key).decrypt(payload, b"wrong-header")
    except AuthenticationError:
        pass
    else:
        raise AssertionError("wrong AAD accepted")
    assert SHA256(data).digest() == hashlib.sha256(data).digest()
    assert SHA3_256(data).digest() == hashlib.sha3_256(data).digest()
    for cls in (HMACSHA256, AESCMAC):
        one, two = cls(key, data), cls(key)
        try:
            two.update(data[:10]).update(data[10:])
            assert constant_time_equal(one.digest(), two.digest())
        finally:
            one.clear()
            two.clear()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "binary.dat"
        source.write_bytes(data)
        assert hash_file(source, "sha256") == hashlib.sha256(data).hexdigest()
        password_file = root / "password.txt"
        password_file.write_bytes(b"example-only\n")
        with password_from_file(password_file) as password:
            held = password.data
            master, salt = derive_password_key(password.data, iterations=1000)
        assert held == bytes(len(held))
        assert len(salt) == 16
        enc_key = derive_key(master, "encryption", 16)
        mac_key = derive_key(master, "authentication", 32)
        assert enc_key != mac_key[:16]
        etm = EncryptThenMAC(master)
        assert etm.decrypt(etm.encrypt(data, b"header"), b"header") == data
    print("OK: AES, GCM/AAD, hashes, HMAC, CMAC, password cleanup, PBKDF2, hierarchy, EtM")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
