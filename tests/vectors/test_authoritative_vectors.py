"""KAT с буквальными ответами NIST и параметрами RFC."""

import json
from pathlib import Path
import unittest

from cryptocore.aes import decrypt_block, encrypt_block
from cryptocore.modes import decrypt_mode, encrypt_mode
from cryptocore.modes.ecb import encrypt_blocks
from cryptocore.modes.gcm import GCM
from cryptocore.hashes import SHA256, SHA3_256
from cryptocore.mac import HMACSHA256
from cryptocore.kdf import pbkdf2_hmac_sha256


class AuthoritativeVectorTests(unittest.TestCase):
    def test_nist_800_38a_all_four_blocks(self) -> None:
        vectors = json.loads(Path(__file__).with_name("aes_128.json").read_text())
        key = bytes.fromhex(vectors["key"])
        plaintext = bytes.fromhex(vectors["plaintext"])
        for mode, value in vectors["ciphertexts"].items():
            with self.subTest(mode=mode):
                expected = bytes.fromhex(value)
                iv = bytes.fromhex(vectors["counter" if mode == "ctr" else "iv"])
                if mode == "ecb":
                    self.assertEqual(encrypt_blocks(plaintext, key), expected)
                    actual_plaintext = b"".join(
                        decrypt_block(key, expected[start:start + 16])
                        for start in range(0, 64, 16)
                    )
                else:
                    actual = encrypt_mode(plaintext, key, mode, iv)
                    self.assertEqual(actual[:64], expected)
                    actual_plaintext = decrypt_mode(actual, key, mode, iv)
                self.assertEqual(actual_plaintext, plaintext)

    def test_nist_gcm_zero_key_vectors(self) -> None:
        key, nonce = bytes(16), bytes(12)
        self.assertEqual(
            GCM(key, nonce).encrypt_detached(b""),
            (b"", bytes.fromhex("58e2fccefa7e3061367f1d57a4e7455a")),
        )
        self.assertEqual(
            GCM(key, nonce).encrypt_detached(bytes(16)),
            (
                bytes.fromhex("0388dace60b6a392f328c2b971b2fe78"),
                bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf"),
            ),
        )

    def test_fips_hash_answers(self) -> None:
        self.assertEqual(
            SHA256(b"abc").hexdigest(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            SHA3_256(b"abc").hexdigest(),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        )

    def test_rfc_4231_long_key_case_6(self) -> None:
        self.assertEqual(
            HMACSHA256(
                b"\xaa" * 131,
                b"Test Using Larger Than Block-Size Key - Hash Key First",
            ).hexdigest(),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        )

    def test_rfc_6070_null_octets_with_sha256(self) -> None:
        self.assertEqual(
            pbkdf2_hmac_sha256(b"pass\x00word", b"sa\x00lt", 4096, 16).hex(),
            "89b69d0516f829893c696226650a8687",
        )
