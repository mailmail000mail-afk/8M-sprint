"""Reproducible AES, hash and PBKDF2 timings; not a security assessment."""

import argparse
import json
import platform
import sys
from pathlib import Path
from time import perf_counter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from cryptocore.csprng import generate_random_bytes
from cryptocore.hashing import create_hasher
from cryptocore.kdf import pbkdf2_hmac_sha256
from cryptocore.modes import GCM, encrypt_mode, decrypt_mode


def main() -> int:
    """Measure a fixed input, verify results and save timings as JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bytes", type=int, default=262144)
    parser.add_argument("--iterations", type=int, nargs="+", default=[10000, 100000, 1000000])
    parser.add_argument("--output", type=Path, default=Path("artifacts/benchmark.json"))
    args = parser.parse_args()
    if args.bytes < 1 or any(value < 1 for value in args.iterations):
        parser.error("sizes and iteration counts must be positive")
    data = bytes(range(256)) * (args.bytes // 256) + bytes(range(args.bytes % 256))
    key = generate_random_bytes(16)
    rows = []
    for mode in ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm"):
        iv = None if mode == "ecb" else generate_random_bytes(12 if mode == "gcm" else 16)
        started = perf_counter()
        encrypted = GCM(key, iv).encrypt(data) if mode == "gcm" else encrypt_mode(data, key, mode, iv)
        elapsed = perf_counter() - started
        decrypt_started = perf_counter()
        recovered = GCM(key, iv).decrypt(encrypted) if mode == "gcm" else decrypt_mode(encrypted, key, mode, iv)
        decrypt_elapsed = perf_counter() - decrypt_started
        assert recovered == data
        row = {"kind": "aes", "mode": mode, "bytes": len(data), "seconds": elapsed,
               "MiB_per_second": len(data) / 1048576 / elapsed,
               "decrypt_seconds": decrypt_elapsed,
               "decrypt_MiB_per_second": len(data) / 1048576 / decrypt_elapsed}
        rows.append(row)
        print(json.dumps(row), flush=True)
    for algorithm in ("sha256", "sha3-256"):
        started = perf_counter()
        value = create_hasher(algorithm)
        for offset in range(0, len(data), 65536):
            value.update(data[offset:offset + 65536])
        value.digest()
        elapsed = perf_counter() - started
        row = {"kind": "hash", "algorithm": algorithm, "bytes": len(data), "seconds": elapsed,
               "MiB_per_second": len(data) / 1048576 / elapsed}
        rows.append(row)
        print(json.dumps(row), flush=True)
    for iterations in args.iterations:
        started = perf_counter()
        result = pbkdf2_hmac_sha256(b"benchmark-only", b"benchmark-salt-16", iterations, 32)
        elapsed = perf_counter() - started
        assert len(result) == 32
        row = {"kind": "pbkdf2", "iterations": iterations, "length": 32, "seconds": elapsed}
        rows.append(row)
        print(json.dumps(row), flush=True)
    report = {"python": sys.version, "platform": platform.platform(), "processor": platform.processor(),
              "note": "One run; wall-clock time; no warmup; educational Python implementation", "results": rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
