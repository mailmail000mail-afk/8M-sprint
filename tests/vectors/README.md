# Источники известных ответов

- AES-128 ECB, CBC, CFB128, OFB и CTR: NIST SP 800-38A, приложение F; четыре блока каждого режима хранятся в aes_128.json.
- AES-GCM: NIST SP 800-38D и примеры NIST AES_GCM.pdf; тесты включают нулевые ключ и nonce и прежние пять примеров.
- SHA-256: FIPS 180-4; SHA3-256: FIPS 202. Буквальные ответы для пустой строки, abc и длинных сообщений находятся также в tests/unit/test_hash_algorithms.py.
- HMAC-SHA256: RFC 4231, случаи 1-4 и 6.
- AES-CMAC: NIST SP 800-38B, четыре сообщения и подключи K1/K2 в tests/unit/test_cmac.py.
- PBKDF2: параметры RFC 6070 относятся к HMAC-SHA1. CryptoCore сохраняет алгоритм HMAC-SHA256 из Sprint 7, поэтому ответы SHA256 проверяются отдельно, в том числе со стандартной библиотекой и OpenSSL.

Ссылки: [SP 800-38A](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf), [GCM примеры](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf), [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231.html), [RFC 6070](https://www.rfc-editor.org/rfc/rfc6070.html).
