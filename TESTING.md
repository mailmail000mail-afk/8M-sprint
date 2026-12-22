# Протокол проверки Sprint 8

## Среда и результат

Прогон 3 октября 2026 года: Windows, CPython 3.9.13, PyCryptodome 3.23.0, coverage 7.6.1. Сборка setuptools 75.3.0/wheel 0.45.1.

```powershell
python tests/run_tests.py --coverage --require-interop
```

148 тестов успешно, ошибок и пропусков нет; время контрольного запуска 80.372 с. Coverage с ветвями: **97.75%**, 1360 statements, 21 missing statements, 464 branches, 17 partial branches. SHA256/SHA3/HMAC/PBKDF2/AES-modes достигли 100%; платформенный password_source 86.70%, общий показатель превышает 90%. Эти значения относятся ко всему набору, а не только unit. Отчёт включает дочерние CLI, не только импортированный код; значения и модули сохранены в docs/coverage-summary.json.

## Проверенные сценарии

- 6 CLI-режимов AES: round-trip UTF-8, бинарных и пустых данных; правильный IV/nonce-префикс.
- NIST SP80038A четыре блока ECB/CBC/CFB128/OFB/CTR; GCM опубликованные примеры; CMAC пустой/полный/неполный вход и K1/K2.
- FIPS SHA256/SHA3-256, streaming/copy/digest; RFC4231 HMAC, включая длинные ключи.
- MAC generation/verification, неверный файл/ключ/тег, точное hex-оформление и stdin.
- PBKDF2 бинарные/UTF8 входы, нулевые байты, длины 1–100, fixed/auto salt, пароль file/env/argv, контекстная иерархия.
- Ключ/IV/hex/flag ошибки, missing file и mock PermissionError, CTR wrap, GHASH/GCM/KDF границы.
- Очистка собственных буферов обычным выходом/исключением; удерживаемая ссылка на bytearray становится нулевой.
- Виртуальные потоки >1 GiB для I/O без физического файла и с counting consumer; это не полный гигабайтный crypto-прогон.
- Инвентаризация API/docstrings и запуск docs/examples/demo.py.

## Внешние эталоны

OpenSSL 3.5.6: ECB/CBC/CFB128/OFB/CTR в обе стороны, hashes/HMAC и openssl kdf SHA256. Hashlib для SHA/PBKDF2, PyCryptodome MODE_GCM для ciphertext/tag и двустороннего decrypt. OpenSSL enc не поддерживает GCM, поэтому команда -aes-128-gcm не используется.

RFC6070 публикует SHA1, проект требует HMAC-SHA256. Сохранены параметры RFC, но ожидаются SHA256-ответы, сверенные hashlib/OpenSSL:

| Пароль и соль | Iterations | dklen | SHA256 |
|---|---:|---:|---|
| password/salt | 1 | 20 | 120fb6cffcf8b32c43e7225256c4f837a86548c9 |
| password/salt | 2 | 20 | ae4d0c95af6b46d32d0adff928f06dd02a303f8e |
| password/salt | 4096 | 20 | c5e478d59288c841aa530db6845c4c8d962893a0 |
| pass + NUL + word / sa + NUL + lt | 4096 | 16 | 89b69d0516f829893c696226650a8687 |

Эти ответы не называются опубликованными SHA256-векторами RFC6070. Источники: [NIST SP80038A](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf), [NIST GCM](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf), [RFC4231](https://www.rfc-editor.org/rfc/rfc4231.html), [RFC6070](https://www.rfc-editor.org/rfc/rfc6070.html). Конкретные файлы/векторы в tests/vectors/README.md.

## Производительность

```powershell
python scripts/benchmark.py --bytes 65536
```

Один wall-clock замер без прогрева, 64 KiB; данные платформы в docs/benchmark-results.json. AES-шифрование: ECB 1.445, CBC 2.239, CFB128 2.149, OFB 2.072, CTR 2.187, GCM 0.445 MiB/s. SHA256 0.258, SHA3-256 0.153 MiB/s. PBKDF2 32 байта: 10000 — 5.180 с, 100000 — 55.254 с, 1000000 — 426.449 с.

После добавления отдельного измерения decrypt выполнен повторный 64 KiB прогон:
`python scripts/benchmark.py --bytes 65536 --iterations 1 --output docs/benchmark-decryption-results.json`.
В нём decrypt MiB/s: ECB 9.655, CBC 4.553, CFB128 4.438, OFB 4.551, CTR 4.207, GCM 0.698. Значения разных запусков не следует трактовать как прямое сравнение encrypt/decrypt: нагрузка системы различалась. Итерация 1 только smoke, не security-настройка.

Стандартный benchmark использует 256 KiB. Быстрый вариант --bytes 4096 --iterations 10 100 проверен. Скрипт проверяет восстановление данных перед сохранением JSON.

## Установка и упаковка

Editable install 8.0.0 и wheel build успешно выполнены с --no-build-isolation. Инструкция.docx содержит 10 страниц; все страницы визуально проверены после локального Word PDF-экспорта, accessibility audit не нашёл проблем. Буквальные команды демонстрации извлечены из DOCX и выполнены в отдельном тестовом каталоге: все режимы, GCM/AAD, hash/MAC и оба источника пароля; Get-FileHash подтвердил восстановление и SHA256. API, руководство и DOCX соответствуют реальным флагам; Linux/macOS установка описана, но полноценный прогон на этих ОС не заявляется.

Архив имеет один корень CryptoCore, включает Git-историю, source/tests/docs/configs/Инструкция.docx; без venv, pyc, coverage data и временных файлов. После упаковки проверяются структура, целостность ZIP и запуск из распакованного каталога.
