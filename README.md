# CryptoCore Sprint 8

Учебная библиотека и CLI на Python 3.9+. Версия 8.0.0. Сохранены AES-128 ECB/CBC/CFB128/OFB/CTR/GCM, SHA-256, SHA3-256, HMAC-SHA256, AES-CMAC, PBKDF2-HMAC-SHA256, иерархия ключей, CSPRNG и пароль из файла/окружения.

Режимы, PKCS7, GHASH, хеши, MAC и KDF реализованы вручную. PyCryptodome используется только для AES-блока; MODE_GCM — независимый эталон в тестах. Это учебный код, не production средство защиты.

## Установка Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip install --no-build-isolation -e .
.\.venv\Scripts\python.exe -m cryptocore --help
```

Все прямые runtime, тестовые и сборочные зависимости закреплены. Linux/macOS: [руководство](docs/USERGUIDE.md).

## Проверка одной командой

```powershell
.\.venv\Scripts\python.exe tests/run_tests.py --coverage --require-interop
.\.venv\Scripts\python.exe docs/examples/demo.py
.\.venv\Scripts\python.exe scripts/benchmark.py
```

Runner запускает unit/integration/vectors, измеряет строки и ветви с учётом дочерних CLI и требует total>90%. OpenSSL нужен в PATH или из Git for Windows; без --require-interop отсутствие OpenSSL вызывает явный skip.

Benchmark включает PBKDF2 10 000, 100 000 и 1 000 000 итераций, занимает несколько минут и сохраняет artifacts/benchmark.json. Быстрый запуск: --bytes 4096 --iterations 10 100.

## Пример GCM

```powershell
$key = .\.venv\Scripts\python.exe -c "from cryptocore.csprng import generate_random_bytes; print(generate_random_bytes(16).hex())"
.\.venv\Scripts\python.exe -m cryptocore --algorithm aes --mode gcm --encrypt --key $key --aad 686561646572 --input data.txt --output data.gcm
.\.venv\Scripts\python.exe -m cryptocore --algorithm aes --mode gcm --decrypt --key $key --aad 686561646572 --input data.gcm --output restored.txt
```

Nonce создаётся автоматически и сохраняется в файле; AAD в hex должны совпадать. Ключ/nonce не повторять. Plaintext записывается только после проверки тега.

## Документы

- [API](docs/API.md): все публичные модули, сигнатуры, параметры, результаты и ошибки.
- [Руководство](docs/USERGUIDE.md): все команды, форматы, ошибки и безопасность.
- [Разработка](docs/DEVELOPMENT.md): структура, зависимости и тесты.
- [Проверки](TESTING.md), [матрица требований](docs/QA.md).
- [Безопасность](SECURITY.md), [изменения](CHANGELOG.md), [вклад](CONTRIBUTING.md).
- Инструкция.docx: теория, установка, алгоритмы, демонстрация и вопросы для защиты.

Пароли обрабатываются изменяемыми буферами, очищаются после KDF даже при ошибках. Это не гарантия физического удаления всех копий Python/ОС. AES CLI читает файл целиком; hash/MAC работают потоково.
