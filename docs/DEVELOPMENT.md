# Разработка CryptoCore 8

## Структура

```text
src/cryptocore/
  aes.py block_cipher.py       AES-блок и фасад
  modes/                      ECB CBC CFB128 OFB CTR GCM GHASH PKCS7
  hashes/ hash.py hashing.py   собственные хеши и потоковый I/O
  mac/ kdf/ aead/              HMAC CMAC PBKDF2 иерархия EncryptThenMAC
  csprng.py password_source.py
  cli_parser.py main.py __main__.py
tests/unit/ integration/ vectors/ coverage_bootstrap/ run_tests.py
docs/API.md USERGUIDE.md DEVELOPMENT.md QA.md examples/ nist/
scripts/benchmark.py benchmark_pbkdf2.py generate_nist_data.py
requirements.txt requirements-dev.txt pyproject.toml .coveragerc
README.md TESTING.md CHANGELOG.md CONTRIBUTING.md SECURITY.md
Инструкция.docx
```

## Зависимости модулей

```mermaid
flowchart TD
  main --> cli_parser
  main --> modes
  main --> hashing
  main --> file_mac
  main --> kdf
  main --> password_source
  modes --> block_cipher
  GCM --> GHASH
  GCM --> block_cipher
  GCM --> file_mac
  file_mac --> HMACSHA256
  file_mac --> AESCMAC
  AESCMAC --> block_cipher
  HMACSHA256 --> SHA256
  kdf --> HMACSHA256
  hashing --> SHA256
  hashing --> SHA3_256
  block_cipher --> PyCryptodome_AES
  csprng --> os_urandom
```

Фасады aes/hash не удаляют старые импорты. Режимы и MAC/KDF используют только библиотечный AES-примитив. hashlib/HMAC/PBKDF2/MODE_GCM разрешены как независимые эталоны в тестах, не реализации. stdlib compare_digest только сравнивает теги.

## Среда и сборка

Python >=3.9; runtime pycryptodome==3.23.0, тесты coverage==7.6.1, сборка setuptools==75.3.0 и wheel==0.45.1. Эти же версии в requirements/pyproject. Прямые зависимости закреплены, но native wheels разных ОС могут отличаться.

```sh
python -m pip install -r requirements-dev.txt
python -m pip install --no-build-isolation -e .
python tests/run_tests.py --coverage --require-interop
python -m pip wheel --no-build-isolation --no-deps . -w artifacts/dist
```

--no-build-isolation использует заранее установленные закреплённые инструменты. Установка требует PyPI; runtime офлайн.

## Проверки

unit проверяет алгоритмы, copy/update/digest/clear, типы, границы, потоковый I/O и ошибки. vectors хранит буквальные ответы NIST/FIPS/RFC. integration запускает дочерние CLI, полный цикл, stdin, MAC, источники пароля и внешние эталоны. Тест документации сверяет docstrings/сигнатуры API, пример выполняется тестом.

Runner сам находит корень и добавляет src. Coverage измеряет ветви и строки; sitecustomize запускает coverage в дочерних процессах, env передаётся CLI-тестами. Отчёты объединяются в artifacts/coverage.json; требуется точное total>90%. Исключены только main-guards и пустые Protocol-методы, не ошибки и не платформенный код.

Виртуальные потоки >1 GiB проверяют ограниченные read(n) и передачу всех байтов. Consumer в них заменён счётчиком для скорости. Это проверка I/O-пути, **не физическая обработка 1 GiB собственным SHA/GHASH**. AES CLI O(n) по памяти. PermissionError инъецируется через mock, ACL пользователя не меняются.

## Добавление функции

1. Сохранить прежний CLI/формат либо явно повысить версию.
2. Добавить Google-style docstring Args Returns Raises Security и API с точным форматом/границами.
3. Добавить воспроизводимый пример, независимый вектор и негативный тест.
4. Определить владельца секретного буфера и finally-очистку без обещания полного стирания Python/ОС.
5. Выполнить общий runner, demo, benchmark smoke и wheel build; не исключать настоящий код ради процента.
6. Обновить CHANGELOG и проверить ZIP.

Имена с `_` внутренние; конструкторы/контекстные методы документируются. Историческое kdf/hkdf.py — HMAC-иерархия, не стандартный HKDF. Версия в pyproject.toml совпадает с __init__.py. .gitignore исключает среду, кэши и artifacts. ZIP содержит исходники, тесты, docs, DOCX и учебную Git-историю, но не установленные зависимости.
