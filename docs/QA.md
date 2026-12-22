# Соответствие Sprint 8

## Матрица требований

| ID | Реализация или подтверждение |
|---|---|
| STR-1 | Сохранены функции Sprint 1–7 и Git-история; полный набор старых тестов перенесён без удаления проверок |
| STR-2 | docs/API.md USERGUIDE.md DEVELOPMENT.md examples/demo.py |
| STR-3 | tests/unit integration vectors и tests/run_tests.py |
| STR-4 | Docstrings всех исходных модулей/публичных функций; test_documentation.py |
| TEST-1 | 148 unit/integration/vector тестов; 97.75% общего покрытия строк и ветвей, включая CLI-процессы |
| TEST-2 | NIST SP80038A, GCM/CMAC, FIPS SHA, RFC4231; PBKDF2 параметры RFC6070 для SHA256, см. пояснение ниже |
| TEST-3 | test_cli, dgst_cli, hmac_cli, cmac_cli, derive_cli, gcm_cli, final_workflows |
| TEST-4 | Invalid key/IV/hex/flags, wrong AAD/key/tag, missing files, mock PermissionError, counter bounds |
| TEST-5 | scripts/benchmark.py: AES encrypt/decrypt throughput, SHA, PBKDF2 10k/100k/1M; два JSON-отчёта |
| TEST-6 | OpenSSL ECB/CBC/CFB128/OFB/CTR в обе стороны, hashes/HMAC/KDF; GCM через MODE_GCM, поскольку enc GCM не поддерживает |
| TEST-7 | Виртуальные потоки >1 GiB для hash/MAC/GHASH I/O; реальные удерживаемые ссылки очищаемых буферов; ограничения ниже |
| TEST-8 | python tests/run_tests.py --coverage --require-interop |
| DOC-1 | API.md перечисляет каждый публичный модуль/класс/метод/функцию |
| DOC-2 | Типизированные сигнатуры, параметры, форматы, результат, ошибки, примеры и security в API/docstrings |
| DOC-3 | Фасады aes/hash и группы modes/mac/kdf/csprng, прежние импорты сохранены |
| DOC-4 | Mermaid dependency graph в DEVELOPMENT.md |
| DOC-5 | 8.0.0, Python >=3.9, проверенная среда и совместимость в API/USERGUIDE |
| UG-1–UG-3 | Установка Windows/Linux/macOS, все AES-режимы, hash verification, HMAC/CMAC, KDF и GCM AAD |
| UG-4–UG-6 | Таблица ошибок, безопасность, шпаргалка |
| UG-7 | Сравнение OpenSSL/GPG и различий контейнеров |
| QA-1 | SECURITY.md, отсутствие рабочих секретов, os.urandom, compare_digest, auth before plaintext |
| QA-2 | Границы CTR/GCM/GHASH/KDF, буферы и finally, отрицательные тесты; Python int не имеет C-overflow |
| QA-3 | requirements.txt requirements-dev.txt pyproject.toml фиксируют все прямые версии |
| QA-4 | CHANGELOG.md по Sprint 1–8 |
| QA-5 | CONTRIBUTING.md |
| QA-6 | SECURITY.md с ограничениями и передачей проблемы автору/преподавателю |

## Различия требований и демонстрационных примеров

1. Основной алгоритм предыдущих спринтов — AES-128. Пример AES-256 в Sprint 8 не расширяет список поддерживаемых ключей; CLI продолжает требовать 16 байт.
2. Предыдущий контракт --aad — hex, не текстовая строка. Все новые примеры используют правильный hex.
3. OpenSSL enc не поддерживает GCM. Для обычных режимов проверена raw-совместимость OpenSSL; GCM — независимый MODE_GCM.
4. RFC6070 публикует PBKDF2-HMAC-SHA1, а KDF проекта требует SHA256 и свой HMAC. Параметры сохранены, буквальные SHA1-ответы не выдаются за SHA256. Корректность SHA256 дополнительно проверена hashlib/OpenSSL. См. tests/vectors/README.md.

## Границы проверки

Виртуальные >1 GiB потоки не создают физический большой файл и подменяют криптографический consumer счётчиком. Они проверяют I/O и bounded read, не реальную скорость/память SHA/GHASH для 1 GiB. CLI AES остаётся O(n) по памяти. Полное удаление всех копий секрета Python/ОС невозможно гарантировать; тестируется обнуление принадлежащих программе bytearray. Эти Should-проверки имеют указанные ограничения.

PermissionError смоделирован без изменения ACL. Проверенная ОС — Windows; полноценного Linux/macOS прогона нет. Показатель coverage не заменяет независимый security audit. Автоматическая печать созданного ключа сохранена для совместимости со Sprint 3 и явно предупреждена в руководстве; не используйте вывод с секретами в общедоступных логах.
