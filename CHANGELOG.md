# История изменений

## 8.0.0 Sprint 8

Общий runner unit/integration/vectors, покрытие строк и ветвей включая дочерние CLI; дополнительные NIST/FIPS/RFC ответы, ошибки, границы счётчиков и очистка. Фасады aes/hash, docstrings/API, USERGUIDE/DEVELOPMENT/QA/SECURITY/CONTRIBUTING, demo и benchmark AES/hash/PBKDF2. Версии зависимостей закреплены. Compare_digest, защита CTR от переполнения, очистка временных SHA/HMAC/KDF/CMAC состояний. Описаны ограничения >1 GiB и стирания Python/ОС памяти.

## Sprint 7

PBKDF2-HMAC-SHA256 и HMAC-иерархия. Исправления 7.0.3: пароль из файла/окружения, изменяемый буфер, очистка включая ошибки и снятие ссылок argv.

## Sprint 6

Собственный GCM/GHASH/AAD и EncryptThenMAC. GCM проверяется MODE_GCM, не OpenSSL enc.

## Sprint 5

HMAC-SHA256 и проверка файлов; исправления AES-CMAC по SP80038B, --cmac и NIST-тесты.

## Sprint 4

Собственные SHA256/SHA3-256, потоковый dgst.

## Sprint 3

Системный CSPRNG, генерация ключей/IV.

## Sprint 2

CBC/CFB128/OFB/CTR, IV в префиксе, OpenSSL interop.

## Sprint 1

CLI, AES-128 ECB, PKCS7 и бинарный I/O.
