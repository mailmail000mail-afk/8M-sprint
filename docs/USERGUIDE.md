# Руководство пользователя CryptoCore 8

Версия 8.0.0, Python >=3.9. Проверено на CPython 3.9 под Windows. Другие ОС предусмотрены кодом, но полный прогон этой сдачи на них не выполнялся. Это учебная программа; ограничения в SECURITY.md.

## Установка

Windows PowerShell из распакованного каталога CryptoCore:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pip install --no-build-isolation -e .
.\.venv\Scripts\python.exe -m cryptocore --help
```

Активация среды не нужна, ExecutionPolicy менять не требуется. Для runtime достаточно requirements.txt; dev включает точные версии инструментов тестирования/сборки.

Linux/macOS:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pip install --no-build-isolation -e .
.venv/bin/python -m cryptocore --help
```

Ниже `python` означает интерпретатор этой среды: на Windows `.\.venv\Scripts\python.exe`, на Unix `.venv/bin/python`. Установленная команда `cryptocore` равнозначна `python -m cryptocore`. OpenSSL нужен только для межоперабельности.

## Параметры и форматы

AES: `--algorithm aes`, `--mode ecb|cbc|cfb|ofb|ctr|gcm`, ровно один `--encrypt|--decrypt`. `--input` обязателен. `--key` — 32 hex-символа AES-128. При шифровании без key создаётся случайный ключ и **печатается в stdout**; сохраните его отдельно и не публикуйте логи. Для decrypt key обязателен.

`--output` можно пропустить: encrypt добавляет `.enc`, decrypt убирает конечное `.enc` либо добавляет `.dec`. Существующий output перезаписывается. Не записывайте поверх единственной копии исходных данных.

| Режим | Файл CLI | Padding | Аутентификация |
|---|---|---|---|
| ECB | ciphertext | PKCS7 | Нет |
| CBC | IV16 + ciphertext | PKCS7 | Нет |
| CFB | IV16 + ciphertext, сегмент 128 бит | Нет | Нет |
| OFB | IV16 + ciphertext | Нет | Нет |
| CTR | начальный счётчик16 + ciphertext | Нет | Нет |
| GCM | nonce12 + ciphertext + tag16 | Нет | Есть |

В файле нет имени алгоритма, AAD, соли или KDF-параметров. Их сохраняют отдельно. Низкоуровневые функции обычных режимов принимают IV отдельно и возвращают только ciphertext. Префикс добавляет CLI.

## Все режимы AES

PowerShell-пример для существующего data.bin:

```powershell
$key = python -c "from cryptocore.csprng import generate_random_bytes; print(generate_random_bytes(16).hex())"
foreach ($mode in @('ecb','cbc','cfb','ofb','ctr','gcm')) {
    python -m cryptocore --algorithm aes --mode $mode --encrypt --key $key --input data.bin --output "$mode.enc"
    python -m cryptocore --algorithm aes --mode $mode --decrypt --key $key --input "$mode.enc" --output "$mode.restored"
    if ((Get-FileHash data.bin).Hash -ne (Get-FileHash "$mode.restored").Hash) { throw "Mismatch: $mode" }
}
```

IV CBC/CFB/OFB/CTR создаётся автоматически; задавать его при encrypt нельзя. Для decrypt сырого ciphertext без префикса, например OpenSSL, передайте `--iv <32hex>`. ECB IV не использует. CTR имеет 128-битный big-endian счётчик, переполнение отвергается.

### GCM и AAD

```powershell
python -m cryptocore --algorithm aes --mode gcm --encrypt --key $key --aad 686561646572 --input data.bin --output data.gcm
python -m cryptocore --algorithm aes --mode gcm --decrypt --key $key --aad 686561646572 --input data.gcm --output restored.bin
```

`686561646572` — hex для header. AAD не секретны, не шифруются и не сохраняются в payload, но входят в тег. По умолчанию пустые. Неверные key/AAD/nonce или изменённые данные дают AuthenticationError и код 1; plaintext не записывается, существующий output сохраняется.

`--nonce` — псевдоним `--iv` в GCM; CLI требует 12 байт/24 hex-символа. Обычно nonce не задают. Даже явно заданный nonce включается при encrypt в payload. При decrypt **с явно заданным nonce** вход ожидается как ciphertext + tag16, без префикса. Для обычного файла CryptoCore nonce при decrypt не указывайте. API допускает nonce другой длины, но её надо согласовать со второй стороной. Никогда не повторяйте key/nonce.

## Хеши и проверка

```powershell
python -m cryptocore dgst --algorithm sha256 --input data.bin --output data.sha256
python -m cryptocore dgst --algorithm sha3-256 --input data.bin --output data.sha3
python -m cryptocore dgst --algorithm sha256 --input data.bin
```

Вывод `hex имя_файла` с LF, hex длиной 64. Без output печатается stdout. `--input -` принимает бинарный stdin. PowerShell pipeline может перекодировать текст; для точных бинарных байтов используйте файл или перенаправление cmd/Unix.

`--verify` только для MAC. SHA-256 проверяется сравнением:

```powershell
$saved = ((Get-Content data.sha256 -TotalCount 1) -split '\s+')[0]
$actual = (Get-FileHash data.bin -Algorithm SHA256).Hash.ToLowerInvariant()
if ($saved -eq $actual) { 'OK' } else { throw 'Hash mismatch' }
```

Unix: `sha256sum data.bin`. OpenSSL: `openssl dgst -sha256 data.bin` либо `openssl dgst -sha3-256 data.bin`. Сравнивайте hex, не всю строку: оформление имени различается. Обычный хеш должен приходить по доверенному каналу; иначе подменят и файл, и хеш.

## HMAC и AES-CMAC

```powershell
$macKey = python -c "from cryptocore.csprng import generate_random_bytes; print(generate_random_bytes(32).hex())"
python -m cryptocore dgst --algorithm sha256 --hmac --key $macKey --input data.bin --output data.hmac
python -m cryptocore dgst --algorithm sha256 --hmac --key $macKey --input data.bin --verify data.hmac
python -m cryptocore dgst --algorithm aes --cmac --key $key --input data.bin --output data.cmac
python -m cryptocore dgst --algorithm aes --cmac --key $key --input data.bin --verify data.cmac
```

HMAC допускает байтовый ключ произвольной длины; выбирайте случайные 32 байта. AES-CMAC требует 16 байт. Теги HMAC/CMAC соответственно 32/16 байт; в файле hex и имя, проверяется первый токен. --hmac/--cmac взаимоисключающие; --verify несовместим с --output. Теги сравниваются compare_digest без раннего выхода по содержимому. Это MAC с общим секретом, не электронная подпись.

## PBKDF2 и пароль

Предпочтительно заранее создать защищённый password.txt UTF-8 и ограничить доступ ОС. Не добавляйте его в Git. Читаются байты, удаляется один конечный LF/CRLF; пробелы сохраняются. Максимальный размер 1 MiB.

```powershell
python -m cryptocore derive --password-file password.txt --iterations 100000 --length 32 --output master.key
```

Stdout: `key_hex salt_hex`; файл output содержит **только бинарный ключ**. Сохраните salt, iterations и length отдельно. Без salt создаются случайные 16 байт. Значения по умолчанию 100000 и 32. Для воспроизведения:

```powershell
python -m cryptocore derive --password-file password.txt --salt 00112233445566778899aabbccddeeff --iterations 100000 --length 16 --output aes.key
```

Соль здесь демонстрационная, для отдельных записей нужна уникальная случайная. CLI salt принимает hex. `--algorithm pbkdf2` необязателен. Низкие iterations в тестах нужны для скорости, а не как рекомендация.

Окружение Windows:

```powershell
$env:CRYPTOCORE_PASSWORD = 'example-only'
python -m cryptocore derive --password-env CRYPTOCORE_PASSWORD --iterations 10000 --length 32
Remove-Item Env:CRYPTOCORE_PASSWORD
```

Программа удаляет переменную **только из своего процесса**, не из родительского PowerShell. Поэтому её удаляют в оболочке отдельно. Строка оболочки может остаться в истории/памяти. Unix пример: `CRYPTOCORE_PASSWORD='example-only' python -m cryptocore derive --password-env CRYPTOCORE_PASSWORD --iterations 10000` также оставляет риск истории.

`--password 'example-only'` сохранён для совместимости, но виден через argv. Argparse создаёт bytearray, ссылки argv снимаются, буфер очищается после KDF даже при ошибке. Полное физическое стирание исходных str/bytes/памяти ОС не гарантируется. Ровно один источник: password/password-file/password-env.

Иерархия через API:

```python
from cryptocore.kdf import derive_key
enc_key = derive_key(master, 'encryption', 16)
mac_key = derive_key(master, 'authentication', 32)
```

Разные контексты разделяют назначения. Файл kdf/hkdf.py содержит учебную HMAC-схему, **не RFC5869 HKDF**.

## Ошибки

| Ситуация | Действие |
|---|---|
| Неверный ключ/IV/hex | AES-128 32hex; IV 32hex; GCM nonce 24hex |
| Неверный PKCS7 | Проверить ключ, повреждение и формат ECB/CBC |
| Authentication failed | Проверить key/AAD/nonce/tag, plaintext не использовать |
| Нет файла/доступа | Путь в кавычках, права ОС, каталог output |
| MAC verification failed | Файл, ключ и ожидаемый тег |
| Usage/error argparse | Параметры несовместимы, код 2 |
| OpenSSL skipped | Добавить OpenSSL в PATH или установить Git for Windows |
| KDF медленно | Собственная SHA256 медленнее native; смотрите benchmark |

Коды: 0 успех, 1 рабочая ошибка/неверный MAC, 2 ошибка CLI. --help возвращает 0. Сети и передачи файлов в CLI нет.

## Сравнение инструментов

| Свойство | CryptoCore | OpenSSL | GPG |
|---|---|---|---|
| Назначение | Учебный разбор алгоритмов | Библиотека и криптоутилиты | OpenPGP и управление ключами |
| Формат | IV/nonce + C + tag | Зависит от команды/salt | OpenPGP-пакеты |
| Совместимость сдачи | AES raw/hash/MAC/KDF | Проверена тестами | Прямой совместимости нет |
| GCM через enc | Собственный CLI | enc не поддерживает AEAD/GCM | Не эталон MODE_GCM |

GCM проверяется через Crypto.Cipher.AES.MODE_GCM, не openssl enc. OpenSSL raw AES использует -K/-iv/-nosalt; префикс CryptoCore удаляют перед сравнением. ECB/CBC используют PKCS7, другие обычные режимы без padding. Не заменяйте production-инструменты этой работой.

## Безопасность и шпаргалка

Не повторять nonce/IV с ключом, не публиковать секреты; сохранять salt и KDF-параметры. Обычные режимы не обнаруживают подмену. Эвристика weak_key_reason не доказывает энтропию. Hash/MAC потоковые; AES CLI читает целый файл и не подходит для многогигабайтных файлов.

```text
AES:    --algorithm aes --mode MODE --encrypt|--decrypt --key HEX --input FILE
GCM:    ... --mode gcm --aad HEX
HASH:   dgst --algorithm sha256|sha3-256 --input FILE
HMAC:   dgst --algorithm sha256 --hmac --key HEX --input FILE
CMAC:   dgst --algorithm aes --cmac --key HEX --input FILE
VERIFY: ... --verify TAGFILE       (только MAC)
KDF:    derive --password-file FILE --iterations N --length N
TEST:   python tests/run_tests.py --coverage --require-interop
DEMO:   python docs/examples/demo.py
BENCH:  python scripts/benchmark.py
```
