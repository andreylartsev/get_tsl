# update_ca_from_tsl

## Назначение

Утилита обновляет пользовательское хранилище КриптоПро (`uCA`) сертификатами удостоверяющих центров (`.cer`) и списками отзыва (`.crl`), которые утилита `get_tsl` опубликовала в каталог на NFS-шаре. Работает на offline-узле без доступа в интернет, импортирует файлы через `certmgr` и ведёт локальный индекс обработанных объектов.

## Состав каталога и реализация

- `update_ca_from_tsl.py` — тонкая точка входа для прямого запуска `python3 update_ca_from_tsl/update_ca_from_tsl.py`; добавляет корень репозитория в `sys.path` и вызывает `cli.main()`.
- `cli.py` — разбор параметров командной строки, загрузка `.env`, настройка журналирования, проверка окружения и итоговые коды возврата.
- `certmgr.py` — адаптер вызова `certmgr` без командной оболочки: проверка наличия утилиты, поиск сертификата в хранилище по SHA-1 отпечатку, формирование команд установки и импорт.
- `importer.py` — обход каталога без рекурсии, дедупликация, локальный индекс `import-index.tsv`, счётчики и итоговый код возврата.
- `x509objects.py` — определение типа файла по расширению и содержимому, преобразование в DER, вычисление SHA-256 и идентификатора объекта для дедупликации.
- `common/` — общие модули: `config.py` (`.env`, журналирование, syslog), `crlparse.py` (разбор CRL и метаданных через `openssl`), `errors.py`, `procs.py` (вызовы внешних утилит), `storage.py` (атомарная запись, SHA-256).

Для работы этой утилиты не требуется `lxml` и доступ в интернет.

## Требования

- Python 3.10+ (только стандартная библиотека).
- `openssl` в `PATH` или путь в `OPENSSL_BIN` — для разбора сертификатов и CRL.
- `certmgr` из состава КриптоПро CSP — путь в `CERTMGR_BIN` (по умолчанию `/opt/cprocsp/bin/amd64/certmgr`).
- Права на запись в целевые хранилища КриптоПро и на локальный каталог индекса.

## Настройка

1. Скопируйте `update_ca_from_tsl/.env.example` в `update_ca_from_tsl/.env`.
2. При необходимости измените значения. Файл `.env` читается из каталога `update_ca_from_tsl/`, рядом с `update_ca_from_tsl.py`.
3. Параметры командной строки имеют приоритет над значениями из `.env`.

Основные переменные `.env`:

| Переменная | Назначение |
|---|---|
| `TSL_SHARE_DIR` | каталог с файлами `.cer`/`.crl` (например, точка монтирования NFS) |
| `CERTMGR_BIN` | путь к `certmgr` |
| `IMPORT_CERT_STORE`, `IMPORT_CRL_STORE` | хранилища для сертификатов и CRL (по умолчанию `uCA`) |
| `OPENSSL_BIN` | путь к `openssl` |
| `IMPORT_TIMEOUT` | таймаут вызовов `certmgr`, секунды |
| `UPDATE_CA_CACHE_DIR` | локальный каталог индекса (не на NFS-шаре) |
| `DRY_RUN` | пробный запуск без импорта и записи индекса |
| `SYSLOG_ADDRESS`, `SYSLOG_FACILITY` | адрес syslog (`/dev/log` или `host:port`) и категория (`LOG_DAEMON`, `LOG_LOCAL0` и т. п.) |

Относительные пути из `.env` и командной строки разрешаются от текущего рабочего каталога; в cron/systemd используйте абсолютные пути.

## Запуск

Из корня репозитория:

```bash
python3 update_ca_from_tsl/update_ca_from_tsl.py --dir /mnt/tsl/out --cache-dir /var/lib/update-ca
```

Пробный запуск без импорта и записи индекса:

```bash
python3 update_ca_from_tsl/update_ca_from_tsl.py --dir /mnt/tsl/out --cache-dir /var/lib/update-ca --dry-run
```

Справка по параметрам:

```bash
python3 update_ca_from_tsl/update_ca_from_tsl.py --help
```

Полезные параметры: `--cert-store`/`--crl-store` (разные хранилища для сертификатов и CRL), `--certmgr`, `--openssl`, `--timeout`.

## Алгоритм работы

1. Утилита настраивает журналирование, читает `.env`, проверяет каталог `--dir`, положительность `--timeout`, наличие `certmgr` и `openssl`.
2. Загружается локальный индекс `import-index.tsv` из `--cache-dir`.
3. Каталог просматривается без рекурсии. Символические ссылки, подкаталоги и нерегулярные файлы пропускаются. Расширение файла должно быть `.cer` или `.crl` (регистр не важен); фактический тип определяется по содержимому, несовпадение расширения и содержимого считается ошибкой разбора.
4. Для каждого файла вычисляется SHA-256 (для журнала) и разбирается содержимое:
   - сертификат приводится к DER, идентификатор — `cert:<SHA-256 DER>`;
   - CRL приводится к DER, извлекаются издатель, номер и `thisUpdate`, идентификатор — `crl:<издатель>|<номер или thisUpdate>`.
5. Повторно встреченный объект (в этом же запуске или в индексе) считается дубликатом и пропускается.
6. Перед импортом сертификат проверяется в целевом хранилище: `certmgr -list -store <cert-store> -thumbprint <SHA-1 отпечаток сертификата в нижнем регистре>`. Если сертификат уже присутствует (в том числе в машинном хранилище, отображаемом через пользовательское), он считается дубликатом, не импортируется, но заносится в индекс. Ошибка запуска `certmgr` при поиске считается ошибкой импорта.
7. Установка выполняется командами:
   - `certmgr -inst -store <cert-store> -file <путь>.cer`;
   - `certmgr -inst -crl -store <crl-store> -file <путь>.crl`.
8. После успешного импорта объект заносится в индекс и в множество увиденных за запуск. Индекс сохраняется один раз в конце, если он изменился (в том числе после обнаружения сертификата в хранилище). В `--dry-run` команды установки не выполняются, индекс не записывается; проверка сертификата в хранилище при этом выполняется, а планируемые операции отражаются в журнале и счётчиках.
9. JSON-отчёт не формируется: результаты по каждому файлу, причины пропуска и итоговые счётчики пишутся в журнал, а итог определяется кодом возврата.

Для CRL предпроверка по отпечатку не применяется: дедупликация выполняется по идентификатору CRL в индексе. Индекс следует хранить на локальном диске offline-узла и не размещать на NFS-шаре.

## Коды завершения

- `0` — успешное выполнение без ошибок;
- `1` — ошибка конфигурации (каталог, `certmgr`, `openssl`, параметры);
- `2` — была ошибка разбора хотя бы одного файла;
- `3` — была ошибка импорта хотя бы одного файла (ошибки импорта имеют приоритет над ошибками разбора).

## Журналирование и syslog

Журнал всегда пишется в `stderr` и дополнительно в syslog с тегом `update_ca_from_tsl`:

- локальный сокет `/dev/log` (по умолчанию);
- удалённый приёмник `host:port` по UDP (например, `SYSLOG_ADDRESS=siem.example:514`);
- категория задаётся `SYSLOG_FACILITY` (по умолчанию `LOG_DAEMON`).

Если syslog недоступен, выводится предупреждение в `stderr`, а работа продолжается. Ошибки импорта и ошибки поиска в хранилище журналируются с уровнем `ERROR`, ошибки разбора и пропуски — с уровнем `WARNING`/`INFO`; это удобно использовать для правил оповещения в SIEM.

Просмотр записей:

```bash
journalctl -t update_ca_from_tsl -n 50 --no-pager
journalctl -t update_ca_from_tsl -f
journalctl -p warning -t update_ca_from_tsl --since "1 hour ago"
grep 'update_ca_from_tsl' /var/log/syslog     # Ubuntu/Debian
grep 'update_ca_from_tsl' /var/log/messages   # RHEL/CentOS
```

Если тег не распознался принимающей системой:

```bash
journalctl --since "1 hour ago" | grep update_ca_from_tsl
```

Проверка канала:

```bash
logger -p daemon.info -t update_ca_from_tsl "test syslog"
journalctl -t update_ca_from_tsl -n 5
```

При `SYSLOG_ADDRESS=host:port` записи нужно смотреть на удалённом syslog-сервере или в SIEM.

## Запуск по расписанию

Пример запуска каждые 15 минут через cron:

```cron
*/15 * * * * /usr/bin/python3 /opt/get-tsl/update_ca_from_tsl/update_ca_from_tsl.py --dir /mnt/tsl/out --cache-dir /var/lib/update-ca
```

Вариант с перенаправлением `stderr` в файл (журнал при этом также уходит в syslog):

```cron
*/15 * * * * /usr/bin/python3 /opt/get-tsl/update_ca_from_tsl/update_ca_from_tsl.py --dir /mnt/tsl/out --cache-dir /var/lib/update-ca >> /var/log/update-ca-from-tsl.log 2>&1
```

Для systemd можно оформить oneshot-сервис и таймер; в `ExecStart` укажите абсолютный путь к `python3` и сценарию, а `EnvironmentFile` не обязателен — `.env` читается из каталога сценария:

```ini
# /etc/systemd/system/update-ca-from-tsl.service
[Unit]
Description=Import TSL certificates and CRLs into CryptoPro uCA
After=network-online.target remote-fs.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/get-tsl/update_ca_from_tsl/update_ca_from_tsl.py --dir /mnt/tsl/out --cache-dir /var/lib/update-ca
```

```ini
# /etc/systemd/system/update-ca-from-tsl.timer
[Unit]
Description=Periodic TSL import into CryptoPro uCA

[Timer]
OnCalendar=*:0/15
Persistent=true

[Install]
WantedBy=timers.target
```

После создания файлов: `sudo systemctl daemon-reload && sudo systemctl enable --now update-ca-from-tsl.timer`.

## Ограничения

- Проверка наличия сертификата в хранилище использует SHA-1 только как ключ поиска в `certmgr`; для дедупликации и идентификации объектов применяется SHA-256.
- Ненулевой код `certmgr` при импорте считается ошибкой импорта; ошибка поиска `certmgr -list` также относится к ошибкам импорта.
- Утилита не проверяет подпись перечня и не загружает данные из сети: она доверяет каталогу, подготовленному `get_tsl` на online-узле.
- Индекс импорта локальный; при его потере повторный запуск может выполнить повторную проверку хранилища и импорт, поэтому для CRL рекомендуется сохранять каталог `--cache-dir`.

См. также [общую схему работы](../README.md) и [README online-утилиты](../get_tsl/README.md).
