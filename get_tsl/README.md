# get_tsl

## Назначение

Утилита загружает XML-перечень аккредитованных удостоверяющих центров Минцифры России (TSL), проверяет его структуру и (опционально) подпись XMLDSig, извлекает сертификаты удостоверяющих центров и списки отзыва (CRL) и публикует их в каталог `out/` (например, на NFS-шару для offline-узла).

## Состав каталога и реализация

- `get_tsl.py` — тонкая точка входа для прямого запуска `python3 get_tsl/get_tsl.py`; добавляет корень репозитория в `sys.path` и вызывает `cli.main()`.
- `cli.py` — разбор параметров, оркестрация `main`/`run`, блокировка, обработка сигналов и итоговые коды возврата.
- `config.py` — константы и параметры командной строки `get_tsl`; чтение `.env` и настройка журналирования берутся из `common/config.py`.
- `fetch.py` — загрузка перечня с условными HTTP-запросами и кэшированием.
- `tslparse.py` — безопасный разбор XML перечня, фильтрация по статусу и адресу УЦ, извлечение сертификатов и групп адресов CRL.
- `certs.py` — разбор сертификатов, извлечение CDP, публикация сертификатов.
- `crl.py` — публикация CRL, хранение версий и компонент `CrlProcessor` (перебор альтернативных адресов, кэш, перечень недоступных адресов).
- `netio.py` — проверка URL, HTTP-загрузка, перенаправления, лимиты размера ответов, работа с перечнем недоступных адресов.
- `storage.py` — каталоги, блокировка параллельного запуска, HTTP-кэш, перечень недоступных адресов.
- `xmldsig.py` — канонизация Exc-C14N через `lxml` и строгая проверка XMLDSig.
- `requirements.txt` — зависимость `lxml`.

Общие модули находятся в `common/`: `config.py` (`.env`, журналирование, syslog), `crlparse.py` (разбор CRL и метаданных), `errors.py`, `procs.py` (вызовы внешних утилит), `storage.py` (атомарная запись, SHA-256).

## Требования и установка

- Python 3.10+.
- `lxml` для канонизации Exc-C14N при проверке подписи.
- `openssl` в `PATH` или путь в `OPENSSL_BIN`.
- Утилиты КриптоПро `cpverify` и `csptest` с поддержкой ГОСТ Р 34.10-2012 / ГОСТ Р 34.11-2012 — для проверки подписи XMLDSig.

Установка зависимости из корня репозитория:

```bash
python3 -m pip install -r get_tsl/requirements.txt
# либо системным пакетом, например: sudo apt-get install python3-lxml
```

Без `lxml` утилита работает, но проверка подписи при включённом `VERIFY_SIGNATURE` завершается отказом.

## Настройка

1. Скопируйте `get_tsl/.env.example` в `get_tsl/.env`.
2. При необходимости измените значения. Файл `.env` читается из каталога `get_tsl/`, рядом с `get_tsl.py`.
3. Параметры командной строки имеют приоритет над значениями из `.env`.

Основные переменные `.env`:

| Переменная | Назначение |
|---|---|
| `TSL_URL` | адрес XML-перечня |
| `OUT_DIR`, `CACHE_DIR` | каталог публикации и каталог служебных данных |
| `TIMEOUT` | таймаут сетевых операций, секунды |
| `ONLY_ACTIVE` | обрабатывать только действующие УЦ (`1`/`0`) |
| `CA_URLS_FILE`, `--ca-url` | фильтр по адресу сведений об УЦ |
| `CERT_CDP` | дополнительно извлекать адреса CRL из CDP сертификатов |
| `IGNORE_DEAD_CRL_LIST` | игнорировать перечень недоступных адресов CRL |
| `CRL_KEEP` | число хранимых версий CRL на издателя (по умолчанию 2) |
| `MAX_CRL_BYTES` | максимальный размер загружаемого CRL в байтах (по умолчанию 52428800, то есть 50 МБ) |
| `VERIFY_SIGNATURE` | проверять XMLDSig-подпись (по умолчанию `1`) |
| `CPROCSP_BIN`, `OPENSSL_BIN` | пути к утилитам КриптоПро и `openssl` |
| `INSECURE_TLS` | отключить проверку TLS-сертификата (только для диагностики) |
| `DRY_RUN` | пробный запуск без записи файлов и изменения кэша |
| `SYSLOG_ADDRESS`, `SYSLOG_FACILITY` | адрес syslog (`/dev/log` или `host:port`) и категория (`LOG_DAEMON`, `LOG_LOCAL0` и т. п.) |

Относительные пути из `.env` и командной строки разрешаются от текущего рабочего каталога; в cron/systemd используйте абсолютные пути.

## Запуск

Из корня репозитория:

```bash
python3 get_tsl/get_tsl.py --out-dir ./out --cache-dir ./cache
```

Пробный запуск без изменения каталогов:

```bash
python3 get_tsl/get_tsl.py --dry-run --no-verify-signature
```

Справка по параметрам:

```bash
python3 get_tsl/get_tsl.py --help
```

Число хранимых версий CRL на издателя задаётся `--crl-keep` или `CRL_KEEP` (по умолчанию 2). После публикации новой версии более старые версии того же издателя сверх лимита удаляются; идентичное содержимое повторно не записывается.

## Алгоритм работы

1. Проверяются параметры, создаются `OUT_DIR` и `CACHE_DIR` (кроме `--dry-run`), берётся неблокирующая блокировка в `CACHE_DIR`.
2. Перечень загружается по HTTP с условными запросами (`ETag` / `If-Modified-Since`), таймаутами и ограничением размера ответа; кэш хранится в `CACHE_DIR/http-cache.tsv`.
3. XML разбирается без DTD и внешних сущностей. При включённой проверке выполняется структурная проверка XMLDSig и криптографическая проверка через `cpverify`/`csptest`.
4. Отбираются удостоверяющие центры по статусу и фильтру адресов. Сертификаты публикуются в `OUT_DIR` под именами `<SKI>_<отпечаток>.cer`; при необходимости из сертификатов извлекаются CDP-адреса CRL.
5. CRL обрабатываются по группам альтернативных адресов: адреса одной группы перебираются до первого успешного получения. Файлы публикуются под именами `<издатель>_<thisUpdateUTC>.crl`, дубликаты по SHA-256 не перезаписываются, старые версии сверх `--crl-keep` удаляются.
6. Недоступные адреса CRL подтверждаются и учитываются в перечне недоступных; при повторных запусках они пропускаются с инкрементом счётчика `недоступны`.
7. Запись файлов выполняется атомарно (временный файл и переименование), чтобы offline-узел не прочитал частично записанный файл.

Итоговые счётчики и причины ошибок выводятся в журнал. Коды завершения:

- `0` — успешное завершение;
- `2` — частичная ошибка (не удалось обработать часть CRL или сертификатов);
- `1` — ошибка (аргументы, загрузка/разбор перечня, проверка подписи, окружение).

## Проверка XMLDSig

При включённой проверке подписи (`--verify-signature`, по умолчанию) до криптографической проверки выполняется строгая структурная проверка по принципу «запретить при сомнении»:

- ровно один `ds:Signature`, `ds:SignedInfo`, `ds:SignatureValue`, `ds:Reference`, `ds:DigestValue` и один сертификат `ds:X509Certificate`;
- `Reference URI` должен быть пустым (подпись охватывает весь документ);
- преобразования — ровно `enveloped-signature` и Exc-C14N в указанном порядке;
- `CanonicalizationMethod` — Exc-C14N; `SignatureMethod` и `DigestMethod` — только ГОСТ Р 34.10-2012 / ГОСТ Р 34.11-2012;
- посторонние элементы и параметры (например, `InclusiveNamespaces`) отклоняются.

Канонизация Exc-C14N выполняется библиотекой `lxml` (libxml2) в безопасном режиме (`resolve_entities=False`, `load_dtd=False`, `no_network=True`, `huge_tree=False`). При отсутствии `lxml` проверка подписи завершается отказом с понятным сообщением.

Канонизация проверена набором тестовых векторов: пространства имён, наследуемые объявления, `xml:*`, экранирование, порядок атрибутов, исключение комментариев и инструкций.

### Зачем нужны структурные проверки, если подпись проверяется криптографически

Криптографическая проверка подтверждает только, что `SignatureValue` корректен для `SignedInfo` данным ключом. Она не подтверждает, что `SignedInfo` покрывает именно тот документ, которому мы доверяем. Без структурных проверок криптографически валидная подпись может относиться не к тем данным.

- **Что именно подписано.** `Reference URI` и `Transforms` определяют проверяемые данные; поэтому `URI` фиксируется пустым (весь документ), а преобразования — `enveloped-signature` + Exc-C14N.
- **XML Signature Wrapping.** Лишние `Signature`/`Reference` позволяют проверить одну подпись, а доверять другим данным. Поэтому требуется ровно один `Signature`/`SignedInfo`/`Reference`/сертификат и запрещаются посторонние элементы.
- **Привязка значений.** `DigestValue`, `SignatureValue` и `X509Certificate` должны принадлежать проверяемой подписи.
- **Алгоритмы.** Допускаются только ГОСТ Р 34.10-2012 / ГОСТ Р 34.11-2012 и Exc-C14N.
- **Согласованность конвейера.** Контрольная сумма считается ровно тем преобразованием, что описано в подписи.
- **Однозначность.** Принцип «запретить при сомнении» исключает зависимость результата от порядка обхода и особенностей реализации.

## Журналирование и syslog

Журнал всегда пишется в `stderr` (формат с UTC-временем) и дополнительно в syslog с тегом `get_tsl`:

- локальный сокет `/dev/log` (по умолчанию);
- удалённый приёмник `host:port` по UDP (например, `SYSLOG_ADDRESS=siem.example:514`);
- категория задаётся `SYSLOG_FACILITY` (по умолчанию `LOG_DAEMON`).

Если syslog недоступен, выводится предупреждение в `stderr`, а работа продолжается.

Просмотр записей:

```bash
journalctl -t get_tsl -n 50 --no-pager
journalctl -t get_tsl -f
grep 'get_tsl' /var/log/syslog     # Ubuntu/Debian
grep 'get_tsl' /var/log/messages   # RHEL/CentOS
```

Для удалённого syslog записи смотрите на принимающем сервере/SIEM. Проверка канала:

```bash
logger -p daemon.info -t get_tsl "test syslog"
journalctl -t get_tsl -n 5
```

## Корневой сертификат «Russian Trusted Root CA»

Некоторые серверы публикации CRL перенаправляют запрос с HTTP на HTTPS и используют сертификат, цепочка которого ведёт к корню «Russian Trusted Root CA» (Минцифры России). Если корень не установлен в системе, загрузка таких CRL завершается ошибкой проверки TLS.

Официальный источник корневого сертификата: https://www.gosuslugi.ru/crt

Пример установки в Debian/Ubuntu:

```bash
# сохранить корневой сертификат (3-й сертификат в цепочке) в файл
openssl s_client -connect www.uc-em.ru:443 -servername www.uc-em.ru -showcerts </dev/null 2>/dev/null \
| awk '/BEGIN CERTIFICATE/{n++} n==3{p=1} p{print} /END CERTIFICATE/ && n==3{exit}' \
| sudo tee /usr/local/share/ca-certificates/russian-trusted-root-ca.crt >/dev/null

sudo update-ca-certificates
```

После установки повторите запуск без `--insecure`.

## Запуск по расписанию

Утилиту не требуется запускать от `root`: загрузка идёт по HTTPS, а для работы нужны только права на запись в `OUT_DIR` и `CACHE_DIR`, чтение `.env` и доступ к `openssl` и утилитам КриптоПро (`cpverify`, `csptest`). Создайте отдельного непривилегированного пользователя, например `gettsl`, и запускайте cron или systemd от его имени.

У пользователя `gettsl` должны быть:

- чтение `get_tsl/.env`, сценария, установленных модулей Python и `lxml`;
- право на запуск `openssl`, `cpverify` и `csptest`;
- запись в `OUT_DIR` (включая каталог на NFS-шаре) и `CACHE_DIR`;
- сетевой доступ к TSL и CRL, а при необходимости — к syslog и SIEM.

Пример создания системного пользователя и локальных каталогов (если пользователь ещё не создан):

```bash
sudo useradd --system --user-group --home-dir /var/lib/get-tsl --create-home --shell /usr/sbin/nologin gettsl
sudo install -d -o gettsl -g gettsl -m 0750 /var/lib/get-tsl/cache
sudo install -d -o gettsl -g gettsl -m 0750 /var/lib/get-tsl/out   # если OUT_DIR локальный
sudo install -o gettsl -g gettsl -m 0640 /dev/null /var/log/get-tsl.log
```

Если `OUT_DIR` находится на NFS-шаре, смонтируйте её и выдайте пользователю `gettsl` права на запись в каталог `out/` (например, `/mnt/tsl/out`). Файл `.env` должен быть доступен пользователю на чтение:

```bash
sudo chown root:gettsl /opt/get-tsl/get_tsl/.env
sudo chmod 0640 /opt/get-tsl/get_tsl/.env
```

### cron

Пример ежедневного запуска в 03:15 из crontab пользователя `gettsl` (не от `root`):

```cron
15 3 * * * /usr/bin/python3 /opt/get-tsl/get_tsl/get_tsl.py --out-dir /mnt/tsl/out --cache-dir /var/lib/get-tsl/cache >> /var/log/get-tsl.log 2>&1
```

Добавить задание можно от администратора командой `sudo crontab -u gettsl -e` либо под этим пользователем через `crontab -e`.

Рекомендации:

- используйте абсолютные пути к `python3`, сценарию и каталогам;
- `.env` должен лежать рядом с `get_tsl.py` (то есть в `/opt/get-tsl/get_tsl/.env`);
- каталог для журнала должен существовать и быть доступен пользователю `gettsl` на запись; журнал также пишется в syslog, поэтому перенаправление в файл необязательно;
- при необходимости ротации журнала настройте `logrotate` (см. ниже).

#### Ротация журналов

Сценарий пишет журнал в стандартный поток ошибок, а cron перенаправляет его в файл. Так как процесс может держать файл открытым во время выполнения, для ротации используйте `logrotate` с `copytruncate`.

Создайте `/etc/logrotate.d/get-tsl`:

```text
/var/log/get-tsl.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
```

Проверка конфигурации и принудительная ротация:

```bash
sudo logrotate --debug /etc/logrotate.d/get-tsl
sudo logrotate --force /etc/logrotate.d/get-tsl
```

Альтернатива — отдельный файл на каждый запуск. В crontab символ `%` нужно экранировать; файл создаётся в каталоге, доступном пользователю `gettsl`:

```cron
15 3 * * * /usr/bin/python3 /opt/get-tsl/get_tsl/get_tsl.py --out-dir /mnt/tsl/out --cache-dir /var/lib/get-tsl/cache >> /var/lib/get-tsl/get-tsl-$(date +\%Y\%m\%d).log 2>&1
```

Очистка старых файлов отдельной задачей `/etc/cron.daily/get-tsl-clean`:

```bash
#!/bin/sh
find /var/lib/get-tsl -maxdepth 1 -name 'get-tsl-*.log' -mtime +14 -delete
```

### systemd: one-shot сервис и таймер

Пример oneshot-сервиса, который запускается от непривилегированного пользователя `gettsl`, а не от `root`. Если `OUT_DIR` находится на NFS-шаре, укажите путь точки монтирования и при необходимости раскомментируйте `RequiresMountsFor`:

```ini
# /etc/systemd/system/get-tsl.service
[Unit]
Description=Download TSL and publish CA certificates and CRLs
After=network-online.target remote-fs.target
Wants=network-online.target remote-fs.target
# RequiresMountsFor=/mnt/tsl/out

[Service]
Type=oneshot
User=gettsl
Group=gettsl
WorkingDirectory=/opt/get-tsl
ExecStart=/usr/bin/python3 /opt/get-tsl/get_tsl/get_tsl.py --out-dir /mnt/tsl/out --cache-dir /var/lib/get-tsl/cache
```

```ini
# /etc/systemd/system/get-tsl.timer
[Unit]
Description=Periodic TSL download and publication

[Timer]
OnCalendar=*-*-* 03:15:00
Persistent=true

[Install]
WantedBy=timers.target
```

Включение таймера и проверка сервиса:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now get-tsl.timer
sudo systemctl start get-tsl.service
systemctl show -p User -p Group get-tsl.service
journalctl -u get-tsl.service -n 50 --no-pager
```

Проверить запуск от того же пользователя без публикации файлов:

```bash
sudo -u gettsl /usr/bin/python3 /opt/get-tsl/get_tsl/get_tsl.py --dry-run --no-verify-signature --out-dir /mnt/tsl/out --cache-dir /var/lib/get-tsl/cache
```

Журнал сервиса доступен через `journalctl -u get-tsl.service`, а также в syslog с тегом `get_tsl`.

## Ограничение

Проверка XMLDSig проверяет структуру подписи, алгоритмы и контрольные суммы, но не выполняет проверку цепочки доверия сертификата подписанта: доверие к сертификату должно обеспечиваться доверенной средой и политикой эксплуатации.

Криптография не встраивается в код: криптографические библиотеки и SDK (в том числе `pycades`) не используются, проверка ГОСТ выполняется внешними утилитами КриптоПро.

См. также [общую схему работы](../README.md) и [README offline-импорта](../update_ca_from_tsl/README.md).
