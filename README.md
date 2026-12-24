# get-tsl

Набор из двух самостоятельных утилит на Python для работы с перечнем аккредитованных удостоверяющих центров Минцифры России (TSL/XML):

- `get_tsl` — online-загрузка перечня, проверка подписи, извлечение и публикация сертификатов удостоверяющих центров и списков отзыва (CRL);
- `update_ca_from_tsl` — offline-импорт опубликованных файлов в пользовательское хранилище КриптоПро (`uCA`) через `certmgr`.

## Общая концепция

Утилиты рассчитаны на раздельную эксплуатацию: online-узел имеет доступ в интернет, offline-узел — нет. Обмен выполняется через каталог на NFS-шаре, куда `get_tsl` атомарно публикует файлы `.cer` и `.crl`, а `update_ca_from_tsl` читает их в режиме только для чтения и импортирует в локальное хранилище КриптоПро.

![Схема работы get-tsl](docs/architecture.svg)

1. `get_tsl` на online-узле загружает XML-перечень, проверяет структуру и (опционально) XMLDSig-подпись, отбирает действующие удостоверяющие центры и публикует сертификаты и CRL в `out/` на NFS-шаре.
2. `update_ca_from_tsl` на offline-узле по расписанию обходит смонтированный каталог `out/`, проверяет и импортирует новые объекты в хранилище КриптоПро через `certmgr`, ведёт локальный индекс импортированного и не изменяет файлы на шаре. Это же хранилище `uCA` использует прикладное ПО или сервис-потребитель, например шлюз СМЭВ.
3. Обе утилиты пишут журнал в `stderr` и syslog с тегами `get_tsl` и `update_ca_from_tsl`. Адрес syslog — локальный `/dev/log` или удалённый `host:port` по UDP, что позволяет собирать события в SIEM.

Общие для обеих утилит функции (чтение `.env`, настройка журналирования и syslog, вызов внешних утилит, атомарная запись, разбор CRL) вынесены в `common/`.

## Сравнение с TSLTool

Сравнение с штатной утилитой КриптоПро SVS `TSLTool` вынесено в отдельный документ: [`docs/tsltool-comparison.md`](docs/tsltool-comparison.md).

## Состав репозитория

```text
.
├── README.md                    # общая концепция и схема
├── common/                      # общие модули двух утилит
├── get_tsl/                     # online-загрузка и публикация
│   ├── README.md
│   ├── .env.example
│   ├── requirements.txt
│   ├── get_tsl.py               # точка входа
│   └── ...
├── update_ca_from_tsl/          # offline-импорт в хранилище КриптоПро
│   ├── README.md
│   ├── .env.example
│   ├── update_ca_from_tsl.py    # точка входа
│   └── ...
├── tests/                       # тесты по тем же группам: common, get_tsl, update_ca_from_tsl
├── docs/                        # требования (UoW) и схема
├── pyproject.toml
├── .gitignore
└── LICENSE
```

Подробное описание реализации, настройки и использования:

- [`get_tsl/README.md`](get_tsl/README.md)
- [`update_ca_from_tsl/README.md`](update_ca_from_tsl/README.md)
- [`docs/java-native-key-containers.md`](docs/java-native-key-containers.md) — работа с нативными ключевыми контейнерами КриптоПро из Java (JavaCSP 5.0 R3, JDK 17)
- [`examples/java-file-signature/README.md`](examples/java-file-signature/README.md) — консольный пример формирования отсоединённой CMS/PKCS#7-подписи файла ГОСТ Р 34.10-2012 (256 или 512 бит) через JavaCSP с автоопределением хранилища по имени контейнера (JDK 17)
- [`docs/tsltool-comparison.md`](docs/tsltool-comparison.md) — сравнение с штатной утилитой TSLTool
- [`docs/README.md`](docs/README.md) — перечень единиц работ и требований

## Быстрый старт

```bash
# зависимости нужны только online-утилите
python3 -m pip install -r get_tsl/requirements.txt

cp get_tsl/.env.example get_tsl/.env
python3 get_tsl/get_tsl.py --out-dir /mnt/tsl/out --cache-dir /var/lib/get-tsl/cache

# на offline-узле
cp update_ca_from_tsl/.env.example update_ca_from_tsl/.env
python3 update_ca_from_tsl/update_ca_from_tsl.py --in-dir /mnt/tsl/out --cache-dir /var/lib/update-ca
```

Файл `.env` читается из каталога соответствующей точки входа. Параметры командной строки имеют приоритет над значениями из `.env`.

Права `root` утилитам не требуются. `get_tsl` запускайте от отдельного непривилегированного пользователя, а `update_ca_from_tsl` — от имени пользователя, под которым работает сервис, использующий хранилище `uCA`; запуск импорта от `root` приведёт в другое хранилище. Подробности — в [`get_tsl/README.md`](get_tsl/README.md) и [`update_ca_from_tsl/README.md`](update_ca_from_tsl/README.md).

## Требования

- Python 3.10+.
- `lxml` — только для `get_tsl` (канонизация Exc-C14N при проверке XMLDSig).
- `openssl` — для обеих утилит.
- `cpverify`, `csptest` из КриптоПро CSP — для проверки подписи в `get_tsl`.
- `certmgr` из КриптоПро CSP — для `update_ca_from_tsl`.

## Проверки для разработки

```bash
ruff check --config pyproject.toml .
python3 -m pylint --rcfile=pyproject.toml common get_tsl update_ca_from_tsl
python3 -m unittest discover -s tests -t . -v
```

## Лицензия

MIT (см. `LICENSE`).
