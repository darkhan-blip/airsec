# AIR-sec protocol — журнал работ

Правила работы: [CLAUDE.md](../CLAUDE.md). ТЗ: [docs/airsec/TZ.md](airsec/TZ.md).

Тесты гоняются в Docker-образе `docker/Dockerfile.test` (Python 3.12, зависимости как в CI):

```
docker build -f docker/Dockerfile.test -t argus-test .
docker run --rm -v "<repo>:/src" argus-test python -m pytest -q --ignore=tests/test_frontend.py
```

`tests/test_frontend.py` (Playwright) исключён так же, как в job `unit` CI Argus.

---

## Этап 0. Форк и проверка гипотез — ветка `airsec/stage-0-fork-check`

**Что сделано**

- Форк `darkhan-blip/argus` (upstream `thomasunise/argus`, последний коммит `cae74be`) склонирован, правила
  проекта записаны в `CLAUDE.md`, ТЗ сохранено в `docs/airsec/TZ.md`.
- `docker/Dockerfile.test` — образ для прогона тестов на Python 3.12 (на машине только 3.13).
- Собран production-образ `argus:local` (по умолчанию `INCLUDE_OFFENSIVE=0`, `CORE_ONLY_BUILD=true`):
  в образе нет `app/pentest`, `app/exploit`, `app/discovery`, `poc_author`, `redteam_plan`, `offensive_pentest`.
- `tests/test_airsec_stage0.py` — проверка гипотез тестами.

**Сверка ТЗ с кодом Argus** (всё подтвердилось)

| Утверждение ТЗ | Где проверено | Итог |
|---|---|---|
| SecurityEvent: source, category, actor, entity, action, severity, metadata | `app/models/findings.py` | да (metadata хранится как `metadata_json`, шифруется) |
| `POST /api/v1/ingest/{source}` с API-ключом, парсеры в `app/integrations/inbound/` | `app/api/ingest.py` | да |
| Шина в процессе, темы event.created / detection.created / action.executed | `app/core/events.py` | да, модульный словарь подписчиков |
| Брокер: validate, dry_run, execute, rollback, риск, обратимость, kill switch | `app/actions/catalog.py`, `broker.py` | да; необратимое действие обязано иметь риск high/critical (проверка в `ActionType.__init__`) |
| 27 действий, все облака/SaaS | лог `action broker ready: 27 action types` | да |
| Автореагирование: shadow/enforce, лимит в час, авто-откат | `app/actions/autoresponse.py` | да; плейбуки — строки БД, шаблоны `{{evidence.x}}` |
| Агенты: инструменты только на чтение, fallback без LLM | `app/agents/specialists/_base.py`, `triage.py` | да, у каждого спеца есть `fallback` для `AI_PROVIDER=none` |
| Провайдеры none/ollama/anthropic/openai/bedrock/azure_openai | `app/agents/providers.py` | да |
| `CORE_ONLY_BUILD=true` отключает наступательные модули | `app/main.py`, `app/api/__init__.py`, `Dockerfile` | да |

**Гипотезы (tests/test_airsec_stage0.py)**

| # | Гипотеза | Результат |
|---|---|---|
| H1 | `event.created` публикуется в процессе API при приёме через ingest | **подтверждена** |
| H2 | подписчик в другом процессе (worker) это событие не видит | **подтверждена** (дочерний процесс с подпиской получает 0 событий) |
| H3 | (найдено при проверке H1) шина срабатывает **до коммита** транзакции запроса: новая сессия строку события ещё не видит | **подтверждена** |
| H4 | `CORE_ONLY_BUILD=true` даёт приложение без наступательных маршрутов, ingest и autoresponse на месте | **подтверждена** |

**Что поправлено в плане (не обход, а следствие H3)**

- Страж живёт в процессе API (как и планировало ТЗ), состояние — в Redis.
- Так как на момент `event.created` строки события в БД ещё нет, Страж не может перечитать событие из БД.
  На этапе 2 в payload `event.created` добавляются поля события (`title`, `occurred_at`, `asset_id`,
  `metadata`) — аддитивное изменение двух строк ядра (`app/integrations/ingest.py`, `app/core/findings.py`).
  `event.*` не уходит во внешние интеграции (`delivery.SUBSCRIBED_PREFIXES` — только finding./detection./
  action./testing./agent.), так что утечки метаданных наружу это не создаёт.

**Тесты**

- Полный прогон Argus до наших изменений: `779 passed, 3 skipped, 1 failed`.
- Упавший `tests/test_collectors_collect.py::test_aws_collect_with_fake_boto3` падает и на **чистом upstream**
  (`cae74be`) — это «бомба времени»: ключ alice в фикстуре создан 2026-09-01, ожидание считалось на дату
  фикстуры (2026-10-23), а `collect()` — на текущую дату; к декабрю 2026 ключ стал старше 90 дней.
  Исправлен только тест: ожидание нормализуется на те же часы, что и живой путь. Код сборщика не тронут.
- `tests/test_airsec_stage0.py`: 4 passed.
- Итоговый прогон ветки этапа 0 (коммит этапа, Docker, Python 3.12): `784 passed, 3 skipped` за 21 мин — зелёный.

**Под вопросом**

- Upstream-тест с датой стоит отправить авторам Argus отдельным PR (не делал, это наружу).
- `make` на машине нет (Git Bash без make, WSL-дистрибутивов нет) — на этапе 6 `make` будет запускаться
  из контейнера; см. этап 6.

---

## Этап 1. Сенсор хоста (М1, сборщик) — ветка `airsec/stage-1-sensor`

**Что сделано**

- `sensor/argus_sensor/` — отдельный пакет без зависимостей (только stdlib, Python ≥ 3.11), запускается
  `python -m argus_sensor collect` от непривилегированного пользователя (нужно только чтение логов и `/proc`).
  - `collectors/ssh.py` — `auth.log` → `auth.ssh.login.failed` / `auth.ssh.login.success` (метод, отпечаток ключа).
  - `collectors/nginx.py` — access log (combined) → `web.request` (метод, путь, раскодированный query, статус,
    UA); error log → `web.error`.
  - `collectors/process.py` — опрос `/proc` → `process.exec` (exe, cmdline, пользователь, цепочка родителей до 6,
    признак shell); ключ (pid, starttime) — переиспользование pid не путает процессы.
  - `collectors/files.py` — опрос `stat()` наблюдаемых путей → `file.modify` (метка: ssh_keys/cron/webroot/tmp/etc,
    sha256, добавленные строки) и `auth.ssh.key.added` (отпечаток добавленного ключа).
  - `collectors/network.py` — `/proc/net/tcp{,6}` → `net.listen` и `net.connect.outbound` (с pid владельца).
  - `tail.py` — хвост файла с переживанием ротации (inode/усечение) и частичных строк.
  - `shipper.py` — батчи по 200 или раз в 1 с, буфер 10 000 (старые вытесняются, счётчик `dropped`),
    экспоненциальный бэкофф до 30 с, `X-API-Key`, `POST /api/v1/ingest/hostsensor`.
- `app/integrations/inbound/hostsensor.py` — парсер Argus (регистрируется как встроенный `hostsensor`):
  белый список действий и полей, `external_id = <host>:<id>` (идемпотентность), категории auth/web/process/file/network.
- Описание и отклонения от ТЗ — [docs/airsec/SENSOR.md](airsec/SENSOR.md).

**Отклонения от ТЗ (осознанные, описаны в SENSOR.md)**

- Файлы — опрос `stat()` раз в 2 с вместо inotify (stdlib, без прав, работает в контейнере); задержка ≤ интервала.
- Сеть — `/proc/net/tcp` вместо `ss` (не нужен процесс на каждый опрос).
- Опрос `/proc` пропускает процессы короче интервала (например, одиночный `id`). Для демо это учтено в сценариях
  (атакующий запускает долгоживущий процесс); полное покрытие требует eBPF/auditd — вне рамок ТЗ.

**Тесты**

- `tests/test_airsec_sensor.py` — 19 тестов: разбор SSH/nginx, хвост с ротацией, процессы на фейковом `/proc`
  (пропускаются на Windows, в Docker идут), переиспользование pid, файлы (webroot, cron, ssh-ключи, отпечаток),
  сеть (IPv4/IPv6, слушающие/исходящие), shipper (батчи, буфер, бэкофф), парсер, сквозной ingest 24 событий
  с проверкой идемпотентности.
- `tests/test_integrations_parsers.py` — в ожидаемый список встроенных парсеров добавлен `hostsensor`.
- ruff теперь проверяет и `sensor/` (pyproject + CI).
- Полный прогон коммита этапа (Docker, Python 3.12): `802 passed, 3 skipped, 1 failed` — упал upstream-тест
  `test_integrations_outbound.py::test_event_subscription_delivers_matching_findings` (ожидание доставки вебхуков
  `wait_for` 20 с). Он не связан с этапом (исходящие интеграции не тронуты) и упал из-за нагрузки: параллельно шли
  другие тесты в Docker. Повтор: 5/5 по отдельности и весь файл вместе с тестами парсеров и сенсора — `59 passed`.
  Итог: зелёный, тест помечен как чувствительный к нагрузке.

**Под вопросом**

- Сенсор не проверен на «живом» Debian до этапа 6 (стенд); проверки — на фикстурах и фейковом `/proc`.
- Требование НФТ «≤ 100 МБ, ≤ 5 % CPU» будет измерено на стенде (этап 6).

---

## Этап 2. Страж (М2) — ветка `airsec/stage-2-sentinel`

**Что сделано**

- `app/sentinel/` — потоковый оценщик риска без LLM, подписан на `event.created` в процессе API (гипотеза H1).
  - `weights.yaml` — все веса, пороги, полураспад (10 мин), окно цепочки (30 мин), минимум стадий (3), пауза (5 мин),
    бюджет агентов (20/ч), шаблоны (SQLi, UA сканеров, веб-шелл, reverse shell, критичные файлы) и 22 сигнала.
    Формат проверяется при загрузке (`config.py`, ошибки — `ConfigError`).
  - `engine.py` — сущности ip / user / process / host (хост получает долю риска `host_factor`), экспоненциальное
    затухание, потолок вклада одного сигнала, стадии разведка → доступ → выполнение → закрепление → вывод данных;
    длина цепочки — длиннейшая возрастающая по времени последовательность стадий в окне 30 мин; уровни 0–4 по ТЗ;
    критичное событие или провал действия → уровень 4 (человек). Выход — `Detection` с `rule_id=sentinel.*`
    (16 правил), в уликах — всё, что нужно плейбукам (ip, pid, path, sha256, строка cron, строка ключа, host).
  - Пробуждения агентов: уровень 2 → `host_investigate`, 3 → все три; пауза 5 мин на (сущность, уровень), пауза
    «инцидент на хосте» (уровень 3 уже разбудил цепочку — уровни 2/3 того же хоста её не дублируют), бюджет 20/ч.
  - `store.py` — состояние в Redis (`REDIS_URL`) или в памяти; переживает перезапуск API.
  - `writer.py` / `__init__.py` — решение принимается синхронно в обработчике события (< 1 с), запись детекций
    и постановка `sentinel.wake` — в фоне после ответа (находка H3: шина срабатывает до коммита).
  - `app/api/sentinel.py` — статус и задержки, таблица сущностей, последние решения, пробуждения, сброс (аудит).
- Изменения ядра Argus (аддитивные, по одной-две строки): пакет `app.sentinel` в `PACKAGES`, категория `host`
  в `CATEGORIES`, настройки `SENTINEL_*`, тело события в payload `event.created` (см. этап 0, H3).

**Тесты**

- `tests/test_airsec_sentinel.py` — 30 тестов: 7 сценариев ТЗ с ожидаемыми уровнями (1,1,2,3,3,3,3), правилами
  и пробуждениями; медленная цепочка (7) доходит до уровня 3 по цепочке при риске < 80 до последнего шага; те же
  шаги, разнесённые на 2 часа, — ниже порога; затухание, потолок, порядок стадий, пауза и повтор, бюджет 20/ч,
  админские IP, критичное событие, провал действия, переживание перезапуска, задержка пачки, валидация YAML,
  RedisStore на фейковом Redis, сквозной путь ingest → шина → детекция → API.
- Полный прогон ветки этапа 2 (Docker, Python 3.12): `833 passed, 3 skipped` за 10 мин — зелёный.

**Под вопросом**

- Веса подобраны под сценарии ТЗ и логи стенда; на реальном трафике их придётся калибровать (файл YAML).
- Решение не сохраняется в БД целиком — только детекции; последние 300 решений видны через API из памяти процесса.

---

## Этап 3. Арсенал (М3) и исполнитель на хосте (М1) — ветка `airsec/stage-3-arsenal`

> ⚠️ **ТРЕБУЕТ РЕВЬЮ ВЛАДЕЛЬЦА.** Код арсенала исполняется от root на защищаемом хосте. Файлы для ревью:
> `sensor/argus_sensor/arsenal.py`, `sensor/argus_sensor/executor.py`, `sensor/argus_sensor/signing.py`,
> `app/actions/executors/host.py`, `app/actions/hostsigning.py`, `app/api/hostsensor.py`.
> Отдельно прошу проверить: список разрешённых путей, защищённые PID/пользователи, шаблоны команд nft/usermod/docker.

**Что сделано**

- Каталог брокера: 10 типов `host.*` в `app/actions/executors/host.py`, платформа `hostsensor`, риски по ТЗ:
  `firewall.block_ip` (medium), `firewall.rate_limit_ip` (low), `process.suspend` (medium, откат SIGCONT),
  `process.kill` (**high, необратимо** — автономно не исполняется никогда), `file.quarantine`, `user.lock`,
  `ssh.revoke_key`, `cron.disable_entry`, `container.isolate` (medium, обратимые), `forensics.snapshot` (low).
  Ключ HMAC — `ACTIONS_HOSTSENSOR_HMAC_KEY` (штатный механизм учётных данных Argus); без ключа действия недоступны.
- Канал команд: брокер → строка `host_commands` (подпись HMAC-SHA256, срок жизни 60 с, nonce) → исполнитель на
  хосте забирает её длинным опросом `GET /api/v1/hostsensor/commands?host=&wait=` → проверяет подпись, хост,
  каталог, режим, срок, сдвиг часов, nonce (кэш nonce переживает перезапуск) → выполняет → подписанный результат
  `POST /api/v1/hostsensor/commands/{id}/result`. Поддельный результат отклоняется (400, аудит).
  Исполнитель офлайн → через `HOSTSENSOR_COMMAND_TIMEOUT_SECONDS` (20 с) команда `expired`, действие `failed`
  → `action.failed` → Страж уровень 4 (человек). Ответ после таймаута сохраняется со статусом `late`.
- Миграция `ab12cd34ef56` (таблица `host_commands` с RLS `tenant_isolation_policy`, как остальные таблицы Argus).
- Запреты (дважды: на сервере до постановки команды и на хосте): админские IP (`SENTINEL_ADMIN_IPS`, на хосте
  ещё и IP сервера Argus), loopback/multicast/link-local, PID ≤ 1, мастер sshd, сам сенсор и его родитель,
  потоки ядра, проверка exe против переиспользования PID, файлы только внутри разрешённых корней, без `..`
  и симлинков, только `authorized_keys`, только crontab, root не блокируется. Команды — списки argv из
  фиксированных шаблонов, `shell=False`.
- Хост (`sensor/argus_sensor/arsenal.py`): nftables `inet airsec` с наборами `blocklist{,6}` и `ratelimit{,6}`
  (элементы с таймаутом — блокировка снимается сама); заморозка с сохранением улик (fd, exe sha256, status) в
  `/var/lib/argus-sensor/evidence`; карантин в `/var/lib/argus-sensor/quarantine` с правами 000 и журналом
  `journal.jsonl` (sha256); бэкапы ключей и crontab; снимок для расследования — tar.gz (процессы, сокеты, хвосты
  логов, хэши веб-каталога/cron/ключей).
- Плейбуки по умолчанию: `POST /api/v1/hostsensor/playbooks/install` (10 плейбуков автоответа Argus для правил
  Стража; автооткат блокировок через 60/30 мин, остальное без автооткатa). История команд —
  `GET /api/v1/hostsensor/history`.
- Каталожный контракт Argus: у каждого действия есть `_plan()`, а upstream-тест ожидал ровно 27 действий —
  теперь 37 (27 + 10 `host.*`), тест обновлён.

**Тесты** (`tests/test_airsec_arsenal.py`, 30 тестов)

- Хост на фейковом корне: dry_run / execute / rollback каждого действия; отказы — админский IP, loopback,
  PID 1, sshd, свой PID, переиспользованный PID, `/etc/passwd`, `..`, симлинк, изменённый sha256, root,
  не-authorized_keys, чужой crontab, инъекция в имя контейнера; kill необратим; снимок — валидный архив.
- Подписи сервера и сенсора совпадают; исполнитель отклоняет подмену параметров, чужой ключ, чужой хост,
  просроченные, «из будущего», слишком долгоживущие, повтор nonce (в т. ч. после перезапуска), действия вне каталога.
- Серверные запреты срабатывают до отправки чего-либо на хост.
- Сквозной путь через API: запрос → удалённый dry run → одобрение → повторный dry run → исполнение → откат;
  исполнитель офлайн → dry run неуспешен, команда `expired`; API требует ключ сенсора и валидную подпись.
- Автоответ: брутфорс SSH → детекция Стража → плейбук → блокировка IP за < 5 с от события (НФТ уровня 1).
- Миграции на PostgreSQL 16: `scripts/migrate.py` и `--check` — расхождений моделей и миграций нет; тесты
  AIR-sec на Postgres — `83 passed`.
- Полный прогон — см. итог ниже.

**Под вопросом**

- `host.container.isolate` требует docker CLI и сокета на хосте; на стенде сенсор в контейнере — действие
  проверено только на фейковом docker.
- Запрос, созданный из интерфейса, делает первый dry run до того, как Argus присвоит ему id, поэтому первая
  команда не связана с запросом (`action_request_id` пуст) — остальные связаны.
- На SQLite (только тесты/разработка) транспорт коммитит сессию брокера перед постановкой команды (один писатель);
  на PostgreSQL этого нет.
