# argus-sensor (М1)

Сенсор хоста AIR-sec: `sensor/argus_sensor/`, только стандартная библиотека Python (≥ 3.11, есть в Debian 12), чтобы
ставиться на чистый Debian без pip.

## Части и права

| Часть | Запуск | Права | Что делает |
|---|---|---|---|
| сборщик | `python3 -m argus_sensor collect` | непривилегированный пользователь, доступ на чтение к логам (группа `adm`) | читает источники, нормализует, шлёт в Argus |
| исполнитель | `python3 -m argus_sensor executor` | root | этап 3: забирает подписанные команды, выполняет только каталог М3 |

## Источники

| Источник | Как | Действия |
|---|---|---|
| SSH | хвост `/var/log/auth.log` (или journald, экспортированный в syslog-формате) | `auth.ssh.login.failed`, `auth.ssh.login.success` |
| Новые SSH-ключи | дифф содержимого `authorized_keys` наблюдателем файлов | `auth.ssh.key.added` (+ `file.modify`) |
| nginx | хвост access (combined) и error логов | `web.request`, `web.error` |
| Процессы | опрос `/proc` раз в 2 с, дерево родителей до 6 уровней | `process.exec` |
| Файлы | опрос `stat()` раз в 2 с: `/etc`, `/var/spool/cron`, `~/.ssh`, `/tmp`, `/var/tmp`, `/dev/shm`, `/var/www` | `file.modify` (`change`: created/modified/deleted) |
| Сеть | `/proc/net/tcp{,6}` + сопоставление inode сокета с процессом | `net.connect.outbound`, `net.listen` |

Отклонения от ТЗ (осознанные, ради отсутствия зависимостей и работы в контейнере):

- файлы — опрос `stat()` вместо inotify/auditd; задержка = интервал опроса (2 с);
- сеть — чтение `/proc/net/tcp` вместо вызова `ss` (это тот же источник данных, что у `ss`);
- процессы — опрос `/proc` (ТЗ это допускает). **Ограничение:** процесс, проживший меньше интервала
  (например, `sh -c id` из веб-шелла), может быть не замечен. Точный вариант — auditd execve;
  для демо сценарии запускают и долгоживущие процессы.

## Формат события

```json
{"id": "...", "ts": "2026-12-10T12:00:00+00:00", "action": "auth.ssh.login.failed", "category": "auth",
 "severity": "low", "title": "...", "actor": "203.0.113.9", "entity": "web-1", "host": "web-1",
 "fields": {"src_ip": "203.0.113.9", "user": "root", "method": "password"}}
```

Пакет: `{"sensor": {"host", "id", "version"}, "events": [...]}` → `POST /api/v1/ingest/hostsensor`
с заголовком `X-API-Key` (ключ со scope `ingest`). Отправка раз в 1 с или по 200 событий; буфер в памяти
до 10 000 событий, при переполнении отбрасываются самые старые (счётчик `dropped`), при ошибке —
экспоненциальная пауза до 30 с. Повторная отправка идемпотентна: Argus дедуплицирует по
`(source, external_id)`, `external_id = <host>:<id>`.

Парсер `app/integrations/inbound/hostsensor.py` принимает только известные действия и копирует в
`metadata` только поля из белого списка.

## Настройка (переменные окружения)

`ARGUS_URL`, `ARGUS_INGEST_KEY`, `SENSOR_HOST`, `SENSOR_AUTH_LOG`, `SENSOR_NGINX_ACCESS`,
`SENSOR_NGINX_ERROR`, `SENSOR_WATCH` (через запятую, допускаются glob), `SENSOR_PROC`, `SENSOR_INTERVAL`.
