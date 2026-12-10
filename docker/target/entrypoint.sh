#!/bin/sh
# Start the vulnerable services, then the Argus sensor (collector) and the root executor.
set -e
PHP_FPM="$(command -v php-fpm8.2 || command -v php-fpm || echo php-fpm)"

service mariadb start || mysqld_safe --skip-grant-tables &
sleep 5
# DVWA database + user (idempotent).
mariadb -u root <<'SQL' || true
CREATE DATABASE IF NOT EXISTS dvwa;
CREATE USER IF NOT EXISTS 'dvwa'@'localhost' IDENTIFIED BY 'dvwa';
GRANT ALL ON dvwa.* TO 'dvwa'@'localhost';
FLUSH PRIVILEGES;
SQL

mkdir -p /run/php
"$PHP_FPM" -D || "$PHP_FPM" --daemonize || true
/usr/sbin/sshd
nginx

export PYTHONPATH=/opt/sensor
# Root executor (long-polls the API for HMAC-signed commands) and the collector loop.
python3 -m argus_sensor executor &
exec python3 -m argus_sensor collect
