# AIR-sec demo target (TЗ stage 6): a deliberately vulnerable host the sensor watches.
# Debian + nginx proxying DVWA (PHP-FPM + MariaDB) + sshd, with the Argus host sensor and the
# root executor running inside. For the isolated demo network only — never expose this host.
FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        nginx php-fpm php-mysqli php-gd mariadb-server openssh-server \
        git ca-certificates python3 curl procps iproute2 nftables \
    && rm -rf /var/lib/apt/lists/*

# DVWA into the web root.
RUN git clone --depth 1 https://github.com/digininja/DVWA.git /var/www/html \
    && cp /var/www/html/config/config.inc.php.dist /var/www/html/config/config.inc.php \
    && sed -i "s/'db_password' ] = 'p@ssw0rd'/'db_password' ] = 'dvwa'/" /var/www/html/config/config.inc.php \
    && chown -R www-data:www-data /var/www/html

# nginx -> php-fpm for .php, access log in the default place the sensor tails.
COPY docker/target/nginx-dvwa.conf /etc/nginx/sites-available/default
# The Argus sensor (collector + root executor) and its entrypoint.
COPY sensor /opt/sensor
COPY docker/target/entrypoint.sh /usr/local/bin/target-entrypoint.sh
RUN chmod +x /usr/local/bin/target-entrypoint.sh \
    && ssh-keygen -A \
    && mkdir -p /run/sshd /var/www/.ssh \
    && echo 'root:airsec-demo-root' | chpasswd

EXPOSE 22 80
ENTRYPOINT ["/usr/local/bin/target-entrypoint.sh"]
