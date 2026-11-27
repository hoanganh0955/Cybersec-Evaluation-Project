#!/usr/bin/env bash
# provision/web.sh - SecureCorp web server (DMZ-equivalent LAN)
#
# The PHP/Apache stack is NOT built here. It is the artifact of the official
# `php:8.4.26-apache` image, committed as artifacts/php8426-apache.tar.gz and
# staged into /tmp by lab-kvm/03-php-image.sh, because the php2shell profile
# `php-8.4.26-bookworm-amd64` is a fingerprint of that exact build: same
# configure line, same strip step, same Apache 2.4.69. Recompiling from source
# moves zif_system by ~0x1c780 and the chain never lands.
#
# Deliberately insecure for the lab (each item is a report finding):
#   - Apache 2.4.69, prefork with 1 worker (php2shell pins one worker)
#   - memory_limit=8M, post_max_size=64M  (toolkit verified at 8M and 128M)
#   - display_errors=On                   (Off blocks the stage-1 leak)
#   - session.upload_progress=On          (the callback php2shell abuses)
#   - session.use_strict_mode=0           (attacker-chosen session id)
#   - expose_php=On                       (Off shifts the stage-3 heap)
#   - wget allowed to the attacker        (the 14-byte bootstrap needs it)
#   - /var/www/html writable by www-data  (webshell drop + evidence readout)

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

ATTACKER=${ATTACKER:-10.0.0.2}
ALIAS=${ALIAS:-a}

echo "[*] base packages"
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  apache2 ca-certificates curl wget libonig5 libargon2-1 \
  sshpass mariadb-client python3

echo "[*] replace the PHP/Apache tree with the image artifact"
systemctl stop apache2 2>/dev/null || true
# Extract over a wiped tree: tar only adds files, so an apt-installed
# mpm_event.load survives otherwise and Apache refuses to start with two MPMs.
rm -rf /usr/local/etc/php /usr/local/bin/php /usr/local/lib/php \
       /usr/local/include/php /usr/local/bin/php-config \
       /usr/local/bin/phpize /etc/apache2
tar -xzf /tmp/php-artifact.tar.gz -C /
install -m 644 /tmp/php2shell.ini \
  /usr/local/etc/php/conf.d/zz-php2shell.ini
install -m 644 /tmp/apache-prefork.conf \
  /etc/apache2/conf-enabled/zz-php2shell.conf

echo "[*] deploy portal"
rm -rf /var/www/html/*
if [ -d /tmp/html ]; then
  cp -r /tmp/html/* /var/www/html/
else
  echo "[!] /tmp/html missing - the build script stages the repository html/" >&2
fi
mkdir -p /var/www/html/uploads
# config.php is committed with the real IP already; this only repairs a tree
# that still carries the docker-compose hostname.
sed -i 's/^\$db_host = "db";/$db_host = "10.30.30.10";/' \
  /var/www/html/config.php 2>/dev/null || true
chown -R www-data:www-data /var/www/html
chmod -R 775 /var/www/html/uploads
find /var/www/html/uploads -mindepth 1 -delete 2>/dev/null || true

# The 14-byte command budget cannot combine an IP with an output directory:
#   wget -P/tmp 10.0.0.2   is 20 bytes
#   wget -P/tmp a          is 13
# so the attacker is reachable under a one-character name. A short intranet
# alias is a realistic thing to find on an internal host, and the constraint
# (14 bytes) is what forces it.
if ! grep -q "^${ATTACKER} ${ALIAS}$" /etc/hosts; then
  printf '%s %s\n' "$ATTACKER" "$ALIAS" >> /etc/hosts
fi

echo "[*] start apache"
systemctl enable apache2
systemctl restart apache2

echo "[*] self-check"
/usr/local/bin/php -v | head -1
apache2 -v | head -1
apache2ctl -M 2>/dev/null | grep -E 'mpm_prefork|php' || true
curl -s -o /dev/null -w 'local http: %{http_code}\n' http://127.0.0.1/
echo "[*] attacker alias: $(getent hosts "$ALIAS" || echo missing)"
