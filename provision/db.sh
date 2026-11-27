#!/usr/bin/env bash
# provision/db.sh - SecureCorp database server.
#
# Deliberate weakness:
#   F-06  MySQL listens on all interfaces and accepts dbadmin from anywhere.
#         The firewall is the only control, so taking the firewall exposes the
#         payroll data. That is the point of stage 5.

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  mariadb-server mariadb-client >/dev/null

systemctl enable mariadb
systemctl start mariadb

# F-06: reachable from any segment the firewall forwards.
sed -i 's/^bind-address.*/bind-address = 0.0.0.0/' /etc/mysql/mariadb.conf.d/50-server.cnf

mysql < /tmp/init.sql
mysql -e "SELECT user, host FROM mysql.user WHERE user IN ('webapp_user','dbadmin');"

systemctl restart mariadb
sleep 2

echo "[*] self-check"
ss -lntp 2>/dev/null | grep 3306 || true
mysql -u webapp_user -pDbP@ss2024 -e "SHOW DATABASES;" 2>/dev/null
