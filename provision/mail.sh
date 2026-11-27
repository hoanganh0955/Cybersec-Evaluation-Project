#!/usr/bin/env bash
# provision/mail.sh - SecureCorp mail server
#
# Deliberately insecure (each is a finding):
#   - Postfix open relay (mynetworks 0.0.0.0/0)
#   - VRFY enabled -> user enumeration
#   - no TLS on SMTP/IMAP/POP3 -> cleartext credentials
#   - Roundcube 1.6.10 -> CVE-2025-49113 post-auth RCE
#   - mailbox seeded with DB credentials (the pivot material)

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

echo "[*] packages"
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  postfix dovecot-imapd dovecot-pop3d \
  apache2 libapache2-mod-php php-cli php-mysql php-mbstring \
  php-xml php-intl php-zip php-gd php-curl \
  wget unzip ca-certificates >/dev/null

# ---------------------------------------------------------------- mail users
echo "[*] accounts (weak, reused passwords)"
declare -A USERS=(
  ["admin"]="Summer2024!"
  ["jnguyen"]="password123"
  ["tphan"]="Welcome@1"
  ["hle"]="Qwerty123"
)
for u in "${!USERS[@]}"; do
  id "$u" &>/dev/null || useradd -m -s /bin/bash "$u"
  echo "$u:${USERS[$u]}" | chpasswd
  mkdir -p "/home/$u/Maildir"/{cur,new,tmp}
  chown -R "$u:$u" "/home/$u/Maildir"
done

# ------------------------------------------------------------------- postfix
echo "[*] postfix"
cp /tmp/main.cf /etc/postfix/main.cf
newaliases 2>/dev/null || true
systemctl enable postfix
systemctl restart postfix

# ------------------------------------------------------------------- dovecot
echo "[*] dovecot"
cp /tmp/dovecot.conf /etc/dovecot/dovecot.conf
systemctl enable dovecot
systemctl restart dovecot

# ----------------------------------------------------------------- roundcube
echo "[*] roundcube 1.6.10 (vulnerable to CVE-2025-49113)"
RC_VER="1.6.10"
cd /tmp
# Shipped as a repo artifact so the build works offline; the wrapper script
# stages it next to this one.
if [ ! -f "roundcubemail-${RC_VER}-complete.tar.gz" ]; then
  wget -q "https://github.com/roundcube/roundcubemail/releases/download/${RC_VER}/roundcubemail-${RC_VER}-complete.tar.gz"
fi
tar xzf "roundcubemail-${RC_VER}-complete.tar.gz"
rm -rf /var/www/html/*
cp -r "roundcubemail-${RC_VER}"/* /var/www/html/
chown -R www-data:www-data /var/www/html

# Roundcube needs a database. Use the local sqlite for simplicity.
mkdir -p /var/roundcube/db
chown -R www-data:www-data /var/roundcube

cat > /var/www/html/config/config.inc.php <<'RCEOF'
<?php
$config['db_dsnw'] = 'sqlite:////var/roundcube/db/sqlite.db?mode=0646';
$config['imap_host'] = 'localhost:143';
$config['smtp_host'] = 'localhost:25';
$config['smtp_user'] = '%u';
$config['smtp_pass'] = '%p';
$config['support_url'] = '';
$config['product_name'] = 'SecureCorp Webmail';
$config['des_key'] = 'rcmail-!24ByteDESkey*SecureCorp';
$config['plugins'] = [];
$config['skin'] = 'elastic';
$config['enable_installer'] = false;
RCEOF

# Minimal schema so login works.
cd /var/www/html
sudo -u www-data php bin/initdb.php 2>/dev/null || php bin/initdb.php 2>/dev/null || true

cat > /etc/apache2/sites-available/000-default.conf <<'APEOF'
<VirtualHost *:80>
    DocumentRoot /var/www/html
    <Directory /var/www/html>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
    ErrorLog ${APACHE_LOG_DIR}/error.log
    CustomLog ${APACHE_LOG_DIR}/access.log combined
</VirtualHost>
APEOF
a2enmod rewrite >/dev/null 2>&1 || true
systemctl enable apache2
systemctl restart apache2

# ------------------------------------------------------- seeded mailbox
echo "[*] seed mailbox with the DB credential"
cat > /home/admin/Maildir/new/0000000001.securecorp <<'MAILEOF'
Return-Path: <it-support@securecorp.local>
From: IT Support <it-support@securecorp.local>
To: admin@securecorp.local
Subject: [INTERNAL] Database maintenance account
Date: Mon, 01 Jan 2024 09:00:00 +0700
Message-ID: <20240101090000.1@securecorp.local>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8

Hi Admin,

The payroll database migration is done. New maintenance account:

  Host : 10.30.30.10
  User : dbadmin
  Pass : PayrollAdmin2024!
  DB   : payroll

The web app account (webapp_user) stays read-only on company_portal.
Do NOT give it payroll access - compliance requirement.

Regards,
IT Support
MAILEOF
chown admin:admin /home/admin/Maildir/new/0000000001.securecorp

echo "[*] self-check"
postconf -n | grep -E 'mynetworks|disable_vrfy' || true
ss -lntp 2>/dev/null | grep -E ':25|:143|:80' || true
