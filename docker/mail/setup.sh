#!/bin/bash
# =============================================================================
# setup.sh — Khởi tạo Mail Server SecureCorp
# CỐ Ý: tạo user với password TRÙNG với web app → credential reuse (T1078)
# =============================================================================

set -e
echo "[*] Khởi tạo Mail Server SecureCorp..."

# Tạo Linux user tương ứng với tài khoản web app
# Password giống hệt → credential reuse vulnerability
declare -A USERS=(
    ["admin"]="Summer2024!"
    ["jnguyen"]="password123"
    ["tphan"]="Welcome@1"
    ["hle"]="Qwerty123"
    ["svc_webmail"]="ServiceAcc2024!"  # Service account từ config.php!
)

for user in "${!USERS[@]}"; do
    pass="${USERS[$user]}"
    if ! id "$user" &>/dev/null; then
        useradd -m -s /bin/bash "$user"
        echo "$user:$pass" | chpasswd
        mkdir -p "/home/$user/Maildir"
        chown -R "$user:$user" "/home/$user/Maildir"
        echo "[+] Created mail user: $user"
    fi
done

# Tạo mail "mồi" trong hộp thư admin (phục vụ post-exploitation demo)
# Attacker sau khi lấy credential có thể đọc mail nội bộ nhạy cảm
mkdir -p /home/admin/Maildir/new
cat > /home/admin/Maildir/new/welcome.msg << 'MAILEOF'
From: it-support@securecorp.local
To: admin@securecorp.local
Subject: [INTERNAL] LDAP Service Account Reset
Date: Mon, 01 Jan 2024 09:00:00 +0700

Hi Admin,

LDAP service account đã được reset theo yêu cầu.
Thông tin mới:
  User    : svc_webmail@securecorp.local
  Password: ServiceAcc2024!
  DC IP   : 10.10.20.10

Vui lòng cập nhật trong config.php của Web Server.

IT Support Team
SecureCorp
MAILEOF
chown admin:admin /home/admin/Maildir/new/welcome.msg

# Cập nhật /etc/hosts cho domain nội bộ
echo "10.10.10.10  www.securecorp.local"     >> /etc/hosts
echo "10.10.10.20  mail.securecorp.local"    >> /etc/hosts
echo "10.10.20.10  dc01.securecorp.local"    >> /etc/hosts

echo "[*] Khởi động Postfix..."
# Cần newaliases trước khi start postfix
newaliases 2>/dev/null || true
service postfix start

echo "[*] Khởi động Dovecot..."
service dovecot start

echo ""
echo "============================================="
echo " Mail Server SecureCorp đã sẵn sàng"
echo "============================================="
echo " SMTP  : port 25  (open relay!)"
echo " IMAP  : port 143 (no TLS!)"
echo " POP3  : port 110 (no TLS!)"
echo " VRFY  : ENABLED  (user enum!)"
echo "============================================="
echo " Accounts: admin jnguyen tphan hle svc_webmail"
echo "============================================="

# Giữ container sống + hiển thị mail log
tail -f /var/log/mail.log 2>/dev/null || tail -f /dev/null
