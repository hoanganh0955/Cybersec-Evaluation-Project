#!/bin/bash
# =============================================================================
# firewall.sh — OPNsense-style Firewall (giả lập bằng Alpine + iptables)
#
# Kiến trúc:
#   WAN  (192.168.100.0/24) ← Attacker/Kali kết nối vào đây
#   DMZ  (10.10.10.0/24)   ← Web Server (10.10.10.10), Mail Server (10.10.10.20)
#   INT  (10.10.20.0/24)   ← AD DC placeholder (10.10.20.10), File Server (10.10.20.20)
#
# LỖ HỔNG CỐ Ý: Port 389 (LDAP) từ DMZ → Internal được phép đi qua
#   Lý do nghiệp vụ giả định: Mail Server cần xác thực user với AD qua LDAP
#   Hậu quả: sau khi chiếm Web Server, attacker có thể tunnel qua port này
#   MITRE ATT&CK: T1572 — Protocol Tunneling
# =============================================================================

set -e

echo "[*] Khởi động Firewall SecureCorp..."
echo "[*] IP forwarding is configured through Docker Compose sysctls."

# Xác định interface theo subnet (không hardcode eth0/eth1/eth2)
get_iface() {
    ip route show | grep "$1" | awk '{print $3}' | head -1
}

sleep 2  # Chờ network stack Docker khởi tạo

WAN_IF=$(ip route show | grep "192.168.100" | awk '{print $3}' | head -1)
DMZ_IF=$(ip route show | grep "10.10.10"    | awk '{print $3}' | head -1)
INT_IF=$(ip route show | grep "10.10.20"    | awk '{print $3}' | head -1)

echo "[*] WAN interface : ${WAN_IF:-not found}"
echo "[*] DMZ interface : ${DMZ_IF:-not found}"
echo "[*] INT interface : ${INT_IF:-not found}"

# Flush toàn bộ rule cũ
iptables -F
iptables -t nat -F
iptables -X

# =============================================================================
# POLICY MẶC ĐỊNH: DROP tất cả FORWARD (whitelist approach)
# =============================================================================
iptables -P INPUT   ACCEPT
iptables -P OUTPUT  ACCEPT
iptables -P FORWARD DROP

# =============================================================================
# ALLOW: Established/Related connections (cần thiết cho stateful firewall)
# =============================================================================
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# =============================================================================
# WAN → DMZ: Chỉ cho phép dịch vụ công khai
# =============================================================================
if [ -n "$WAN_IF" ] && [ -n "$DMZ_IF" ]; then
    # HTTP/HTTPS tới Web Server
    iptables -A FORWARD -i "$WAN_IF" -o "$DMZ_IF" \
        -p tcp -d 10.10.10.10 --dport 80  -j ACCEPT
    iptables -A FORWARD -i "$WAN_IF" -o "$DMZ_IF" \
        -p tcp -d 10.10.10.10 --dport 443 -j ACCEPT

    # SMTP/IMAP/POP3 tới Mail Server
    iptables -A FORWARD -i "$WAN_IF" -o "$DMZ_IF" \
        -p tcp -d 10.10.10.20 --dport 25  -j ACCEPT
    iptables -A FORWARD -i "$WAN_IF" -o "$DMZ_IF" \
        -p tcp -d 10.10.10.20 --dport 143 -j ACCEPT
    iptables -A FORWARD -i "$WAN_IF" -o "$DMZ_IF" \
        -p tcp -d 10.10.10.20 --dport 110 -j ACCEPT

    echo "[+] Rule: WAN → DMZ (80,443,25,143,110) ALLOW"
fi

# =============================================================================
# WAN → Internal: BLOCK HOÀN TOÀN
# Attacker không thể reach thẳng vào AD/File Server từ ngoài Internet
# =============================================================================
if [ -n "$WAN_IF" ] && [ -n "$INT_IF" ]; then
    iptables -A FORWARD -i "$WAN_IF" -o "$INT_IF" -j DROP
    echo "[+] Rule: WAN → Internal BLOCK ALL"
fi

# =============================================================================
# DMZ → Internal: BLOCK theo mặc định
# =============================================================================
if [ -n "$DMZ_IF" ] && [ -n "$INT_IF" ]; then
    # ----- LỖ HỔNG CỐ Ý #1 (FIREWALL MISCONFIGURATION) ---------------------
    # Port 389 LDAP từ DMZ → Internal được phép
    # Nghiệp vụ: Mail Server cần LDAP để xác thực user với Active Directory
    # Rủi ro: attacker sau khi chiếm Web/Mail Server có thể dùng port này
    #         để tạo SOCKS tunnel (chisel/ligolo-ng) sang vùng Internal
    # MITRE: T1572 (Protocol Tunneling), T1090 (Proxy)
    # -------------------------------------------------------------------------
    iptables -A FORWARD -i "$DMZ_IF" -o "$INT_IF" \
        -p tcp --dport 389 -j ACCEPT
    echo "[!] VULN: DMZ → Internal port 389 (LDAP) ALLOW ← intentional hole"

    # ----- LỖ HỔNG CỐ Ý #2 (FIREWALL MISCONFIGURATION) ---------------------
    # DNS từ DMZ → Internal cũng được phép
    # Lý do: Web/Mail Server cần resolve tên miền nội bộ (securecorp.local)
    # Rủi ro: DNS tunneling có thể được dùng để exfiltrate data
    # MITRE: T1071.004 (Application Layer Protocol: DNS)
    # -------------------------------------------------------------------------
    iptables -A FORWARD -i "$DMZ_IF" -o "$INT_IF" \
        -p udp --dport 53 -j ACCEPT
    iptables -A FORWARD -i "$DMZ_IF" -o "$INT_IF" \
        -p tcp --dport 53 -j ACCEPT
    echo "[!] VULN: DMZ → Internal port 53 (DNS) ALLOW ← intentional hole"

    # Chặn tất cả traffic khác từ DMZ → Internal
    iptables -A FORWARD -i "$DMZ_IF" -o "$INT_IF" -j DROP
    echo "[+] Rule: DMZ → Internal (all other ports) BLOCK"
fi

# =============================================================================
# Internal → Anywhere: ALLOW (nhân viên nội bộ được phép ra ngoài)
# =============================================================================
if [ -n "$INT_IF" ]; then
    iptables -A FORWARD -i "$INT_IF" -j ACCEPT
    echo "[+] Rule: Internal → Anywhere ALLOW"
fi

# =============================================================================
# NAT: DNAT - chuyển hướng traffic từ WAN vào DMZ services
# Host/Attacker kết nối vào IP firewall, firewall forward sang đúng server
# =============================================================================
# Web Server
iptables -t nat -A PREROUTING -p tcp --dport 80  \
    -j DNAT --to-destination 10.10.10.10:80
iptables -t nat -A PREROUTING -p tcp --dport 443 \
    -j DNAT --to-destination 10.10.10.10:443

# Mail Server
iptables -t nat -A PREROUTING -p tcp --dport 25  \
    -j DNAT --to-destination 10.10.10.20:25
iptables -t nat -A PREROUTING -p tcp --dport 143 \
    -j DNAT --to-destination 10.10.10.20:143
iptables -t nat -A PREROUTING -p tcp --dport 110 \
    -j DNAT --to-destination 10.10.10.20:110

# MASQUERADE cho outbound
iptables -t nat -A POSTROUTING -o "$WAN_IF" -j MASQUERADE 2>/dev/null || true
iptables -t nat -A POSTROUTING -j MASQUERADE

echo "[+] NAT/DNAT rules applied"

# =============================================================================
# LOG: ghi lại các packet bị DROP (Blue Team evidence)
# =============================================================================
iptables -A FORWARD -j LOG --log-prefix "[FW-DROP] " --log-level 4

echo ""
echo "============================================="
echo " Firewall SecureCorp đã khởi động"
echo "============================================="
echo " WAN  → DMZ  : ALLOW (80,443,25,143,110)"
echo " WAN  → INT  : BLOCK ALL"
echo " DMZ  → INT  : BLOCK (trừ 389,53 - CỐ Ý)"
echo " INT  → ANY  : ALLOW"
echo "============================================="
echo " [!] LỖ HỔNG: port 389 LDAP mở DMZ→INT"
echo " [!] LỖ HỔNG: port 53 DNS mở DMZ→INT"
echo "============================================="

# Giữ container chạy + hiển thị log realtime
tail -f /dev/null
