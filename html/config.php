<?php
// Tắt chế độ throw-exception mặc định của mysqli (PHP 8.1+) để trang
// không bị Fatal Error khi query SQL lỗi cú pháp - giữ đúng hành vi
// "silent fail" điển hình của các app pentest thực tế (PHP < 8.1 / legacy code).
mysqli_report(MYSQLI_REPORT_OFF);

/**
 * config.php
 * CẢNH BÁO: file này cố ý chứa thông tin nhạy cảm (credential) để phục vụ
 * kịch bản lab "Vulnerability Chaining" -> sau khi có RCE qua webshell,
 * attacker đọc được file này và tìm thấy credential LDAP dùng để pivot
 * sang Giai đoạn 3 (Active Directory attack) qua port 389 đã mở ở firewall.
 *
 * KHÔNG BAO GIỜ làm như thế này trong hệ thống thật (hardcode plaintext
 * credential trong webroot) - đây CHÍNH LÀ lỗi (T1552.001 - Credentials In Files)
 * mà bạn sẽ phân tích và đưa vào Remediation của báo cáo.
 */

// --- Database connection (webapp_user, quyền hạn chế - đã đúng 1 phần best practice) ---
$db_host = "db";               // tên service trong docker-compose, đổi thành IP thật nếu không dùng Docker
$db_user = "webapp_user";
$db_pass = "DbP@ss2024";
$db_name = "company_portal";

$conn = mysqli_connect($db_host, $db_user, $db_pass, $db_name);
if (!$conn) {
    die("Database connection failed: " . mysqli_connect_error());
}

// --- Service account dùng để Web/Mail server xác thực với Active Directory (LDAP) ---
// Đây là "chìa khóa" để sinh viên pivot vào vùng Internal ở Giai đoạn 3.
define('LDAP_SERVER', '10.10.20.10');          // IP AD Domain Controller trong vùng Internal
define('LDAP_DOMAIN', 'securecorp.local');
define('LDAP_SVC_USER', 'svc_webmail@securecorp.local');
define('LDAP_SVC_PASS', 'ServiceAcc2024!');     // mật khẩu cố ý yếu, trùng với tài khoản AD thật trong lab
?>
