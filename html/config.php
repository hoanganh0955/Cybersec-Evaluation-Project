<?php
mysqli_report(MYSQLI_REPORT_OFF);

// Database connection
$db_host = "db";               // tên service trong docker-compose, đổi thành IP thật nếu không dùng Docker
$db_user = "webapp_user";
$db_pass = "DbP@ss2024";
$db_name = "company_portal";

$conn = mysqli_connect($db_host, $db_user, $db_pass, $db_name);
if (!$conn) {
    die("Database connection failed: " . mysqli_connect_error());
}

// Service account dùng để Web/Mail server xác thực với Active Directory (LDAP)
define('LDAP_SERVER', '10.10.20.10');          // IP AD Domain Controller trong vùng Internal
define('LDAP_DOMAIN', 'securecorp.local');
define('LDAP_SVC_USER', 'svc_webmail@securecorp.local');
define('LDAP_SVC_PASS', 'ServiceAcc2024!');
?>
