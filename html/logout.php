<?php
session_start();
$user = $_SESSION['user'] ?? 'unknown';
session_destroy();
header("Location: login.php?msg=logout");
exit;
