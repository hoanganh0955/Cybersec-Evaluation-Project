<?php
session_start();
if (!isset($_SESSION['user'])) {
    header("Location: ../login.php");
    exit;
}
$isAdmin = ($_SESSION['role'] === 'admin');
$uid     = $_SESSION['user_id'];
$uname   = $_SESSION['user'];
$role    = $_SESSION['role'];
?>
<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Dashboard - SecureCorp</title>
  <link rel="stylesheet" href="../style.css">
</head>
<body>
  <h2>
    Xin chào, <?= htmlspecialchars($uname) ?>
    &nbsp;<small style="font-size:14px;font-weight:400;color:#617782">
      (<?= htmlspecialchars($role) ?> · ID: <?= $uid ?>)
    </small>
  </h2>

  <?php if ($isAdmin): ?>
    <p>Bạn đang đăng nhập với quyền <strong>Admin</strong>. Có quyền truy cập toàn bộ chức năng.</p>
  <?php else: ?>
    <p>Bạn đang đăng nhập với quyền <strong>Employee</strong>. Chỉ xem được hồ sơ cá nhân.</p>
  <?php endif; ?>

  <ul>
    <li><a href="profile.php?id=<?= $uid ?>">👤 Hồ sơ cá nhân (ID: <?= $uid ?>)</a></li>

    <?php if ($isAdmin): ?>
      <li><a href="upload.php">📁 Upload tài liệu (Admin only)</a></li>
      <li><a href="logs.php">📋 Activity log (Admin only)</a></li>
    <?php endif; ?>

    <li><a href="../logout.php">🚪 Đăng xuất</a></li>
  </ul>

</body>
</html>
