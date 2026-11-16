<?php
// logs.php — Activity log (Admin only)
session_start();
include '../config.php';
if (!isset($_SESSION['user']) || $_SESSION['role'] !== 'admin') {
    header("Location: dashboard.php");
    exit;
}

$result = mysqli_query($conn,
    "SELECT * FROM activity_log ORDER BY created_at DESC LIMIT 50");
?>
<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Activity Log - SecureCorp</title>
  <link rel="stylesheet" href="../style.css">
  <style>
    .log-entry {
      padding:10px 14px; background:#f7fafb; border:1px solid #dce7ea;
      border-radius:6px; margin-bottom:8px; font-size:13px;
      display:grid; grid-template-columns:160px 1fr 120px; gap:8px; align-items:center;
    }
    .log-entry.suspicious {
      background:#fff8e1; border-left:4px solid #f0a500;
    }
    .log-ip   { color:#617782; font-size:12px; }
    .log-time { color:#617782; font-size:11px; }
    .log-tag { background:#e94560; color:#fff; padding:1px 6px;
                border-radius:4px; font-size:10px; margin-left:6px; }
  </style>
</head>
<body>
  <h2>📋 Activity Log</h2>
  <p>50 bản ghi gần nhất.</p>

  <?php while ($row = mysqli_fetch_assoc($result)):
    $suspicious = preg_match("/['\"\-\-]|union|select|drop/i", $row['username']);
  ?>
    <div class="log-entry <?= $suspicious ? 'suspicious' : '' ?>">
      <span>
        <?= htmlspecialchars($row['username']) ?>
        <?php if ($suspicious): ?>
          <span class="log-tag">⚠️ Cần kiểm tra</span>
        <?php endif; ?>
      </span>
      <span class="log-ip">IP: <?= htmlspecialchars($row['ip_address']) ?></span>
      <span class="log-time"><?= $row['created_at'] ?></span>
    </div>
  <?php endwhile; ?>

  <p><a href="dashboard.php">← Quay lại Dashboard</a></p>
</body>
</html>
