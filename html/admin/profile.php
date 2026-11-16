<?php
session_start();
include '../config.php';
if (!isset($_SESSION['user'])) {
    header("Location: ../login.php");
    exit;
}

$my_id  = $_SESSION['user_id'];
$id     = $_GET['id'] ?? $my_id;
$is_own = ((int)$id === (int)$my_id);

$query  = "SELECT id,username,email,full_name,department,role FROM users WHERE id=$id";
$result = mysqli_query($conn, $query);
$row    = ($result && mysqli_num_rows($result) > 0) ? mysqli_fetch_assoc($result) : null;
?>
<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Hồ sơ nhân viên - SecureCorp</title>
  <link rel="stylesheet" href="../style.css">
</head>
<body>
  <h2>Hồ sơ nhân viên — ID: <?= htmlspecialchars($id) ?></h2>


  <?php if ($row): ?>
    <p><strong>ID:</strong> <?= htmlspecialchars($row['id']) ?></p>
    <p><strong>Họ tên:</strong> <?= htmlspecialchars($row['full_name']) ?></p>
    <p><strong>Username:</strong> <?= htmlspecialchars($row['username']) ?></p>
    <p><strong>Email:</strong> <?= htmlspecialchars($row['email']) ?></p>
    <p><strong>Phòng ban:</strong> <?= htmlspecialchars($row['department']) ?></p>
    <p><strong>Vai trò:</strong> <?= htmlspecialchars($row['role']) ?></p>
  <?php else: ?>
    <p>Không tìm thấy user với ID = <?= htmlspecialchars($id) ?></p>
  <?php endif; ?>

  <p><a href="dashboard.php">← Quay lại Dashboard</a></p>

</body>
</html>
