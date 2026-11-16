<?php
session_start();
include 'config.php';

if (isset($_SESSION['user'])) {
    header("Location: admin/dashboard.php");
    exit;
}

$error = "";

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $user = $_POST['username'] ?? '';
    $pass = md5($_POST['password'] ?? '');

    $query  = "SELECT * FROM users WHERE username='$user' AND password='$pass'";
    $result = mysqli_query($conn, $query);

    // Ghi log mọi lần đăng nhập
    $log = mysqli_prepare($conn,
        "INSERT INTO activity_log (username, action, ip_address) VALUES (?,?,?)");
    $action = "login_attempt";
    $ip     = $_SERVER['REMOTE_ADDR'];
    mysqli_stmt_bind_param($log, "sss", $user, $action, $ip);
    mysqli_stmt_execute($log);

    if ($result && mysqli_num_rows($result) > 0) {
        $row = mysqli_fetch_assoc($result);
        session_destroy();
        session_start();
        session_regenerate_id(true);
        $_SESSION['user']    = $row['username'];
        $_SESSION['role']    = $row['role'];
        $_SESSION['user_id'] = $row['id'];
        header("Location: admin/dashboard.php");
        exit;
    }
    $error = "Sai tài khoản hoặc mật khẩu.";
}
?>
<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Đăng nhập - SecureCorp</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <h2>Đăng nhập nhân viên</h2>

  <?php if ($error): ?>
    <!-- body:has(input[type=password])>p[style] → alert đỏ từ CSS -->
    <p style="color:red"><?= htmlspecialchars($error) ?></p>
  <?php endif; ?>

  <form method="POST">
    <label>Username<br>
      <input type="text" name="username" placeholder="username" autocomplete="off">
    </label>
    <br>
    <label>Password<br>
      <input type="password" name="password" placeholder="password">
    </label>
    <br><br>
    <button type="submit">Đăng nhập</button>
  </form>

</body>
</html>
