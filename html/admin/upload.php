<?php
session_start();
if (!isset($_SESSION['user']) || $_SESSION['role'] !== 'admin') {
    header("Location: dashboard.php");
    exit;
}

$msg  = '';
$ok   = false;

$blacklist    = ['php'];
$allowed_mime = ['image/jpeg','image/png','image/gif','text/plain'];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['file'])) {
    $original = basename($_FILES['file']['name']);
    $ext      = strtolower(pathinfo($original, PATHINFO_EXTENSION));
    $mime     = $_FILES['file']['type'];

    if (in_array($ext, $blacklist)) {
        $msg = "❌ Loại file .$ext bị cấm.";
    } elseif (!in_array($mime, $allowed_mime)) {
        $msg = "❌ Content-Type '$mime' không được phép. Chỉ chấp nhận ảnh hoặc text.";
    } else {
        $target = "../uploads/" . $original;
        if (move_uploaded_file($_FILES['file']['tmp_name'], $target)) {
            $msg = "✅ Upload thành công → <a href='../uploads/$original' target='_blank'>$original</a>";
            $ok  = true;
        } else {
            $msg = "❌ Lỗi hệ thống: không thể lưu file.";
        }
    }
}

// Danh sách file đã upload
$uploaded = array_filter(
    scandir('../uploads/') ?: [],
    fn($f) => !in_array($f, ['.','..', '.gitkeep'])
);
?>
<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Upload tài liệu - Admin</title>
  <link rel="stylesheet" href="../style.css">
  <style>
    .msg-ok  { background:#e8f5e9; border-left:4px solid #2e7d32;
               padding:12px 16px; border-radius:6px; margin-bottom:16px; font-size:14px; color:#2e7d32; }
    .msg-err { background:#ffebee; border-left:4px solid #c62828;
               padding:12px 16px; border-radius:6px; margin-bottom:16px; font-size:14px; color:#c62828; }
    .file-list { margin-top:24px; }
    .file-item {
      display:flex; justify-content:space-between; align-items:center;
      padding:10px 14px; background:#f7fafb; border:1px solid #dce7ea;
      border-radius:6px; margin-bottom:8px; font-size:13px;
    }
    .file-item a { font-size:12px; padding:4px 10px; background:#087f79;
                   color:#fff; border-radius:5px; text-decoration:none; }
  </style>
</head>
<body>
  <h2>📁 Upload tài liệu công ty</h2>
  <p>Chỉ chấp nhận file ảnh (jpg / png / gif) hoặc text.</p>

  <?php if ($msg): ?>
    <p class="<?= $ok ? 'msg-ok' : 'msg-err' ?>"><?= $msg ?></p>
  <?php endif; ?>

  <form method="POST" enctype="multipart/form-data">
    <input type="file" name="file">
    <button type="submit">Upload</button>
  </form>

  <?php if (!empty($uploaded)): ?>
  <div class="file-list">
    <h2>File đã upload (<?= count($uploaded) ?>)</h2>
    <?php foreach ($uploaded as $f): ?>
      <?php $fpath = '../uploads/' . $f; ?>
      <div class="file-item">
        <span><?= htmlspecialchars($f) ?> — <?= round(filesize($fpath)/1024, 1) ?> KB</span>
        <a href="../uploads/<?= urlencode($f) ?>" target="_blank">Mở ↗</a>
      </div>
    <?php endforeach; ?>
  </div>
  <?php endif; ?>

  <p><a href="dashboard.php">← Quay lại Dashboard</a></p>

</body>
</html>
