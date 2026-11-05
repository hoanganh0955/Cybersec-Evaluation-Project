<?php
session_start();
if (!isset($_SESSION['user']) || $_SESSION['role'] != 'admin') {
    die("Access denied. Chuc nang nay chi danh cho Admin.");
}

$msg = "";

// =============================================================================
// LO HONG #2 (phien ban nang cao) - FILE UPLOAD FILTER BYPASS -> RCE
// Ket hop 2 MITRE ATT&CK sub-technique o buoc Defense Evasion:
//   - T1036 (Masquerading)              : dung extension thay the (.phtml/.pht/.php5)
//   - T1027 (Obfuscated/Encrypted File)  : polyglot file (anh GIF nhung co code PHP)
// roi den T1505.003 (Web Shell) khi file thuc thi duoc.
//
// App co ve "an toan" vi co kiem tra blacklist + MIME type, nhung ca 2 kiem tra
// nay deu CO THE BYPASS - day la loi "security misconfiguration" rat pho bien
// trong web app thuc te, khong phai la "khong kiem tra gi ca".
// =============================================================================

// --- Filter #1: Blacklist extension (CHƯA ĐỦ - chỉ chặn .php, quên các biến thể) ---
$blacklist = ['php']; // CỐ Ý: thiếu phtml, pht, php5, php7, phar...

// --- Filter #2: Kiểm tra MIME type qua Content-Type của client gửi lên
//     (CỐ Ý SAI: tin vào $_FILES['file']['type'] - giá trị này DO CLIENT TỰ KHAI BÁO,
//      Burp Suite có thể sửa Content-Type tùy ý trước khi gửi request)
$allowed_mime = ['image/jpeg', 'image/png', 'image/gif', 'text/plain'];

if ($_SERVER['REQUEST_METHOD'] == 'POST' && isset($_FILES['file'])) {
    $original_name = basename($_FILES['file']['name']);
    $ext = strtolower(pathinfo($original_name, PATHINFO_EXTENSION));
    $mime = $_FILES['file']['type']; // client-controlled, không đáng tin cậy

    if (in_array($ext, $blacklist)) {
        $msg = "Loại file .$ext bị cấm.";
    } elseif (!in_array($mime, $allowed_mime)) {
        $msg = "Content-Type '$mime' không được phép. Chỉ chấp nhận ảnh hoặc text.";
    } else {
        $target = "../uploads/" . $original_name;
        if (move_uploaded_file($_FILES['file']['tmp_name'], $target)) {
            $msg = "Upload thành công: <a href='../uploads/$original_name'>$original_name</a>";
        } else {
            $msg = "Upload thất bại.";
        }
    }
}
?>
<!DOCTYPE html>
<html lang="vi">
<head><meta charset="UTF-8"><title>Upload tai lieu - Admin</title>
<style>
/* Presentation only: original PHP and HTML remain unchanged. */
:root{color-scheme:light;--ink:#182e46;--muted:#65758a;--blue:#295fcd;--line:#e0e7f0;--surface:#f5f8fc}*{box-sizing:border-box}html{min-height:100%;background:linear-gradient(135deg,#0e213a,#173b63) top/100% 260px no-repeat,#eef3f9}body{position:relative;width:calc(100% - 48px);max-width:1080px;margin:64px auto;padding:42px 48px;background:#fff;border:1px solid #e6ecf3;border-radius:18px;box-shadow:0 22px 65px #0e213a18;color:var(--ink);font:15px/1.75 "Segoe UI",Arial,sans-serif;overflow-wrap:anywhere}body::before{content:"SECURECORP";display:block;margin:0 0 32px;padding:0 0 24px;border-bottom:1px solid var(--line);color:var(--blue);font-size:17px;font-weight:800;letter-spacing:3px}h1,h2{color:var(--ink);line-height:1.3;letter-spacing:-.8px}h1{max-width:760px;font-size:clamp(30px,4vw,46px);margin:0 0 18px}h2{font-size:27px;margin:0 0 24px}p{color:var(--muted);margin:16px 0}a{color:var(--blue);font-weight:600;text-decoration:none;text-underline-offset:4px}a:hover{text-decoration:underline;color:#17449a}a:focus-visible,input:focus-visible,button:focus-visible{outline:3px solid #558cf2;outline-offset:4px}ul{list-style:none;padding:0;margin:24px 0;display:grid;gap:16px}li{padding:23px;background:var(--surface);border:1px solid var(--line);border-radius:11px}body:has(h1)>p:first-of-type{font-size:18px;max-width:680px;margin-bottom:40px}body:has(h1)>h2{font-size:22px;margin-top:38px;padding-top:30px;border-top:1px solid var(--line)}body:has(h1)>ul{grid-template-columns:repeat(2,minmax(0,1fr));margin-bottom:32px}body:has(h1)>ul li{position:relative;padding-left:74px;min-height:100px;display:flex;align-items:center;font-size:14px}body:has(h1)>ul li::before{content:"JN";position:absolute;left:20px;top:50%;transform:translateY(-50%);width:39px;height:39px;display:grid;place-items:center;border-radius:12px;background:#e2ebfc;color:#295fcd;font-size:12px;font-weight:750}body:has(h1)>ul li:nth-child(2)::before{content:"TP";background:#ece7fa;color:#7662b2}body:has(h1)>ul li:nth-child(3)::before{content:"HL";background:#f5eadc;color:#97723c}body:has(h1)>ul li:nth-child(4)::before{content:"IT";background:#e0f0ec;color:#297d69}body>p>a{display:inline-block;padding:11px 19px;border:1px solid var(--line);border-radius:8px;background:var(--surface);font-size:13px}body>p>a:hover{background:#eaf0fb;text-decoration:none}body:has(h1)>p>a{background:var(--blue);border-color:var(--blue);color:#fff;padding:13px 24px}body:has(h1)>p>a:hover{background:#214da6}footer{margin-top:35px;padding-top:23px;border-top:1px solid var(--line)}footer p{font-size:11px;margin:0;color:#7a889b}form{padding:30px;border:1px solid var(--line);border-radius:12px;background:var(--surface);font-size:14px;font-weight:600}input[type=text],input[type=password]{display:block;width:100%;margin-top:9px;padding:13px 15px;border:1px solid #cdd8e5;border-radius:7px;background:#fff;color:var(--ink);font:16px "Segoe UI",Arial,sans-serif}input[type=text]:focus,input[type=password]:focus{border-color:var(--blue)}button{padding:13px 26px;min-height:46px;border:0;border-radius:8px;background:var(--blue);color:#fff;font:600 14px "Segoe UI",Arial,sans-serif;cursor:pointer;box-shadow:0 4px 12px #295fcd18;transition:background .15s}button:hover{background:#214da6}button:active{transform:translateY(1px)}body:has(input[type=password]){max-width:560px;margin-top:70px;padding:38px 40px}body:has(input[type=password]) h2{font-size:28px}body:has(input[type=password]) form{background:transparent;border:0;padding:0;margin:28px 0 10px}body:has(input[type=password]) form button{width:100%}body:has(input[type=password])>p[style]{padding:12px 16px;background:#fff2f3;border:1px solid #f1d0d4;border-radius:8px;font-size:13px}body:not(:has(h1)):has(ul){max-width:900px}body:not(:has(h1))>ul{grid-template-columns:repeat(auto-fit,minmax(210px,1fr));margin:30px 0 0}body:not(:has(h1))>ul>li{padding:0;background:#f7f9fd;border:1px solid var(--line);overflow:hidden}body:not(:has(h1))>ul>li>a{display:flex;align-items:center;gap:16px;height:100%;min-height:130px;padding:25px;color:var(--ink);font-size:15px}body:not(:has(h1))>ul>li>a::before{content:"→";display:grid;place-items:center;flex-shrink:0;width:40px;height:40px;border-radius:11px;background:#e5edfc;color:var(--blue);font-size:21px}body:not(:has(h1))>ul>li>a:hover{background:#edf3ff;text-decoration:none}body:not(:has(h1))>ul>li>a[href*="logout"]{color:#80606b}body:not(:has(h1))>ul>li>a[href*="logout"]::before{content:"↗";background:#f2e9ed;color:#946575}body:not(:has(h1)):not(:has(form)):not(:has(ul)){max-width:800px}body:not(:has(h1)):not(:has(form)):not(:has(ul))>p{margin:0;padding:17px 20px;border:1px solid var(--line);border-bottom:0;background:#f8fafd;font-size:15px}body:not(:has(h1)):not(:has(form)):not(:has(ul))>h2+p{border-radius:9px 9px 0 0}body:not(:has(h1)):not(:has(form)):not(:has(ul))>p:nth-last-of-type(2){border-bottom:1px solid var(--line);border-radius:0 0 9px 9px}body:not(:has(h1)):not(:has(form)):not(:has(ul))>p:last-child{border:0;background:transparent;padding:24px 0 0}body:has(input[type=file]){max-width:820px}body:has(input[type=file])>h2{margin-bottom:12px}body:has(input[type=file])>h2+p{font-size:14px;margin-bottom:24px}body:has(input[type=file])>p:empty{display:none}body:has(input[type=file])>p:nth-of-type(2):not(:empty){padding:14px 18px;border:1px solid #d5e0ee;border-left:3px solid #6c8ec0;border-radius:8px;background:#eef3fa;color:#3c526f;font-size:13px}input[type=file]{display:block;width:100%;min-height:150px;padding:40px 24px;margin-bottom:24px;border:1.5px dashed #a4badb;border-radius:10px;background:#fff;color:var(--muted);font:14px/1.6 "Segoe UI",Arial,sans-serif}input[type=file]::file-selector-button{margin-right:18px;padding:11px 18px;border:1px solid #d0ddf3;border-radius:7px;background:#eaf0fc;color:#2957a8;font:600 13px "Segoe UI",Arial,sans-serif;cursor:pointer}input[type=file]::file-selector-button:hover{background:#dce7fc}form:has(input[type=file])>button{display:block;margin-left:auto;min-width:160px}body:has(input[type=file])>p:last-child{margin-top:26px}body:has(input[type=file])>p:last-child>a::before{content:"←";margin-right:8px}@media(max-width:650px){html{background-size:100% 190px}body,body:has(input[type=password]){width:calc(100% - 24px);margin:26px auto;padding:27px 21px;border-radius:12px}body::before{font-size:14px;margin-bottom:25px;padding-bottom:19px}h2,body:has(input[type=password]) h2{font-size:24px}body:has(h1)>ul{grid-template-columns:1fr}body:has(h1)>p:first-of-type{font-size:16px;margin-bottom:25px}form{padding:20px 15px}input[type=file]{padding:24px 12px;font-size:12px}input[type=file]::file-selector-button{display:block;margin:0 0 12px}form:has(input[type=file])>button{width:100%}body:not(:has(h1))>ul{grid-template-columns:1fr}body:not(:has(h1))>ul>li>a{min-height:85px;padding:20px}footer p{font-size:10px}}@media(prefers-reduced-motion:reduce){button{transition:none}}
</style>
</head>
<body>
    <h2>Upload tai lieu cong ty</h2>
    <p>Chi chap nhan file anh (jpg/png/gif) hoac text.</p>
    <p><?php echo htmlspecialchars($msg); ?></p>
    <form method="POST" enctype="multipart/form-data">
        <input type="file" name="file">
        <button type="submit">Upload</button>
    </form>
    <p><a href="dashboard.php">Quay lai Dashboard</a></p>
</body>
</html>
