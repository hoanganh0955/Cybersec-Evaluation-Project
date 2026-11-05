SECURECORP — CSS ONLY (bộ file mới)

Chỉ chèn một khối <style> trước </head> trong 5 trang có giao diện.
Giữ nguyên tất cả HTML, PHP, comment, form và hành vi của bộ file mới.
config.php và logout.php giữ nguyên từng byte.
Đã kiểm chứng: xóa khối CSS vừa chèn trả lại đúng từng byte file gốc.

Cài đặt: sao lưu web hiện có, rồi chép file theo cấu trúc của gói này.
Gốc: config.php, index.php, login.php, logout.php.
Thư mục admin: dashboard.php, profile.php, upload.php.
Tên file bỏ hậu tố (1) để khớp các đường dẫn gốc trong code.
Không cần file CSS riêng, CDN, JavaScript hoặc npm.
Giữ nguyên database, cấu hình server và thư mục uploads của dự án.
Gói này không chứa database hay cấu hình máy chủ.

Giao diện: xanh navy / xanh dương, nền sáng, thẻ nhân sự, ô điều hướng,
form đăng nhập, bảng thông tin hồ sơ và khu chọn tệp đồng bộ.
Không sửa thẻ viewport hoặc thêm HTML để tuân thủ yêu cầu chỉ thêm CSS.
Chưa chạy thử PHP/database hoặc kiểm thử chức năng trong môi trường lab.
