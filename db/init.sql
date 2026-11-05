-- init.sql : Schema + seed data cho CÔNG TY GIẢ ĐỊNH "SecureCorp"
-- Dùng cho lab đánh giá an ninh mạng (môi trường mô phỏng, KHÔNG dùng production)

CREATE DATABASE IF NOT EXISTS company_portal;
USE company_portal;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    password VARCHAR(255) NOT NULL,   -- CỐ Ý: MD5 (thuật toán yếu) thay vì bcrypt/argon2
    role VARCHAR(20) NOT NULL DEFAULT 'employee',
    email VARCHAR(100),
    full_name VARCHAR(100),
    department VARCHAR(50)
);

-- Mật khẩu admin cố ý đặt vừa đủ "khó đoán tay" nhưng "crack được bằng hashcat rockyou"
-- admin / Summer2024!   (MD5)
-- jnguyen / password123 (MD5 - rất yếu, dễ crack, dùng để demo password cracking nhanh)
INSERT INTO users (username, password, role, email, full_name, department) VALUES
('admin',   MD5('Summer2024!'),  'admin',    'admin@securecorp.local',     'System Administrator', 'IT'),
('jnguyen', MD5('password123'),  'employee', 'j.nguyen@securecorp.local',  'John Nguyen',           'Sales'),
('tphan',   MD5('Welcome@1'),    'employee', 't.phan@securecorp.local',    'Tran Phan',             'Marketing'),
('hle',     MD5('Qwerty123'),    'employee', 'h.le@securecorp.local',      'Huy Le',                'Finance');

CREATE TABLE activity_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50),
    action VARCHAR(255),
    ip_address VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Tài khoản DB riêng cho web app (ứng với credential trong config.php), KHÔNG dùng root
CREATE USER IF NOT EXISTS 'webapp_user'@'%' IDENTIFIED BY 'DbP@ss2024';
GRANT SELECT, INSERT, UPDATE ON company_portal.* TO 'webapp_user'@'%';
FLUSH PRIVILEGES;
