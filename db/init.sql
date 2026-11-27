-- init.sql - SecureCorp databases.
--
-- Two databases on purpose:
--   company_portal : what the web app uses. webapp_user is read-only there.
--   payroll        : the sensitive one. dbadmin only.
--
-- The split is what makes the mail stage necessary. Without it, config.php
-- would hand the attacker the same credentials the mail stage is supposed to
-- deliver, and stage 4 would be pointless.
--
-- Deliberate weaknesses:
--   F-11  a live password stored in plaintext in a mail message
--   F-14  MD5 password hashing

CREATE DATABASE IF NOT EXISTS company_portal;
USE company_portal;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'employee',
    email VARCHAR(100),
    full_name VARCHAR(100),
    department VARCHAR(50)
);

-- admin / Summer2024!   jnguyen / password123
-- tphan / Welcome@1     hle     / Qwerty123
INSERT INTO users (username, password, role, email, full_name, department) VALUES
('admin',   MD5('Summer2024!'),  'admin',    'admin@securecorp.local',    'System Administrator', 'IT'),
('jnguyen', MD5('password123'),  'employee', 'j.nguyen@securecorp.local', 'John Nguyen',          'Sales'),
('tphan',   MD5('Welcome@1'),    'employee', 't.phan@securecorp.local',   'Tran Phan',            'Marketing'),
('hle',     MD5('Qwerty123'),    'employee', 'h.le@securecorp.local',     'Huy Le',               'Finance');

CREATE TABLE activity_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50),
    action VARCHAR(255),
    ip_address VARCHAR(45),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- F-11: a plaintext password for the web app lives in config.php, and this
-- account cannot reach payroll. That is deliberate.
CREATE USER IF NOT EXISTS 'webapp_user'@'%' IDENTIFIED BY 'DbP@ss2024';
GRANT SELECT, INSERT, UPDATE ON company_portal.* TO 'webapp_user'@'%';

-- The maintenance account is only discoverable through the mail stage.
CREATE DATABASE IF NOT EXISTS payroll;

CREATE TABLE payroll.salaries (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50),
    full_name VARCHAR(100),
    iban VARCHAR(34),
    gross_monthly DECIMAL(12,2),
    bonus DECIMAL(12,2)
);

INSERT INTO payroll.salaries (username, full_name, iban, gross_monthly, bonus) VALUES
('admin',   'System Administrator', 'VN12 3456 7890 1234 5678', 4500.00, 1200.00),
('jnguyen', 'John Nguyen',          'VN98 7654 3210 9876 5432', 2800.00,  400.00),
('tphan',   'Tran Phan',            'VN55 1122 3344 5566 7788', 2600.00,  350.00),
('hle',     'Huy Le',               'VN33 9988 7766 5544 3322', 3100.00,  500.00);

CREATE USER IF NOT EXISTS 'dbadmin'@'%' IDENTIFIED BY 'PayrollAdmin2024!';
GRANT ALL PRIVILEGES ON payroll.* TO 'dbadmin'@'%';
GRANT SELECT ON company_portal.* TO 'dbadmin'@'%';

FLUSH PRIVILEGES;
