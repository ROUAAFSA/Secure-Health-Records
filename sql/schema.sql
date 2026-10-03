CREATE DATABASE IF NOT EXISTS health_records CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE health_records;
CREATE TABLE users (
 id INT AUTO_INCREMENT PRIMARY KEY,
 username VARCHAR(50) NOT NULL UNIQUE,
 email VARCHAR(120) NOT NULL UNIQUE,
 password_hash VARCHAR(255) NOT NULL,
 role ENUM('patient','doctor','admin') NOT NULL,
 full_name VARCHAR(100) NOT NULL,
 is_active TINYINT(1) NOT NULL DEFAULT 1,
 failed_attempts INT NOT NULL DEFAULT 0,
 locked_until DATETIME NULL,
 created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
CREATE TABLE doctor_patient (
 doctor_id INT NOT NULL,
 patient_id INT NOT NULL,
 assigned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY (doctor_id, patient_id),
 FOREIGN KEY (doctor_id) REFERENCES users(id),
 FOREIGN KEY (patient_id) REFERENCES users(id)
) ENGINE=InnoDB;
CREATE TABLE medical_records (
 id CHAR(36) NOT NULL PRIMARY KEY, -- UUID4 made by the app
 patient_id INT NOT NULL,
 doctor_id INT NOT NULL,
 title VARCHAR(150) NOT NULL, -- plaintext: keep it non-sensitive
 notes_enc VARBINARY(8192) NOT NULL,
 diagnosis_enc VARBINARY(4096) NOT NULL,
 test_results_enc VARBINARY(8192) NOT NULL,
 key_version TINYINT NOT NULL DEFAULT 1,
 mac BINARY(32) NOT NULL, -- HMAC-SHA256 over the whole record
 created_at DATETIME NOT NULL,
 INDEX idx_patient (patient_id, created_at),
 FOREIGN KEY (patient_id) REFERENCES users(id),
 FOREIGN KEY (doctor_id) REFERENCES users(id)
) ENGINE=InnoDB;
CREATE TABLE audit_logs (
 id BIGINT AUTO_INCREMENT PRIMARY KEY,
 ts TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
 user_id INT NULL,
 role VARCHAR(10) NULL,
 action VARCHAR(40) NOT NULL,
 resource_type VARCHAR(30) NULL,
 resource_id VARCHAR(40) NULL,
 outcome ENUM('success','denied','failure') NOT NULL,
 ip VARCHAR(45) NULL,
 detail VARCHAR(255) NULL,
 INDEX idx_ts (ts), INDEX idx_user (user_id), INDEX idx_action (action)
) ENGINE=InnoDB;