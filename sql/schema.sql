-- sql/schema.sql
-- Run as a DBA account (root). Safe to re-run: tables are only created if missing.
-- To start completely fresh:  DROP DATABASE health_records;  then run this file again.
-- Table and column names match the SQLAlchemy models (app/models.py) so both halves use the same database.
CREATE DATABASE IF NOT EXISTS health_records CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE health_records;

CREATE TABLE IF NOT EXISTS roles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(32) NOT NULL UNIQUE
) ENGINE=InnoDB;

-- Fixed role list. Seeded here so the app account never needs INSERT on roles.
INSERT IGNORE INTO roles (name) VALUES ('patient'), ('doctor'), ('admin');

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(120) NOT NULL DEFAULT '',
    password_hash VARCHAR(255) NOT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    must_change_password TINYINT(1) NOT NULL DEFAULT 0,
    failed_login_attempts INT NOT NULL DEFAULT 0,
    locked_until DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    role_id INT NOT NULL,
    totp_secret VARCHAR(255) NULL,                -- AES-256-GCM ciphertext of the TOTP secret
    totp_enabled TINYINT(1) NOT NULL DEFAULT 0,
    totp_last_step BIGINT NULL,                   -- last accepted 30-s step (replay protection)
    FOREIGN KEY (role_id) REFERENCES roles(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS doctor_patient_assignments (
    id INT AUTO_INCREMENT PRIMARY KEY,
    doctor_id INT NOT NULL,
    patient_id INT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_doctor_patient UNIQUE (doctor_id, patient_id),
    FOREIGN KEY (doctor_id) REFERENCES users(id),
    FOREIGN KEY (patient_id) REFERENCES users(id)
) ENGINE=InnoDB;

-- Medical records matching the SQLAlchemy models (app/models.py)
CREATE TABLE IF NOT EXISTS medical_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    patient_id INT NOT NULL,
    doctor_id INT NOT NULL,
    title VARCHAR(200) NOT NULL DEFAULT '',
    diagnosis TEXT NOT NULL,        -- AES-256-GCM ciphertext token ("v1:...")
    test_results TEXT NOT NULL,     -- AES-256-GCM ciphertext token ("v1:...")
    attachment_name VARCHAR(255) NULL,
    attachment_content TEXT NULL,   -- legacy encrypted attachment data; no longer exposed
    signature CHAR(64) NOT NULL DEFAULT '',  -- HMAC-SHA256 hex over the row
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_patient (patient_id, created_at),
    FOREIGN KEY (patient_id) REFERENCES users(id),
    FOREIGN KEY (doctor_id) REFERENCES users(id)
) ENGINE=InnoDB;

-- Server-side sessions (5-minute inactivity timeout, revocation on logout)
CREATE TABLE IF NOT EXISTS user_sessions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    token_hash CHAR(64) NOT NULL UNIQUE,   -- SHA-256 of the cookie's session id
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_active DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked TINYINT(1) NOT NULL DEFAULT 0,
    ip VARCHAR(45) NULL,
    INDEX idx_sess_user (user_id),
    FOREIGN KEY (user_id) REFERENCES users(id)
) ENGINE=InnoDB;

-- Append-only audit trail
CREATE TABLE IF NOT EXISTS audit_logs (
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

-- Hierarchical Integrity Ledger (Merkle batches + hash chain over audit_logs). Insert-only.
CREATE TABLE IF NOT EXISTS ledger_events (
    audit_id BIGINT PRIMARY KEY,           -- = audit_logs.id (deliberately no FK: deleting an audit row must be DETECTED, not blocked)
    event_hash CHAR(64) NOT NULL,          -- SHA-256 of the audit row's content
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS ledger_batches (
    id INT PRIMARY KEY,                    -- 1, 2, 3, ... (assigned by the app; the PK stops two workers sealing the same batch)
    first_audit_id BIGINT NOT NULL,
    last_audit_id BIGINT NOT NULL,
    event_count INT NOT NULL,
    merkle_root CHAR(64) NOT NULL,
    prev_hash CHAR(64) NOT NULL,           -- chain_hash of the previous batch (64 zeros for batch 1)
    chain_hash CHAR(64) NOT NULL,
    signature CHAR(64) NOT NULL,           -- HMAC-SHA256(RECORD_HMAC_KEY, chain_hash)
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;
