-- sql/migrations/001_add_totp.sql
-- Adds two-step verification (TOTP) columns to an EXISTING database.
-- Run as root on the database server BEFORE deploying the new app code:
--     sudo mysql < sql/migrations/001_add_totp.sql
-- Safe to re-run. New installs get these columns from sql/schema.sql directly.
-- No grant change is needed: hr_app already has SELECT, INSERT, UPDATE on users.
USE health_records;
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS totp_secret VARCHAR(255) NULL,
    ADD COLUMN IF NOT EXISTS totp_enabled TINYINT(1) NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS totp_last_step BIGINT NULL;
