-- sql/grants.sql  (run as root AFTER schema.sql)
-- 1) Replace both passwords below with the SAME long random value
--    (letters and digits only, so it can sit inside DATABASE_URL without escaping).
-- 2) Safe to re-run: it drops and recreates the app account.
--
-- Two accounts because MariaDB treats 'localhost' and '127.0.0.1' as different hosts
-- and different Windows setups connect via one or the other.

DROP USER IF EXISTS 'hr_app'@'localhost';
DROP USER IF EXISTS 'hr_app'@'127.0.0.1';
CREATE USER 'hr_app'@'localhost'  IDENTIFIED BY 'root123.';
CREATE USER 'hr_app'@'127.0.0.1' IDENTIFIED BY 'root123.';

-- roles: read only (roles are fixed and seeded by schema.sql)
GRANT SELECT ON health_records.roles TO 'hr_app'@'localhost', 'hr_app'@'127.0.0.1';
-- users: UPDATE is needed to disable accounts, unlock them and change passwords
GRANT SELECT, INSERT, UPDATE ON health_records.users TO 'hr_app'@'localhost', 'hr_app'@'127.0.0.1';
-- assignments: admin panel creates and removes them
GRANT SELECT, INSERT, DELETE ON health_records.doctor_patient_assignments TO 'hr_app'@'localhost', 'hr_app'@'127.0.0.1';
-- medical records: append-only (no UPDATE, no DELETE) -> tampering from the app is impossible
GRANT SELECT, INSERT ON health_records.medical_records TO 'hr_app'@'localhost', 'hr_app'@'127.0.0.1';
-- server-side sessions: create, touch (last_active) and revoke
GRANT SELECT, INSERT, UPDATE ON health_records.user_sessions TO 'hr_app'@'localhost', 'hr_app'@'127.0.0.1';
-- audit log: insert (always) + select (so the admin panel can display it). Still NO update/delete.
GRANT SELECT, INSERT ON health_records.audit_logs TO 'hr_app'@'localhost', 'hr_app'@'127.0.0.1';
-- integrity ledger: insert + select only -> the app itself can never rewrite or delete ledger rows
GRANT SELECT, INSERT ON health_records.ledger_events TO 'hr_app'@'localhost', 'hr_app'@'127.0.0.1';
GRANT SELECT, INSERT ON health_records.ledger_batches TO 'hr_app'@'localhost', 'hr_app'@'127.0.0.1';
FLUSH PRIVILEGES;