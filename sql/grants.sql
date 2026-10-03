CREATE USER 'hr_app'@'localhost' IDENTIFIED BY 'REPLACE_WITH_LONG_RANDOM_PASSWORD';
GRANT SELECT, INSERT, UPDATE ON health_records.users TO 'hr_app'@'localhost';
GRANT SELECT, INSERT, DELETE ON health_records.doctor_patient TO 'hr_app'@'localhost';
GRANT SELECT, INSERT ON health_records.medical_records TO 'hr_app'@'localhost';
GRANT INSERT ON health_records.audit_logs TO 'hr_app'@'localhost';
FLUSH PRIVILEGES;