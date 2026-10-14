# Secure Health Records (CareBridge Health)

A Flask web application for storing and sharing medical notes securely. Doctors write notes for the
patients assigned to them, patients read their own notes, and administrators manage accounts and
review a tamper-evident audit trail. Diagnoses and test results are encrypted at rest, every record
is signed, and the audit log is protected by a Merkle-tree/hash-chain ledger.

> Demo/coursework project. Use fake data only.

## Roles

| Role      | Can do                                                                                          | Cannot do                                  |
|-----------|-------------------------------------------------------------------------------------------------|--------------------------------------------|
| `patient` | Self-register, read their own notes, see their assigned doctors, change their password           | See anyone else's data                     |
| `doctor`  | See assigned patients, write notes for them, read those patients' notes                          | Access unassigned patients                 |
| `admin`   | Create doctor/patient accounts, enable/disable/unlock users, manage assignments, read the audit log, run ledger integrity checks | Read medical content, create other admins from the UI |

Public self-registration always creates a `patient`; the role is decided on the server and any
`role` field in the form is ignored. Accounts created by an admin must change their password at
first login.

## Security features

- **Encryption at rest:** `diagnosis` and `test_results` are encrypted with AES-256-GCM. Each value is bound to
  its field and patient (associated data), so ciphertext copied to another row or field fails to decrypt.
- **Record signatures:** each note carries an HMAC-SHA256 over its ciphertext, owner, doctor, title and date.
  The signature is checked *before* decrypting; a failure is shown to the user and written to the audit log.
- **Authentication:** passwords hashed with Werkzeug, 12-128 character policy (upper/lower/digit/symbol, no username or
  email in the password, common passwords rejected), constant-time handling of unknown usernames, generic login errors.
- **Brute-force protection:** 5 failed logins lock an account for 15 minutes (a correct password does not unlock it early);
  10 failed logins per IP in 5 minutes and 5 registrations per IP per hour are rate limited (HTTP 429).
- **Server-side sessions:** the cookie holds only a random id; its SHA-256 is stored in `user_sessions`. Sessions
  expire after 5 minutes of inactivity, are replaced at every login (no session fixation) and are revoked on logout,
  account disable and password change (other devices are signed out). Cookies are `HttpOnly`, `Secure` and `SameSite=Strict`.
- **Access control:** role checks on every route plus row-level checks (a patient only sees their own data, a doctor only
  assigned patients). Row-level failures return 404 and are audited, so ids cannot be probed.
- **CSRF protection** on every POST (synchronizer token in a hidden field or `X-CSRF-Token` header).
- **Hardening:** CSP, HSTS (over HTTPS), `X-Frame-Options: DENY`, `nosniff`, no-referrer, no-store caching, a neutral
  `Server` header, and generic error pages (a random reference id is shown, details go to `logs/app.log`).
- **Audit trail:** who did what, to which resource, with what outcome, written to the `audit_logs` table and `logs/audit.log`.
  No passwords or medical text are ever logged.
- **Hierarchical Integrity Ledger:** see below.
- **Least-privilege database account (MariaDB):** the app account can only INSERT/SELECT on medical records, the
  audit log and the ledger, so it cannot rewrite them even if the app is compromised.

## Hierarchical Integrity Ledger

Every audit row is hashed (layer 0). Every `LEDGER_BATCH_SIZE` events are sealed into a batch whose hashes form a
Merkle tree (layer 1), and each batch header includes the previous batch's hash (layer 2, the chain). Batch headers
are also HMAC-signed with `RECORD_HMAC_KEY`, so someone with database access but without the key cannot quietly
recompute the chain. Admins can open **Integrity** to verify the whole ledger, seal pending events immediately, and
view a Merkle inclusion proof for any single event.

Known limits:

- Events that are not sealed yet ("pending") are recorded but not covered by a Merkle root.
- Deleting the most recent batch(es) cannot be detected from the database alone. Note the chain head hash shown on the
  Integrity page somewhere outside the database to close that gap.
- Sealing uses a process-local lock. With several worker processes, the primary key on `ledger_batches.id` makes the
  loser fail cleanly instead of forking the chain. The rate limiters are also in-memory and per process.

## Project layout

```
app/
  __init__.py     application factory: config, secrets check, sessions, CSRF, headers, blueprints, landing page
  auth.py         register, login, logout, dashboard, change password
  access.py       role_required decorator and row-level access rules
  admin.py        user management, assignments, audit log viewer
  records.py      doctor and patient pages, note creation, record view
  services.py     encrypt + sign on write, verify + decrypt on read
  crypto.py       AES-256-GCM, HMAC-SHA256, key loading
  integrity.py    admin pages for the ledger (status, verify, seal, proof)
  ledger.py       Merkle trees, hash chain, verification, proofs
  audit.py        audit logging (own transaction, never breaks the request)
  sessions.py     server-side session records and timeouts
  csrf.py, ratelimit.py, passwords.py, hardening.py
  models.py, database.py, auth_iface.py
  templates/, static/
scripts/          gen_keys, gen_cert, seed, ledger_init, tamper_demo, rotate_keys
sql/              schema.sql and grants.sql for MariaDB
tests/            pytest suite
run.py            HTTPS entry point
```

## Setup (Windows / PowerShell)

### 1. Install dependencies

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Configure `.env`

```powershell
Copy-Item .env.example .env
python -m scripts.gen_keys --write
```

`gen_keys --write` fills in `SECRET_KEY`, `DATA_ENCRYPTION_KEY` and `RECORD_HMAC_KEY` (it only adds missing values and
never overwrites existing ones). The app refuses to start without them. **Back up `DATA_ENCRYPTION_KEY`**: if it is
lost, every encrypted record is lost. Keep `.env` out of git (it is already in `.gitignore`).

| Variable                | Required | Default                           | Purpose                                                                 |
|-------------------------|----------|-----------------------------------|-------------------------------------------------------------------------|
| `SECRET_KEY`            | yes      | none                              | Signs the session cookie. At least 32 characters.                        |
| `DATA_ENCRYPTION_KEY`   | yes      | none                              | Base64, exactly 32 bytes. AES-256-GCM key.                               |
| `RECORD_HMAC_KEY`       | yes      | none                              | Base64, at least 32 bytes, different from the encryption key.            |
| `DATABASE_URL`          | no       | `sqlite:///health_records.db`     | SQLAlchemy URL (SQLite or MariaDB).                                      |
| `SESSION_COOKIE_SECURE` | no       | `1`                               | Set to `0` only when testing over plain HTTP.                            |
| `LEDGER_BATCH_SIZE`     | no       | `5`                               | Audit events per sealed ledger batch.                                    |
| `PORT`                  | no       | `5443`                            | HTTPS port used by `run.py`.                                             |
| `SEED_PASSWORD`         | for seed | none                              | Shared demo password used by `scripts.seed` (must meet the password policy). |

### 3. Choose a database

**SQLite (default, nothing to set up).** Tables and roles are created automatically at startup.

**MariaDB.** The schema is owned by `sql/schema.sql`; the app account has no DDL rights, so the app does not create tables.

```powershell
pip install PyMySQL        # driver for mysql+pymysql:// URLs (not in requirements.txt)
```

1. Run `sql/schema.sql` as `root`.
2. Edit the passwords in `sql/grants.sql`, then run it as `root`. This creates the restricted `hr_app` account.
3. Set `DATABASE_URL` in `.env` to the `hr_app` account:

```text
DATABASE_URL=mysql+pymysql://hr_app:YOUR_PASSWORD@localhost/health_records
```

### 4. (Optional) Load demo data

```powershell
python -m scripts.seed
```

Creates an admin (`admin1`), two doctors (`dr_smith`, `dr_lee`), three patients (`pat_omar`, `pat_sara`,
`pat_yacine`), their assignments and encrypted sample notes. Every account uses `SEED_PASSWORD`. It is safe to run twice.

### 5. Run over HTTPS

```powershell
Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "127.0.0.1 carebridge.lab"   # administrator PowerShell
python -m scripts.gen_cert
python run.py
```

Import `certs/server.crt` into **Trusted Root Certification Authorities** so the browser trusts it, then open
`https://carebridge.lab:5443`. The private key (`certs/server.key`) is git-ignored. Without the trusted import the
browser shows a self-signed certificate warning, which is expected for this demo.

`run.py` listens on `127.0.0.1` only.

For quick development without HTTPS you can use `flask --app run.py run --debug` (served at `http://127.0.0.1:5000`),
but set `SESSION_COOKIE_SECURE=0` in `.env` first or the browser will not keep the session cookie.

## Tests

```powershell
python -m pytest -q
```

Use `python -m pytest` (not bare `pytest`) so the project root is on the import path. Tests run on a throw-away SQLite
database with generated keys and do not touch your `.env` secrets. `tests/test_db.py` checks the MariaDB privilege
limits and is skipped unless `DATABASE_URL` starts with `mysql`; it needs the SQL files loaded, `PyMySQL` installed,
the `hr_app` account in `DATABASE_URL`, and `python -m scripts.seed` run first.

## Operations scripts

| Command                                              | What it does                                                                                           |
|------------------------------------------------------|--------------------------------------------------------------------------------------------------------|
| `python -m scripts.gen_keys [--write]`               | Print new secrets, or append the missing ones to `.env`.                                                |
| `python -m scripts.gen_cert`                         | Create the self-signed certificate and key in `certs/`.                                                 |
| `python -m scripts.seed`                             | Create demo users, assignments and encrypted notes.                                                     |
| `python -m scripts.ledger_init [--seal-all]`         | One-off: hash audit rows written before the ledger existed, seal full batches (and the last partial one with `--seal-all`). |
| `python -m scripts.tamper_demo`                      | Demo: list audit rows, or change/delete one directly in the database, then press **Verify integrity**. With MariaDB run it as `root` via `--url`, because `hr_app` is not allowed to modify the audit log. |
| `python -m scripts.rotate_keys`                      | Re-encrypt and re-sign all records with `NEW_DATA_ENCRYPTION_KEY` / `NEW_RECORD_HMAC_KEY`. See below.   |

### Rotating keys

1. Back up the database.
2. Keep the **old** keys in `.env` and export the new ones: `NEW_DATA_ENCRYPTION_KEY` and `NEW_RECORD_HMAC_KEY`.
3. Run `python -m scripts.rotate_keys` with a database account that may UPDATE `medical_records` (the restricted
   `hr_app` account cannot). Nothing is written unless every record verifies and decrypts.
4. Replace the old keys in `.env` with the new ones.

Ledger batch signatures are not re-signed, so after the HMAC key changes **Verify integrity** will report the existing
batches as having an invalid signature.

## Logs

`logs/audit.log` and `logs/app.log` are created automatically (rotating, 1 MB x 5 files) and are git-ignored.