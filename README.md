# Secure Health Records

Flask application for the Secure Health Records project.

## Development status

The project is being developed in two phases:

1. **Before security hardening**: a local baseline used only with synthetic test data for security testing.
2. **After security hardening**: the secured implementation and regression tests.

Do not use real patient information, production credentials, or production keys in the development baseline.

## Setup

Create and activate a virtual environment, then install the dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and set local development values before running the application:

```powershell
Copy-Item .env.example .env
flask --app run.py run --debug
```

The application will be available at `http://127.0.0.1:5000`.

## Database foundation

The application creates the local database tables at startup. The current
development schema contains:

- `roles` and `users`
- `doctor_patient_assignments`
- `medical_records`

The default development database is SQLite. Set `DATABASE_URL` in `.env` to a
MariaDB SQLAlchemy URL when using MariaDB:

```text
mysql+pymysql://username:password@localhost/health_records
```

The current baseline is intentionally not the final security implementation.
For the controlled vulnerable authentication baseline, registration currently
stores synthetic passwords directly in the `password_hash` column. This is
intentional for the pre-security demonstration and must never be used with
real users or deployed outside local testing. The hardening milestone will
replace this with Werkzeug password hashing.

Medical fields are not encrypted yet, and authorization will be added in later
milestones.

## Manual baseline tests

These tests are intentionally manual. Use synthetic accounts and fake medical
data only. Run the application locally and use a browser plus Burp Suite
Proxy/Repeater to capture and replay requests.

### Authentication workflow

1. Open `GET /register`; confirm the registration form is displayed.
2. Register a synthetic patient account; confirm the application redirects to
   `/login`.
3. Log in with the correct password; confirm the application redirects to
   `/dashboard`.
4. Open `/dashboard`; confirm the logged-in username is displayed.
5. Log out; confirm that opening `/dashboard` redirects to `/login`.
6. Try an incorrect password; record the response status, message, and request
   in Burp Suite.
7. Repeat failed login attempts; record whether the baseline limits requests.
8. Inspect the session cookie in the browser developer tools and record its
   `HttpOnly`, `Secure`, and `SameSite` attributes.

### Plaintext-password evidence

After registering the synthetic account, inspect the `users` table in Beekeeper
Studio or run:

```sql
SELECT username, password_hash
FROM users
WHERE username = 'patient1';
```

For this vulnerable baseline only, the returned value will match the submitted
test password. Record this as an information-disclosure finding. Do not use
real passwords, and do not push or deploy this vulnerable state.

Record the date, test request, observed response, and evidence screenshot for
each step. These observations will be repeated after hardening to demonstrate
the security changes.