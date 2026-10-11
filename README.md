# Secure Health Records

Flask application for the Secure Health Records project.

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

For the local HTTPS demo, add this line to the Windows hosts file from an
administrator PowerShell:

```powershell
Add-Content "$env:SystemRoot\System32\drivers\etc\hosts" "127.0.0.1 carebridge.lab"
```

Then run `python -m scripts.gen_cert`, import `certs/server.crt` into
**Trusted Root Certification Authorities**, and start the app with
`python run.py`. Open `https://carebridge.lab:5443`.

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
