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